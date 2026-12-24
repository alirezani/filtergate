#!/usr/bin/env bash
# ============================================================
#  FilterGate - پیکربندی NAT / redsocks / dnsmasq
#  مسیر: /opt/filtergate/setup-net.sh
#  خروجی: SOCKS5 روی 127.0.0.1 (Xray یا سایفون) → redsocks
#
#  این اسکریپت idempotent است: همه‌ی قواعد داخل زنجیره‌های FG_* قرار می‌گیرند
#  و در هر اجرا ابتدا پاک و دوباره ساخته می‌شوند (قاعده‌ی تکراری جمع نمی‌شود).
# ============================================================
set -euo pipefail

CFG=/opt/filtergate/config.env
log() { echo "[setup-net] $*"; }

[[ -f "$CFG" ]] || { log "config.env یافت نشد"; exit 1; }
# shellcheck disable=SC1090
source "$CFG"

WAN_IF="${WAN_IF:-eth0}"
LAN_IF="${LAN_IF:-eth1}"
WIFI_IF="${WIFI_IF:-}"
# کارتی که hostapd روی آن اکسس‌پوینت می‌سازد (پنل آن را در این فایل می‌نویسد).
# کلاینت‌های وای‌فای هم باید پروکسی شوند، پس مثل LAN_IF با آن رفتار می‌کنیم.
AP_IF=""
[[ -f /opt/filtergate/ap_iface ]] && AP_IF=$(head -1 /opt/filtergate/ap_iface | tr -d '[:space:]')
[[ "$AP_IF" =~ ^[A-Za-z0-9_.-]{0,15}$ ]] || AP_IF=""
LAN_IFS="$LAN_IF"
if [[ -n "$AP_IF" ]] && [[ "$AP_IF" != "$LAN_IF" ]] && ip link show "$AP_IF" >/dev/null 2>&1; then
    LAN_IFS="$LAN_IF $AP_IF"
fi
LAN_IP="${LAN_IP:-192.168.10.1}"
LAN_NET="${LAN_NET:-192.168.10.0/24}"
LAN_PREFIX="${LAN_NET#*/}"
# ساب‌نت جداگانه‌ی کارت اکسس‌پوینت (وای‌فای).
# پیش‌تر کارت AP همان IP کارت LAN را داشت و چون کرنل برایش مسیر بدون metric
# می‌ساخت، پاسخ کلاینت‌های کابلی از کارت وای‌فای بیرون می‌رفت → ARP حل نمی‌شد
# و LAN بعد از چند دقیقه کامل قطع می‌شد (حتی ping به درگاه).
AP_IP="${AP_IP:-192.168.20.1}"
AP_NET="${AP_NET:-192.168.20.0/24}"
AP_PREFIX="${AP_NET#*/}"
AP_ENABLED=0
if [[ -n "$AP_IF" ]] && [[ "$AP_IF" != "$LAN_IF" ]] && ip link show "$AP_IF" >/dev/null 2>&1; then
    AP_ENABLED=1
fi
REDSOCKS_PORT="${REDSOCKS_PORT:-12345}"
PANEL_PORT="${PANEL_PORT:-8080}"
TUN_NAME="${TUN_NAME:-tun0}"
TUN2SOCKS_BIN="${TUN2SOCKS_BIN:-/usr/local/bin/tun2socks}"
DNS_STUB_PORT="${DNS_STUB_PORT:-53053}"
LOGDIR=/opt/filtergate/logs

# باید با XRAY_SO_MARK در lib/xray_manager.py یکی باشد
XRAY_MARK=255
UDP_MARK=0x1
PRIV_NETS="127.0.0.0/8 10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 169.254.0.0/16"

# ---------- بررسی وجود کارت‌ها ----------
# (اگر کارت وجود نداشته باشد پیام روشن می‌دهیم؛ xray.service با «-» ادامه می‌دهد)
MISSING_IF=0
for ifc in "$WAN_IF" "$LAN_IF"; do
    if ! ip link show "$ifc" >/dev/null 2>&1; then
        log "هشدار: کارت شبکه «$ifc» وجود ندارد — با  ip -br link  ببینید و"
        log "        WAN_IF / LAN_IF را در $CFG درست کنید (یا detect-net.sh --apply)."
        MISSING_IF=1
    fi
done
if [[ "$WAN_IF" == "$LAN_IF" ]]; then
    log "هشدار: WAN_IF و LAN_IF یکی است ($WAN_IF) — قواعد ممکن است درست کار نکنند."
    MISSING_IF=1
fi
if (( MISSING_IF )); then
    log "قواعد ساخته نشد؛ بعد از اصلاح config.env دوباره اجرا کنید."
    exit 3
fi

# حالت اینترنت مستقیم: بدون redsocks/tun؛ فقط NAT معمولی
DIRECT=0
[[ -f /opt/filtergate/direct_mode ]] && DIRECT=1

UDP_ACTIVE=0
if (( ! DIRECT )) && [[ "${UDP_RELAY:-0}" == "1" && -x "$TUN2SOCKS_BIN" ]]; then
    UDP_ACTIVE=1
fi

# ============================================================
#  پاکسازی قواعد قبلی (فقط زنجیره‌های خود FilterGate)
# ============================================================
# بررسی تداخل قبل از هر تغییر: اگر اولویت/جدول مربوط به سرویس دیگری است،
# بدون دست‌زدن به قواعد فعلی متوقف می‌شویم.
if (( ! DIRECT )); then
    if ip rule show | grep -E '^10990:' | grep -vq 'fwmark 0x1 lookup 51820'; then
        log "خطا: اولویت policy rule شماره 10990 توسط سرویس دیگری استفاده شده است."; exit 4
    fi
    other_routes=$(ip route show table 51820 2>/dev/null | grep -v "^default dev ${TUN_NAME} " || true)
    if [[ -n "$other_routes" ]]; then
        log "خطا: جدول مسیریابی 51820 توسط سرویس دیگری استفاده شده است."; exit 4
    fi
fi

del_jump() {   # table parent [extra match args...] chain
    local t="$1" parent="$2"; shift 2
    while iptables -t "$t" -D "$parent" "$@" 2>/dev/null; do :; done
}
drop_chain() {
    iptables -t "$1" -F "$2" 2>/dev/null || true
    iptables -t "$1" -X "$2" 2>/dev/null || true
}

for spec in "nat PREROUTING FG_PREROUTING" "nat OUTPUT FG_OUTPUT" \
            "nat POSTROUTING FG_POSTROUTING" "mangle PREROUTING FG_PREROUTING" \
            "filter FORWARD FG_FORWARD" "filter INPUT FG_INPUT"; do
    # shellcheck disable=SC2086
    set -- $spec
    del_jump "$1" "$2" -j "$3"
    # فرم قدیمیِ jump (نسخه‌های پیشین با -i / -o ساخته می‌شد)
    del_jump "$1" "$2" -i "$LAN_IF" -j "$3"
    del_jump "$1" "$2" -o "$WAN_IF" -j "$3"
    drop_chain "$1" "$3"
done

# فقط Ruleهای شناخته‌شده‌ی نسخه‌های قدیمی FilterGate را با selector دقیق
# حذف می‌کنیم؛ هرگز تمام Ruleهای یک priority یا یک routing table پاک نمی‌شود.
while ip rule del pref 100 fwmark "$UDP_MARK" lookup 100 2>/dev/null; do :; done
while ip rule del pref 10990 fwmark "$UDP_MARK" lookup 51820 2>/dev/null; do :; done
while ip rule del pref 99 iif lo lookup main 2>/dev/null; do :; done
# فقط default routeهای دقیق FilterGate حذف شوند؛ هیچ tableای flush نمی‌شود.
ip route del default dev "$TUN_NAME" table 100 2>/dev/null || true
ip route del default dev "$TUN_NAME" table 51820 2>/dev/null || true

# ============================================================
#  کارت‌ها و sysctl
#  توجه: هیچ‌جای این اسکریپت کارت را down/up یا سیستم را ری‌بوت نمی‌کند.
#  اگر کارتی وجود نداشته باشد، فقط پیام می‌دهیم و ادامه می‌دهیم (در
#  ExecStartPre سرویس Xray، خطای این اسکریپت نباید هسته را بخواباند).
# ============================================================
ip link set "$WAN_IF" up 2>/dev/null || true
ip link set "$LAN_IF" up 2>/dev/null || true
ip addr replace "$LAN_IP/$LAN_PREFIX" dev "$LAN_IF"
# کارت اکسس‌پوینت (اگر جدا از LAN است) IP درگاه خودش را در ساب‌نت جدا می‌گیرد.
# ساب‌نت AP عمداً از ساب‌نت LAN جداست تا دو کارت هرگز هم‌IP/هم‌ساب‌نت نباشند:
# پیش‌تر هر دو 192.168.10.1/24 بودند و هر بار لینک وای‌فای بالا/پایین می‌شد
# کرنل مسیر 192.168.10.0/24 را روی کارت AP بدون metric می‌ساخت؛ آن مسیر از
# مسیر کارت LAN (metric 101) اولویت می‌گرفت، پاسخ کلاینت‌های کابلی از کارت
# وای‌فای بیرون می‌رفت و ARP حل نمی‌شد → قطعی کامل LAN بعد از چند دقیقه
# (حتی ping به 192.168.10.1 / «Destination host unreachable»).
if (( AP_ENABLED )); then
    ip link set "$AP_IF" up 2>/dev/null || true
    # اگر نسخه‌ی قدیمی ساب‌نت LAN روی این کارت مانده، بردار
    if ip -4 addr show dev "$AP_IF" | grep -q " ${LAN_IP}/"; then
        ip addr del "$LAN_IP/$LAN_PREFIX" dev "$AP_IF" 2>/dev/null || true
    fi
    ip addr replace "$AP_IP/$AP_PREFIX" dev "$AP_IF"
    # هر مسیر اضافه‌ی ساب‌نت LAN روی کارت AP (اگر از قبل مانده) حذف شود
    while ip route del "$LAN_NET" dev "$AP_IF" 2>/dev/null; do :; done
    # مسیر ساب‌نت AP فقط از خود کارت AP
    ip route replace "$AP_NET" dev "$AP_IF" src "$AP_IP"

    # ARP فقط روی همان کارتی که درخواست از آن آمده پاسخ داده شود
    sysctl -w net.ipv4.conf.all.arp_ignore=1     >/dev/null
    sysctl -w net.ipv4.conf.all.arp_announce=2   >/dev/null
    sysctl -w "net.ipv4.conf.${LAN_IF}.arp_ignore=1"   >/dev/null 2>&1 || true
    sysctl -w "net.ipv4.conf.${AP_IF}.arp_ignore=1"    >/dev/null 2>&1 || true
    sysctl -w "net.ipv4.conf.${LAN_IF}.arp_announce=2" >/dev/null 2>&1 || true
    sysctl -w "net.ipv4.conf.${AP_IF}.arp_announce=2"  >/dev/null 2>&1 || true
fi

sysctl -w net.ipv4.ip_forward=1               >/dev/null
sysctl -w net.ipv4.conf.all.route_localnet=1  >/dev/null
sysctl -w net.ipv4.conf.all.src_valid_mark=1  >/dev/null
# پاسخ UDP از tun0 با IP مقصدِ اصلی برمی‌گردد؛ rp_filter سخت‌گیرانه آن را دور می‌ریزد
sysctl -w net.ipv4.conf.all.rp_filter=2       >/dev/null
sysctl -w net.ipv4.conf.default.rp_filter=2   >/dev/null

# ============================================================
#  UDP → tun2socks (بازی، تماس صوتی، QUIC)
#  بسته‌های UDP کلاینت‌ها مارک 0x1 می‌گیرند و با policy routing به tun0 می‌روند.
# ============================================================
if (( UDP_ACTIVE )); then
    ip tuntap add mode tun dev "$TUN_NAME" 2>/dev/null || true
    ip addr replace 198.18.0.1/15 dev "$TUN_NAME"
    ip link set dev "$TUN_NAME" up
    sysctl -w "net.ipv4.conf.${TUN_NAME}.rp_filter=2" >/dev/null 2>&1 || true

    # جدول/اولویت اختصاصی FilterGate؛ اگر قبلاً اشغال شده باشد، به تنظیمات
    # سرویس دیگر دست نمی‌زنیم و به‌جای overwrite با خطای روشن متوقف می‌شویم.
    ip route add default dev "$TUN_NAME" table 51820
    ip rule add pref 10990 fwmark "$UDP_MARK" lookup 51820
    log "UDP relay (tun2socks → $TUN_NAME) فعال شد"
else
    log "UDP relay خاموش است — UDP کلاینت‌ها مستقیم از WAN می‌رود"
fi
# به rule سراسری برای iif lo نیازی نیست؛ ترافیک محلی از main استفاده می‌کند.

# افزودن jump فقط اگر موجود نباشد (جلوگیری از تکرار قاعده پس از هر اجرا/بوت)
add_jump() {   # table parent chain
    iptables -t "$1" -C "$2" -j "$3" 2>/dev/null || iptables -t "$1" -A "$2" -j "$3"
}

# ============================================================
#  nat PREROUTING (ترافیک کلاینت‌ها: LAN و وای‌فای)
# ============================================================
# --- زنجیره‌های nat (قبلاً ساخته نمی‌شدند و افزودن قاعده به آن‌ها
#     «iptables: No chain/target/match by that name» می‌داد) ---
for ch in FG_PREROUTING FG_OUTPUT FG_POSTROUTING; do
    iptables -t nat -N "$ch" 2>/dev/null || true
done
iptables -t mangle -N FG_PREROUTING 2>/dev/null || true
iptables -N FG_FORWARD 2>/dev/null || true
# هر بار از صفر پر شوند (idempotent)
iptables -t nat -F FG_PREROUTING 2>/dev/null || true
iptables -t nat -F FG_OUTPUT 2>/dev/null || true
iptables -t nat -F FG_POSTROUTING 2>/dev/null || true
iptables -t mangle -F FG_PREROUTING 2>/dev/null || true
iptables -F FG_FORWARD 2>/dev/null || true

# ---------- redsocks فقط روی لوکال گوش دهد (نه روی WAN) ----------
# نکته‌ی مهم: ترافیک کلاینت‌ها بعد از REDIRECT هم به INPUT می‌رسد و مقصدش
# پورت redsocks است. اگر اینجا بدون استثنا DROP بگذاریم، اینترنت همه‌ی
# کلاینت‌ها قطع می‌شود. پس اول رابط‌های کلاینت ACCEPT و بعد WAN DROP می‌شود.
iptables -N FG_INPUT 2>/dev/null || true
iptables -F FG_INPUT 2>/dev/null || true
iptables -A FG_INPUT -i lo -j ACCEPT
for iif in $LAN_IFS; do
    iptables -A FG_INPUT -i "$iif" -j ACCEPT
done
iptables -A FG_INPUT -i "$WAN_IF" -p tcp --dport "$REDSOCKS_PORT" -j DROP
# پنل از سمت WAN بسته است مگر PANEL_WAN_ACCESS=1
if [[ "${PANEL_WAN_ACCESS:-0}" != "1" ]]; then
    iptables -A FG_INPUT -i "$WAN_IF" -p tcp --dport "$PANEL_PORT" -j DROP
fi
iptables -I INPUT 1 -j FG_INPUT

for iif in $LAN_IFS; do
    # آدرس درگاه همان کارتی که بسته از آن آمده (LAN یا ساب‌نت جدا‌ی AP)
    if [[ "$iif" == "$AP_IF" ]] && (( AP_ENABLED )); then
        GW_IP="$AP_IP"
    else
        GW_IP="$LAN_IP"
    fi

    # --- DNS: کلاینت‌ها → dnsmasq روی سرور ---
    iptables -t nat -A FG_PREROUTING -i "$iif" -p udp --dport 53 \
            -j DNAT --to-destination "$GW_IP":53
    iptables -t nat -A FG_PREROUTING -i "$iif" -p tcp --dport 53 \
            -j DNAT --to-destination "$GW_IP":53

    # --- مقصدهای خصوصی و خود سرور از REDIRECT بیرون بمانند ---
    for net in $PRIV_NETS; do
        iptables -t nat -A FG_PREROUTING -i "$iif" -d "$net" -j RETURN
    done
    iptables -t nat -A FG_PREROUTING -i "$iif" -d "$GW_IP" -j RETURN

    # --- پورت پنل وب از ریدایرکت مستثنا شود تا از LAN باز شود ---
    iptables -t nat -A FG_PREROUTING -i "$iif" -p tcp --dport "$PANEL_PORT" -j RETURN

    # --- هر TCP از کلاینت → redsocks → SOCKS5 هسته ---
    if (( ! DIRECT )); then
        iptables -t nat -A FG_PREROUTING -i "$iif" -p tcp \
                -j REDIRECT --to-ports "$REDSOCKS_PORT"
    fi

    # --- mangle: مارک UDP (به‌جز DNS و مقصدهای خصوصی) ---
    if (( UDP_ACTIVE )); then
        iptables -t mangle -A FG_PREROUTING -i "$iif" -p udp --dport 53 -j RETURN
        for net in $PRIV_NETS 224.0.0.0/4 255.255.255.255/32; do
            iptables -t mangle -A FG_PREROUTING -i "$iif" -d "$net" -j RETURN
        done
        iptables -t mangle -A FG_PREROUTING -i "$iif" -d "$GW_IP" -j RETURN
        iptables -t mangle -A FG_PREROUTING -i "$iif" -p udp \
                -j MARK --set-mark "$UDP_MARK"
    fi
done

add_jump nat PREROUTING FG_PREROUTING
add_jump mangle PREROUTING FG_PREROUTING
log "PREROUTING تنظیم شد (کارت‌ها: $LAN_IFS)"

# ============================================================
#  nat OUTPUT (ترافیک خود سرور)
# ============================================================
# اتصال‌های خود Xray (SO_MARK=255) نباید دوباره به redsocks برگردند → حلقه
iptables -t nat -A FG_OUTPUT -m mark --mark "$XRAY_MARK" -j RETURN
iptables -t nat -A FG_OUTPUT -o lo               -j RETURN
iptables -t nat -A FG_OUTPUT -d "$LAN_NET"       -j RETURN
iptables -t nat -A FG_OUTPUT -d "$AP_NET"        -j RETURN
iptables -t nat -A FG_OUTPUT -s "$LAN_IP"        -j RETURN
iptables -t nat -A FG_OUTPUT -s "$AP_IP"         -j RETURN
for net in $PRIV_NETS; do
    iptables -t nat -A FG_OUTPUT -d "$net" -j RETURN
done
# ترافیک UDP خروجیِ خود سرور (مثل QUIC) هم نباید بی‌دلیل قطع شود
iptables -t nat -A FG_OUTPUT -p udp -j RETURN
# سایفون با کاربر خودش اجرا می‌شود و نباید دوباره به redsocks برگردد
if id -u fgpsiphon >/dev/null 2>&1; then
    iptables -t nat -A FG_OUTPUT -m owner --uid-owner fgpsiphon -j RETURN
fi
# خروجی خود Xray (fgxray) نباید دوباره به redsocks برگردد؛ حتی اگر mark کار نکند
if id -u fgxray >/dev/null 2>&1; then
    iptables -t nat -A FG_OUTPUT -m owner --uid-owner fgxray -j RETURN
fi
# اسکنر کلودفلر (fgscan) مستقیم از WAN خارج شود تا نتیجه از نقطه نظر ایران باشد
if id -u fgscan >/dev/null 2>&1; then
    iptables -t nat -A FG_OUTPUT -m owner --uid-owner fgscan -j RETURN
fi
if (( ! DIRECT )); then
    iptables -t nat -A FG_OUTPUT -p tcp -j REDIRECT --to-ports "$REDSOCKS_PORT"
    add_jump nat OUTPUT FG_OUTPUT
fi
log "OUTPUT تنظیم شد"

# ============================================================
#  POSTROUTING / FORWARD
# ============================================================
iptables -t nat -A FG_POSTROUTING -o "$WAN_IF" -j MASQUERADE
if (( UDP_ACTIVE )); then
    iptables -t nat -A FG_POSTROUTING -o "$TUN_NAME" -j MASQUERADE
fi
# اگر کارت Wi-Fi (اکسس‌پوینت) به‌عنوان درگاه خروج هم استفاده شود
if [[ -n "$WIFI_IF" ]] && ip link show "$WIFI_IF" >/dev/null 2>&1; then
    iptables -t nat -A FG_POSTROUTING -o "$WIFI_IF" -j MASQUERADE
fi
add_jump nat POSTROUTING FG_POSTROUTING

for iif in $LAN_IFS; do
    # whitelist کلاینت‌ها (در صورت وجود) — در فایل clients/<ip> نگه‌داری می‌شوند
    shopt -s nullglob
    for f in /opt/filtergate/clients/*; do
        cip=$(basename "$f")
        # فقط IPv4 معتبر؛ نام فایل خراب نباید ساخت قواعد را متوقف کند
        if [[ "$cip" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]]; then
            iptables -A FG_FORWARD -s "$cip" -i "$iif" -j ACCEPT || true
        fi
    done
    shopt -u nullglob

    # در حالت تونل، UDP کلاینت‌ها هرگز مستقیم از WAN بیرون نرود (نشت IP)
    if (( ! DIRECT )) && [[ "${UDP_LEAK_BLOCK:-1}" == "1" ]]; then
        iptables -A FG_FORWARD -i "$iif" -o "$WAN_IF" -p udp -j DROP
    fi
    iptables -A FG_FORWARD -i "$iif" -o "$WAN_IF" -m conntrack --ctstate NEW,ESTABLISHED,RELATED -j ACCEPT
    iptables -A FG_FORWARD -i "$WAN_IF" -o "$iif" -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
    if (( UDP_ACTIVE )); then
        iptables -A FG_FORWARD -i "$iif" -o "$TUN_NAME" -j ACCEPT
        iptables -A FG_FORWARD -i "$TUN_NAME" -o "$iif" -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
    fi
    # فقط ترافیک کلاینت‌های متصل به اینترفیس‌های FilterGate مسدود شود؛
    # بسته‌های سایر VPNها/Bridgeها از این زنجیره عبور می‌کنند.
    iptables -A FG_FORWARD -i "$iif" -j DROP
done
iptables -A FG_FORWARD -j RETURN
# سیاست عمومی FORWARD دست‌نخورده می‌ماند.
iptables -C FORWARD -j FG_FORWARD 2>/dev/null || iptables -A FORWARD -j FG_FORWARD

# ============================================================
#  DNS: کلاینت → dnsmasq (53) → Xray dns-in (127.0.0.1:53053) → تونل → DNS_UPSTREAM_1
#  (dnsmasq از upstream با پروتکل tcp:// پشتیبانی نمی‌کند؛ تونل‌کردن DNS
#   توسط ورودی dokodemo-door در خود Xray انجام می‌شود)
# ============================================================
mkdir -p /etc/dnsmasq.d
# فقط همان فایل مشخص خودمان پاک می‌شود (قاعده دوباره‌نویسی dnsmasq)
[[ -f /etc/dnsmasq.d/filtergate-stub.conf ]] && rm -f -- /etc/dnsmasq.d/filtergate-stub.conf

# redsocks باید روی 0.0.0.0 گوش دهد، نه 127.0.0.1:
# بسته‌های کلاینت‌های LAN با REDIRECT به IP کارت LAN (مثلاً 192.168.10.1:12345)
# می‌رسند، نه به 127.0.0.1. اگر local_ip=127.0.0.1 باشد، کلاینت‌ها
# «Connection refused» می‌گیرند و اینترنت کل شبکه‌ی LAN قطع می‌شود.
# (پورت 12345 از سمت WAN با FG_INPUT بسته است.)
if [[ -f /etc/redsocks.conf ]]; then
    if grep -qs '^[[:space:]]*local_ip[[:space:]]*=[[:space:]]*127\.0\.0\.1' /etc/redsocks.conf; then
        sed -i -E 's/^([[:space:]]*local_ip[[:space:]]*=[[:space:]]*)127\.0\.0\.1/\10.0.0.0/' /etc/redsocks.conf
        log "redsocks local_ip → 0.0.0.0 اصلاح شد"
        systemctl try-restart redsocks 2>/dev/null || true
    fi
fi

AP_IF_LINES=""
if (( AP_ENABLED )); then
    AP_IF_LINES="interface=$AP_IF"
fi
# آدرس‌های گوش‌دادن: درگاه LAN و درگاه ساب‌نت AP (هر دو)
LISTEN_LINES="listen-address=$LAN_IP"
if (( AP_ENABLED )); then
    LISTEN_LINES="$LISTEN_LINES
listen-address=$AP_IP"
fi

if (( DIRECT )); then
    UPSTREAM_LINES="server=${DNS_UPSTREAM_1:-1.1.1.1}
server=${DNS_UPSTREAM_2:-8.8.8.8}"
else
    UPSTREAM_LINES="server=127.0.0.1#$DNS_STUB_PORT"
fi

_dns_before=$(md5sum /etc/dnsmasq.d/filtergate.conf 2>/dev/null | awk '{print $1}' || true)
cat > /etc/dnsmasq.d/filtergate.conf <<EOF
# --- تولیدشده توسط FilterGate setup-net.sh؛ دستی ویرایش نکنید ---
interface=$LAN_IF
$AP_IF_LINES
$LISTEN_LINES
bind-dynamic
no-resolv
no-hosts
$UPSTREAM_LINES
cache-size=2000
log-queries
log-facility=$LOGDIR/dnsmasq.log
EOF

# ---------- DHCP سرور ----------
# dhcp-range را پنل در filtergate-lan.conf / filtergate-ap.conf می‌نویسد
# (تب «کارت‌های شبکه» → DHCP Server). اینجا فقط اگر هیچ‌کدام نبود، یک
# رنج پیش‌فرض می‌گذاریم تا کلاینت‌ها بدون تنظیم دستی IP بگیرند.
# نکته: dhcp-range تکراری در دو فایل، dnsmasq را با خطا از کار می‌اندازد.
# اگر پنل فایل‌های DHCP را ساخته باشد (حتی با DHCP خاموش)، دیگر رنج پیش‌فرض
# اضافه نمی‌شود وگرنه خاموش‌کردن DHCP از پنل بی‌اثر می‌شد.
if [[ ! -f /etc/dnsmasq.d/filtergate-lan.conf && ! -f /etc/dnsmasq.d/filtergate-ap.conf ]] \
   && ! grep -qs '^dhcp-range=' /etc/dnsmasq.d/filtergate-lan.conf 2>/dev/null \
   && ! grep -qs '^dhcp-range=' /etc/dnsmasq.d/filtergate-ap.conf 2>/dev/null; then
    base="${LAN_IP%.*}"
    cat >> /etc/dnsmasq.d/filtergate.conf <<EOF
dhcp-range=${base}.100,${base}.200,12h
dhcp-option=3,$LAN_IP
dhcp-option=6,$LAN_IP
dhcp-authoritative
EOF
    log "DHCP پیش‌فرض روی $LAN_IF (${base}.100-${base}.200)"
fi

if ! dnsmasq --test >/dev/null 2>&1; then
    log "هشدار: کانفیگ dnsmasq نامعتبر است:"
    dnsmasq --test 2>&1 | sed 's/^/[setup-net]   /' || true
    log "اگر خطا مربوط به interface نیست، dhcp-range را چک کنید"
fi
_dns_after=$(md5sum /etc/dnsmasq.d/filtergate.conf 2>/dev/null | awk '{print $1}' || true)
if [[ "$_dns_before" != "$_dns_after" ]] || ! systemctl is-active --quiet dnsmasq; then
    systemctl restart dnsmasq || log "هشدار: dnsmasq ری‌استارت نشد (journalctl -u dnsmasq)"
else
    log "کانفیگ dnsmasq تغییر نکرد؛ ری‌استارت لازم نیست"
fi

log "✅ همه قواعد آماده است"
