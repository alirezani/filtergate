#!/usr/bin/env bash
# ============================================================
#  FilterGate - تشخیص خودکار کارت‌های شبکه و تنظیم config.env
#  استفاده:  sudo bash detect-net.sh [--apply] [--quiet]
#    بدون --apply : فقط نمایش (dry-run)
#    با --apply   : نوشتن در /opt/filtergate/config.env (یا ./config.env)
# ============================================================
set -uo pipefail

APPLY=0
QUIET=0
JSON=0
for a in "$@"; do
    case "$a" in
        --apply) APPLY=1 ;;
        --quiet) QUIET=1 ;;
        --json) JSON=1 ;;
        -h|--help)
            echo "usage: sudo bash detect-net.sh [--apply] [--quiet]"; exit 0 ;;
    esac
done

say()  { [[ $QUIET -eq 1 ]] || echo "$@"; }
head2() { [[ $QUIET -eq 1 ]] || { echo; echo "── $* ──"; }; }

# ---------- مسیر config.env ----------
CFG=""
if [[ -f /opt/filtergate/config.env ]]; then
    CFG=/opt/filtergate/config.env
elif [[ -f "$(dirname "$0")/config.env" ]]; then
    CFG="$(cd "$(dirname "$0")" && pwd)/config.env"
fi

# ============================================================
#  ۱) لیست کارت‌ها (بدون lo و بدون کارت‌های مجازی)
# ============================================================
is_virtual() {
    local i=$1
    case "$i" in
        lo|docker*|veth*|br-*|virbr*|vmnet*|tun*|tap*|wg*|zt*|tailscale*|dummy*|bond*) return 0 ;;
    esac
    # اگر sysfs موجود نیست (کانتینر/ویندوز)، مجازی حساب نکن
    [[ ! -d "/sys/class/net/$i" ]] && return 1
    # کارت‌های بی‌سیم و اترنت واقعی معمولاً device دارند
    [[ -e "/sys/class/net/$i/device" ]] && return 1
    # bridge با پورت‌ها
    [[ -d "/sys/class/net/$i/bridge" ]] && return 0
    # بدون device ولی با نوع ether = کارت مجازی مجازی‌سازی
    return 0
}

is_wifi() {
    local i=$1
    [[ -d "/sys/class/net/$i/wireless" ]] && return 0
    [[ -d "/sys/class/net/$i/phy80211" ]] && return 0
    command -v iw >/dev/null 2>&1 && iw dev 2>/dev/null | grep -q "Interface $i" && return 0
    return 1
}

iface_state() {
    local i=$1
    cat "/sys/class/net/$i/operstate" 2>/dev/null || echo unknown
}

iface_ip4() {
    local i=$1
    ip -4 -o addr show dev "$i" 2>/dev/null | awk '{print $4}' | head -1
}

iface_gw() {
    local i=$1
    ip -4 route show default dev "$i" 2>/dev/null | awk '{print $3; exit}'
}

iface_mac() {
    cat "/sys/class/net/$1/address" 2>/dev/null || echo ""
}

# کارت‌ها
ALL_IFS=$(ls /sys/class/net 2>/dev/null | grep -v '^lo$' || true)
[[ -z "$ALL_IFS" ]] && ALL_IFS=$(ip -o link show 2>/dev/null | awk -F": " '{print $2}' | cut -d@ -f1 | grep -v '^lo$' || true)

PHYS=""; WIFI=""; VIRT=""
for i in $ALL_IFS; do
    if is_wifi "$i"; then
    WIFI="${WIFI} $i"
    PHYS="${PHYS} $i"
    elif is_virtual "$i"; then
    VIRT="${VIRT} $i"
    else
    PHYS="${PHYS} $i"
    fi
done

head2 "کارت‌های شبکه"
say "  کارت‌های فیزیکی:"
if [[ -z "$PHYS" ]]; then
    say "    (هیچ کارت فیزیکی پیدا نشد)"
else
    for i in $PHYS; do
        kind="اترنت"; is_wifi "$i" && kind="Wi-Fi"
        st=$(iface_state "$i")
        ip=$(iface_ip4 "$i")
        mac=$(iface_mac "$i")
        gw=$(iface_gw "$i")
        printf "    %-10s %-8s %-6s %-18s %s%s\n" \
            "$i" "$kind" "$st" "${ip:-(بدون IP)}" "${mac}" \
            "${gw:+  GW=$gw}"
    done
fi

if [[ -n "$VIRT" ]]; then
    say "  کارت‌های مجازی (نادیده گرفته می‌شوند): $VIRT"
fi

if [[ -z "$PHYS" ]]; then
    say ""
    say "✗ کارت شبکه فیزیکی پیدا نشد — این ماشین برای روتر مناسب نیست"
    exit 1
fi

# ============================================================
#  ۲) تشخیص نقش: WAN = کارتی که اینترنت دارد، LAN = بقیه
# ============================================================
# نامزدهای WAN: کارتی که default route دارد
WAN=""; LAN=""; WIFI_IF=""
WAN_SRC=""

# الف) کارت دارای default route
WAN=$(ip -4 route show default 2>/dev/null \
      | awk '{for(i=1;i<=NF;i++) if($i=="dev"){print $(i+1); exit}}')
if [[ -n "$WAN" ]] && [[ " $PHYS " != *" $WAN "* ]]; then
    # ممکن است virtual باشد (docker0) — رد کن
    WAN=""
fi
[[ -n "$WAN" ]] && WAN_SRC="default route"

# ب) کارتی که IP عمومی/اینترنتی دارد
if [[ -z "$WAN" ]]; then
    for i in $PHYS; do
        is_wifi "$i" && continue
        ip=$(iface_ip4 "$i" | cut -d/ -f1)
        [[ -z "$ip" ]] && continue
        case "$ip" in
            10.*|192.168.*|172.1[6-9].*|172.2[0-9].*|172.3[01].*|127.*) continue ;;
        esac
        WAN="$i"; WAN_SRC="IP عمومی"; break
    done
fi

# ج) اولین کارت اترنت که کابلش وصل است
if [[ -z "$WAN" ]]; then
    for i in $PHYS; do
        is_wifi "$i" && continue
        [[ "$(iface_state "$i")" == "up" ]] && { WAN="$i"; WAN_SRC="لینک فعال"; break; }
    done
fi

# د) هر کارتی که IP دارد
if [[ -z "$WAN" ]]; then
    for i in $PHYS; do
        [[ -n "$(iface_ip4 "$i")" ]] && { WAN="$i"; WAN_SRC="دارای IP"; break; }
    done
fi

# ه) آخرین تلاش: اولین کارت اترنت
if [[ -z "$WAN" ]]; then
    for i in $PHYS; do
        is_wifi "$i" || { WAN="$i"; WAN_SRC="اولین کارت"; break; }
    done
fi

# LAN: اولین کارت اترنتی که WAN نیست و وصل است
for i in $PHYS; do
    [[ "$i" == "$WAN" ]] && continue
    is_wifi "$i" && continue
    if [[ -z "$LAN" ]]; then LAN="$i"; fi
    [[ "$(iface_state "$i")" == "up" ]] && { LAN="$i"; break; }
done
# اگر کارت اترنت دوم نبود، از کارت‌های دیگر (غیر از WAN) استفاده کن
if [[ -z "$LAN" ]]; then
    for i in $PHYS; do
        [[ "$i" == "$WAN" ]] && continue
        LAN="$i"; break
    done
fi

# Wi-Fi: اولین کارت بی‌سیم که WAN یا LAN نیست
for i in $WIFI; do
    [[ "$i" == "$WAN" || "$i" == "$LAN" ]] && continue
    WIFI_IF="$i"; break
done
# اگر کارت بی‌سیم تنها کارت بود، آن را Wi-Fi بگذار
if [[ -z "$WIFI_IF" && -n "$WIFI" ]]; then
    WIFI_IF=$(echo $WIFI | awk '{print $1}')
fi

head2 "نقش‌های تشخیص‌داده‌شده"
say "  WAN  = ${WAN:-(پیدا نشد)}${WAN_SRC:+   [دلیل: $WAN_SRC]}"
say "  LAN  = ${LAN:-(پیدا نشد)}"
say "  Wi-Fi= ${WIFI_IF:-(کارت Wi-Fi ندارد)}"

if [[ -z "$LAN" ]]; then
    say ""
    say "! فقط یک کارت شبکه قابل استفاده پیدا شد."
    say "  حالت روتر NAT با WAN و LAN یکسان امن و قابل اتکا نیست."
    if [[ $APPLY -eq 1 ]]; then
        say "✗ اعمال خودکار متوقف شد؛ یک کارت LAN جداگانه معرفی کنید."
        exit 2
    fi
fi

# ============================================================
#  ۳) شبکه داخلی: انتخاب LAN_IP بدون تداخل
# ============================================================
# همه زیرشبکه‌های موجود را جمع کن
EXISTING=$(ip -4 -o addr show 2>/dev/null | awk '{print $4}' | cut -d/ -f1)

pick_lan_net() {
    local base
    for base in 192.168.10 192.168.20 192.168.30 192.168.50 192.168.100 \
                10.10.10 10.20.20 172.16.10; do
        local clash=0
        for ip in $EXISTING; do
            case "$ip" in
                ${base%.*}.*) clash=1; break ;;
            esac
        done
        if [[ $clash -eq 0 ]]; then
            echo "${base}.1"; return
        fi
    done
    echo "192.168.10.1"
}

# اگر LAN از قبل IP دارد، همان را نگه دار
LAN_IP=""
LAN_PREFIX=24
if [[ -n "$LAN" ]]; then
    cur_cidr=$(iface_ip4 "$LAN")
    cur="${cur_cidr%/*}"
    if [[ -n "$cur" ]]; then
        LAN_IP="$cur"
        pfx="${cur_cidr#*/}"
        [[ "$pfx" =~ ^[1-9][0-9]?$ ]] && LAN_PREFIX="$pfx"
        LAN_SRC="IP فعلی کارت LAN"
    fi
fi
[[ -z "$LAN_IP" ]] && { LAN_IP=$(pick_lan_net); LAN_SRC="انتخاب خودکار بدون تداخل"; LAN_PREFIX=24; }

# شبکه را با همان پیشوند فعلی کارت حساب کن (نه همیشه /24)
LAN_NET=$(python3 -c "import ipaddress,sys; print(ipaddress.ip_interface(sys.argv[1]).network)" "${LAN_IP}/${LAN_PREFIX}" 2>/dev/null || echo "${LAN_IP%.*}.0/${LAN_PREFIX}")

head2 "شبکه داخلی"
say "  LAN_IP  = $LAN_IP   [$LAN_SRC]"
say "  LAN_NET = $LAN_NET"

# ============================================================
#  ۴) DNS
# ============================================================
DNS1="1.1.1.1"; DNS2="8.8.8.8"
if [[ -f /etc/resolv.conf ]]; then
    ns=$(awk '/^nameserver/{print $2}' /etc/resolv.conf 2>/dev/null | head -2)
    a=$(echo "$ns" | sed -n 1p); b=$(echo "$ns" | sed -n 2p)
    [[ -n "${a:-}" && "$a" != "127.0.0.1" && "$a" != "127.0.0.53" ]] && DNS1="$a"
    [[ -n "${b:-}" ]] && DNS2="$b"
fi

head2 "DNS upstream"
say "  DNS_UPSTREAM_1 = $DNS1"
say "  DNS_UPSTREAM_2 = $DNS2"

# ============================================================
#  ۵) نوشتن در config.env
# ============================================================
if [[ $APPLY -eq 1 ]]; then
    if [[ -z "$CFG" ]]; then
        say ""
        say "✗ config.env پیدا نشد (نه در /opt/filtergate و نه کنار اسکریپت)"
        exit 1
    fi

    install -d -m 700 /var/backups/filtergate
    cp "$CFG" "/var/backups/filtergate/config.env.$(date +%Y%m%d-%H%M%S)"

    set_var() {
        local key=$1 val=$2 file=$3 esc
        # & و | در sed جایگزین معنی خاص دارند؛ escape شوند
        esc=$(printf '%s' "$val" | sed -e 's/[&|]/\\&/g')
        if grep -qE "^${key}=" "$file"; then
            # با sed و جداکننده متفاوت تا اسلش در مقدار خراب نشود
            sed -i "s|^${key}=.*|${key}=${esc}|" "$file" 2>/dev/null || true
        else
            printf '%s=%s\n' "$key" "$val" >> "$file"
        fi
    }

    [[ -n "$LAN" && "$WAN" != "$LAN" ]] || { say "✗ WAN/LAN معتبر نیست؛ config.env تغییر نکرد."; exit 2; }
    set_var WAN_IF  "$WAN"     "$CFG"
    set_var LAN_IF  "$LAN" "$CFG"
    set_var WIFI_IF "$WIFI_IF" "$CFG"
    set_var LAN_IP  "$LAN_IP"  "$CFG"
    set_var LAN_NET "$LAN_NET" "$CFG"
    set_var DNS_UPSTREAM_1 "$DNS1" "$CFG"
    set_var DNS_UPSTREAM_2 "$DNS2" "$CFG"
    # DHCP سرور روی LAN (از پنل هم قابل تغییر است)
    grep -qE "^LAN_DHCP=" "$CFG" || echo "LAN_DHCP=1" >> "$CFG"

    say ""
    say "✓ نوشته شد در: $CFG"
    say "  (نسخه قبلی به‌صورت .bak ذخیره شد)"
else
    say ""
    say "── این خطوط را در config.env بگذارید ──"
    echo "WAN_IF=$WAN"
    echo "LAN_IF=${LAN:-}"
    echo "WIFI_IF=$WIFI_IF"
    echo "LAN_IP=$LAN_IP"
    echo "LAN_NET=$LAN_NET"
    echo "DNS_UPSTREAM_1=$DNS1"
    echo "DNS_UPSTREAM_2=$DNS2"
    say ""
    say "برای اعمال خودکار:  sudo bash $0 --apply"
fi

# ============================================================
#  ۶) هشدارهای کاربردی
# ============================================================
WARN=""
[[ -z "$LAN" ]] && WARN="$WARN@کارت دوم برای شبکه داخلی پیدا نشد"
[[ "$WAN" == "$LAN" ]] && WARN="$WARN@WAN و LAN یکی شدند — روتر دو کارته تنظیم نشد"
[[ -z "$WIFI_IF" ]] && WARN="$WARN@کارت Wi-Fi ندارد؛ اکسس‌پوینت در دسترس نیست"
[[ "$(iface_state "$WAN" 2>/dev/null)" != "up" ]] && WARN="$WARN@کارت WAN لینک ندارد — کابل/مودم را بررسی کنید"
[[ -z "$(iface_ip4 "$WAN" 2>/dev/null)" ]] && WARN="$WARN@کارت WAN هنوز IP نگرفته (DHCP)"

if [[ -n "$WARN" ]]; then
    head2 "هشدارها"
    echo "$WARN" | tr "@" "\n" | while read -r w; do [ -n "$w" ] && say "  ! $w"; done
fi

# خروجی JSON برای استفاده برنامه‌ای
if [[ "$JSON" -eq 1 ]]; then
    # خروجی JSON امن (مقادیر escape می‌شوند)
    python3 - "$WAN" "${LAN:-}" "$WIFI_IF" "$LAN_IP" "$LAN_NET" "$DNS1" "$DNS2" <<'PY' 2>/dev/null || printf '{"wan":"%s","lan":"%s","wifi":"%s","lan_ip":"%s","lan_net":"%s","dns":["%s","%s"]}\n' "$WAN" "${LAN:-}" "$WIFI_IF" "$LAN_IP" "$LAN_NET" "$DNS1" "$DNS2"
import json, sys
w, l, wi, ip, net, d1, d2 = sys.argv[1:8]
print(json.dumps({"wan": w, "lan": l, "wifi": wi, "lan_ip": ip,
                  "lan_net": net, "dns": [d1, d2]}))
PY
fi

exit 0
