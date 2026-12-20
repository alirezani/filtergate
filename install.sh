#!/usr/bin/env bash
# ============================================================
#  FilterGate - نصب کامل با یک دستور
#  sudo bash install.sh
# ============================================================
# ---------- خود-ترمیم CRLF ----------
# اگر این فایل با CRLF ذخیره شده باشد، bash خطای
# «set: -: invalid option name» می‌دهد و هیچ تابعی اجرا نمی‌شود.
# پس این بخش باید قبل از set باشد و فقط از دستورهای ساده استفاده کند.
_fg_cr=$(od -An -c "$0" 2>/dev/null | grep -c '\\r' || true)
if [ "${_fg_cr:-0}" != "0" ]; then
    _self="$(dirname "$0")/.install-lf.$$.sh"
    sed 's/\r$//' "$0" > "$_self"
    _dir=$(cd "$(dirname "$0")" && pwd)
    cp "$_self" "$_dir/install.sh" 2>/dev/null || true
    bash "$_self" "$@"
    _rc=$?
    rm -f "$_self"
    exit $_rc
fi

set -euo pipefail

SRC_DIR="$(cd "$(dirname "$0")" && pwd)"
DEST="/opt/filtergate"

c_red()   { printf "\033[1;31m%s\033[0m\n" "$*"; }
c_green() { printf "\033[1;32m%s\033[0m\n" "$*"; }
c_cyan()  { printf "\033[1;36m%s\033[0m\n" "$*"; }
step()    { c_cyan "▶ $*"; }
ok()      { c_green "  ✓ $*"; }
warn()    { printf "\033[1;33m  ! %s\033[0m\n" "$*"; }
err()     { c_red   "  ✗ $*"; }

[[ $EUID -eq 0 ]] || { err "این اسکریپت باید با root اجرا شود"; exit 1; }

# ---------- پاک‌سازی CRLF (اگر فایل از ویندوز منتقل شده باشد) ----------
# باید قبل از هر چیز اجرا شود: با CRLF، bash خطای
# «set: -: invalid option name» می‌دهد و به هیچ تابعی نمی‌رسد.
# (خودِ همین فایل توسط get.sh از قبل LF می‌شود؛ اینجا برای اجرای دستی است)
normalize() {
    _f="$1"
    [ -f "$_f" ] || return 0
    if od -c "$_f" 2>/dev/null | grep -q '\\r'; then
        sed -i 's/\r$//' "$_f" 2>/dev/null || true
        printf "  ! CRLF پاک شد: %s\n" "$_f"
    fi
}
for _f in "$SRC_DIR"/*.sh "$SRC_DIR"/*.service "$SRC_DIR"/*.timer \
          "$SRC_DIR"/config.env "$SRC_DIR"/lib/*.py "$SRC_DIR"/panel/*.py; do
    normalize "$_f"
done

# ---------- تشخیص توزیع ----------
step "تشخیص سیستم عامل"
if command -v apt-get >/dev/null; then
    PKG=apt
elif command -v dnf >/dev/null; then
    PKG=dnf
elif command -v yum >/dev/null; then
    PKG=yum
elif command -v pacman >/dev/null; then
    PKG=pacman
else
    err "توزیع پشتیبانی نشده"; exit 1
fi
ok "توزیع: $PKG"

# ---------- نصب پکیج ها ----------
step "نصب پیش‌نیازها"
if [[ "$PKG" == "apt" ]]; then
    apt-get update -y -qq
    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq \
        iptables iproute2 curl unzip jq python3 python3-pip python3-venv \
        net-tools conntrack dnsmasq redsocks hostapd iw wireless-tools \
        openvpn wireguard-tools openconnect sstp-client \
        strongswan strongswan-pki libstrongswan-extra-plugins xl2tpd ppp \
        openssl zip unzip
elif [[ "$PKG" == "dnf" || "$PKG" == "yum" ]]; then
    $PKG install -y -q iptables iproute curl unzip jq python3 python3-pip \
        net-tools conntrack-tools dnsmasq redsocks hostapd iw \
        openvpn wireguard-tools openconnect strongswan xl2tpd ppp openssl zip
else
    pacman -Sy --noconfirm iptables iproute2 curl unzip jq python python-pip \
        net-tools conntrack-tools dnsmasq redsocks hostapd iw \
        openvpn wireguard-tools openconnect strongswan xl2tpd ppp openssl zip
fi
ok "پکیج ها نصب شدند"

# ---------- sysctl ----------
step "فعال‌سازی IP forwarding"
cat > /etc/sysctl.d/99-filtergate.conf <<'EOF'
net.ipv4.ip_forward=1
net.ipv4.conf.all.src_valid_mark=1
net.ipv4.conf.all.route_localnet=1
net.ipv6.conf.all.forwarding=1
EOF
sysctl --system >/dev/null 2>&1 || sysctl -p /etc/sysctl.d/99-filtergate.conf
ok "sysctl اعمال شد"

# ---------- ساختار پوشه ----------
step "ساخت ساختار پوشه در $DEST"
mkdir -p "$DEST"/{panel/templates,panel/static,lib,logs,clients,ssl}
cp -r "$SRC_DIR/panel/"*   "$DEST/panel/"
# فایل‌های کمکی که ممکن است نبودنشان باعث خطای سرویس شود
[ -f /etc/resolv.conf ] || echo "nameserver 1.1.1.1" > /etc/resolv.conf
cp    "$SRC_DIR/lib/"*     "$DEST/lib/"
cp    "$SRC_DIR/config.env"     "$DEST/config.env"
cp    "$SRC_DIR/setup-net.sh"   "$DEST/setup-net.sh"
cp    "$SRC_DIR/redsocks.conf"  /etc/redsocks.conf
cp    "$SRC_DIR/psiphon.config" "$DEST/psiphon.config"
cp    "$SRC_DIR/detect-net.sh"   "$DEST/detect-net.sh"
cp    "$SRC_DIR/power.sh"        "$DEST/power.sh"
chmod +x "$DEST/setup-net.sh" "$DEST/detect-net.sh" "$DEST/power.sh"

# ---------- tun2socks (برای عبور UDP) ----------
step "نصب tun2socks"
T2S_URL="https://github.com/xjasonlyu/tun2socks/releases/latest/download"
T2S_ARCH=""
case "$(uname -m)" in
    x86_64|amd64) T2S_ARCH="tun2socks-linux-amd64.zip" ;;
    aarch64|arm64) T2S_ARCH="tun2socks-linux-arm64.zip" ;;
    armv7l)       T2S_ARCH="tun2socks-linux-armv7.zip" ;;
esac
if [[ -n "$T2S_ARCH" ]]; then
    TMPT2S=$(mktemp -d)
    if curl -fsSL --retry 2 --connect-timeout 20 -o "$TMPT2S/t.zip" "$T2S_URL/$T2S_ARCH"; then
        unzip -qo "$TMPT2S/t.zip" -d "$TMPT2S" 2>/dev/null || true
        BIN=$(find "$TMPT2S" -name 'tun2socks*' -type f | head -1)
        if [[ -n "$BIN" ]]; then
            install -m755 "$BIN" /usr/local/bin/tun2socks
            ok "tun2socks نصب شد"
        else
            warn "tun2socks از بسته پیدا نشد"
        fi
    else
        warn "دانلود tun2socks ناموفق — UDP غیرفعال می‌ماند"
    fi
    # محافظ: اگر متغیر خالی باشد هرگز rm -rf اجرا نشود
    if [[ -n "${TMPT2S:-}" && -d "$TMPT2S" ]]; then rm -rf -- "$TMPT2S"; fi
else
    warn "معماری $T2S_ARCH پشتیبانی نمی‌شود"
fi
chmod +x "$DEST/lib/"*.py
mkdir -p /etc/hostapd /etc/dnsmasq.d /etc/wireguard "$DEST/vpn" "$DEST/backups"
cp "$SRC_DIR/VERSION" "$DEST/VERSION" 2>/dev/null || echo "1.1.0" > "$DEST/VERSION"
ok "ساختار آماده"

# ---------- venv پنل ----------
step "نصب Flask در venv"
python3 -m venv "$DEST/venv"
"$DEST/venv/bin/pip" -q install --upgrade pip
"$DEST/venv/bin/pip" -q install flask werkzeug gunicorn
ok "پنل آماده"

# ---------- کاربر غیر-root ----------
step "ساخت کاربر fgpanel"
if ! id -u fgpanel >/dev/null 2>&1; then
    useradd -r -s /usr/sbin/nologin fgpanel
fi
# فایل‌های لاگی که daemonهای دیگر (redsocks/dnsmasq) با کاربر خودشان می‌نویسند
touch "$DEST/logs/redsocks.log" "$DEST/logs/dnsmasq.log"
chmod 666 "$DEST/logs/redsocks.log" "$DEST/logs/dnsmasq.log"
chown -R fgpanel:fgpanel "$DEST/clients" "$DEST/logs" "$DEST/panel/static" "$DEST/lib" "$DEST/backups" "$DEST/ssl"
# لاگ‌های Xray: سرویس هسته با root می‌نویسد و تست کانفیگ پنل با fgpanel —
# هر دو باید بتوانند بنویسند (وگرنه «کانفیگ نامعتبر» هنگام فعال‌سازی لینک).
# بعد از chown -R بالا می‌آید تا مالکیت root:fgpanel را بازنویسی نکند.
touch "$DEST/logs/xray-access.log" "$DEST/logs/xray.log"
chown root:fgpanel "$DEST/logs/xray-access.log" "$DEST/logs/xray.log"
chmod 664 "$DEST/logs/xray-access.log" "$DEST/logs/xray.log"
chown root:fgpanel "$DEST/config.env" 2>/dev/null || true
chmod 640 "$DEST/config.env"
ok "کاربر ساخته شد"

# ---------- تشخیص خودکار کارت‌های شبکه ----------
step "تشخیص خودکار کارت‌های شبکه"
if [[ -x "$DEST/detect-net.sh" ]] || [[ -f "$DEST/detect-net.sh" ]]; then
    chmod +x "$DEST/detect-net.sh"
    bash "$DEST/detect-net.sh" --apply || warn "تشخیص خودکار کامل نشد — دستی تنظیم کنید"
    ok "WAN/LAN/Wi-Fi و LAN_IP در config.env تنظیم شد"
else
    warn "detect-net.sh پیدا نشد — WAN_IF/LAN_IF را دستی بگذارید"
fi

# ---------- نصب Xray (آخرین نسخه) ----------
step "نصب هسته Xray (آخرین نسخه از گیت‌هاب)"
XRAY_MSG=$("$DEST/venv/bin/python" -c "
import sys; sys.path.insert(0,'$DEST/lib')
import xray_manager as xm
r = xm.install_or_update(force=True)
print(r.get('msg') or '')
" 2>&1 | tail -1)
if [[ -x /usr/local/bin/xray ]]; then
    ok "$XRAY_MSG"
else
    warn "$XRAY_MSG — بعداً از پنل «بررسی و به‌روزرسانی» را بزنید"
fi

# ---------- کانفیگ اولیه Xray ----------
if [[ ! -f "$DEST/xray.json" ]]; then
    cat > "$DEST/xray.json" <<'EOF'
{
  "log": { "loglevel": "warning", "error": "/opt/filtergate/logs/xray.log" },
  "inbounds": [
    { "tag": "socks-in", "listen": "127.0.0.1", "port": 1080, "protocol": "socks",
      "settings": { "udp": true, "auth": "noauth" } },
    { "tag": "http-in", "listen": "127.0.0.1", "port": 1081, "protocol": "http", "settings": {} },
    { "tag": "dns-in", "listen": "127.0.0.1", "port": 53053, "protocol": "dokodemo-door",
      "settings": { "address": "1.1.1.1", "port": 53, "network": "tcp,udp" } }
  ],
  "outbounds": [
    { "tag": "direct", "protocol": "freedom",
      "streamSettings": { "sockopt": { "mark": 255 } } }
  ]
}
EOF
    chown root:fgpanel "$DEST/xray.json"
    chmod 640 "$DEST/xray.json"
    ok "کانفیگ اولیه xray.json ساخته شد"
fi

# ---------- geoip.dat / geosite.dat ----------
# قواعد geoip:/geosite: بدون این فایل‌ها باعث خطای fatal در Xray می‌شوند
step "دریافت geoip.dat / geosite.dat"
# ۳ تلاش با مهلت مشخص — قبلاً بدون مهلت می‌توانست بی‌نهایت منتظر بماند
# و نصب «گیر» کند (فایل‌ها از GitHub Releases دانلود می‌شوند).
GEO_MSG=""
for attempt in 1 2 3; do
    GEO_MSG=$(timeout 180 "$DEST/venv/bin/python" -c "
import sys; sys.path.insert(0,'$DEST/lib')
import xray_manager as xm
r = xm.ensure_geodata(force=True)
print(('✓ ' if r.get('ok') else '! ') + (r.get('msg') or 'geoip/geosite آماده است'))
" 2>&1 | tail -1)
    rc=$?
    if [[ $rc -eq 124 ]]; then
        warn "دریافت geoip/geosite زمان‌بر شد (تلاش $attempt از ۳) — دوباره تلاش می‌شود"
        continue
    fi
    [[ -n "$GEO_MSG" ]] && break
done
chmod 644 "$DEST"/geoip.dat "$DEST"/geosite.dat 2>/dev/null || true
if [[ -f "$DEST/geoip.dat" && -f "$DEST/geosite.dat" ]]; then
    ok "$GEO_MSG"
else
    # بدون geoip/geosite هم Xray با دامنهStrategy AsIs کار می‌کند؛
    # نصب نباید متوقف شود، فقط قواعد geoip: غیرفعال می‌شوند.
    warn "geoip.dat/geosite.dat دریافت نشد — قواعد geoip:/geosite: غیرفعال می‌شوند"
    sed -i 's/^SMART_ROUTING=.*/SMART_ROUTING=0/' "$DEST/config.env" 2>/dev/null || true
fi

# ---------- psiphon-tunnel-core ----------
step "نصب هسته سایفون (psiphon-tunnel-core)"
# با مهلت مشخص تا نصب گیر نکند (دانلود از گیت‌هاب)
PSI_MSG=$(timeout 300 "$DEST/venv/bin/python" -c "
import sys; sys.path.insert(0,'$DEST/lib')
import xray_manager as xm
r = xm.install_psiphon()
print(('✓ ' if r.get('ok') else '! ') + (r.get('msg') or ''))
" 2>&1 | tail -1)
if [[ $? -eq 124 ]]; then
    warn "دانلود سایفون زمان‌بر شد — بعداً از پنل نصب کنید"
elif [[ -x /usr/local/bin/psiphon-tunnel-core ]]; then
    ok "$PSI_MSG"
else
    warn "${PSI_MSG:-سایفون نصب نشد — از پنل دوباره تلاش کنید}"
fi

# ---------- sudoers ----------
step "پیکربندی sudoers محدود"
cat > /etc/sudoers.d/filtergate <<'EOF'
fgpanel ALL=(root) NOPASSWD: /bin/systemctl start filtergate-xray
fgpanel ALL=(root) NOPASSWD: /bin/systemctl stop filtergate-xray
fgpanel ALL=(root) NOPASSWD: /bin/systemctl restart filtergate-xray
fgpanel ALL=(root) NOPASSWD: /bin/systemctl is-active filtergate-xray
fgpanel ALL=(root) NOPASSWD: /bin/systemctl start filtergate-psiphon
fgpanel ALL=(root) NOPASSWD: /bin/systemctl stop filtergate-psiphon
fgpanel ALL=(root) NOPASSWD: /bin/systemctl restart filtergate-psiphon
fgpanel ALL=(root) NOPASSWD: /bin/systemctl start redsocks
fgpanel ALL=(root) NOPASSWD: /bin/systemctl stop redsocks
fgpanel ALL=(root) NOPASSWD: /bin/systemctl restart redsocks
fgpanel ALL=(root) NOPASSWD: /bin/systemctl restart dnsmasq
fgpanel ALL=(root) NOPASSWD: /opt/filtergate/setup-net.sh
fgpanel ALL=(root) NOPASSWD: /opt/filtergate/detect-net.sh *
fgpanel ALL=(root) NOPASSWD: /bin/systemctl start hostapd
fgpanel ALL=(root) NOPASSWD: /bin/systemctl stop hostapd
fgpanel ALL=(root) NOPASSWD: /bin/systemctl restart hostapd
fgpanel ALL=(root) NOPASSWD: /bin/systemctl is-active hostapd
fgpanel ALL=(root) NOPASSWD: /sbin/dhclient *
fgpanel ALL=(root) NOPASSWD: /usr/sbin/dhclient *
# udhcpc جایگزین dhclient در بعضی سیستم‌ها (net_manager.py)
fgpanel ALL=(root) NOPASSWD: /sbin/udhcpc *
fgpanel ALL=(root) NOPASSWD: /usr/sbin/udhcpc *
# dnsmasq --test برای بررسی کانفیگ DHCP
fgpanel ALL=(root) NOPASSWD: /usr/sbin/dnsmasq --test
fgpanel ALL=(root) NOPASSWD: /sbin/dnsmasq --test
# --- VPN (OpenVPN / WireGuard / L2TP / SSTP / OpenConnect) ---
fgpanel ALL=(root) NOPASSWD: /usr/sbin/openvpn *
fgpanel ALL=(root) NOPASSWD: /usr/bin/openvpn *
fgpanel ALL=(root) NOPASSWD: /usr/bin/wg-quick *
fgpanel ALL=(root) NOPASSWD: /usr/sbin/wg-quick *
fgpanel ALL=(root) NOPASSWD: /usr/bin/wg *
fgpanel ALL=(root) NOPASSWD: /usr/bin/openconnect *
fgpanel ALL=(root) NOPASSWD: /usr/sbin/openconnect *
fgpanel ALL=(root) NOPASSWD: /usr/bin/sstpc *
fgpanel ALL=(root) NOPASSWD: /usr/sbin/sstpc *
fgpanel ALL=(root) NOPASSWD: /usr/sbin/ipsec *
fgpanel ALL=(root) NOPASSWD: /usr/bin/ipsec *
fgpanel ALL=(root) NOPASSWD: /bin/systemctl restart xl2tpd
fgpanel ALL=(root) NOPASSWD: /bin/systemctl start xl2tpd
fgpanel ALL=(root) NOPASSWD: /bin/systemctl stop xl2tpd
fgpanel ALL=(root) NOPASSWD: /bin/systemctl restart strongswan-starter
fgpanel ALL=(root) NOPASSWD: /bin/systemctl restart strongswan
fgpanel ALL=(root) NOPASSWD: /bin/pkill -f fgovpn-*
fgpanel ALL=(root) NOPASSWD: /usr/bin/pkill -f fgovpn-*
fgpanel ALL=(root) NOPASSWD: /bin/pkill -f sstpc
fgpanel ALL=(root) NOPASSWD: /usr/bin/pkill -f sstpc
fgpanel ALL=(root) NOPASSWD: /bin/pkill -f openconnect
fgpanel ALL=(root) NOPASSWD: /usr/bin/pkill -f openconnect
# فایل کانفیگ WireGuard در پوشه خودمان نوشته و با sudo کپی می‌شود
# (الگوی .../vpn/* /etc/wireguard/* در sudoers معتبر نیست و رد می‌شد)
fgpanel ALL=(root) NOPASSWD: /bin/cp /opt/filtergate/.tmp-wg.conf /etc/wireguard/filtergate.conf
fgpanel ALL=(root) NOPASSWD: /bin/mkdir -p /etc/wireguard
fgpanel ALL=(root) NOPASSWD: /sbin/ip addr *
fgpanel ALL=(root) NOPASSWD: /sbin/ip route *
fgpanel ALL=(root) NOPASSWD: /sbin/ip link *
fgpanel ALL=(root) NOPASSWD: /usr/sbin/iw *
# --- کنترل مصرف کلاینت‌ها (tc / iptables) ---
fgpanel ALL=(root) NOPASSWD: /sbin/tc *
fgpanel ALL=(root) NOPASSWD: /usr/sbin/tc *
fgpanel ALL=(root) NOPASSWD: /sbin/iptables *
fgpanel ALL=(root) NOPASSWD: /usr/sbin/iptables *
# --- سرویس‌های جدید ---
fgpanel ALL=(root) NOPASSWD: /bin/systemctl start filtergate-watchdog
fgpanel ALL=(root) NOPASSWD: /bin/systemctl stop filtergate-watchdog
fgpanel ALL=(root) NOPASSWD: /bin/systemctl restart filtergate-watchdog
fgpanel ALL=(root) NOPASSWD: /bin/systemctl restart tun2socks
fgpanel ALL=(root) NOPASSWD: /bin/systemctl restart filtergate-backup
fgpanel ALL=(root) NOPASSWD: /bin/systemctl restart filtergate-panel
# --- بکاپ روزانه ---
fgpanel ALL=(root) NOPASSWD: /opt/filtergate/venv/bin/python /opt/filtergate/lib/backup.py *
# --- گواهی HTTPS ---
fgpanel ALL=(root) NOPASSWD: /usr/bin/openssl *
# sudoers با '*' در انتهای دستور، فقط وقتی درست است که پیش از آن یک
# آرگومان کامل آمده باشد؛ /bin/chown fgpanel:fgpanel * خطای نگارشی می‌دهد
# (visudo: syntax error). اینجا فقط مسیرهای مشخص مجاز می‌شوند.
fgpanel ALL=(root) NOPASSWD: /bin/chown -R fgpanel\:fgpanel /opt/filtergate/ssl
fgpanel ALL=(root) NOPASSWD: /bin/chown fgpanel\:fgpanel /opt/filtergate/ssl/panel.crt /opt/filtergate/ssl/panel.key
fgpanel ALL=(root) NOPASSWD: /bin/chown fgpanel\:fgpanel /opt/filtergate/panel_auth.json
fgpanel ALL=(root) NOPASSWD: /bin/chmod 600 /opt/filtergate/ssl/panel.key
fgpanel ALL=(root) NOPASSWD: /bin/chmod 644 /opt/filtergate/ssl/panel.crt
# در بعضی توزیع‌ها (Debian/Ubuntu مدرن) chown در /usr/bin است نه /bin
fgpanel ALL=(root) NOPASSWD: /usr/bin/chown -R fgpanel\:fgpanel /opt/filtergate/ssl
fgpanel ALL=(root) NOPASSWD: /usr/bin/chown fgpanel\:fgpanel /opt/filtergate/ssl/panel.crt /opt/filtergate/ssl/panel.key
fgpanel ALL=(root) NOPASSWD: /usr/bin/chown fgpanel\:fgpanel /opt/filtergate/panel_auth.json
fgpanel ALL=(root) NOPASSWD: /usr/bin/chmod 600 /opt/filtergate/ssl/panel.key
fgpanel ALL=(root) NOPASSWD: /usr/bin/chmod 644 /opt/filtergate/ssl/panel.crt
# --- نوشتن فایل‌های سیستمی از پنل (فقط مسیرهای مشخص) ---
fgpanel ALL=(root) NOPASSWD: /bin/cp /opt/filtergate/.tmp-hostapd.conf /etc/hostapd/filtergate.conf
fgpanel ALL=(root) NOPASSWD: /bin/cp /opt/filtergate/.tmp-hostapd.default /etc/default/hostapd
fgpanel ALL=(root) NOPASSWD: /bin/cp /opt/filtergate/.tmp-filtergate-ap.conf /etc/dnsmasq.d/filtergate-ap.conf
fgpanel ALL=(root) NOPASSWD: /bin/cp /opt/filtergate/.tmp-resolv.conf /etc/resolv.conf
# --- DDNS / مدیریت سرور / شناسایی کارت شبکه ---
fgpanel ALL=(root) NOPASSWD: /bin/systemctl start filtergate-ddns
fgpanel ALL=(root) NOPASSWD: /bin/systemctl stop filtergate-ddns
fgpanel ALL=(root) NOPASSWD: /bin/systemctl restart filtergate-ddns
fgpanel ALL=(root) NOPASSWD: /bin/systemctl is-active filtergate-ddns
# مدیریت سرور: power.sh خودش systemd-run را صدا می‌زند (پنل اجرایش می‌کند)
fgpanel ALL=(root) NOPASSWD: /opt/filtergate/power.sh
fgpanel ALL=(root) NOPASSWD: /opt/filtergate/power.sh cancel
fgpanel ALL=(root) NOPASSWD: /usr/bin/systemd-run --on-active=* /opt/filtergate/power.sh fire
fgpanel ALL=(root) NOPASSWD: /bin/systemd-run --on-active=* /opt/filtergate/power.sh fire
fgpanel ALL=(root) NOPASSWD: /bin/cp /opt/filtergate/.tmp-filtergate-lan.conf /etc/dnsmasq.d/filtergate-lan.conf
# --- به‌روزرسانی بسته‌های سیستم از پنل ---
# (قبلاً این خطوط نبود و دکمه «آپدیت سیستم» همیشه Permission denied می‌گرفت)
fgpanel ALL=(root) NOPASSWD: /usr/bin/apt-get update
fgpanel ALL=(root) NOPASSWD: /usr/bin/apt-get -y upgrade
fgpanel ALL=(root) NOPASSWD: /usr/bin/apt-get -y upgrade --with-new-pkgs
fgpanel ALL=(root) NOPASSWD: /usr/bin/dnf upgrade -y
fgpanel ALL=(root) NOPASSWD: /usr/bin/yum upgrade -y
fgpanel ALL=(root) NOPASSWD: /usr/bin/pacman -Syu --noconfirm
# --- هسته سایفون (نصب/به‌روزرسانی از پنل) ---
fgpanel ALL=(root) NOPASSWD: /usr/bin/install -m 755 /opt/filtergate/.tmp-psiphon /usr/local/bin/psiphon-tunnel-core
fgpanel ALL=(root) NOPASSWD: /bin/systemctl restart filtergate-psiphon
EOF
chmod 440 /etc/sudoers.d/filtergate
if ! VIS=$(visudo -c -f /etc/sudoers.d/filtergate 2>&1); then
    # هرگز با sudoers خراب ادامه نده: پنل نمی‌تواند کارهای روت بکند و
    # خطای visudo هم در خروجی نصب گم می‌شود.
    err "sudoers نامعتبر — نصب متوقف شد"
    echo "$VIS" | sed 's/^/    /' >&2
    echo "    فایل: /etc/sudoers.d/filtergate" >&2
    exit 1
fi
ok "sudoers نوشته شد"
# مسیر واقعی دستورها را چک کن (در بعضی توزیع‌ها /usr/bin/chown است)
for b in chown chmod cp systemctl iptables tc openssl; do
    p=$(command -v "$b" 2>/dev/null || true)
    if [[ -n "$p" && "$p" != "/bin/$b" && "$p" != "/usr/bin/$b" && "$p" != "/sbin/$b" && "$p" != "/usr/sbin/$b" ]]; then
        warn "$b در مسیر غیرمعمول است: $p"
    fi
done

# ---------- systemd ----------
step "نصب سرویس‌های systemd"
cp "$SRC_DIR/xray.service"        /etc/systemd/system/filtergate-xray.service
cp "$SRC_DIR/psiphon.service"     /etc/systemd/system/filtergate-psiphon.service
cp "$SRC_DIR/panel.service"       /etc/systemd/system/filtergate-panel.service
cp "$SRC_DIR/xray-update.service" /etc/systemd/system/filtergate-xray-update.service
cp "$SRC_DIR/xray-update.timer"   /etc/systemd/system/filtergate-xray-update.timer
cp "$SRC_DIR/tun2socks.service"   /etc/systemd/system/tun2socks.service
cp "$SRC_DIR/watchdog.service"    /etc/systemd/system/filtergate-watchdog.service
cp "$SRC_DIR/backup.service"      /etc/systemd/system/filtergate-backup.service
cp "$SRC_DIR/backup.timer"        /etc/systemd/system/filtergate-backup.timer
cp "$SRC_DIR/ddns.service"        /etc/systemd/system/filtergate-ddns.service
chmod 755 "$DEST/power.sh" 2>/dev/null || true
systemctl daemon-reload

# hostapd پیش‌فرض غیرفعال است تا در حالت کلاینت تداخل نکند
systemctl disable hostapd >/dev/null 2>&1 || true

systemctl enable redsocks
systemctl enable filtergate-xray
systemctl enable filtergate-panel
systemctl enable --now filtergate-xray-update.timer
systemctl enable --now filtergate-backup.timer
# ---------- اجرای خودکار پس از هر بوت/ری‌استارت ----------
# همه سرویس‌ها با WantedBy=multi-user.target فعال می‌شوند و بعد از هر
# ری‌استارت خودشان بالا می‌آیند. اینجا فقط مطمئن می‌شویم enable شده‌اند
# (اگر قبلاً نصب شده بود و سرویسی disable مانده بود، دوباره فعال شود).
for svc in filtergate-xray filtergate-panel filtergate-watchdog filtergate-ddns \
           redsocks dnsmasq tun2socks; do
    systemctl enable "$svc" >/dev/null 2>&1 || true
done
# systemd-networkd/NetworkManager ممکن است بعد از ری‌استارت IP کارت‌ها را
# عوض کنند؛ یک واحد کوچک که بعد از شبکه، قواعد FilterGate را دوباره می‌سازد.
cat > /etc/systemd/system/filtergate-boot.service <<'UNIT'
[Unit]
Description=FilterGate - اعمال قواعد شبکه پس از بوت
After=network-online.target filtergate-xray.service
Wants=network-online.target
Before=filtergate-panel.service

[Service]
Type=oneshot
ExecStart=/opt/filtergate/setup-net.sh
RemainAfterExit=yes
TimeoutStartSec=120

[Install]
WantedBy=multi-user.target
UNIT
systemctl daemon-reload
systemctl enable filtergate-boot.service >/dev/null 2>&1 || true
# نکته: با set -e هر خطای systemctl کل نصب را متوقف می‌کرد؛
# پس هر سرویس جداگانه با || true راه‌اندازی می‌شود و نتیجه در پایان گزارش می‌شود.
systemctl enable filtergate-watchdog >/dev/null 2>&1 || warn "enable filtergate-watchdog ناموفق"
systemctl enable filtergate-ddns     >/dev/null 2>&1 || true
systemctl start  filtergate-ddns     >/dev/null 2>&1 || true
systemctl start  filtergate-panel    >/dev/null 2>&1 || warn "شروع پنل ناموفق — journalctl -u filtergate-panel"
systemctl start  filtergate-watchdog >/dev/null 2>&1 || true
systemctl restart dnsmasq            >/dev/null 2>&1 || true
systemctl restart redsocks           >/dev/null 2>&1 || true

# UDP relay (اگر tun2socks نصب شده باشد)
if [[ -x /usr/local/bin/tun2socks ]]; then
    systemctl enable --now tun2socks 2>/dev/null || warn "tun2socks اجرا نشد"
    ok "UDP relay فعال شد"
else
    warn "tun2socks نصب نیست — UDP فقط TCP عبور می‌کند"
fi
ok "سرویس ها نصب و فعال شدند"

# ---------- رمز ادمین ----------
step "ساخت رمز ادمین پنل"
ADMIN_PASS=""
if [[ ! -f "$DEST/panel_auth.json" ]]; then
    ADMIN_PASS=$("$DEST/venv/bin/python" - <<'PY'
import secrets, json
from werkzeug.security import generate_password_hash
pw = "admin-" + secrets.token_urlsafe(9)
json.dump({"admin": generate_password_hash(pw)}, open("/opt/filtergate/panel_auth.json", "w"))
print(pw)
PY
)
    chown fgpanel:fgpanel "$DEST/panel_auth.json"
    chmod 640 "$DEST/panel_auth.json"
    ok "رمز ادمین ساخته شد"
else
    ok "رمز ادمین قبلاً وجود دارد"
fi

# ---------- بررسی نهایی ----------
step "بررسی نهایی نصب"
if [[ -x /usr/local/bin/xray ]]; then
    ok "Xray: $(/usr/local/bin/xray version 2>/dev/null | head -1)"
else
    warn "Xray نصب نشده"
fi
systemctl is-active --quiet filtergate-panel && ok "پنل در حال اجراست" || err "پنل در حال اجرا نیست (journalctl -u filtergate-panel -n 50)"
systemctl is-active --quiet filtergate-xray  && ok "هسته Xray در حال اجراست" || warn "هنوز خروجی انتخاب نشده (طبیعی است)"

LAN_IP=$(grep -E '^LAN_IP=' "$DEST/config.env" | cut -d= -f2)
echo
c_green "════════════════════════════════════════════════════"
c_green "  ✅ نصب کامل شد"
c_green "════════════════════════════════════════════════════"
echo
if grep -q '^PANEL_HTTPS=1' "$DEST/config.env" 2>/dev/null; then
    printf "  پنل وب:     https://%s:8080   (گواهی self-signed؛ هشدار مرورگر طبیعی است)\n" "$LAN_IP"
    printf "              http://%s:8080 هم باز است اگر سرویس HTTPS را خاموش کنید\n" "$LAN_IP"
else
    printf "  پنل وب:     http://%s:8080\n" "$LAN_IP"
fi
echo  "  نام کاربری: admin"
if [[ -n "$ADMIN_PASS" ]]; then
    printf "  رمز ادمین:  %s\n" "$ADMIN_PASS"
    echo  "              (فقط یک بار نمایش داده می‌شود)"
fi
echo
cat <<EOF
  مراحل بعدی:
    1)  sudo nano ${DEST}/config.env     (WAN_IF / LAN_IF را درست کنید)
    2)  پنل → تب «لینک‌ها و پینگ» → لینک vless/vmess/trojan را اضافه کنید
        یا تب «ساب‌اسکرایب» → آدرس ساب خود را وارد کنید
    3)  تب «کارت‌های شبکه» → نقش WAN/LAN را به کارت‌ها بدهید و IP/DNS را تنظیم کنید
    4)  تب «Wi-Fi و اکسس‌پوینت» → در صورت وجود کارت Wi-Fi، اکسس‌پوینت را روشن کنید
    5)  تب «خروجی‌ها» → «پینگ همه» → «انتخاب خودکار بهترین»

  آدرس کلاینت‌ها:
    Gateway: ${LAN_IP}
    DNS:     ${LAN_IP}

  دستورات مفید:
    systemctl status filtergate-xray filtergate-panel
    tail -f ${DEST}/logs/xray.log
    ${DEST}/venv/bin/python ${DEST}/lib/xray_manager.py status

EOF
c_green "════════════════════════════════════════════════════"
