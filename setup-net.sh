#!/usr/bin/env bash
# ============================================================
#  FilterGate - پیکربندی NAT / redsocks / dnsmasq
#  مسیر: /opt/filtergate/setup-net.sh
#  خروجی: SOCKS5 روی 127.0.0.1 (Xray یا سایفون) → redsocks
# ============================================================
set -euo pipefail

CFG=/opt/filtergate/config.env
[[ -f "$CFG" ]] && source "$CFG" || { echo "config.env یافت نشد"; exit 1; }

WIFI_IF="${WIFI_IF:-}"
LAN_NET="${LAN_NET:-192.168.10.0/24}"

log() { echo "[setup-net] $*"; }

# ---------- پاکسازی قواعد قبلی ----------
for t in nat mangle filter; do
    iptables -t "$t" -D PREROUTING  -i "$LAN_IF" -j FG_PREROUTING  2>/dev/null || true
    iptables -t "$t" -F FG_PREROUTING  2>/dev/null || true
    iptables -t "$t" -X FG_PREROUTING  2>/dev/null || true
    iptables -t "$t" -D POSTROUTING -o "$WAN_IF" -j FG_POSTROUTING 2>/dev/null || true
    iptables -t "$t" -F FG_POSTROUTING 2>/dev/null || true
    iptables -t "$t" -X FG_POSTROUTING 2>/dev/null || true
    iptables -t "$t" -D OUTPUT -j FG_OUTPUT 2>/dev/null || true
    iptables -t "$t" -F FG_OUTPUT 2>/dev/null || true
    iptables -t "$t" -X FG_OUTPUT 2>/dev/null || true
done
ip rule del pref 99  2>/dev/null || true
ip rule del pref 100 2>/dev/null || true
ip rule del pref 200 2>/dev/null || true
ip route flush table 100 2>/dev/null || true
ip route flush table 200 2>/dev/null || true

# ---------- کارت ها ----------
ip link set "$WAN_IF" up 2>/dev/null || log "WAN_IF=$WAN_IF موجود نیست"
ip link set "$LAN_IF" up 2>/dev/null || log "LAN_IF=$LAN_IF موجود نیست"
ip addr replace "$LAN_IP/24" dev "$LAN_IF"

# ---------- sysctl ----------
sysctl -w net.ipv4.ip_forward=1               >/dev/null
sysctl -w net.ipv4.conf.all.route_localnet=1  >/dev/null
sysctl -w net.ipv4.conf.all.src_valid_mark=1  >/dev/null

# ---------- مسیریابی fwmark ----------
ip rule add pref 99  iif lo lookup main
ip rule add pref 100 fwmark 0x1 table 100
ip rule add pref 200 fwmark 0x2 table 200
# مسیر table 100: از طریق دروازه واقعی WAN (نه dev خالی)
WAN_GW=$(ip route show default dev "$WAN_IF" 2>/dev/null | awk '{print $3; exit}')
if [[ -n "${WAN_GW:-}" ]]; then
    ip route replace default via "$WAN_GW" dev "$WAN_IF" table 100 2>/dev/null || true
fi
ip route replace default via "$LAN_IP" table 200 2>/dev/null || true

# ============================================================
#  PREROUTING (ترافیک کلاینت ها)
# ============================================================
iptables -t mangle -N FG_PREROUTING

# --- DNS: کلاینت ها → dnsmasq روی سرور ---
iptables -t nat -A PREROUTING -i "$LAN_IF" -p udp --dport 53 \
        -j DNAT --to-destination "$LAN_IP":53
iptables -t nat -A PREROUTING -i "$LAN_IF" -p tcp --dport 53 \
        -j DNAT --to-destination "$LAN_IP":53

# --- استثناها: مقصدهای خصوصی و خود سرور از REDIRECT بیرون بمانند ---
for net in 127.0.0.0/8 10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 169.254.0.0/16; do
    iptables -t nat -A PREROUTING -i "$LAN_IF" -d "$net" -j RETURN
done
iptables -t nat -A PREROUTING -i "$LAN_IF" -d "$LAN_IP" -j RETURN

# --- هر TCP از LAN → redsocks → SOCKS5 هسته ---
iptables -t nat -A PREROUTING -i "$LAN_IF" -p tcp \
        -j REDIRECT --to-ports "$REDSOCKS_PORT"

iptables -t mangle -A FG_PREROUTING -i "$LAN_IF" -j MARK --set-mark 0x2
iptables -t mangle -A PREROUTING -i "$LAN_IF" -j FG_PREROUTING

# ============================================================
#  UDP → tun2socks (بازی، تماس صوتی، QUIC)
# ============================================================
if [[ "${UDP_RELAY:-0}" == "1" ]] && [[ -x "${TUN2SOCKS_BIN:-/usr/local/bin/tun2socks}" ]]; then
    # جدول مسیریابی مخصوص UDP
    ip rule list | grep -q "fwmark 0x1 lookup 100" || \
        ip rule add fwmark 0x1 lookup 100 2>/dev/null || true
    ip route replace default dev "$TUN_NAME" table 100 2>/dev/null || true

    # UDP کلاینت‌ها (به جز DNS که به dnsmasq می‌رود) → tun2socks
    iptables -t mangle -A PREROUTING -i "$LAN_IF" -p udp --dport 53 -j RETURN
    for net in 127.0.0.0/8 10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 169.254.0.0/16; do
        iptables -t mangle -A PREROUTING -i "$LAN_IF" -d "$net" -j RETURN
    done
    iptables -t mangle -A PREROUTING -i "$LAN_IF" -p udp -j TPROXY \
            --on-port "$SOCKS_PORT" --tproxy-mark 0x1/0x1
    log "UDP relay (tun2socks) فعال شد"
else
    log "UDP relay خاموش است — فقط TCP از تونل می‌رود"
fi

log "PREROUTING تنظیم شد"

# ============================================================
#  OUTPUT (ترافیک خود سرور)
# ============================================================
iptables -t nat -N FG_OUTPUT
iptables -t nat -A FG_OUTPUT -d "$LAN_NET"     -j RETURN
iptables -t nat -A FG_OUTPUT -s "$LAN_IP"      -j RETURN
iptables -t nat -A FG_OUTPUT -d 127.0.0.0/8    -j RETURN
iptables -t nat -A FG_OUTPUT -d 10.0.0.0/8     -j RETURN
iptables -t nat -A FG_OUTPUT -d 192.168.0.0/16 -j RETURN
iptables -t nat -A FG_OUTPUT -p tcp            -j REDIRECT --to-ports "$REDSOCKS_PORT"
iptables -t nat -A OUTPUT -j FG_OUTPUT

log "OUTPUT تنظیم شد"

# ============================================================
#  POSTROUTING / FORWARD
# ============================================================
iptables -t nat -A POSTROUTING -o "$WAN_IF" -j MASQUERADE
# اگر کارت Wi-Fi در حالت اکسس‌پوینت باشد، NAT آن هم فعال شود
if [[ -n "${WIFI_IF:-}" ]] && ip link show "$WIFI_IF" >/dev/null 2>&1; then
    iptables -t nat -A POSTROUTING -o "$WIFI_IF" -j MASQUERADE 2>/dev/null || true
fi

iptables -F FORWARD
iptables -P FORWARD DROP
iptables -A FORWARD -i "$LAN_IF" -o "$WAN_IF" -m conntrack --ctstate NEW       -j ACCEPT
iptables -A FORWARD -i "$WAN_IF" -o "$LAN_IF" -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT

# ============================================================
#  DNS: dnsmasq → stub → redsocks → فیلترشکن
# ============================================================
cat > /etc/dnsmasq.d/filtergate.conf <<EOF
interface=$LAN_IF
bind-interfaces
listen-address=$LAN_IP
port=53
no-resolv
no-hosts
server=127.0.0.1#53053
cache-size=2000
log-queries=extra
log-facility=/opt/filtergate/logs/dnsmasq.log
EOF

cat > /etc/dnsmasq.d/filtergate-stub.conf <<EOF
port=53053
bind-interfaces
listen-address=127.0.0.1
no-resolv
no-hosts
server=tcp://$DNS_UPSTREAM_1
server=tcp://$DNS_UPSTREAM_2
cache-size=2000
EOF

systemctl restart dnsmasq || log "هشدار: dnsmasq ری‌استارت نشد"

# ============================================================
#  whitelist کلاینت ها (در صورت وجود)
# ============================================================
if [[ -d /opt/filtergate/clients ]]; then
    count=$(ls -1 /opt/filtergate/clients 2>/dev/null | wc -l)
    if (( count > 0 )); then
        for f in /opt/filtergate/clients/*; do
            ip=$(basename "$f")
            iptables -C FORWARD -s "$ip" -i "$LAN_IF" -j ACCEPT 2>/dev/null || \
            iptables -I FORWARD -s "$ip" -i "$LAN_IF" -j ACCEPT
        done
        log "$count کلاینت whitelist بارگذاری شد"
    fi
fi

log "✅ همه قواعد آماده است"
