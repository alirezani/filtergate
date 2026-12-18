#!/usr/bin/env python3
# ============================================================
#  FilterGate - مدیریت کارت‌های شبکه، Wi-Fi و اکسس‌پوینت
#  مسیر: /opt/filtergate/lib/net_manager.py
# ============================================================
import os, re, json, subprocess, time, ipaddress

BASE    = "/opt/filtergate"
NETCFG  = f"{BASE}/network.json"
WIFICFG = f"{BASE}/wifi.json"
LOG     = f"{BASE}/logs/net.log"

for d in (f"{BASE}/logs",):
    os.makedirs(d, exist_ok=True)

# ============================================================
#  کمکی‌ها
# ============================================================
def run(cmd, timeout=15, sudo=False):
    if isinstance(cmd, str):
        cmd = cmd.split()
    if sudo:
        cmd = ["sudo", "-n"] + cmd
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    except Exception as ex:
        return subprocess.CompletedProcess(cmd, 1, "", str(ex))

def read_json(path, default):
    try:
        return json.load(open(path, encoding="utf-8"))
    except Exception:
        return default

def write_json(path, data):
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2, ensure_ascii=False)
    os.replace(tmp, path)

def log(msg):
    try:
        with open(LOG, "a", encoding="utf-8") as f:
            f.write(f"[{time.strftime('%Y-%m-%d %H:%M:%S')}] {msg}\n")
    except Exception:
        pass

# ============================================================
#  شناسایی کارت‌های شبکه
# ============================================================
def _ip_json(ifname):
    r = run(["ip", "-j", "addr", "show", "dev", ifname])
    try:
        data = json.loads(r.stdout)
        return data[0] if data else {}
    except Exception:
        return {}

def _read(path, default=""):
    try:
        return open(path).read().strip()
    except Exception:
        return default

def list_interfaces():
    """
    همه کارت‌های شبکه فیزیکی و مجازی، با نوع، وضعیت، IP، MAC و سرعت.
    نوع: ethernet | wifi | loopback | virtual | bridge
    """
    r = run(["ip", "-j", "link", "show"])
    try:
        links = json.loads(r.stdout)
    except Exception:
        links = []

    out = []
    for l in links:
        name = l.get("ifname", "")
        if not name:
            continue

        # نوع
        link_type = l.get("link_type", "")
        if name == "lo":
            itype = "loopback"
        elif link_type == "loopback":
            itype = "loopback"
        elif link_type == "ether":
            itype = "ethernet"
        elif link_type == "none":
            itype = "virtual"
        else:
            itype = "ethernet"

        # تشخیص Wi-Fi از وجود /sys/class/net/<if>/wireless یا phy80211
        if os.path.isdir(f"/sys/class/net/{name}/wireless") or \
           os.path.isdir(f"/sys/class/net/{name}/phy80211"):
            itype = "wifi"
        if os.path.isdir(f"/sys/class/net/{name}/bridge"):
            itype = "bridge"

        state = l.get("operstate", "unknown")
        mac   = l.get("address", "")
        mtu   = l.get("mtu", 0)

        # IP
        addr_info = _ip_json(name).get("addr_info", [])
        ipv4 = [a for a in addr_info if a.get("family") == "inet"]
        ip4  = ipv4[0]["local"] + "/" + str(ipv4[0].get("prefixlen", 24)) if ipv4 else ""

        speed = _read(f"/sys/class/net/{name}/speed", "")
        if speed in ("-1", ""):
            speed = ""

        # آمار
        rx = int(_read(f"/sys/class/net/{name}/statistics/rx_bytes", "0") or 0)
        tx = int(_read(f"/sys/class/net/{name}/statistics/tx_bytes", "0") or 0)

        out.append({
            "name": name,
            "type": itype,
            "state": state,
            "mac": mac,
            "mtu": mtu,
            "ip": ip4,
            "speed": speed,
            "rx": rx,
            "tx": tx,
        })

    # نام‌های سفارشی
    cfg = load_network()
    for i in out:
        custom = cfg.get("aliases", {}).get(i["name"])
        if custom:
            i["alias"] = custom
    return out

def interfaces_by_type():
    alli = list_interfaces()
    return {
        "ethernet": [i for i in alli if i["type"] == "ethernet"],
        "wifi":     [i for i in alli if i["type"] == "wifi"],
        "bridge":   [i for i in alli if i["type"] == "bridge"],
        "virtual":  [i for i in alli if i["type"] == "virtual"],
        "all":      alli,
    }

# ============================================================
#  پیکربندی شبکه (نام‌های سفارشی، نقش‌ها، IP، DNS)
# ============================================================
def load_network():
    return read_json(NETCFG, {
        "aliases": {},        # {ifname: نام نمایشی}
        "roles": {},          # {ifname: wan|lan|wifi|none}
        "wan":  {"mode": "auto", "ip": "", "gw": "", "dns": ["", ""]},
        "lan":  {"mode": "static", "ip": "192.168.10.1", "netmask": "24", "dhcp": True,
                 "dns": ["", ""], "range_start": "192.168.10.100",
                 "range_end": "192.168.10.200"},
    })

def save_network(data):
    write_json(NETCFG, data)

def set_alias(ifname, alias):
    """تغییر نام نمایشی کارت شبکه (نام واقعی دست نمی‌خورد)"""
    cfg = load_network()
    alias = (alias or "").strip()[:32]
    if alias:
        cfg["aliases"][ifname] = alias
    else:
        cfg["aliases"].pop(ifname, None)
    save_network(cfg)
    return {"ok": True, "ifname": ifname, "alias": alias}

def set_role(ifname, role):
    if role not in ("wan", "lan", "wifi", "none"):
        return {"ok": False, "msg": "نقش نامعتبر"}
    cfg = load_network()
    cfg["roles"][ifname] = role
    save_network(cfg)
    return {"ok": True, "ifname": ifname, "role": role}

def set_ip(ifname, mode, ip="", netmask="24", gw="", dns=None, auto_dns=True):
    """
    تنظیم IP یک کارت: mode = auto (DHCP) | static
    dns: لیست آدرس‌ها؛ اگر auto_dns باشد DNS کارت را دست نمی‌زنیم
    """
    if mode == "auto":
        run(["dhclient", "-r", ifname], timeout=20, sudo=True)
        r = run(["dhclient", ifname], timeout=40, sudo=True)
        if r.returncode != 0:
            r = run(["udhcpc", "-i", ifname, "-n", "-q"], timeout=40, sudo=True)
        ok = r.returncode == 0
        log(f"DHCP {ifname}: {'ok' if ok else r.stderr}")
        return {"ok": ok, "msg": "DHCP" if ok else (r.stderr or "DHCP ناموفق")}

    # static
    if not ip:
        return {"ok": False, "msg": "IP لازم است"}
    try:
        ipaddress.ip_interface(f"{ip}/{netmask}")
    except Exception:
        return {"ok": False, "msg": "IP یا netmask نامعتبر"}

    run(["ip", "addr", "flush", "dev", ifname], sudo=True)
    run(["ip", "link", "set", ifname, "up"], sudo=True)
    r1 = run(["ip", "addr", "replace", f"{ip}/{netmask}", "dev", ifname], sudo=True)

    if gw:
        run(["ip", "route", "replace", "default", "via", gw, "dev", ifname], sudo=True)

    if dns and not auto_dns:
        dns = [d for d in dns if d]
        _write_root_file("/etc/resolv.conf",
                         "# managed by FilterGate\n" +
                         "".join(f"nameserver {d}\n" for d in dns))

    ok = r1.returncode == 0
    log(f"static {ifname} {ip}/{netmask} gw={gw} dns={dns}")
    return {"ok": ok, "msg": "اعمال شد" if ok else (r1.stderr or "خطا")}

def apply_dns(dns, ifname=""):
    dns = [d for d in (dns or []) if d]
    if not dns:
        return {"ok": False, "msg": "DNS لازم است"}
    ok, err = _write_root_file("/etc/resolv.conf",
                               "# managed by FilterGate\n" +
                               "".join(f"nameserver {d}\n" for d in dns))
    return ({"ok": True, "msg": "DNS اعمال شد"} if ok
            else {"ok": False, "msg": f"نوشتن /etc/resolv.conf ناموفق: {err}"})

# ============================================================
#  Wi-Fi و اکسس‌پوینت
# ============================================================
def load_wifi():
    return read_json(WIFICFG, {
        "mode": "client",          # client | ap
        "ap": {
            "ssid": "FilterGate",
            "password": "",
            "band": "2.4",         # 2.4 | 5
            "channel": "auto",
            "hw_mode": "g",        # a | g
            "country": "IR",
            "hidden": False,
            "max_clients": 32,
            "bridge": "",          # نام bridge (اختیاری)
            "bandwidth": "20",     # 20 | 40
            "isolate_clients": False,
            "iface": "",
        },
        "client": {"iface": "", "ssid": "", "psk": ""},
    })

def save_wifi(data):
    write_json(WIFICFG, data)

def wifi_capabilities(ifname=""):
    """قابلیت‌های Wi-Fi: باند، کانال‌های مجاز، حالت AP"""
    info = {"phy": "", "bands": [], "channels": {}, "ap_supported": False,
            "country": "", "hw_modes": []}
    r = run(["iw", "dev"])
    if r.returncode != 0:
        return info

    # پیدا کردن phy مربوط به ifname
    phy = ""
    cur = None
    for line in r.stdout.splitlines():
        m = re.match(r"phy#(\d+)", line.strip())
        if m:
            cur = f"phy{m.group(1)}"
        if ifname and f"Interface {ifname}" in line:
            phy = cur
    if not phy:
        m = re.search(r"phy#(\d+)", r.stdout)
        phy = f"phy{m.group(1)}" if m else ""
    info["phy"] = phy
    if not phy:
        return info

    r2 = run(["iw", "phy", phy, "info"])
    txt = r2.stdout
    info["ap_supported"] = "* AP" in txt or "AP" in txt
    for band in ("2.4", "5", "6"):
        if f"Band {band}" in txt or f"Band {band}GHz" in txt:
            info["bands"].append(band)

    # کانال‌ها
    cur_band = None
    for line in txt.splitlines():
        s = line.strip()
        if s.startswith("Band "):
            cur_band = s.split()[1].replace("GHz", "")
        m = re.match(r"\* (\d+) MHz \[(\d+)\]", s)
        if m and cur_band:
            info["channels"].setdefault(cur_band, []).append(int(m.group(2)))
    return info

def list_wifi_networks(ifname=""):
    """اسکن شبکه‌های Wi-Fi اطراف"""
    if not ifname:
        w = interfaces_by_type()["wifi"]
        if not w:
            return []
        ifname = w[0]["name"]
    run(["ip", "link", "set", ifname, "up"], sudo=True)
    run(["iw", ifname, "scan"], timeout=25, sudo=True)
    r = run(["iw", ifname, "scan"], timeout=25, sudo=True)
    nets, cur = [], {}
    for line in r.stdout.splitlines():
        s = line.strip()
        if s.startswith("BSS "):
            if cur:
                nets.append(cur)
            cur = {"bssid": s.split()[1].rstrip(","), "ssid": "", "signal": 0, "freq": 0,
                   "security": []}
        elif s.startswith("SSID:"):
            cur["ssid"] = s.split(":", 1)[1].strip()
        elif s.startswith("signal:"):
            try:
                cur["signal"] = float(s.split(":")[1].strip().split()[0])
            except Exception:
                pass
        elif s.startswith("freq:"):
            try:
                cur["freq"] = float(s.split(":")[1].strip())
            except Exception:
                pass
        elif "RSN:" in s or "WPA:" in s:
            if "WPA" not in cur["security"]:
                cur["security"].append("WPA2")
    if cur:
        nets.append(cur)

    for n in nets:
        n["band"] = "5" if n["freq"] >= 4900 else "2.4"
        n["bars"] = max(0, min(4, int((n["signal"] + 90) / 12)))
    return nets

def ap_status():
    """وضعیت اکسس‌پوینت"""
    r = run(["systemctl", "is-active", "filtergate-ap"])
    wifi = load_wifi()
    return {
        "active": r.stdout.strip() == "active",
        "config": wifi.get("ap", {}),
        "clients": ap_clients(),
    }

def ap_clients():
    """کلاینت‌های متصل به اکسس‌پوینت"""
    cfg = load_wifi()
    iface = cfg.get("ap", {}).get("iface") or ""
    out = []
    try:
        path = f"/var/lib/misc/dnsmasq.leases"
        for line in open(path):
            p = line.split()
            if len(p) >= 4:
                out.append({"mac": p[1], "ip": p[2], "host": p[3]})
    except Exception:
        pass
    if not out and iface:
        r = run(["iw", "dev", iface, "station", "dump"], sudo=True)
        cur = {}
        for line in r.stdout.splitlines():
            s = line.strip()
            if s.startswith("Station"):
                if cur:
                    out.append(cur)
                cur = {"mac": s.split()[1]}
            elif "signal:" in s:
                cur["signal"] = s.split(":")[1].strip()
        if cur:
            out.append(cur)
    return out

def generate_hostapd_conf():
    """ساخت hostapd.conf از تنظیمات پنل"""
    w = load_wifi()
    ap = w.get("ap", {})
    ssid = ap.get("ssid") or "FilterGate"
    psk  = ap.get("password") or ""
    iface = ap.get("iface") or ""
    if not iface:
        wifi = interfaces_by_type()["wifi"]
        iface = wifi[0]["name"] if wifi else "wlan0"

    hw = ap.get("hw_mode", "g")
    if ap.get("band") == "5":
        hw = "a"
    ch = ap.get("channel", "auto")
    if ch in ("auto", "", None):
        ch = "6" if hw == "g" else "36"

    lines = [
        f"interface={iface}",
        "driver=nl80211",
        f"ssid={ssid}",
        f"hw_mode={hw}",
        f"channel={ch}",
        f"country_code={ap.get('country', 'IR')}",
        "ieee80211d=1",
        "wmm_enabled=1",
        f"max_num_sta={ap.get('max_clients', 32)}",
        "auth_algs=1",
        "ignore_broadcast_ssid=" + ("1" if ap.get("hidden") else "0"),
    ]
    if hw == "g":
        lines += ["ieee80211n=1",
                  "ht_capab=[HT40+][SHORT-GI-20][SHORT-GI-40]" if ap.get("bandwidth") == "40"
                  else "ht_capab=[SHORT-GI-20]"]
    else:
        lines += ["ieee80211n=1", "ieee80211ac=1"]

    if ap.get("isolate_clients"):
        lines += ["ap_isolate=1"]

    if psk and len(psk) >= 8:
        lines += [
            "wpa=2",
            "wpa_key_mgmt=WPA-PSK",
            "rsn_pairwise=CCMP",
            f"wpa_passphrase={psk}",
        ]
    else:
        lines += ["wpa=0"]

    if ap.get("bridge"):
        lines.append(f"bridge={ap['bridge']}")

    return iface, "\n".join(lines) + "\n"

AP_CONF = f"{BASE}/hostapd.conf"
AP_DEFAULT = f"{BASE}/hostapd.default"
AP_IFACE_FILE = f"{BASE}/ap_iface"


def _write_root_file(path, content):
    """نوشتن فایل سیستمی که پنل (کاربر fgpanel) اجازه‌ی نوشتنش را ندارد.
    روش: نوشتن در پوشه‌ی خودمان و بعد sudo cp (مورد مجاز در sudoers)."""
    tmp = f"{BASE}/.tmp-{os.path.basename(path)}"
    try:
        with open(tmp, "w", encoding="utf-8") as f:
            f.write(content)
    except Exception as ex:
        return False, f"نوشتن موقت ناموفق: {ex}"
    r = run(["cp", tmp, path], sudo=True)
    try:
        os.unlink(tmp)
    except Exception:
        pass
    if r.returncode != 0:
        return False, (r.stderr or "").strip()[:200] or "cp ناموفق"
    return True, ""


def _ensure_lan_ip(iface):
    """اگر کارت اکسس‌پوینت همان کارت LAN نباشد، به آن هم IP درگاه می‌دهیم
    تا کلاینت‌های وای‌فای بتوانند DHCP/DNS بگیرند و ترافیکشان از پروکسی برود."""
    lan = load_network().get("lan", {})
    ip = lan.get("ip") or "192.168.10.1"
    prefix = lan.get("prefix") or (lan.get("netmask") and
                                   sum(bin(int(x)).count("1")
                                       for x in lan["netmask"].split(".")) or 24)
    try:
        run(["ip", "addr", "replace", f"{ip}/{prefix}", "dev", iface], sudo=True)
        run(["ip", "link", "set", iface, "up"], sudo=True)
    except Exception:
        pass


def apply_ap():
    """نوشتن hostapd.conf و ری‌استارت سرویس اکسس‌پوینت"""
    iface, conf = generate_hostapd_conf()

    ok, err = _write_root_file("/etc/hostapd/filtergate.conf", conf)
    if not ok:
        return {"ok": False, "msg": f"نوشتن /etc/hostapd/filtergate.conf ناموفق: {err}"}

    ok, err = _write_root_file("/etc/default/hostapd",
                               'DAEMON_CONF="/etc/hostapd/filtergate.conf"\n')
    if not ok:
        return {"ok": False, "msg": f"نوشتن /etc/default/hostapd ناموفق: {err}"}
    try:
        with open(AP_IFACE_FILE, "w") as f:
            f.write(iface)
    except Exception:
        pass

    lan_if = load_network().get("lan", {}).get("iface", "")
    if iface != lan_if:
        _ensure_lan_ip(iface)

    # قواعد iptables باید کارت اکسس‌پوینت را هم پوشش دهند
    try:
        run(["/opt/filtergate/setup-net.sh"], sudo=True, timeout=90)
    except Exception:
        pass

    # dnsmasq برای DHCP کلاینت‌های AP
    lan = load_network().get("lan", {})
    ap_conf = [f"interface={iface}", "bind-dynamic",
               f"dhcp-range={lan.get('range_start','192.168.10.100')},"
               f"{lan.get('range_end','192.168.10.200')},12h"]
    if lan.get("ip"):
        ap_conf += [f"dhcp-option=3,{lan['ip']}", f"dhcp-option=6,{lan['ip']}"]
    _write_root_file("/etc/dnsmasq.d/filtergate-ap.conf", "\n".join(ap_conf) + "\n")

    r = run(["systemctl", "restart", "hostapd"], timeout=30, sudo=True)
    run(["systemctl", "restart", "dnsmasq"], timeout=20, sudo=True)
    log(f"AP apply iface={iface} rc={r.returncode}")
    return {"ok": r.returncode == 0, "iface": iface,
            "msg": "اکسس‌پوینت اعمال شد" if r.returncode == 0 else (r.stderr or "خطا")}

def stop_ap():
    r = run(["systemctl", "stop", "hostapd"], timeout=20, sudo=True)
    return {"ok": r.returncode == 0, "msg": "متوقف شد"}

# ============================================================
#  آمار برای نمودار (LAN / WAN / Wi-Fi)
# ============================================================
_prev = {}

def traffic_sample(wan_if="", lan_if="", wifi_if=""):
    """نرخ لحظه‌ای rx/tx هر کارت برای نمودار"""
    now = time.time()
    out = {}
    for role, name in (("wan", wan_if), ("lan", lan_if), ("wifi", wifi_if)):
        if not name:
            continue
        rx = int(_read(f"/sys/class/net/{name}/statistics/rx_bytes", "0") or 0)
        tx = int(_read(f"/sys/class/net/{name}/statistics/tx_bytes", "0") or 0)
        p = _prev.get(name)
        rate_rx = rate_tx = 0.0
        if p:
            dt = max(now - p["t"], 0.1)
            rate_rx = max(0.0, (rx - p["rx"]) / dt)
            rate_tx = max(0.0, (tx - p["tx"]) / dt)
        _prev[name] = {"t": now, "rx": rx, "tx": tx}
        out[role] = {"if": name, "rx": rx, "tx": tx, "rate_rx": rate_rx, "rate_tx": rate_tx}
    return out

if __name__ == "__main__":
    import sys
    cmd = sys.argv[1] if len(sys.argv) > 1 else "list"
    if cmd == "list":
        print(json.dumps(interfaces_by_type(), indent=2, ensure_ascii=False))
    elif cmd == "wifi":
        print(json.dumps({"cap": wifi_capabilities(),
                          "status": ap_status()}, indent=2, ensure_ascii=False))
    elif cmd == "scan":
        print(json.dumps(list_wifi_networks(sys.argv[2] if len(sys.argv) > 2 else ""),
                         indent=2, ensure_ascii=False))
    else:
        print("usage: net_manager.py [list|wifi|scan <ifname>]")
