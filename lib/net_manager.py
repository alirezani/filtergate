#!/usr/bin/env python3
# ============================================================
#  FilterGate - مدیریت کارت‌های شبکه، Wi-Fi و اکسس‌پوینت
#  مسیر: /opt/filtergate/lib/net_manager.py
# ============================================================
import os, re, json, subprocess, time, ipaddress, tempfile

import priv
BASE = "/opt/filtergate"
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
        cmd = priv.wrap(cmd)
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
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path) or BASE, prefix=".fg-json-")
    with os.fdopen(fd, "w", encoding="utf-8") as f:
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


def _cfg(key, default=""):
    """خواندن یک کلید از config.env (برای درگاه ساب‌نت جدا‌ی اکسس‌پوینت)"""
    try:
        with open(f"{BASE}/config.env", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                k, v = line.split("=", 1)
                if k.strip() == key:
                    return v.strip().strip('"').strip("'")
    except Exception:
        pass
    return default

NETIF_STATE = f"{BASE}/net_interfaces.json"


def _carrier(name):
    """آیا کابل وصل است؟ (carrier=1)"""
    return _read(f"/sys/class/net/{name}/carrier", "") == "1"


def _driver(name):
    """درایور کارت (برای تشخیص کارت جدید/تغییر سخت‌افزار)"""
    try:
        link = os.path.realpath(f"/sys/class/net/{name}/device/driver")
        return os.path.basename(link) if link and link != "/" else ""
    except Exception:
        return ""


def _extras(name):
    """اطلاعات تکمیلی کارت: MTU، درایور، کابل، سرعت، duplex، آمار خطا"""
    out = {"carrier": _carrier(name), "driver": _driver(name)}
    sp = _read(f"/sys/class/net/{name}/speed", "")
    out["speed"] = sp if sp not in ("-1", "") else ""
    out["duplex"] = _read(f"/sys/class/net/{name}/duplex", "")
    for k in ("rx_errors", "tx_errors", "rx_dropped", "tx_dropped"):
        out[k] = int(_read(f"/sys/class/net/{name}/statistics/{k}", "0") or 0)
    try:
        with open(f"/sys/class/net/{name}/mtu") as f:
            out["mtu"] = int(f.read().strip())
    except Exception:
        out["mtu"] = 0
    # وضعیت wireless
    if os.path.isdir(f"/sys/class/net/{name}/wireless") or \
       os.path.isdir(f"/sys/class/net/{name}/phy80211"):
        out["wireless"] = True
    return out


def interface_changes():
    """مقایسه کارت‌های فعلی با آخرین وضعیت ذخیره‌شده.
    برمی‌گرداند: جدید / حذف‌شده / برگشته (کارتی که قبلاً قطع بود و حالا وصل است)."""
    cur = list_interfaces()
    prev = read_json(NETIF_STATE, {"interfaces": {}, "checked": 0})
    prev_map = prev.get("interfaces") or {}
    cur_map = {i["name"]: {"mac": i.get("mac", ""), "type": i.get("type", ""),
                           "present": True} for i in cur}
    added, removed, changed = [], [], []
    for name, info in cur_map.items():
        if name == "lo":
            continue
        if name not in prev_map:
            added.append({"name": name, "type": info["type"], "mac": info["mac"]})
        elif (prev_map[name].get("mac") or "") != (info["mac"] or ""):
            changed.append({"name": name, "old_mac": prev_map[name].get("mac", ""),
                            "new_mac": info["mac"]})
    for name, info in prev_map.items():
        if name not in cur_map and name != "lo":
            removed.append({"name": name, "mac": info.get("mac", ""),
                            "type": info.get("type", "")})
    return {"added": added, "removed": removed, "changed": changed,
            "checked": prev.get("checked", 0), "now": len(cur_map)}


def save_interface_state():
    cur = list_interfaces()
    data = {"interfaces": {i["name"]: {"mac": i.get("mac", ""), "type": i.get("type", ""),
                                       "present": True}
                           for i in cur if i["name"] != "lo"},
            "checked": int(time.time())}
    write_json(NETIF_STATE, data)
    return data


def detect_and_assign(write_cfg=True):
    """کارت‌های شبکه را خودکار تشخیص می‌دهد و WAN/LAN/Wi-Fi را در config.env می‌نویسد.
    اگر کارت جدیدی اضافه شده باشد، آن را هم گزارش می‌کند."""
    changes = interface_changes()
    r = run(["/opt/filtergate/detect-net.sh", "--apply"], timeout=60, sudo=True)
    log(f"detect-net rc={r.returncode} added={[a['name'] for a in changes['added']]}")
    save_interface_state()
    return {"ok": r.returncode == 0,
            "msg": "کارت‌های شبکه دوباره تشخیص داده شد" if r.returncode == 0
                   else ((r.stderr or r.stdout or "خطا")[-300:]),
            "changes": changes,
            "output": ((r.stdout or "") + (r.stderr or ""))[-800:]}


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

        ex = _extras(name) if name != "lo" else {}
        out.append({
            "name": name,
            "type": itype,
            "state": state,
            "mac": mac,
            "mtu": mtu or ex.get("mtu", 0),
            "ip": ip4,
            "speed": speed,
            "rx": rx,
            "tx": tx,
            "carrier": ex.get("carrier", False),
            "driver": ex.get("driver", ""),
            "duplex": ex.get("duplex", ""),
            "errors": {k: ex.get(k, 0) for k in
                       ("rx_errors", "tx_errors", "rx_dropped", "tx_dropped")},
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
        "lan":  {"mode": "static", "ip": "192.168.10.1", "netmask": "24",
                 "dhcp": {"enabled": True, "start": "192.168.10.100",
                          "end": "192.168.10.200", "lease": "12h",
                          "gateway": "", "dns": "", "domain": "filtergate.lan",
                          "reserved": {}},
                 "dns": ["", ""]},
                "wifi_dhcp": {"enabled": True, "start": "192.168.20.100",
                      "end": "192.168.20.200", "lease": "12h", "gateway": "", "dns": "", "domain": "filtergate.lan",
                      "reserved": {}},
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
    if not re.fullmatch(r"[A-Za-z0-9_.:-]{1,15}", ifname or "") or ifname.startswith("-"):
        return {"ok": False, "msg": "نام کارت نامعتبر"}
    cfg = load_network()
    old_role = cfg["roles"].get(ifname)
    cfg["roles"][ifname] = role
    save_network(cfg)
    # config.env مال root است؛ نقش باید آنجا هم ثبت شود وگرنه setup-net اثری نمی‌بیند
    if role in ("wan", "lan", "wifi"):
        r = priv.call("set-if", role, ifname, timeout=20)
        if r.returncode != 0:
            return {"ok": False, "msg": (r.stderr or "ثبت نقش در config.env ناموفق").strip()[:200]}
        # اگر این کارت قبلاً نقش دیگری داشت، کلید قدیمی را هم به‌روز کن
        if old_role in ("wan", "lan") and old_role != role:
            priv.call("set-if", old_role, ifname, timeout=20)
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
        clean = []
        for d in dns:
            try:
                clean.append(str(ipaddress.ip_address(str(d).strip())))
            except Exception:
                return {"ok": False, "msg": f"آدرس DNS نامعتبر: {d}"}
        _write_root_file("/etc/resolv.conf",
                         "# managed by FilterGate\n" +
                         "".join(f"nameserver {d}\n" for d in clean))

    ok = r1.returncode == 0
    log(f"static {ifname} {ip}/{netmask} gw={gw} dns={dns}")
    return {"ok": ok, "msg": "اعمال شد" if ok else (r1.stderr or "خطا")}

def apply_dns(dns, ifname=""):
    dns = [d for d in (dns or []) if d]
    if not dns:
        return {"ok": False, "msg": "DNS لازم است"}
    clean = []
    for d in dns:
        try:
            clean.append(str(ipaddress.ip_address(str(d).strip())))
        except Exception:
            return {"ok": False, "msg": f"آدرس DNS نامعتبر: {d}"}
    dns = clean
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
    r = run(["systemctl", "is-active", "hostapd"])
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
    # خط جدید/بازگشت خط در مقدارها می‌تواند خط کانفیگ اضافه تزریق کند
    clean = lambda v, d="", n=64: (str(v if v is not None else d).replace("\n", " ").replace("\r", " ").strip()[:n] or d)
    ssid = clean(ap.get("ssid"), "FilterGate", 32)

    psk  = clean(ap.get("password"), "", 63)
    iface = ap.get("iface") or ""
    if not iface:
        wifi = interfaces_by_type()["wifi"]
        iface = wifi[0]["name"] if wifi else "wlan0"

    hw = ap.get("hw_mode", "g")
    if hw not in ("a", "g"):
        hw = "g"
    if ap.get("band") == "5":
        hw = "a"
    ch = str(ap.get("channel", "auto") or "auto").strip()
    if ch in ("auto", "") or not ch.isdigit():
        ch = "6" if hw == "g" else "36"
    country = clean(ap.get("country"), "IR", 2).upper()
    if len(country) != 2 or not country.isalpha():
        country = "IR"

    lines = [
        f"interface={iface}",
        "driver=nl80211",
        f"ssid={ssid}",
        f"hw_mode={hw}",
        f"channel={ch}",
        f"country_code={country}",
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

    if psk and 8 <= len(psk) <= 63:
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


# ============================================================
#  DNS پیشنهادی (با سنجش واقعی تأخیر)
# ============================================================
DNS_PRESETS = [
    {"id": "cloudflare",  "name": "Cloudflare",       "ip": "1.1.1.1",        "ip2": "1.0.0.1",
     "note": "سریع‌ترین و بدون فیلتر در بیشتر نقاط"},
    {"id": "google",      "name": "Google",           "ip": "8.8.8.8",        "ip2": "8.8.4.4",
     "note": "پایدار و جهانی"},
    {"id": "quad9",       "name": "Quad9",            "ip": "9.9.9.9",        "ip2": "149.112.112.112",
     "note": "با فیلتر بدافزار"},
    {"id": "adguard",     "name": "AdGuard",          "ip": "94.140.14.14",   "ip2": "94.140.15.15",
     "note": "حذف تبلیغات"},
    {"id": "opendns",     "name": "OpenDNS",          "ip": "208.67.222.222", "ip2": "208.67.220.220",
     "note": "خانوادگی/کنترل والدین"},
    {"id": "shecan",      "name": "Shecan (ایران)",   "ip": "178.22.122.100", "ip2": "185.51.200.2",
     "note": "داخلی — برای سایت‌های ایرانی سریع"},
    {"id": "begzar",      "name": "Begzar (ایران)",   "ip": "185.55.226.26",  "ip2": "185.55.225.25",
     "note": "داخلی"},
    {"id": "electro",     "name": "Electro (ایران)",  "ip": "78.157.42.100",  "ip2": "78.157.42.101",
     "note": "داخلی"},
    {"id": "radar",       "name": "Radar (ایران)",    "ip": "10.202.10.10",   "ip2": "10.202.10.11",
     "note": "داخلی"},
]


def _dns_ping(ip, timeout=2.0):
    """تأخیر واقعی DNS: زمان پاسخ به یک پرس‌وجوی DNS (UDP) + TCP:53"""
    import socket, struct, time as _t
    # پرس‌وجوی DNS برای example.com (type A)
    q = (b"\xab\xcd" + b"\x01\x00" + b"\x00\x01" + b"\x00\x00" +
         b"\x00\x00" + b"\x00\x00" + b"\x07example\x03com\x00" +
         b"\x00\x01" + b"\x00\x01")
    best = None
    for _ in range(2):
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.settimeout(timeout)
            t0 = _t.time()
            s.sendto(q, (ip, 53))
            data, _addr = s.recvfrom(512)
            ms = round((_t.time() - t0) * 1000, 1)
            s.close()
            if data:
                best = ms if best is None else min(best, ms)
        except Exception:
            try:
                s.close()
            except Exception:
                pass
    # اگر UDP بسته بود، TCP:53
    tcp_ms = None
    try:
        t0 = _t.time()
        s = socket.create_connection((ip, 53), timeout)
        s.close()
        tcp_ms = round((_t.time() - t0) * 1000, 1)
    except Exception:
        pass
    return best, tcp_ms


def dns_benchmark(extra=None, timeout=2.0):
    """سنجش همه DNSهای پیشنهادی (+ آدرس‌های دلخواه) و مرتب‌سازی"""
    from concurrent.futures import ThreadPoolExecutor
    items = list(DNS_PRESETS)
    for ip in (extra or []):
        ip = (ip or "").strip()
        if ip and not any(p["ip"] == ip for p in items):
            items.append({"id": "custom:" + ip, "name": ip, "ip": ip, "ip2": "",
                          "note": "دلخواه"})

    def job(p):
        ms, tcp_ms = _dns_ping(p["ip"], timeout)
        return {"id": p["id"], "name": p["name"], "ip": p["ip"], "ip2": p["ip2"],
                "note": p["note"], "dns_ms": ms, "tcp_ms": tcp_ms,
                "ok": ms is not None or tcp_ms is not None}

    with ThreadPoolExecutor(max_workers=10) as ex:
        res = list(ex.map(job, items))
    res.sort(key=lambda r: (r["dns_ms"] is None, r["dns_ms"] or 9999))
    log("dns benchmark: " + ", ".join(f"{r['ip']}={r['dns_ms']}" for r in res))
    return {"ok": True, "results": res,
            "best": next((r for r in res if r["ok"]), None)}


# ============================================================
#  DHCP Server (dnsmasq) — LAN و Wi-Fi
# ============================================================
DNSMASQ_LAN  = "/etc/dnsmasq.d/filtergate-lan.conf"
DNSMASQ_AP   = "/etc/dnsmasq.d/filtergate-ap.conf"
DNSMASQ_MAIN = "/etc/dnsmasq.d/filtergate.conf"


def _lease_ok(v):
    """اعتبارسنجی مدت اجاره: 12h / 30m / 1d / 3600"""
    v = (v or "12h").strip().lower()
    if re.fullmatch(r"\d+[smhdw]?", v):
        return v
    return "12h"


def _ip_in_subnet(ip, lan_ip, prefix):
    try:
        net = ipaddress.ip_network(f"{lan_ip}/{prefix}", strict=False)
        return ipaddress.ip_address(ip) in net
    except Exception:
        return False


def _mask_to_prefix(netmask, default=24):
    """«255.255.255.0» یا «24» → 24"""
    try:
        v = str(netmask or "").strip()
        if not v:
            return default
        if "." in v:
            return sum(bin(int(x)).count("1") for x in v.split("."))
        return int(v)
    except Exception:
        return default


def dhcp_status():
    """وضعیت DHCP سرور برای LAN و Wi-Fi"""
    cfg = load_network()
    lan = cfg.get("lan", {}) or {}
    lan_ip = lan.get("ip") or "192.168.10.1"
    prefix = lan.get("netmask") or "24"
    prefix = _mask_to_prefix(prefix)
    lan_dhcp = lan.get("dhcp") or {}
    wifi_dhcp = cfg.get("wifi_dhcp") or {}
    ap_ip = _cfg("AP_IP", "") or "192.168.20.1"
    # آیا dnsmasq بالاست؟
    r = run(["systemctl", "is-active", "dnsmasq"], timeout=8)
    dns_active = r.stdout.strip() == "active"
    # آیا dhcp-range در کانفیگ‌ها هست؟
    lan_conf = _read(DNSMASQ_LAN, "")
    ap_conf = _read(DNSMASQ_AP, "")
    # اجاره‌های فعال
    leases = []
    try:
        for line in open("/var/lib/misc/dnsmasq.leases", encoding="utf-8"):
            parts = line.split()
            if len(parts) >= 4:
                leases.append({"expires": parts[0], "mac": parts[1],
                               "ip": parts[2], "name": parts[3] or "—"})
    except Exception:
        pass
    return {
        "lan": {"iface": lan.get("iface", ""), "ip": lan_ip, "prefix": prefix,
                "enabled": bool(lan_dhcp.get("enabled")),
                "start": lan_dhcp.get("start", ""), "end": lan_dhcp.get("end", ""),
                "lease": lan_dhcp.get("lease", "12h"),
                "gateway": lan_dhcp.get("gateway") or lan_ip,
                "dns": lan_dhcp.get("dns") or lan_ip,
                "domain": lan_dhcp.get("domain", "filtergate.lan"),
                "reserved": lan_dhcp.get("reserved") or {},
                "applied": "dhcp-range" in lan_conf},
        "wifi": {"iface": (_read(AP_IFACE_FILE, "") or "").strip(),
                 "enabled": bool(wifi_dhcp.get("enabled")),
                 "start": wifi_dhcp.get("start", ""), "end": wifi_dhcp.get("end", ""),
                 "lease": wifi_dhcp.get("lease", "12h"),
                 "gateway": wifi_dhcp.get("gateway") or ap_ip,
                 "dns": wifi_dhcp.get("dns") or ap_ip,
                 "domain": wifi_dhcp.get("domain", "filtergate.lan"),
                 "reserved": wifi_dhcp.get("reserved") or {},
                 "applied": "dhcp-range" in ap_conf},
        "dnsmasq_active": dns_active,
        "leases": leases,
        "lease_count": len(leases),
    }


def _dhcp_conf_lines(block, lan_ip, domain):
    """خطوط dhcp-range/dhcp-option برای یک بخش"""
    if not block.get("enabled"):
        return ["# DHCP خاموش است (از پنل فعال کنید)"]
    start = (block.get("start") or "").strip()
    end = (block.get("end") or "").strip()
    if not start or not end:
        base = lan_ip.rsplit(".", 1)[0]
        start = start or f"{base}.100"
        end = end or f"{base}.200"
    lease = _lease_ok(block.get("lease"))
    gw = (block.get("gateway") or lan_ip).strip()
    dns = (block.get("dns") or lan_ip).strip()
    out = [f"dhcp-range={start},{end},{lease}",
           f"dhcp-option=3,{gw}",          # gateway
           f"dhcp-option=6,{dns}"]         # dns
    if domain:
        out += [f"domain={domain}", "dhcp-option=15," + domain]
    # رزرو IP برای MAC
    for mac, ip in (block.get("reserved") or {}).items():
        if re.fullmatch(r"([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}", mac or "") and ip:
            out.append(f"dhcp-host={mac},{ip}")
    out.append("dhcp-authoritative")
    return out


def apply_dhcp(target="both"):
    """نوشتن کانفیگ dnsmasq برای DHCP سرور LAN/Wi-Fi و ری‌استارت آن"""
    cfg = load_network()
    lan = cfg.get("lan", {}) or {}
    lan_ip = lan.get("ip") or "192.168.10.1"
    lan_if = lan.get("iface") or _read(f"{BASE}/lan_iface", "").strip()
    if not lan_if:
        # نقش‌ها را نگاه کن
        for name, role in (cfg.get("roles") or {}).items():
            if role == "lan":
                lan_if = name
                break
    domain = (lan.get("dhcp") or {}).get("domain") or "filtergate.lan"
    errors = []

    if target in ("both", "lan"):
        lines = ["# --- تولیدشده توسط FilterGate؛ دستی ویرایش نکنید ---"]
        if lan_if:
            lines.append(f"interface={lan_if}")
        lines.append(f"listen-address={lan_ip}")
        lines += _dhcp_conf_lines(lan.get("dhcp") or {}, lan_ip, domain)
        ok, err = _write_root_file(DNSMASQ_LAN, "\n".join(lines) + "\n")
        if not ok:
            errors.append(f"LAN: {err}")

    if target in ("both", "wifi"):
        ap_if = (_read(AP_IFACE_FILE, "") or "").strip()
        # درگاه ساب‌نت جدا‌ی اکسس‌پوینت (192.168.20.1) نه درگاه LAN
        ap_ip = _cfg("AP_IP", "") or "192.168.20.1"
        lines = ["# --- تولیدشده توسط FilterGate (اکسس‌پوینت) ---"]
        if ap_if:
            lines.append(f"interface={ap_if}")
            lines.append(f"listen-address={ap_ip}")
        lines += _dhcp_conf_lines(cfg.get("wifi_dhcp") or {}, ap_ip, domain)
        ok, err = _write_root_file(DNSMASQ_AP, "\n".join(lines) + "\n")
        if not ok:
            errors.append(f"Wi-Fi: {err}")

    # کانفیگ اصلی setup-net نباید dhcp-range اضافه داشته باشد (تکرار = خطا)
    main = _read(DNSMASQ_MAIN, "")
    if main:
        clean = "\n".join(l for l in main.splitlines()
                          if not l.startswith("dhcp-"))
        if clean != main:
            _write_root_file(DNSMASQ_MAIN, clean + "\n")

    t = run(["dnsmasq", "--test"], timeout=15, sudo=True)
    test_out = ((t.stdout or "") + (t.stderr or "")).strip()
    r = run(["systemctl", "restart", "dnsmasq"], timeout=30, sudo=True)
    log(f"dhcp apply target={target} rc={r.returncode} test={test_out[:120]}")
    if r.returncode != 0:
        return {"ok": False,
                "msg": "ری‌استارت dnsmasq ناموفق: " + ((r.stderr or "").strip()[:200] or test_out[:200])}
    if errors:
        return {"ok": False, "msg": "؛ ".join(errors)}
    return {"ok": True, "msg": "DHCP سرور اعمال شد",
            "test": test_out[-300:], "status": dhcp_status()}


def save_dhcp(target, data):
    """ذخیره تنظیمات DHCP (از پنل) و اعمال"""
    if target not in ("lan", "wifi", "both"):
        return {"ok": False, "msg": "بخش نامعتبر"}
    cfg = load_network()
    lan = cfg.setdefault("lan", {})
    lan_ip = lan.get("ip") or "192.168.10.1"
    block = {
        "enabled": bool(data.get("enabled")),
        "start": (data.get("start") or "").strip(),
        "end": (data.get("end") or "").strip(),
        "lease": _lease_ok(data.get("lease")),
        "gateway": (data.get("gateway") or "").strip(),
        "dns": (data.get("dns") or "").strip(),
        "domain": (data.get("domain") or "filtergate.lan").strip(),
        "reserved": data.get("reserved") or {},
    }
    # اعتبارسنجی رنج
    if block["enabled"]:
        try:
            ipaddress.ip_address(block["start"])
            ipaddress.ip_address(block["end"])
        except Exception:
            return {"ok": False, "msg": "شروع/پایان رنج معتبر نیست"}
        if ipaddress.ip_address(block["start"]) > ipaddress.ip_address(block["end"]):
            return {"ok": False, "msg": "شروع رنج باید کوچک‌تر از پایان باشد"}
        lan_nm = lan.get("netmask", "24")
        ap_ip = _cfg("AP_IP", "192.168.20.1")
        ap_net = _cfg("AP_NET", "192.168.20.0/24")
        ap_nm = ap_net.split("/")[-1] if "/" in ap_net else "24"
        def _in(ip, gw, mask):
            return _ip_in_subnet(ip, gw, mask)
        in_lan = _in(block["start"], lan_ip, lan_nm) and _in(block["end"], lan_ip, lan_nm)
        in_ap = _in(block["start"], ap_ip, ap_nm) and _in(block["end"], ap_ip, ap_nm)
        if target == "wifi":
            if not in_ap:
                return {"ok": False, "msg": f"رنج وای‌فای باید در شبکه {ap_ip}/{ap_nm} باشد"}
        elif target == "lan":
            if not in_lan:
                return {"ok": False, "msg": f"رنج باید در شبکه {lan_ip}/{lan_nm} باشد"}
        elif not (in_lan or in_ap):
            return {"ok": False, "msg": f"رنج باید در شبکه {lan_ip} یا {ap_ip} باشد"}
    for d in (block["gateway"], block["dns"]):
        if d:
            try:
                ipaddress.ip_address(d)
            except Exception:
                return {"ok": False, "msg": f"آدرس «{d}» معتبر نیست"}
    if target in ("lan", "both"):
        lan["dhcp"] = block
    if target in ("wifi", "both"):
        cfg["wifi_dhcp"] = block
    save_network(cfg)
    return apply_dhcp(target)


def _write_root_file(path, content, tmp_name=""):
    """نوشتن فایل سیستمی که پنل (کاربر fgpanel) اجازه‌ی نوشتنش را ندارد.
    روش: نوشتن در پوشه‌ی خودمان و بعد sudo cp (مورد مجاز در sudoers).
    tmp_name: نام فایل موقت اگر با الگوی .tmp-<basename> یکی نباشد (مثل hostapd)."""
    target = {
        "/etc/hostapd/filtergate.conf": "hostapd",
        "/etc/default/hostapd": "hostapd-default",
        "/etc/dnsmasq.d/filtergate.conf": "dnsmasq-main",
        "/etc/dnsmasq.d/filtergate-lan.conf": "dnsmasq-lan",
        "/etc/dnsmasq.d/filtergate-ap.conf": "dnsmasq-ap",
        "/etc/resolv.conf": "resolv",
    }.get(path)
    if not target:
        return False, "مسیر مجاز نیست"
    r = priv.call("write", target, input=content, timeout=30)
    if r.returncode != 0:
        return False, (r.stderr or "").strip()[:200] or "نوشتن ناموفق"
    return True, ""


def _ensure_lan_ip(iface):
    """کارت اکسس‌پوینت IP درگاه خودش را در ساب‌نت جدا (AP_IP/AP_NET) می‌گیرد.
    اگر نسخه‌ی قدیمی IP کارت LAN را روی آن گذاشته باشد، حذف می‌شود."""
    ap_ip = _cfg("AP_IP", "192.168.20.1")
    ap_net = _cfg("AP_NET", "192.168.20.0/24")
    ap_pfx = ap_net.split("/")[-1] if "/" in ap_net else "24"
    try:
        lan = load_network().get("lan", {})
        lan_ip = lan.get("ip") or _cfg("LAN_IP", "192.168.10.1")
        lan_pfx = _mask_to_prefix(lan.get("netmask") or "24")
        if lan_ip and lan_ip != ap_ip:
            run(["ip", "addr", "del", f"{lan_ip}/{lan_pfx}", "dev", iface], sudo=True)
        run(["ip", "addr", "replace", f"{ap_ip}/{ap_pfx}", "dev", iface], sudo=True)
        run(["ip", "link", "set", iface, "up"], sudo=True)
    except Exception:
        pass


def apply_ap():
    """نوشتن hostapd.conf و ری‌استارت سرویس اکسس‌پوینت"""
    iface, conf = generate_hostapd_conf()

    ok, err = _write_root_file("/etc/hostapd/filtergate.conf", conf,
                               tmp_name=".tmp-hostapd.conf")
    if not ok:
        return {"ok": False, "msg": f"نوشتن /etc/hostapd/filtergate.conf ناموفق: {err}"}

    ok, err = _write_root_file("/etc/default/hostapd",
                               'DAEMON_CONF="/etc/hostapd/filtergate.conf"\n',
                               tmp_name=".tmp-hostapd.default")
    if not ok:
        return {"ok": False, "msg": f"نوشتن /etc/default/hostapd ناموفق: {err}"}
    try:
        with open(AP_IFACE_FILE, "w") as f:
            f.write(iface)
    except Exception:
        pass

    # unmask hostapd و drop-in را روی نصب‌های موجود هم تضمین کن
    rp = priv.call("ap-prep", timeout=40)
    if rp.returncode != 0:
        log(f"ap-prep failed: {(rp.stderr or '').strip()[:160]}")

    cfg_net = load_network()
    lan_if = _cfg("LAN_IF", "")
    if not lan_if:
        lan_if = next((k for k, v in (cfg_net.get("roles") or {}).items() if v == "lan"), "")
    if iface != lan_if:
        _ensure_lan_ip(iface)

    # قواعد iptables باید کارت اکسس‌پوینت را هم پوشش دهند
    try:
        run(["/opt/filtergate/setup-net.sh"], sudo=True, timeout=90)
    except Exception:
        pass

    # DHCP کلاینت‌های AP — از تنظیمات تب «DHCP Server» استفاده می‌کند
    try:
        apply_dhcp("wifi")
    except Exception as ex:
        log(f"dhcp wifi apply failed: {ex}")

    r = run(["systemctl", "restart", "hostapd"], timeout=30, sudo=True)
    run(["systemctl", "restart", "dnsmasq"], timeout=20, sudo=True)
    log(f"AP apply iface={iface} rc={r.returncode}")
    return {"ok": r.returncode == 0, "iface": iface,
            "msg": "اکسس‌پوینت اعمال شد" if r.returncode == 0 else (r.stderr or "خطا")}

def stop_ap():
    r = run(["systemctl", "stop", "hostapd"], timeout=20, sudo=True)
    try:
        if os.path.exists(AP_IFACE_FILE):
            os.remove(AP_IFACE_FILE)
    except Exception:
        pass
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
    elif cmd == "changes":
        print(json.dumps(interface_changes(), indent=2, ensure_ascii=False))
    elif cmd == "detect":
        print(json.dumps(detect_and_assign(), indent=2, ensure_ascii=False))
    elif cmd == "dhcp":
        print(json.dumps(dhcp_status(), indent=2, ensure_ascii=False))
    elif cmd == "dhcp-apply":
        print(json.dumps(apply_dhcp(sys.argv[2] if len(sys.argv) > 2 else "both"),
                         indent=2, ensure_ascii=False))
    elif cmd == "wifi":
        print(json.dumps({"cap": wifi_capabilities(),
                          "status": ap_status()}, indent=2, ensure_ascii=False))
    elif cmd == "scan":
        print(json.dumps(list_wifi_networks(sys.argv[2] if len(sys.argv) > 2 else ""),
                         indent=2, ensure_ascii=False))
    else:
        print("usage: net_manager.py [list|wifi|scan <ifname>]")
