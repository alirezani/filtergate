#!/usr/bin/env python3
# ============================================================
#  FilterGate - خروجی‌های VPN سیستمی
#  مسیر: /opt/filtergate/lib/vpn_manager.py
#  پشتیبانی: OpenVPN، L2TP/IPsec، SSTP، OpenConnect، VPNGate، WireGuard
# ============================================================
import os, re, json, time, subprocess, shutil

BASE   = "/opt/filtergate"
VPNDIR = f"{BASE}/vpn"
LOG    = f"{BASE}/logs/vpn.log"
CFGF   = f"{BASE}/vpn.json"

for d in (VPNDIR, f"{BASE}/logs"):
    os.makedirs(d, exist_ok=True)

# ============================================================
#  انواع خروجی
# ============================================================
VPN_TYPES = [
    {"id": "openvpn",    "name": "OpenVPN",        "name_en": "OpenVPN",
     "pkg": "openvpn",             "iface": "tun+",
     "desc": "فایل .ovpn یا نام کاربری/رمز"},
    {"id": "wireguard",  "name": "WireGuard",      "name_en": "WireGuard",
     "pkg": "wireguard-tools",     "iface": "wg+",
     "desc": "فایل .conf یا کلید و Endpoint"},
    {"id": "l2tp",       "name": "L2TP/IPsec",     "name_en": "L2TP/IPsec",
     "pkg": "xl2tpd strongswan",   "iface": "ppp+",
     "desc": "سرور، نام کاربری، رمز و PSK"},
    {"id": "sstp",       "name": "SSTP",           "name_en": "SSTP",
     "pkg": "sstp-client",         "iface": "ppp+",
     "desc": "سرور، نام کاربری، رمز (SSL)"},
    {"id": "openconnect", "name": "OpenConnect",   "name_en": "OpenConnect",
     "pkg": "openconnect",         "iface": "tun+",
     "desc": "AnyConnect / Pulse / GlobalProtect"},
    {"id": "vpngate",    "name": "VPN Gate",       "name_en": "VPN Gate",
     "pkg": "openvpn",             "iface": "tun+",
     "desc": "لیست عمومی VPN Gate (OpenVPN)"},
]

TYPE_MAP = {t["id"]: t for t in VPN_TYPES}


# ============================================================
#  کمکی
# ============================================================
def run(cmd, timeout=60, sudo=False):
    if isinstance(cmd, str):
        cmd = cmd.split()
    if sudo:
        cmd = ["sudo", "-n"] + cmd
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    except Exception as ex:
        return subprocess.CompletedProcess(cmd, 1, "", str(ex))


def _read_json(path, default):
    try:
        return json.load(open(path, encoding="utf-8"))
    except Exception:
        return default


def _write_json(path, data):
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


def load_profiles():
    return _read_json(CFGF, [])


def save_profiles(items):
    _write_json(CFGF, items)


def installed(type_id):
    t = TYPE_MAP.get(type_id)
    if not t:
        return False
    for pkg in t["pkg"].split():
        if not shutil.which(pkg) and not _pkg_installed(pkg):
            return False
    return True


def _pkg_installed(pkg):
    return shutil.which(pkg) is not None


def active_vpn():
    """خروجی VPN فعال (interface + نوع)"""
    r = run(["ip", "-o", "link", "show"])
    for line in r.stdout.splitlines():
        m = re.match(r"\d+:\s+(\S+):", line)
        if not m:
            continue
        name = m.group(1).split("@")[0]
        for t in VPN_TYPES:
            pat = t["iface"].replace("+", "")
            if pat and name.startswith(pat):
                return {"iface": name, "type": t["id"], "name": t["name"]}
    return None


# ============================================================
#  OpenVPN
# ============================================================
def openvpn_add(name, ovpn_text, username="", password=""):
    if not ovpn_text or "remote " not in ovpn_text:
        return {"ok": False, "msg": "محتوای .ovpn نامعتبر است (خط remote لازم است)"}
    pid = str(int(time.time() * 1000))[-8:]
    path = f"{VPNDIR}/openvpn-{pid}.ovpn"
    with open(path, "w", encoding="utf-8") as f:
        f.write(ovpn_text)
    os.chmod(path, 0o600)

    # auth file اگر رمز داده شده
    auth = ""
    if username and password:
        auth = f"{VPNDIR}/openvpn-{pid}.auth"
        with open(auth, "w", encoding="utf-8") as f:
            f.write(f"{username}\n{password}\n")
        os.chmod(auth, 0o600)

    prof = {"id": pid, "type": "openvpn", "name": name or f"OpenVPN {pid}",
            "file": path, "auth": auth, "created": int(time.time()), "ping_ms": None}
    items = load_profiles()
    items.append(prof)
    save_profiles(items)
    log(f"openvpn profile added {pid}")
    return {"ok": True, "profile": prof, "msg": "پروفایل OpenVPN ذخیره شد"}


def openvpn_up(prof):
    pid = prof["id"]
    cmd = ["sudo", "-n", "openvpn", "--config", prof["file"],
           "--daemon", f"fgovpn-{pid}",
           "--log", f"{BASE}/logs/openvpn-{pid}.log",
           "--writepid", f"{VPNDIR}/openvpn-{pid}.pid",
           "--dev", f"tun{pid[-2:]}" if pid[-2:].isdigit() else "tun9",
           "--script-security", "2"]
    if prof.get("auth"):
        cmd += ["--auth-user-pass", prof["auth"]]
    r = run(cmd, timeout=45)
    log(f"openvpn up {pid} rc={r.returncode} {r.stderr[:200]}")
    if r.returncode != 0:
        return {"ok": False, "msg": (r.stderr or r.stdout or "خطا در اجرای OpenVPN")[-300:]}
    return {"ok": True, "iface": prof.get("iface") or "tun*", "msg": "OpenVPN بالا آمد"}


# ============================================================
#  WireGuard
# ============================================================
def wireguard_add(name, conf_text):
    if "[Interface]" not in conf_text or "[Peer]" not in conf_text:
        return {"ok": False, "msg": "فایل WireGuard باید [Interface] و [Peer] داشته باشد"}
    pid = str(int(time.time() * 1000))[-8:]
    ifname = f"wg{pid[-2:]}" if pid[-2:].isdigit() else "wg9"
    path = f"{VPNDIR}/{ifname}.conf"
    with open(path, "w", encoding="utf-8") as f:
        f.write(conf_text)
    os.chmod(path, 0o600)
    prof = {"id": pid, "type": "wireguard", "name": name or f"WireGuard {pid}",
            "iface": ifname, "file": path, "created": int(time.time()), "ping_ms": None}
    items = load_profiles()
    items.append(prof)
    save_profiles(items)
    return {"ok": True, "profile": prof, "msg": "پروفایل WireGuard ذخیره شد"}


def wireguard_up(prof):
    iface = prof.get("iface") or "wg9"
    # کپی به /etc/wireguard و بالا آوردن
    target = f"/etc/wireguard/{iface}.conf"
    r0 = run(["sudo", "-n", "cp", prof["file"], target], timeout=20)
    r = run(["sudo", "-n", "wg-quick", "up", iface], timeout=60)
    log(f"wireguard up {iface} rc={r.returncode}")
    if r.returncode != 0:
        return {"ok": False, "msg": (r.stderr or r.stdout or "خطا در WireGuard")[-300:]}
    return {"ok": True, "iface": iface, "msg": f"WireGuard بالا آمد ({iface})"}


# ============================================================
#  L2TP/IPsec
# ============================================================
def l2tp_add(name, server, username, password, psk):
    if not server or not username or not password:
        return {"ok": False, "msg": "سرور، نام کاربری و رمز لازم است"}
    pid = str(int(time.time() * 1000))[-8:]
    prof = {"id": pid, "type": "l2tp", "name": name or server,
            "server": server, "username": username, "password": password,
            "psk": psk, "created": int(time.time()), "ping_ms": None}
    items = load_profiles()
    items.append(prof)
    save_profiles(items)
    log(f"l2tp profile added {pid}")
    return {"ok": True, "profile": {k: v for k, v in prof.items() if k != "password"},
            "msg": "پروفایل L2TP ذخیره شد"}


def l2tp_up(prof):
    pid = prof["id"]
    server = prof["server"]
    pppname = f"fgl2tp{pid[-2:]}" if pid[-2:].isdigit() else "fgl2tp99"

    # ipsec: PSK
    if prof.get("psk"):
        secrets = "/etc/ipsec.secrets"
        try:
            with open(secrets, "a", encoding="utf-8") as f:
                f.write(f"\n%any {server} : PSK \"{prof['psk']}\"\n")
        except Exception as ex:
            return {"ok": False, "msg": f"نوشتن ipsec.secrets: {ex}"}

    # xl2tpd config
    xl2tpd = "/etc/xl2tpd/xl2tpd.conf"
    try:
        conf = open(xl2tpd, encoding="utf-8").read()
    except Exception:
        conf = "[global]\nport = 1701\n"
    if f"[lns {pppname}]" not in conf:
        conf += (f"\n[lns {pppname}]\nip range = 192.168.99.10-192.168.99.20\n"
                 f"ppp debug = no\npppoptfile = /etc/ppp/options.{pppname}\n"
                 f"length bit = yes\n")
    # پیدا کردن یا ساختن بخش lns
    conf = re.sub(rf"\[lns {pppname}\][^\[]*", 
                  f"[lns {pppname}]\nlns = {server}\nip range = 192.168.99.10-192.168.99.20\n"
                  f"ppp debug = no\npppoptfile = /etc/ppp/options.{pppname}\n"
                  f"length bit = yes\nrequire chap = yes\nrefuse pap = yes\n", conf)
    try:
        open(xl2tpd, "w", encoding="utf-8").write(conf)
    except Exception as ex:
        return {"ok": False, "msg": f"نوشتن xl2tpd.conf: {ex}"}

    # ppp options
    opts = f"/etc/ppp/options.{pppname}"
    try:
        with open(opts, "w", encoding="utf-8") as f:
            f.write(f"ipcp-accept-local\nipcp-accept-remote\nrefuse-eap\n"
                    f"require-mschap-v2\nnoccp\nnoauth\nmtu 1400\nmru 1400\n"
                    f"user \"{prof['username']}\"\npassword \"{prof['password']}\"\n"
                    f"connect-delay 5000\n")
        os.chmod(opts, 0o600)
    except Exception as ex:
        return {"ok": False, "msg": f"نوشتن options: {ex}"}

    run(["sudo", "-n", "ipsec", "restart"], timeout=40)
    run(["sudo", "-n", "systemctl", "restart", "xl2tpd"], timeout=30)
    r = run(["sudo", "-n", "ipsec", "up", pppname], timeout=60)
    log(f"l2tp up {pppname} rc={r.returncode}")
    if r.returncode != 0:
        return {"ok": False, "msg": (r.stderr or r.stdout or "خطا در L2TP")[-300:]}
    return {"ok": True, "iface": "ppp+", "msg": f"L2TP بالا آمد ({pppname})"}


# ============================================================
#  SSTP
# ============================================================
def sstp_add(name, server, username, password, port=443):
    if not server or not username or not password:
        return {"ok": False, "msg": "سرور، نام کاربری و رمز لازم است"}
    pid = str(int(time.time() * 1000))[-8:]
    prof = {"id": pid, "type": "sstp", "name": name or server, "server": server,
            "port": int(port or 443), "username": username, "password": password,
            "created": int(time.time()), "ping_ms": None}
    items = load_profiles()
    items.append(prof)
    save_profiles(items)
    return {"ok": True, "profile": {k: v for k, v in prof.items() if k != "password"},
            "msg": "پروفایل SSTP ذخیره شد"}


def sstp_up(prof):
    pid = prof["id"]
    pppname = f"fgsstp{pid[-2:]}" if pid[-2:].isdigit() else "fgsstp99"
    # sstp-client با pppd
    cmd = ["sudo", "-n", "sstpc",
           f"--cert-warn", "--user", prof["username"], "--password", prof["password"],
           f"{prof['server']}:{prof.get('port', 443)}",
           "require-mschap-v2", "noauth", "noccp", "mtu", "1400", "mru", "1400",
           "ipcp-accept-local", "ipcp-accept-remote", "defaultroute",
           "replacedefaultroute", "usepeerdns", "noipdefault",
           "lcp-echo-interval", "30", "lcp-echo-failure", "4"]
    r = run(cmd, timeout=60)
    log(f"sstp up {pid} rc={r.returncode}")
    if r.returncode != 0:
        return {"ok": False, "msg": (r.stderr or r.stdout or "خطا در SSTP")[-300:]}
    return {"ok": True, "iface": "ppp+", "msg": "SSTP بالا آمد"}


# ============================================================
#  OpenConnect
# ============================================================
def openconnect_add(name, server, username, password="", protocol="anyconnect",
                    group="", cert="", insecure=False):
    if not server:
        return {"ok": False, "msg": "آدرس سرور لازم است"}
    pid = str(int(time.time() * 1000))[-8:]
    prof = {"id": pid, "type": "openconnect", "name": name or server, "server": server,
            "username": username, "password": password, "protocol": protocol,
            "group": group, "cert": cert, "insecure": bool(insecure),
            "created": int(time.time()), "ping_ms": None}
    items = load_profiles()
    items.append(prof)
    save_profiles(items)
    return {"ok": True, "profile": {k: v for k, v in prof.items() if k != "password"},
            "msg": "پروفایل OpenConnect ذخیره شد"}


def openconnect_up(prof):
    pid = prof["id"]
    iface = f"tun{pid[-2:]}" if pid[-2:].isdigit() else "tun8"
    cmd = ["sudo", "-n", "openconnect", "--background", "--pid-file",
           f"{VPNDIR}/oc-{pid}.pid", "-i", iface, "--user", prof.get("username", "")]
    if prof.get("password"):
        cmd += ["--passwd-on-stdin"]
    if prof.get("protocol"):
        cmd += ["--protocol", prof["protocol"]]
    if prof.get("group"):
        cmd += ["--authgroup", prof["group"]]
    if prof.get("cert"):
        cmd += ["--certificate", prof["cert"]]
    if prof.get("insecure"):
        cmd += ["--no-cert-check"]
    cmd.append(prof["server"])

    try:
        r = subprocess.run(cmd, input=(prof.get("password", "") + "\n"),
                           capture_output=True, text=True, timeout=60)
    except Exception as ex:
        return {"ok": False, "msg": str(ex)}
    log(f"openconnect up {pid} rc={r.returncode}")
    if r.returncode != 0:
        return {"ok": False, "msg": (r.stderr or r.stdout or "خطا در OpenConnect")[-300:]}
    return {"ok": True, "iface": iface, "msg": f"OpenConnect بالا آمد ({iface})"}


# ============================================================
#  VPN Gate
# ============================================================
VPNGATE_API = "https://www.vpngate.net/api/iphone/"


def vpngate_list(limit=40, country=""):
    """دریافت لیست سرورهای VPN Gate (CSV عمومی)"""
    import urllib.request, csv, io
    try:
        req = urllib.request.Request(VPNGATE_API,
                                     headers={"User-Agent": "FilterGate/1.0"})
        raw = urllib.request.urlopen(req, timeout=25).read().decode("utf-8", "ignore")
    except Exception as ex:
        return {"ok": False, "msg": f"دریافت لیست ناموفق: {ex}", "servers": []}

    # خطوط اول: *vpn_servers ، #hostname,...
    lines = [l for l in raw.splitlines() if l and not l.startswith("*")]
    if not lines:
        return {"ok": False, "msg": "لیست خالی", "servers": []}
    header = lines[0].lstrip("#").split(",")
    servers = []
    for line in lines[1:]:
        if not line.strip():
            continue
        parts = line.split(",")
        if len(parts) < len(header):
            continue
        d = dict(zip(header, parts))
        if country and d.get("CountryShort", "").upper() != country.upper():
            continue
        try:
            ping = int(d.get("Ping", "0") or 0)
            score = int(d.get("Score", "0") or 0)
            sessions = int(d.get("NumVpnSessions", "0") or 0)
        except ValueError:
            ping = score = sessions = 0
        servers.append({
            "hostname": d.get("HostName", ""),
            "ip": d.get("IP", ""),
            "country": d.get("CountryShort", ""),
            "country_long": d.get("CountryLong", ""),
            "ping": ping,
            "score": score,
            "sessions": sessions,
            "speed": int(d.get("Speed", "0") or 0),
            "ovpn_b64": d.get("OpenVPN_ConfigData_Base64", ""),
        })
    servers.sort(key=lambda x: (x["ping"] if x["ping"] > 0 else 9999, -x["score"]))
    return {"ok": True, "servers": servers[:limit], "total": len(servers)}


def vpngate_add(name, server):
    """ساخت پروفایل OpenVPN از یک سرور VPN Gate"""
    import base64
    b64 = server.get("ovpn_b64", "")
    if not b64:
        return {"ok": False, "msg": "کانفیگ OpenVPN برای این سرور موجود نیست"}
    try:
        conf = base64.b64decode(b64).decode("utf-8", "ignore")
    except Exception as ex:
        return {"ok": False, "msg": f"رمزگشایی کانفیگ: {ex}"}

    label = name or f"VPNGate-{server.get('country','')}-{server.get('ip','')}"
    r = openvpn_add(label, conf)
    if r.get("ok"):
        r["profile"]["type"] = "vpngate"
        r["profile"]["source"] = server.get("hostname", "")
        items = load_profiles()
        for p in items:
            if p["id"] == r["profile"]["id"]:
                p["type"] = "vpngate"
                p["source"] = server.get("hostname", "")
        save_profiles(items)
        r["msg"] = "سرور VPN Gate به لیست خروجی‌ها اضافه شد"
    return r


# ============================================================
#  عمومی
# ============================================================
def vpn_up(prof_id):
    items = load_profiles()
    prof = next((p for p in items if p["id"] == prof_id), None)
    if not prof:
        return {"ok": False, "msg": "پروفایل پیدا نشد"}
    t = prof.get("type")
    fn = {"openvpn": openvpn_up, "vpngate": openvpn_up, "wireguard": wireguard_up,
          "l2tp": l2tp_up, "sstp": sstp_up, "openconnect": openconnect_up}.get(t)
    if not fn:
        return {"ok": False, "msg": f"نوع پشتیبانی نمی‌شود: {t}"}
    return fn(prof)


def vpn_down(prof_id):
    items = load_profiles()
    prof = next((p for p in items if p["id"] == prof_id), None)
    if not prof:
        return {"ok": False, "msg": "پروفایل پیدا نشد"}
    t = prof.get("type")
    if t in ("openvpn", "vpngate"):
        pid = prof["id"]
        run(["sudo", "-n", "pkill", "-f", f"fgovpn-{pid}"], timeout=15)
        return {"ok": True, "msg": "OpenVPN قطع شد"}
    if t == "wireguard":
        run(["sudo", "-n", "wg-quick", "down", prof.get("iface", "wg9")], timeout=40)
        return {"ok": True, "msg": "WireGuard قطع شد"}
    if t == "l2tp":
        pid = prof["id"]
        name = f"fgl2tp{pid[-2:]}" if pid[-2:].isdigit() else "fgl2tp99"
        run(["sudo", "-n", "ipsec", "down", name], timeout=40)
        return {"ok": True, "msg": "L2TP قطع شد"}
    if t == "sstp":
        run(["sudo", "-n", "pkill", "-f", "sstpc"], timeout=15)
        return {"ok": True, "msg": "SSTP قطع شد"}
    if t == "openconnect":
        run(["sudo", "-n", "pkill", "-f", "openconnect"], timeout=15)
        return {"ok": True, "msg": "OpenConnect قطع شد"}
    return {"ok": False, "msg": "نوع ناشناخته"}


def vpn_delete(prof_id):
    items = load_profiles()
    prof = next((p for p in items if p["id"] == prof_id), None)
    if not prof:
        return {"ok": False, "msg": "پروفایل پیدا نشد"}
    vpn_down(prof_id)
    for key in ("file", "auth"):
        p = prof.get(key)
        if p and os.path.exists(p):
            try:
                os.remove(p)
            except Exception:
                pass
    save_profiles([p for p in items if p["id"] != prof_id])
    return {"ok": True, "msg": "پروفایل حذف شد"}


def vpn_status():
    items = load_profiles()
    act = active_vpn()
    for p in items:
        p.pop("password", None)
        p.pop("psk", None)
        p["active"] = bool(act and (act["type"] == p.get("type")))
    return {
        "types": [{"id": t["id"], "name": t["name"], "desc": t["desc"],
                   "installed": installed(t["id"])} for t in VPN_TYPES],
        "profiles": items,
        "active": act,
        "count": len(items),
    }


def vpn_test(host="1.1.1.1", port=443, timeout=4.0):
    """تست اتصال از داخل تونل VPN"""
    import socket
    try:
        t0 = time.time()
        s = socket.create_connection((host, port), timeout)
        s.close()
        return {"ok": True, "ms": round((time.time() - t0) * 1000, 1)}
    except Exception as ex:
        return {"ok": False, "msg": str(ex)}


if __name__ == "__main__":
    import sys
    cmd = sys.argv[1] if len(sys.argv) > 1 else "status"
    if cmd == "status":
        print(json.dumps(vpn_status(), indent=2, ensure_ascii=False))
    elif cmd == "list":
        print(json.dumps(load_profiles(), indent=2, ensure_ascii=False))
    elif cmd == "vpngate":
        print(json.dumps(vpngate_list(), indent=2, ensure_ascii=False))
    else:
        print("usage: vpn_manager.py [status|list|vpngate]")
