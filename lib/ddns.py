#!/usr/bin/env python3
# ============================================================
#  FilterGate - DDNS (آدرس دائم با IP متغیر)
#  سرویس‌ها: Cloudflare، DuckDNS، No-IP، Dynu، FreeDNS(Afraid)،
#            Namecheap، و «سفارشی» (هر URL با توکن)
#  مسیر: /opt/filtergate/lib/ddns.py
#  این فایل با کاربر fgpanel اجرا می‌شود؛ رکوردها در ddns.json.
# ============================================================
import os, re, json, time, socket, hashlib, subprocess, tempfile
import urllib.request, urllib.parse, urllib.error

BASE = os.environ.get("FG_DDNS_BASE") or "/opt/filtergate"
CFG = f"{BASE}/ddns.json"
LOG = f"{BASE}/logs/ddns.log"
UA = "FilterGate/1.0 (+ddns)"

PROVIDERS = [
    {"id": "cloudflare", "name": "Cloudflare", "fields": ["zone", "record", "token"],
     "hint": "توکن API با دسترسی Zone.DNS:Edit + نام ناحیه + رکورد (مثل router.example.com)"},
    {"id": "duckdns",    "name": "DuckDNS",     "fields": ["domain", "token"],
     "hint": "domain = نام زیردامنه (بدون .duckdns.org)، token از صفحه‌ی DuckDNS"},
    {"id": "noip",       "name": "No-IP",       "fields": ["hostname", "username", "password"],
     "hint": "hostname مثل myrouter.ddns.net"},
    {"id": "dynu",       "name": "Dynu",        "fields": ["hostname", "username", "password"],
     "hint": "hostname مثل myrouter.dynu.net"},
    {"id": "freedns",    "name": "FreeDNS (Afraid)", "fields": ["hostname", "token"],
     "hint": "توکن از لینک به‌روزرسانی FreeDNS"},
    {"id": "namecheap",  "name": "Namecheap",   "fields": ["hostname", "password"],
     "hint": "رمز Dynamic DNS که در پنل Namecheap می‌سازید"},
    {"id": "custom",     "name": "سفارشی (URL)", "fields": ["url"],
     "hint": "آدرس کامل به‌روزرسانی؛ {ip} با IP عمومی جایگزین می‌شود"},
]


def log(msg):
    try:
        os.makedirs(os.path.dirname(LOG), exist_ok=True)
        with open(LOG, "a", encoding="utf-8") as f:
            f.write(f"{time.strftime('%Y-%m-%d %H:%M:%S')} {msg}\n")
    except Exception:
        pass


def load():
    try:
        return json.load(open(CFG, encoding="utf-8"))
    except Exception:
        return {"enabled": False, "provider": "duckdns", "fields": {},
                "interval": 300, "last_ip": "", "last_ok": 0, "last_msg": "",
                "history": []}


def save(d):
    fd, tmp = tempfile.mkstemp(dir=BASE, prefix=".fg-ddns-")
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(d, f, ensure_ascii=False, indent=1)
    try:
        os.chmod(tmp, 0o600)   # توکن/رمز سرویس‌ها داخل فایل است
    except Exception:
        pass
    os.replace(tmp, CFG)


# ============================================================
#  IP عمومی
# ============================================================
IP_SOURCES = [
    "https://api.ipify.org",
    "https://ifconfig.me/ip",
    "https://icanhazip.com",
    "https://api64.ipify.org",
]


def public_ip(timeout=8):
    """IP عمومی واقعی (از اینترنت، نه IP محلی)"""
    for u in IP_SOURCES:
        try:
            req = urllib.request.Request(u, headers={"User-Agent": UA})
            with urllib.request.urlopen(req, timeout=timeout) as r:
                ip = r.read().decode().strip()
            m = re.match(r"^(\d{1,3}\.){3}\d{1,3}$", ip)
            if m:
                return ip
        except Exception:
            continue
    return None


def _http(url, timeout=20, method="GET", data=None, headers=None):
    req = urllib.request.Request(url, method=method,
                                 data=data,
                                 headers=dict({"User-Agent": UA}, **(headers or {})))
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read().decode("utf-8", "ignore")


# ============================================================
#  به‌روزرسانی هر سرویس
# ============================================================
def _upd_duckdns(f, ip):
    dom = (f.get("domain") or "").strip().replace(".duckdns.org", "")
    tok = (f.get("token") or "").strip()
    if not dom or not tok:
        return False, "دامنه و توکن لازم است"
    url = f"https://www.duckdns.org/update?domains={urllib.parse.quote(dom)}&token={urllib.parse.quote(tok)}&ip={ip}"
    body = _http(url).strip()
    return (body.upper().startswith("OK"), body[:120])


def _upd_noip(f, ip):
    host = f.get("hostname", "").strip()
    user = f.get("username", "").strip()
    pw = f.get("password", "")
    if not (host and user):
        return False, "hostname و نام کاربری لازم است"
    req = urllib.request.Request(f"https://dynupdate.no-ip.com/nic/update?hostname={urllib.parse.quote(host)}&myip={ip}",
                                 headers={"User-Agent": UA,
                                          "Authorization": "Basic " +
                                          __import__("base64").b64encode(f"{user}:{pw}".encode()).decode()})
    with urllib.request.urlopen(req, timeout=20) as r:
        body = r.read().decode("utf-8", "ignore").strip()
    ok = body.split()[0] in ("good", "nochg")
    return ok, body[:120]


def _upd_dynu(f, ip):
    host = f.get("hostname", "").strip()
    user = f.get("username", "").strip()
    pw = f.get("password", "")
    url = (f"https://api.dynu.com/nic/update?hostname={urllib.parse.quote(host)}&myip={ip}"
           f"&myipv6=no")
    req = urllib.request.Request(url, headers={
        "User-Agent": UA,
        "Authorization": "Basic " +
        __import__("base64").b64encode(f"{user}:{pw}".encode()).decode()})
    with urllib.request.urlopen(req, timeout=20) as r:
        body = r.read().decode("utf-8", "ignore").strip()
    return (body.split()[0] in ("good", "nochg")), body[:120]


def _upd_freedns(f, ip):
    tok = f.get("token", "").strip()
    host = f.get("hostname", "").strip()
    if tok:
        url = f"https://freedns.afraid.org/dynamic/update.php?{urllib.parse.quote(tok)}&address={ip}"
    elif host:
        url = f"https://freedns.afraid.org/dynamic/update.php?hostname={urllib.parse.quote(host)}&address={ip}"
    else:
        return False, "توکن یا hostname لازم است"
    body = _http(url).strip()
    return ("Updated" in body or "has not changed" in body), body[:120]


def _upd_namecheap(f, ip):
    host = f.get("hostname", "").strip()
    pw = f.get("password", "")
    if "." not in host:
        return False, "hostname کامل لازم است"
    name, _, domain = host.partition(".")
    url = (f"https://dynamicdns.park-your-domain.com/update?host={urllib.parse.quote(name)}"
           f"&domain={urllib.parse.quote(domain)}&password={urllib.parse.quote(pw)}&ip={ip}")
    body = _http(url)
    return ("<ErrCount>0</ErrCount>" in body or "done" in body.lower()), body[:160]


def _upd_custom(f, ip):
    url = (f.get("url") or "").replace("{ip}", ip)
    if not url.startswith("http"):
        return False, "URL نامعتبر"
    body = _http(url).strip()
    return True, body[:120]


def _cf_api(token, method, path, payload=None):
    data = json.dumps(payload).encode() if payload is not None else None
    req = urllib.request.Request(
        "https://api.cloudflare.com/client/v4" + path, method=method, data=data,
        headers={"Authorization": f"Bearer {token}",
                 "Content-Type": "application/json",
                 "User-Agent": UA})
    with urllib.request.urlopen(req, timeout=25) as r:
        return json.loads(r.read().decode("utf-8", "ignore"))


def _upd_cloudflare(f, ip):
    token = (f.get("token") or "").strip()
    zone = (f.get("zone") or "").strip()          # example.com
    rec = (f.get("record") or "").strip()         # router.example.com
    if not (token and zone and rec):
        return False, "توکن، نام ناحیه و رکورد لازم است"
    zones = _cf_api(token, "GET", f"/zones?name={urllib.parse.quote(zone)}")
    if not zones.get("success") or not zones.get("result"):
        return False, "ناحیه پیدا نشد یا توکن دسترسی ندارد"
    zid = zones["result"][0]["id"]
    name = rec
    rtype = "A"
    if rec == zone:
        name = zone
    # رکورد موجود؟
    lst = _cf_api(token, "GET", f"/zones/{zid}/dns_records?type={rtype}&name={urllib.parse.quote(name)}")
    payload = {"type": rtype, "name": name, "content": ip, "ttl": 120,
               "proxied": False}
    if lst.get("result"):
        rid = lst["result"][0]["id"]
        old_ip = lst["result"][0].get("content")
        if old_ip == ip:
            return True, f"بدون تغییر ({ip})"
        res = _cf_api(token, "PUT", f"/zones/{zid}/dns_records/{rid}", payload)
    else:
        res = _cf_api(token, "POST", f"/zones/{zid}/dns_records", payload)
    return bool(res.get("success")), (f"رکورد به {ip} به‌روز شد" if res.get("success")
                                     else str(res.get("errors"))[:160])


UPDATERS = {
    "cloudflare": _upd_cloudflare,
    "duckdns": _upd_duckdns,
    "noip": _upd_noip,
    "dynu": _upd_dynu,
    "freedns": _upd_freedns,
    "namecheap": _upd_namecheap,
    "custom": _upd_custom,
}


def update(force=False):
    """یک بار به‌روزرسانی؛ اگر IP تغییر نکرده باشد کاری نمی‌کند (مگر force)"""
    d = load()
    if not d.get("enabled") and not force:
        return {"ok": False, "skipped": True, "msg": "DDNS خاموش است"}
    ip = public_ip()
    if not ip:
        d["last_msg"] = "IP عمومی خوانده نشد"
        save(d)
        return {"ok": False, "msg": d["last_msg"]}
    if not force and d.get("last_ip") == ip and d.get("last_ok"):
        return {"ok": True, "unchanged": True, "ip": ip,
                "msg": f"IP تغییر نکرده ({ip})"}
    fn = UPDATERS.get(d.get("provider", "duckdns"))
    if not fn:
        return {"ok": False, "msg": "سرویس نامعتبر"}
    try:
        ok, msg = fn(d.get("fields") or {}, ip)
    except Exception as ex:
        ok, msg = False, str(ex)[:200]
    d["last_ip"] = ip
    d["last_ok"] = 1 if ok else 0
    d["last_msg"] = re.sub(r"\s+", " ", str(msg))[:200]
    d["last_ts"] = int(time.time())
    h = d.get("history") or []
    h.insert(0, {"ts": int(time.time()), "ip": ip, "ok": bool(ok),
                 "msg": re.sub(r"\s+", " ", str(msg))[:160]})
    d["history"] = h[:40]
    save(d)
    log(f"update provider={d.get('provider')} ip={ip} ok={ok} msg={msg[:80]}")
    return {"ok": ok, "ip": ip, "msg": d["last_msg"], "provider": d.get("provider")}


def status():
    d = load()
    st = {k: v for k, v in d.items() if k not in ("fields",)}
    # رمزها را برنگردان
    f = d.get("fields") or {}
    def _mask(k, v):
        if k in ("password", "token") and v:
            return "•" * 6
        if k == "url" and v and "?" in str(v):
            return str(v).split("?", 1)[0] + "?••••"
        return v
    st["fields"] = {k: _mask(k, v) for k, v in f.items()}
    st["has_secret"] = bool(f.get("token") or f.get("password"))
    st["providers"] = PROVIDERS
    try:
        st["current_ip"] = public_ip(6)
    except Exception:
        st["current_ip"] = None
    try:
        host = (f.get("record") or f.get("hostname") or
                (f.get("domain", "") + ".duckdns.org" if f.get("domain") else ""))
        if host:
            st["resolved"] = socket.gethostbyname(host)
            st["dns_matches"] = st["resolved"] == st["current_ip"]
    except Exception:
        st["resolved"] = None
    return st


def configure(data):
    d = load()
    d["enabled"] = bool(data.get("enabled"))
    prov = data.get("provider") or d.get("provider") or "duckdns"
    try:
        iv = int(data.get("interval") or 300)
    except Exception:
        iv = 300
    d["interval"] = max(60, min(3600, iv))
    fields = data.get("fields") or {}
    old = d.get("fields") or {}
    # اگر سرویس عوض شده، فیلدهای قدیمی نگه داشته نشوند
    merged = dict(old) if prov == d.get("provider") else {}
    d["provider"] = prov
    for k, v in fields.items():
        if v and not set(str(v)) <= {"•"}:
            merged[k] = v
    d["fields"] = merged
    # اگر سرویس عوض شده، آدرس‌های قدیمی را نگه ندار
    save(d)
    r = {"ok": True, "msg": "تنظیمات DDNS ذخیره شد"}
    if d["enabled"]:
        r["update"] = update(force=True)
    return r


if __name__ == "__main__":
    import sys
    cmd = sys.argv[1] if len(sys.argv) > 1 else "status"
    if cmd == "status":
        print(json.dumps(status(), indent=2, ensure_ascii=False))
    elif cmd == "update":
        print(json.dumps(update("--force" in sys.argv), ensure_ascii=False))
    elif cmd == "ip":
        print(public_ip() or "")
    elif cmd == "daemon":
        # حلقه‌ی سرویس systemd: هر «interval» ثانیه بررسی می‌کند
        log("ddns daemon started")
        while True:
            try:
                d = load()
                if d.get("enabled"):
                    update()
                time.sleep(max(60, int(d.get("interval") or 300)))
            except KeyboardInterrupt:
                break
            except Exception as ex:
                log(f"daemon error: {ex}")
                time.sleep(60)
    else:
        print("usage: ddns.py [status|update [--force]|ip|daemon]")
