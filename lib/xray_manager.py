#!/usr/bin/env python3
# ============================================================
#  FilterGate - Xray manager
#  نصب/به‌روزرسانی خودکار Xray، ساخت کانفیگ از لینک‌ها،
#  پینگ و تست اتصال، سوییچ خروجی
#  مسیر: /opt/filtergate/lib/xray_manager.py
# ============================================================
import os, re, json, base64, subprocess, time, socket, shutil, zipfile, io, tempfile
import urllib.request, urllib.error, ssl
from urllib.parse import urlparse, parse_qs, unquote

import priv, hashlib, tempfile
BASE = "/opt/filtergate"
LIB       = f"{BASE}/lib"
LINKS     = f"{BASE}/links.json"        # لینک‌های ذخیره‌شده (ساب‌اسکرایب‌ها + تکی)
SUBS      = f"{BASE}/subscriptions.json"
ACTIVE    = f"{BASE}/active_outbound.json"
XRAY_BIN  = "/usr/local/bin/xray"
XRAY_CFG  = f"{BASE}/xray.json"
LOG       = f"{BASE}/logs/xray.log"

GH_LATEST = "https://api.github.com/repos/XTLS/Xray-core/releases/latest"
UA        = "FilterGate/1.0 (+https://github.com/XTLS/Xray-core)"

import ipaddress

for d in (LIB, f"{BASE}/logs"):
    os.makedirs(d, exist_ok=True)

# ============================================================
#  نصب / به‌روزرسانی Xray
# ============================================================
def _arch_tag():
    m = subprocess.run(["uname", "-m"], capture_output=True, text=True).stdout.strip()
    return {
        "x86_64":  "64",
        "aarch64": "arm64-v8a",
        "armv7l":  "arm32-v7a",
        "armv6l":  "arm32-v6",
        "i686":    "32",
    }.get(m)

def _http_get(url, timeout=60):
    req = urllib.request.Request(url, headers={"User-Agent": UA,
                                               "Accept": "application/vnd.github+json"})
    ctx = ssl.create_default_context()
    with urllib.request.urlopen(req, timeout=timeout, context=ctx) as r:
        return r.read()

_LATEST_CACHE = {"t": 0.0, "v": None}


def latest_version(force=False):
    """آخرین نسخه Xray از گیت‌هاب (نتيجه ۳۰ دقیقه کش می‌شود تا محدودیت API)"""
    now = time.time()
    if not force and now - _LATEST_CACHE["t"] < 1800:
        return _LATEST_CACHE["v"]
    v = None
    try:
        data = json.loads(_http_get(GH_LATEST, timeout=8).decode())
        v = data.get("tag_name", "").lstrip("v") or None
    except Exception:
        # جایگزین: هدایت صفحه releases/latest به تگ نسخه
        try:
            req = urllib.request.Request(
                "https://github.com/XTLS/Xray-core/releases/latest",
                headers={"User-Agent": UA})
            with urllib.request.urlopen(req, timeout=8,
                                        context=ssl.create_default_context()) as r:
                m = re.search(r"/releases/tag/v?([0-9][^/?#\s]*)", r.geturl())
                if m:
                    v = m.group(1)
        except Exception:
            pass
    if v:
        _LATEST_CACHE["t"] = now
        _LATEST_CACHE["v"] = v
    return v

def installed_version():
    try:
        out = subprocess.run([XRAY_BIN, "version"], capture_output=True, text=True,
                             timeout=10).stdout
        m = re.search(r"Xray\s+(\d+\.\d+\.\d+)", out)
        return m.group(1) if m else None
    except Exception:
        return None

def _atomic_copy(src, dst, mode):
    """نوشتن روی فایل موقت تصادفی و سپس replace (symlink دنبال نمی‌شود)."""
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(dst), prefix=".fg-")
    with os.fdopen(fd, "wb") as out, open(src, "rb") as inp:
        shutil.copyfileobj(inp, out)
    os.chmod(tmp, mode)
    os.replace(tmp, dst)

def install_or_update(force=False):
    """آخرین نسخه Xray را دانلود و نصب می‌کند. برمی‌گرداند: dict"""
    if os.geteuid() != 0:
        return _via_root("update-core", *(["--force"] if force else []))
    tag = _arch_tag()
    if not tag:
        return {"ok": False, "msg": "معماری پشتیبانی نمی‌شود"}

    ver = latest_version(force=force)
    if not ver:
        return {"ok": False, "msg": "دریافت نسخه از گیت‌هاب ناموفق (اینترنت/فایروال)"}

    cur = installed_version()
    if cur == ver and not force:
        return {"ok": True, "msg": f"Xray {ver} از قبل نصب است", "version": ver,
                "updated": False}

    url = (f"https://github.com/XTLS/Xray-core/releases/download/"
           f"v{ver}/Xray-linux-{tag}.zip")
    try:
        blob = _http_get(url, timeout=180)
    except Exception as ex:
        return {"ok": False, "msg": f"دانلود ناموفق: {ex}"}

    tmp = tempfile.mkdtemp()
    try:
        with zipfile.ZipFile(io.BytesIO(blob)) as z:
            for zi in z.infolist():
                parts = zi.filename.replace("\\", "/").split("/")
                if zi.filename.startswith("/") or ".." in parts:
                    return {"ok": False, "msg": "آرشیو Xray مسیر ناامن دارد"}
            z.extractall(tmp)
        src = os.path.join(tmp, "xray")
        if not os.path.exists(src):
            return {"ok": False, "msg": "فایل xray در آرشیو پیدا نشد"}
        # نوشتن اتمیک: اول نسخه جدید کنار باینری، بعد replace
        # (تا اگر وسط کپی قطع شد باینری نیم‌بند نماند و هسته از کار نیفتد)
        _atomic_copy(src, XRAY_BIN, 0o755)
        for extra in ("geoip.dat", "geosite.dat"):
            p = os.path.join(tmp, extra)
            if os.path.exists(p):
                _atomic_copy(p, f"{BASE}/{extra}", 0o644)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    try:
        ensure_geodata()
        for name in ("geoip.dat", "geosite.dat"):
            if os.path.exists(f"{BASE}/{name}"):
                os.chmod(f"{BASE}/{name}", 0o644)
    except Exception:
        pass

    return {"ok": True, "msg": f"Xray به نسخه {ver} به‌روز شد", "version": ver,
            "updated": True, "previous": cur}

# ============================================================
#  پارس لینک‌ها
# ============================================================
def _via_root(*args):
    r = priv.call(*args, timeout=600)
    try:
        return json.loads(r.stdout.strip().splitlines()[-1])
    except Exception:
        return {"ok": False, "msg": (r.stderr or "خطا")[-200:]}

def _b64pad(s):
    return s + "=" * (-len(s) % 4)

def _b64decode(s):
    try:
        return base64.urlsafe_b64decode(_b64pad(s)).decode("utf-8", "ignore")
    except Exception:
        return ""

def _port_or(v, default=443):
    try:
        p = int(v)
        return p if 1 <= p <= 65535 else default
    except Exception:
        return default


def _safe_name(remark, host, port):
    r = (remark or "").strip()
    if r:
        return r[:60]
    return f"{host}:{port}"

def _norm_net(net):
    """نام‌های قدیمی/جدید ترنسپورت Xray را یکی می‌کند."""
    n = (net or "tcp").strip().lower()
    return {"raw": "tcp", "splithttp": "xhttp", "http": "h2"}.get(n, n)


def parse_vless(uri):
    # vless://uuid@host:port?params#remark
    p = urlparse(uri)
    q = {k: v[0] for k, v in parse_qs(p.query).items()}
    return {
        "protocol": "vless",
        "uuid": unquote(p.username or ""),
        "host": p.hostname,
        "port": _port_or(_url_port(p), 443),
        "security": q.get("security", "none"),
        "encryption": q.get("encryption", "none") or "none",
        "sni": q.get("sni") or q.get("peer") or "",
        "fp": q.get("fp", ""),
        "pbk": q.get("pbk", ""),
        "sid": q.get("sid", ""),
        "flow": q.get("flow", ""),
        "path": unquote(q.get("path", "/")),
        "type": _norm_net(q.get("type", "tcp")),
        "header_type": q.get("headerType", ""),
        "host_hdr": q.get("host", ""),
        "alpn": q.get("alpn", ""),
        "serviceName": q.get("serviceName", ""),
        "mode": q.get("mode", ""),
        "name": _safe_name(unquote(p.fragment), p.hostname, _port_or(_url_port(p), 443)),
        "raw": uri,
    }

def _url_port(p):
    try:
        return p.port
    except Exception:
        return None


def parse_vmess(uri):
    try:
        body = _b64decode(uri[len("vmess://"):])
        d = json.loads(body)
    except Exception:
        return None
    return {
        "protocol": "vmess",
        "uuid": d.get("id", ""),
        "host": d.get("add", ""),
        "port": _port_or(d.get("port", 443), 443),
        "aid": str(d.get("aid", "0")),
        "scy": d.get("scy", "auto"),
        "security": "tls" if d.get("tls") else "none",
        "sni": d.get("sni") or d.get("host") or "",
        "fp": d.get("fp", ""),
        "path": d.get("path", "/"),
        "type": _norm_net(d.get("net", "tcp")),
        "header_type": d.get("type", "") if d.get("net") in (None, "", "tcp") else "",
        "host_hdr": d.get("host", ""),
        "name": _safe_name(d.get("ps"), d.get("add"), d.get("port")),
        "raw": uri,
    }

def parse_trojan(uri):
    p = urlparse(uri)
    q = {k: v[0] for k, v in parse_qs(p.query).items()}
    return {
        "protocol": "trojan",
        "password": unquote(p.username or ""),
        "host": p.hostname,
        "port": _port_or(_url_port(p), 443),
        "security": q.get("security", "tls"),
        "sni": q.get("sni") or q.get("peer") or "",
        "fp": q.get("fp", ""),
        "path": unquote(q.get("path", "/")),
        "type": _norm_net(q.get("type", "tcp")),
        "header_type": q.get("headerType", ""),
        "host_hdr": q.get("host", ""),
        "alpn": q.get("alpn", ""),
        "name": _safe_name(unquote(p.fragment), p.hostname, _port_or(_url_port(p), 443)),
        "raw": uri,
    }

def parse_shadowsocks(uri):
    # ss://base64(method:pass)@host:port#remark
    body = uri[len("ss://"):]
    frag = ""
    if "#" in body:
        body, frag = body.split("#", 1)
    qs = ""
    if "?" in body:
        body, qs = body.split("?", 1)
    if "@" in body:
        userinfo, hostport = body.rsplit("@", 1)
        dec = _b64decode(userinfo)
        if ":" not in dec:
            dec = unquote(userinfo)
    else:
        dec = _b64decode(body)
        if "@" not in dec:
            return None
        userinfo, hostport = dec.rsplit("@", 1)
        dec = userinfo
    method, _, password = dec.partition(":")
    host, _, port = hostport.rpartition(":")
    return {
        "protocol": "shadowsocks",
        "method": method,
        "password": password,
        "host": host.strip("[]"),
        "port": _port_or(port, 8388),
        "name": _safe_name(unquote(frag), host, port),
        "raw": uri,
    }

def parse_any_link(uri):
    uri = uri.strip()
    if uri.startswith("vless://"):     return parse_vless(uri)
    if uri.startswith("vmess://"):     return parse_vmess(uri)
    if uri.startswith("trojan://"):    return parse_trojan(uri)
    if uri.startswith("ss://"):        return parse_shadowsocks(uri)
    return None

def parse_subscription(content):
    """متن ساب‌اسکرایب (base64 یا خام) را به لیست لینک تبدیل می‌کند"""
    content = content.strip()
    lines = []
    if "://" not in content:
        dec = _b64decode(content.replace("\n", "").replace("\r", ""))
        lines = dec.splitlines()
    else:
        lines = content.splitlines()
    out = []
    for ln in lines:
        ln = ln.strip()
        if not ln or ln.startswith("#"):
            continue
        p = parse_any_link(ln)
        if p:
            out.append(p)
    return out

# ============================================================
#  ذخیره/خواندن لینک‌ها
# ============================================================
def _read_json(path, default):
    try:
        return json.load(open(path, encoding="utf-8"))
    except Exception:
        return default

def _write_json(path, data):
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path) or BASE, prefix=".fg-json-")
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2, ensure_ascii=False)
    # xray.json باید برای کاربر fgxray (گروه fgpanel) خواندنی باشد
    try:
        os.chmod(tmp, 0o640 if path == XRAY_CFG else 0o644)
    except Exception:
        pass
    os.replace(tmp, path)

def load_links():
    return _read_json(LINKS, [])

def _stable_id(text):
    return str(int(hashlib.sha1(text.encode()).hexdigest()[:12], 16))

def save_links(items):
    _write_json(LINKS, items)

def add_links(parsed_list, source="manual"):
    items = load_links()
    existing = {i.get("raw") for i in items}
    added = 0
    for p in parsed_list:
        if not p or p.get("raw") in existing:
            continue
        p["source"] = source
        p["id"] = _stable_id(p["raw"])
        p["added"] = int(time.time())
        items.append(p)
        existing.add(p["raw"])
        added += 1
    save_links(items)
    return added

def delete_link(link_id):
    """حذف یک لینک. اگر همین لینک خروجی فعال باشد، اول باید قطع شود،
    وگرنه xray.json به یک outbound ناموجود اشاره می‌کند و هسته بالا نمی‌آید."""
    items = load_links()
    target = next((i for i in items if i.get("id") == link_id), None)
    if not target:
        return {"ok": False, "msg": "لینک پیدا نشد"}
    act = active_outbound() or {}
    was_active = str(act.get("id") or "") == str(link_id)
    rest = [i for i in items if i.get("id") != link_id]
    save_links(rest)
    if was_active:
        # خروجی فعال پاک شود تا Xray با کانفیگ نامعتبر شروع نشود
        try:
            clear_active()
        except Exception:
            pass
        return {"ok": True, "was_active": True,
                "msg": "لینک حذف شد و خروجی فعال خالی شد — لینک دیگری را فعال کنید"}
    return {"ok": True, "was_active": False, "msg": "لینک حذف شد"}

# ============================================================
#  ساب‌اسکرایب
# ============================================================
def load_subs():
    return _read_json(SUBS, [])

def save_subs(s):
    _write_json(SUBS, s)

def fetch_subscription(url):
    try:
        raw = _http_get(url, timeout=45)
        return raw.decode("utf-8", "ignore")
    except Exception as ex:
        return None

def refresh_subscription(sub_id):
    subs = load_subs()
    for s in subs:
        if s.get("id") == sub_id:
            body = fetch_subscription(s["url"])
            if body is None:
                return {"ok": False, "msg": "دریافت ساب‌اسکرایب ناموفق"}
            parsed = parse_subscription(body)
            if not parsed:
                return {"ok": False, "msg": "هیچ لینکی در پاسخ نبود؛ لینک‌های قبلی نگه داشته شدند"}
            old_active = active_outbound() or {}
            # حذف لینک‌های قبلی همین ساب
            old_ids = {i.get("id") for i in load_links() if i.get("source") == f"sub:{sub_id}"}
            items = [i for i in load_links() if i.get("source") != f"sub:{sub_id}"]
            save_links(items)
            n = add_links(parsed, source=f"sub:{sub_id}")
            s["last_fetch"] = int(time.time())
            s["count"] = n
            save_subs(subs)
            # اگر خروجی فعال از لینک‌های قدیمی همین ساب بود و دیگر وجود ندارد، پاک شود
            if old_active.get("id") in old_ids:
                remaining = {i.get("id") for i in load_links()}
                if old_active.get("id") not in remaining:
                    try:
                        clear_active()
                    except Exception:
                        pass
            return {"ok": True, "added": n, "count": n}
    return {"ok": False, "msg": "ساب‌اسکرایب پیدا نشد"}

def add_subscription(url, name=""):
    subs = load_subs()
    if any(s["url"] == url for s in subs):
        return {"ok": False, "msg": "این ساب‌اسکرایب قبلاً اضافه شده"}
    sid = _stable_id(url)
    subs.append({"id": sid, "url": url, "name": name or url[:40],
                 "added": int(time.time()), "count": 0})
    save_subs(subs)
    return refresh_subscription(sid)

# ============================================================
#  ساخت کانفیگ Xray از یک لینک
# ============================================================
def _stream_settings(p):
    proto = p["protocol"]
    net   = _norm_net(p.get("type", "tcp"))
    sec   = p.get("security", "none")
    if proto == "trojan" and sec in ("", "none"):
        sec = "tls"     # تروجان همیشه TLS است
    sni   = p.get("sni") or p.get("host") or ""
    hdr   = p.get("host_hdr") or sni

    ss = {"network": net}

    if net == "ws":
        ws = {"path": p.get("path", "/") or "/"}
        if hdr:
            ws["headers"] = {"Host": hdr}
        ss["wsSettings"] = ws
    elif net == "httpupgrade":
        hu = {"path": p.get("path", "/") or "/"}
        if hdr:
            hu["host"] = hdr
        ss["httpupgradeSettings"] = hu
    elif net == "grpc":
        grpc = {"serviceName": p.get("serviceName", "")}
        if p.get("mode") == "multi":
            grpc["multiMode"] = True
        ss["grpcSettings"] = grpc
    elif net == "h2":
        ss["httpSettings"] = {"path": p.get("path", "/") or "/",
                              "host": [hdr] if hdr else []}
    elif net == "xhttp":
        xh = {"path": p.get("path", "/") or "/",
              "mode": p.get("mode") or "auto"}
        if hdr:
            xh["host"] = hdr
        ss["xhttpSettings"] = xh
    elif net == "tcp":
        # هدر HTTP در tcp فقط وقتی لینک headerType=http دارد (یا قدیمی‌ها host داده‌اند)
        if p.get("header_type") == "http" or (not p.get("header_type") and p.get("host_hdr")):
            host = p.get("host_hdr") or sni or ""
            req = {"path": [p.get("path", "/") or "/"]}
            if host:
                req["headers"] = {"Host": [host]}
            ss["tcpSettings"] = {"header": {"type": "http", "request": req}}

    if proto in ("vless", "vmess", "trojan"):
        if sec == "tls":
            tls = {"allowInsecure": False}
            if sni: tls["serverName"] = sni
            if p.get("alpn"):
                tls["alpn"] = [a.strip() for a in p["alpn"].split(",") if a.strip()]
            if p.get("fp"):
                tls["fingerprint"] = p["fp"]
            ss["security"] = "tls"
            ss["tlsSettings"] = tls
        elif sec == "reality":
            ss["security"] = "reality"
            ss["realitySettings"] = {
                "serverName": sni,
                "fingerprint": p.get("fp") or "chrome",
                "publicKey": p.get("pbk", ""),
                "shortId": p.get("sid", ""),
                "spiderX": p.get("path") or "/",
            }
        else:
            ss["security"] = "none"

    return ss

def build_outbound(p, tag="proxy"):
    proto = p["protocol"]

    if proto == "vless":
        user = {"id": p["uuid"],
                "encryption": p.get("encryption") or "none"}
        if p.get("flow"):
            user["flow"] = p["flow"]
        return {"tag": tag, "protocol": "vless",
                "settings": {"vnext": [{"address": p["host"], "port": p["port"],
                                        "users": [user]}]},
                "streamSettings": _stream_settings(p)}

    if proto == "vmess":
        return {"tag": tag, "protocol": "vmess",
                "settings": {"vnext": [{"address": p["host"], "port": p["port"],
                                        "users": [{"id": p["uuid"],
                                                   "alterId": int(p.get("aid", 0) or 0),
                                                   "security": p.get("scy", "auto")}]}]},
                "streamSettings": _stream_settings(p)}

    if proto == "trojan":
        return {"tag": tag, "protocol": "trojan",
                "settings": {"servers": [{"address": p["host"], "port": p["port"],
                                          "password": p["password"]}]},
                "streamSettings": _stream_settings(p)}

    if proto == "shadowsocks":
        return {"tag": tag, "protocol": "shadowsocks",
                "settings": {"servers": [{"address": p["host"], "port": p["port"],
                                          "method": p["method"],
                                          "password": p["password"]}]},
                "streamSettings": {"network": "tcp", "security": "none"}}

    raise ValueError(f"پروتکل پشتیبانی نمی‌شود: {proto}")

# ============================================================
#  مسیریابی هوشمند
# ============================================================
def load_bypass():
    """لیست سفید دامنه‌ها/IPهایی که مستقیم می‌روند"""
    try:
        return json.load(open(f"{BASE}/bypass.json", encoding="utf-8"))
    except Exception:
        return {"domains": [], "ips": [], "enabled": True}


def save_bypass(data):
    """ذخیره لیست سفید با پاک‌سازی: دامنه‌های خالی/تکراری و IP/CIDR نامعتبر حذف می‌شوند."""
    if not isinstance(data, dict):
        data = {}
    domains, ips = [], []
    seen = set()
    for d in data.get("domains") or []:
        d = str(d).strip().strip(".").lower()
        if not d or any(ch.isspace() for ch in d) or d in seen:
            continue
        seen.add(d)
        domains.append(d)
    for i in data.get("ips") or []:
        i = str(i).strip()
        if not i or i in ips:
            continue
        try:
            ipaddress.ip_network(i, strict=False)
        except Exception:
            continue
        ips.append(i)
    _write_json(f"{BASE}/bypass.json",
                {"domains": domains, "ips": ips,
                 "enabled": bool(data.get("enabled", True))})


def _cfg_get(key, default=""):
    try:
        for line in open(f"{BASE}/config.env", encoding="utf-8"):
            line = line.strip()
            if line.startswith(key + "="):
                return line.split("=", 1)[1].strip()
    except Exception:
        pass
    return default


def assets_ready():
    """آیا geoip.dat / geosite.dat برای Xray در دسترس است؟
    اگر نباشند، هر قاعده‌ی geoip:/geosite: باعث خطای fatal در Xray می‌شود
    (failed to open geoip.dat) و هسته بالا نمی‌آید."""
    return (os.path.exists(f"{BASE}/geoip.dat")
            and os.path.exists(f"{BASE}/geosite.dat"))



GEODATA_BASE = "https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download"


def _http_get_mirrors(urls, timeout=60):
    """اولین دانلود موفق از چند آدرس (برای وقتی گیت‌هاب در دسترس نیست)"""
    last = None
    for u in urls:
        try:
            blob = _http_get(u, timeout=timeout)
            if blob and len(blob) > 1024:
                return blob
        except Exception as ex:
            last = ex
    raise last or RuntimeError("هیچ آدرسی پاسخ نداد")


def ensure_geodata(force=False):
    """دانلود geoip.dat و geosite.dat به پوشه BASE اگر موجود نباشند.
    مسیر فایل‌ها را با متغیر محیطی XRAY_LOCATION_ASSET به Xray می‌دهیم."""
    if os.geteuid() != 0:
        if assets_ready() and not force:
            return {"ok": True, "downloaded": [], "msg": ""}
        return _via_root("geodata")
    result = {"ok": True, "downloaded": [], "msg": ""}
    for name in ("geoip.dat", "geosite.dat"):
        dst = f"{BASE}/{name}"
        if os.path.exists(dst) and os.path.getsize(dst) > 1024 and not force:
            # اگر فایل سالم است و force نیست، دوباره دانلود نکن
            continue
        ok = False
        # چند منبع جایگزین: اگر گیت‌هاب در دسترس نباشد، آینه‌های دیگر امتحان می‌شوند
        if name == "geoip.dat":
            urls = [f"{GEODATA_BASE}/{name}",
                    "https://raw.githubusercontent.com/v2fly/geoip/release/geoip.dat",
                    "https://cdn.jsdelivr.net/gh/v2fly/geoip@release/geoip.dat",
                    "https://github.com/v2fly/geoip/releases/latest/download/geoip.dat"]
        else:
            urls = [f"{GEODATA_BASE}/{name}",
                    "https://raw.githubusercontent.com/v2fly/domain-list-community/release/dlc.dat",
                    "https://cdn.jsdelivr.net/gh/v2fly/domain-list-community@release/dlc.dat",
                    "https://github.com/v2fly/domain-list-community/releases/latest/download/dlc.dat"]
        try:
            blob = _http_get_mirrors(urls, timeout=60)
            fd, tmp = tempfile.mkstemp(dir=BASE, prefix=".fg-")
            os.chmod(tmp, 0o644)
            with os.fdopen(fd, "wb") as f:
                f.write(blob)
            os.replace(tmp, dst)
            ok = True
            result["downloaded"].append(name)
        except Exception as ex:
            result.setdefault("errors", []).append(f"{name}: {ex}")
        if not ok:
            result["ok"] = False
            result["msg"] += f"{name} دانلود نشد. "
    return result

# شبکه‌های خصوصی/لوکال؛ بدون نیاز به geoip.dat تا مسیر مستقیم همیشه کار کند
PRIVATE_CIDRS = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8",
                 "169.254.0.0/16", "100.64.0.0/10", "::1/128", "fc00::/7", "fe80::/10"]


def _routing_rules():
    """قواعد مسیریابی: لوکال مستقیم، بیت‌تورنت بلاک، ایرانی‌ها مستقیم، بقیه از تونل"""
    rules = [{"type": "field", "ip": PRIVATE_CIDRS, "outboundTag": "direct"},
             {"type": "field", "protocol": ["bittorrent"], "outboundTag": "block"}]

    smart = _cfg_get("SMART_ROUTING", "1") == "1"
    if smart:
        # دامنه‌ی .ir به geoip/geosite نیازی ندارد
        rules.append({"type": "field", "domain": ["regexp:.*\\.ir$"],
                      "outboundTag": "direct"})
        if assets_ready():
            rules.append({"type": "field",
                          "domain": ["geosite:category-ir"],
                          "outboundTag": "direct"})
            # توجه: قاعده‌ی «geoip:ir → direct» حذف شد.
            # با آن قاعده، دامنه‌های فیلترشده‌ای که روی CDN ایران
            # (IP ایرانی) resolve می‌شوند — مثل youtube.com و
            # instagram.com — مستقیم می‌رفتند و باز نمی‌شدند.
            # حالا فقط دامنه‌های ایرانی (‎.ir‎ و geosite:category-ir)
            # مستقیم می‌روند و بقیه از تونل.

    bp = load_bypass()
    if bp.get("enabled", True) and _cfg_get("BYPASS_WHITELIST", "1") == "1":
        if bp.get("domains"):
            rules.append({"type": "field",
                          "domain": [d for d in bp["domains"] if d],
                          "outboundTag": "direct"})
        if bp.get("ips"):
            rules.append({"type": "field",
                          "ip": [i for i in bp["ips"] if i],
                          "outboundTag": "direct"})
    return rules


def build_bypass_preview():
    """پیش‌نمایش قواعد مسیریابی برای نمایش در پنل"""
    return {"rules": _routing_rules(), "bypass": load_bypass()}


# SO_MARK سوکت‌های خروجی Xray. setup-net.sh ترافیک دارای این مارک را از
# REDIRECT (nat OUTPUT) مستثنی می‌کند؛ وگرنه اتصال Xray به سرور خودش دوباره
# به redsocks → Xray برمی‌گردد و حلقه‌ی بی‌نهایت می‌شود.
XRAY_SO_MARK  = 255
DNS_STUB_PORT = 53053


def _mark_outbounds(cfg):
    """روی همه‌ی outboundها (به‌جز blackhole/dns) sockopt.mark می‌گذارد.
    mark فقط وقتی معنا دارد که Xray با CAP_NET_ADMIN اجرا شود؛
    در پنل هم با همین کلید قابل خاموش کردن است (XRAY_SO_MARK_ENABLED)."""
    if _cfg_get("XRAY_SO_MARK_ENABLED", "1") != "1":
        return cfg
    for ob in cfg.get("outbounds", []):
        if ob.get("protocol") in ("blackhole", "dns"):
            continue
        ss = ob.setdefault("streamSettings", {})
        ss.setdefault("sockopt", {})["mark"] = XRAY_SO_MARK
    return cfg


def _dns_inbound():
    """ورودی DNS محلی: dnsmasq به این پورت می‌پرسد و Xray از داخل تونل
    به DNS_UPSTREAM_1 وصل می‌شود (بدون نشت DNS)"""
    upstream = _cfg_get("DNS_UPSTREAM_1", "1.1.1.1") or "1.1.1.1"
    try:
        port = int(_cfg_get("DNS_STUB_PORT", str(DNS_STUB_PORT)) or DNS_STUB_PORT)
    except Exception:
        port = DNS_STUB_PORT
    return {"tag": "dns-in", "listen": "127.0.0.1", "port": port,
            "protocol": "dokodemo-door",
            "settings": {"address": upstream, "port": 53, "network": "tcp,udp"}}


def _routing():
    """آبجکت routing (Xray آرایه‌ی خالی rules را به‌عنوان routing نمی‌پذیرد)"""
    rules = [{"type": "field", "inboundTag": ["dns-in"], "outboundTag": "proxy"}]
    rules += _routing_rules()
    # AsIs نه IPIfNonMatch: با IPIfNonMatch، قاعده‌ی geoip:private بعد از
    # resolve کردن دامنه، دامنه‌های فیلترشده‌ای که IP ایرانی می‌گیرند
    # (youtube.com، instagram.com، facebook.com، twitter.com ...) را
    # «private» تشخیص می‌دهد و مستقیم می‌فرستد → سایت باز نمی‌شود.
    # با AsIs، قواعد دامنه‌ای روی خود دامنه اعمال می‌شوند و بقیه از تونل می‌روند.
    return {"domainStrategy": "AsIs", "rules": rules}


def _cfg_int(key, default):
    try:
        return int(_cfg_get(key, str(default)) or default)
    except Exception:
        return default


def _socks_port():
    return _cfg_int("SOCKS_PORT", 1080)


def _sniffing():
    return {"enabled": True, "destOverride": ["http", "tls", "quic"],
            "routeOnly": False}


def build_xray_config(p, socks_port=None, http_port=None):
    """کانفیگ کامل Xray: SOCKS+HTTP inbound روی لوکال، خروجی از لینک انتخابی"""
    if socks_port is None:
        socks_port = _socks_port()
    if http_port is None:
        http_port = _cfg_int("HTTP_PORT", 1081)
    cfg = {
        "log": {"loglevel": "warning", "access": f"{BASE}/logs/xray-access.log",
                "error": LOG},
        "inbounds": [
            {"tag": "socks-in", "listen": "127.0.0.1", "port": socks_port,
             "protocol": "socks", "settings": {"udp": True, "auth": "noauth"},
             "sniffing": _sniffing()},
            {"tag": "http-in", "listen": "127.0.0.1", "port": http_port,
             "protocol": "http", "settings": {}, "sniffing": _sniffing()},
            _dns_inbound(),
        ],
        "outbounds": [
            build_outbound(p, "proxy"),
            {"tag": "direct", "protocol": "freedom"},
            {"tag": "block", "protocol": "blackhole"},
        ],
        "routing": _routing(),
        "policy": {"levels": {"0": {"handshake": 4, "connIdle": 300}}},
    }
    return _mark_outbounds(cfg)

def _xray_env():
    """مسیر geoip.dat/geosite.dat را به Xray می‌دهد (پیش‌فرض Xray پوشه‌ی
    اجرایی /usr/local/bin است و فایل‌ها آنجا نیستند)"""
    e = dict(os.environ)
    e["XRAY_LOCATION_ASSET"] = BASE
    return e


def _prep_assets():
    """قبل از هر تست/اجرا مطمئن شو geodata هست و خواندنی است"""
    if not assets_ready():
        try:
            ensure_geodata()
        except Exception:
            pass
    for name in ("geoip.dat", "geosite.dat"):
        p = f"{BASE}/{name}"
        if os.path.exists(p):
            try:
                os.chmod(p, 0o644)
            except Exception:
                pass


def validate_config(cfg):
    # فایل تست یکتا در BASE (چند رشته/درخواست هم‌زمان روی هم نمی‌افتند)
    _prep_assets()
    # تست کانفیگ با کاربر fgpanel اجرا می‌شود ولی فایل‌های لاگ مالک root هستند
    # (سرویس هسته با root می‌نویسد). اگر مسیر لاگ در کانفیگ تست بماند،
    # `xray run -test` با «open ...: permission denied» شکست می‌خورد و
    # فعال‌سازی لینک خطای «کانفیگ نامعتبر» می‌دهد — پس در نسخه‌ی تست
    # لاگ‌ها خاموش می‌شوند (کانفیگ اصلی دست‌نخورده می‌ماند).
    tcfg = json.loads(json.dumps(cfg))
    lg = tcfg.get("log")
    if isinstance(lg, dict):
        lg["access"] = ""
        lg["error"] = ""
    tmp = None
    try:
        fd, tmp = tempfile.mkstemp(dir=BASE, prefix=".fg-xcheck-", suffix=".json")
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(tcfg, f, indent=2)
        r = subprocess.run([XRAY_BIN, "run", "-test", "-c", tmp],
                           capture_output=True, text=True, timeout=25,
                           env=_xray_env())
        return r.returncode == 0, (r.stdout + r.stderr).strip()[:400]
    except Exception as ex:
        return False, str(ex)
    finally:
        if tmp:
            try: os.remove(tmp)
            except Exception: pass

def apply_link(link_id):
    """لینک انتخاب‌شده را کانفیگ فعال می‌کند"""
    items = load_links()
    item = next((i for i in items if i.get("id") == link_id), None)
    if not item:
        return {"ok": False, "msg": "لینک پیدا نشد"}
    try:
        cfg = build_xray_config(item)
    except Exception as ex:
        return {"ok": False, "msg": str(ex)}
    ok, msg = validate_config(cfg)
    if not ok:
        return {"ok": False, "msg": "کانفیگ نامعتبر: " + msg}
    _write_json(XRAY_CFG, cfg)
    _write_json(ACTIVE, {"id": link_id, "name": item.get("name"),
                         "protocol": item.get("protocol"),
                         "host": item.get("host"), "port": item.get("port")})
    return {"ok": True, "msg": "کانفیگ فعال شد", "name": item.get("name")}

def _cf_compatible(item):
    """لینکی که آدرسش را می‌توان با IP تمیز کلودفلر عوض کرد (TLS روی CDN)."""
    if (item.get("protocol") or "") not in ("vless", "vmess", "trojan"):
        return False
    if (item.get("security") or "none").lower() == "reality":
        return False
    return True


def cf_link_candidates():
    """لینک‌های Xray قابل استفاده با IP تمیز کلودفلر."""
    act = active_outbound() or {}
    out = []
    for i in load_links():
        if not _cf_compatible(i):
            continue
        out.append({"id": i.get("id"), "name": i.get("name") or i.get("host"),
                    "protocol": i.get("protocol"), "host": i.get("host"),
                    "port": i.get("port"), "sni": i.get("sni", ""),
                    "active": str(i.get("id")) == str(act.get("id"))})
    return out


def apply_cf_ip(ip, port=443, sni="", link_id=None):
    """اعمال IP تمیز کلودفلر روی یک لینک Xray:
    آدرس لینک (host) با IP عوض می‌شود و پورت هم عوض می‌شود؛ SNI/هاست دامنهٔ
    خود لینک سر جایش می‌ماند (اگر لینک SNI نداشت، SNI داده‌شده گذاشته می‌شود)."""
    try:
        ip = str(ipaddress.ip_address(str(ip).strip()))
    except Exception:
        return {"ok": False, "msg": "IP نامعتبر است"}
    try:
        port = int(port or 443)
    except Exception:
        return {"ok": False, "msg": "پورت نامعتبر است"}
    if not 1 <= port <= 65535:
        return {"ok": False, "msg": "پورت نامعتبر است"}
    sni = (sni or "").strip().lower().rstrip(".")
    if sni and not re.match(r"^[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?$", sni):
        return {"ok": False, "msg": "SNI نامعتبر است"}
    items = load_links()
    if not items:
        return {"ok": False, "msg": "هیچ لینکی نیست؛ اول در «لینک‌ها» یک لینک اضافه کن"}
    act = active_outbound() or {}
    item = None
    if link_id:
        item = next((i for i in items if str(i.get("id")) == str(link_id)), None)
        if item is None:
            return {"ok": False, "msg": "لینک پیدا نشد"}
    elif act.get("id"):
        item = next((i for i in items if i.get("id") == act.get("id")), None)
    if item is None:
        cands = [i for i in items if _cf_compatible(i)]
        if len(cands) != 1:
            return {"ok": False, "msg": "لینک را انتخاب کن (یا اول یک لینک را فعال کن)"}
        item = cands[0]
    if not _cf_compatible(item):
        return {"ok": False, "msg": "این لینک TLS ندارد؛ IP کلودفلر برای آن کاربرد ندارد"}
    old = {"host": item.get("host"), "port": item.get("port"),
           "sni": item.get("sni"), "host_hdr": item.get("host_hdr")}
    item["host"] = ip
    item["port"] = port
    if sni and not item.get("sni"):
        item["sni"] = sni
    if not item.get("host_hdr") and item.get("sni"):
        item["host_hdr"] = item["sni"]
    was_active = str(act.get("id") or "") == str(item.get("id"))
    if was_active:
        try:
            cfg = build_xray_config(item)
            ok, vmsg = validate_config(cfg)
        except Exception as ex:
            cfg, ok, vmsg = None, False, str(ex)
        if not ok:
            item["host"], item["port"] = old["host"], old["port"]
            item["sni"], item["host_hdr"] = old["sni"], old["host_hdr"]
            return {"ok": False, "msg": "کانفیگ نامعتبر: " + vmsg}
        item["cf_applied"] = {"ip": ip, "port": port, "sni": item.get("sni", ""),
                              "ts": int(time.time())}
        save_links(items)
        _write_json(XRAY_CFG, cfg)
        _write_json(ACTIVE, {"id": item.get("id"), "name": item.get("name"),
                             "protocol": item.get("protocol"),
                             "host": ip, "port": port})
        return {"ok": True, "need_restart": True, "link": item.get("name"),
                "host": ip, "port": port, "sni": item.get("sni", ""),
                "msg": "IP روی لینک فعال اعمال شد؛ هسته ری‌استارت می‌شود"}
    item["cf_applied"] = {"ip": ip, "port": port, "sni": item.get("sni", ""),
                          "ts": int(time.time())}
    save_links(items)
    return {"ok": True, "need_restart": False, "link": item.get("name"),
            "host": ip, "port": port, "sni": item.get("sni", ""),
            "msg": "IP روی لینک اعمال شد"}


def build_inactive_config(socks_port=None, http_port=None):
    """کانفیگ بدون خروجی: ترافیک بلاک می‌شود تا وقتی خروجی انتخاب نشده،
    ترافیک کلاینت‌ها مستقیم و بدون تونل خارج نشود."""
    if socks_port is None:
        socks_port = _socks_port()
    if http_port is None:
        http_port = _cfg_int("HTTP_PORT", 1081)
    cfg = {
        "log": {"loglevel": "warning", "access": f"{BASE}/logs/xray-access.log",
                "error": LOG},
        "inbounds": [
            {"tag": "socks-in", "listen": "127.0.0.1", "port": socks_port,
             "protocol": "socks", "settings": {"udp": True, "auth": "noauth"},
             "sniffing": _sniffing()},
            {"tag": "http-in", "listen": "127.0.0.1", "port": http_port,
             "protocol": "http", "settings": {}, "sniffing": _sniffing()},
            _dns_inbound(),
        ],
        "outbounds": [
            {"tag": "proxy", "protocol": "blackhole"},
            {"tag": "direct", "protocol": "freedom"},
            {"tag": "block", "protocol": "blackhole"},
        ],
        "routing": _routing(),
    }
    return _mark_outbounds(cfg)


def clear_active():
    """خروجی فعال را خالی کن و xray.json را هم با کانفیگ بی‌خروجی جایگزین کن
    تا هسته بعد از ری‌استارت هنوز از لینک حذف‌شده استفاده نکند."""
    _write_json(ACTIVE, {})
    _write_json(XRAY_CFG, build_inactive_config())
    return {"ok": True, "msg": "خروجی فعال خالی شد"}


def active_outbound():
    return _read_json(ACTIVE, None)

# ============================================================
#  تست پینگ / اتصال
# ============================================================
def tcp_ping(host, port, timeout=3.0):
    """زمان برقراری TCP به میزبان:پورت (ms) یا None"""
    if not host or not port:
        return None
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(timeout)
    t0 = time.time()
    try:
        s.connect((host, int(port)))
        return round((time.time() - t0) * 1000, 1)
    except Exception:
        return None
    finally:
        try: s.close()
        except Exception: pass

def real_delay(host, port, rounds=3, timeout=3.0):
    """میانگین چند تلاش TCP، بهترین مقدار"""
    vals = []
    for _ in range(rounds):
        v = tcp_ping(host, port, timeout)
        if v is not None:
            vals.append(v)
    if not vals:
        return None
    return round(sum(vals) / len(vals), 1)

# ============================================================
#  تست کامل هر لینک (فراتر از پینگ TCP)
#  خروجی واقعی V2Ray با پینگ تنها سنجیده نمی‌شود؛ اینجا:
#  ۱) TCP ۲) TLS/REALITY handshake با SNI واقعی ۳) اتصال از طریق
#  همان لینک با هسته (xray run -test) و ۴) اگر فعال باشد، تست عبور
#  HTTP از تونل. نتیجه در links.json ذخیره می‌شود.
# ============================================================
def _tls_probe(host, port, sni="", timeout=4.0):
    """TLS handshake واقعی به host:port با SNI مشخص (ms)"""
    import ssl
    if not host or not port:
        return None
    try:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        t0 = time.time()
        with socket.create_connection((host, int(port)), timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=sni or host):
                return round((time.time() - t0) * 1000, 1)
    except Exception:
        return None


def _http_path_probe(host, port, path, sni="", tls=True, timeout=4.0):
    """بررسی اینکه مسیر (path) روی همان میزبان پاسخ HTTP می‌دهد.
    برای لینک‌های WS/gRPC پشت CDN لازم است: پورت باز بودن کافی نیست."""
    import ssl
    try:
        t0 = time.time()
        if tls:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            raw = socket.create_connection((host, int(port)), timeout)
            sock = ctx.wrap_socket(raw, server_hostname=sni or host)
        else:
            sock = socket.create_connection((host, int(port)), timeout)
        req = (f"GET {path or '/'} HTTP/1.1\r\nHost: {sni or host}\r\n"
               f"User-Agent: FilterGate/1.2\r\nConnection: close\r\n\r\n")
        sock.sendall(req.encode())
        sock.settimeout(timeout)
        data = sock.recv(64)
        sock.close()
        if not data.startswith(b"HTTP/"):
            return None
        return round((time.time() - t0) * 1000, 1)
    except Exception:
        return None


def _free_port():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]
    finally:
        s.close()


def _core_test(link):
    """تست واقعی: اجرای موقت Xray با همین لینک روی پورت‌های آزاد و
    عبور یک درخواست HTTP از تونل. فقط ساختار کانفیگ سنجیده نمی‌شود."""
    try:
        sp = _free_port()
        hp = _free_port()
        while hp == sp:
            hp = _free_port()
        cfg = build_xray_config(link, sp, hp)
    except Exception as ex:
        return {"ok": False, "msg": f"ساخت کانفیگ ناموفق: {ex}"}
    # در تست، لاگ‌ها خاموش (پوشه logs مال root است)
    _lg = cfg.get("log")
    if isinstance(_lg, dict):
        _lg["access"] = ""
        _lg["error"] = ""
    tmp = None
    proc = None
    try:
        fd, tmp = tempfile.mkstemp(dir=BASE, prefix=".fg-xtest-", suffix=".json")
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(cfg, f, ensure_ascii=False)
        proc = subprocess.Popen([XRAY_BIN, "run", "-c", tmp],
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                text=True, env=_xray_env())
        ready = False
        for _ in range(35):
            if proc.poll() is not None:
                break
            if tcp_ping("127.0.0.1", sp, 0.2) is not None:
                ready = True
                break
            time.sleep(0.15)
        if not ready:
            err = ""
            if proc.poll() is not None:
                try:
                    err = (proc.communicate(timeout=1)[1] or "").strip()
                except Exception:
                    pass
            return {"ok": False,
                    "msg": "کانفیگ نامعتبر یا هسته بالا نیامد: " + (err[-200:] or "خطای نامشخص")}
        code = ""
        for target in ("https://www.gstatic.com/generate_204",
                       "https://cp.cloudflare.com/generate_204"):
            try:
                r = subprocess.run(
                    ["curl", "-s", "-o", os.devnull, "-w", "%{http_code}",
                     "--max-time", "6", "--socks5-hostname", f"127.0.0.1:{sp}", target],
                    capture_output=True, text=True, timeout=10)
                code = (r.stdout or "").strip()
                if code in ("204", "200"):
                    return {"ok": True, "msg": "اتصال واقعی از طریق این لینک برقرار شد"}
            except Exception:
                pass
        return {"ok": False,
                "msg": f"هسته بالا آمد ولی ترافیک از تونل عبور نکرد (HTTP {code or '-'})"}
    except Exception as ex:
        return {"ok": False, "msg": str(ex)[:200]}
    finally:
        if proc is not None and proc.poll() is None:
            try:
                proc.terminate()
                proc.wait(timeout=3)
            except Exception:
                try: proc.kill()
                except Exception: pass
        if tmp:
            try: os.unlink(tmp)
            except Exception: pass


def test_link(link):
    """تست کامل یک لینک؛ نتیجه‌ی قابل ذخیره در links.json"""
    host = link.get("host")
    port = link.get("port")
    sni = link.get("sni") or link.get("host_hdr") or host
    out = {"id": link.get("id"), "host": host, "port": port,
           "tcp_ms": real_delay(host, port, rounds=2, timeout=3.0),
           "tls_ms": None, "core_ok": None, "core_msg": "", "score": 0,
           "at": int(time.time())}
    sec = (link.get("security") or "").lower()
    if sec in ("tls", "reality"):
        out["tls_ms"] = _tls_probe(host, port, sni)
    # WS/GRPC روی CDN: پورت باز بودن کافی نیست؛ مسیر هم باید پاسخ دهد
    net = (link.get("type") or link.get("network") or "tcp").lower()
    if net in ("ws", "grpc", "h2", "httpupgrade", "xhttp"):
        out["path_ms"] = _http_path_probe(host, port, link.get("path") or "/",
                                          sni, bool(link.get("tls") or sec in ("tls", "reality")))
    # اعتبار کانفیگ با خود هسته (اگر نصب باشد)
    if os.path.exists(XRAY_BIN):
        ct = _core_test(link)
        out["core_ok"] = ct["ok"]
        out["core_msg"] = ct["msg"]
    # امتیاز: هرچه سریع‌تر و سالم‌تر بهتر (۰..۱۰۰)
    sc = 0.0
    if out["tcp_ms"] is not None:
        sc += max(0, 45 - min(out["tcp_ms"], 900) / 20)
    if out["tls_ms"] is not None:
        sc += max(0, 35 - min(out["tls_ms"], 1400) / 40)
    elif sec in ("tls", "reality") and out["tls_ms"] is None:
        sc -= 25
    if out.get("path_ms") is not None:
        sc += 10
    if out["core_ok"] is True:
        sc += 25
    elif out["core_ok"] is False:
        sc -= 30
    out["score"] = round(max(0.0, sc), 1)
    return out


def test_all(max_workers=8, save=True):
    """تست کامل همه‌ی لینک‌ها (موازی و محدود)"""
    from concurrent.futures import ThreadPoolExecutor
    items = load_links()
    if not items:
        return {"ok": True, "results": [], "count": 0}
    with ThreadPoolExecutor(max_workers=max_workers) as ex:
        results = list(ex.map(test_link, items))
    by_id = {r["id"]: r for r in results}
    if save:
        for i in items:
            r = by_id.get(i["id"])
            if not r:
                continue
            i["test"] = r
            i["ping_ms"] = r["tcp_ms"]
            i["ping_status"] = "ok" if r["tcp_ms"] is not None else "fail"
            i["score"] = r["score"]
        save_links(items)
    results.sort(key=lambda r: -r.get("score", 0))
    return {"ok": True, "results": results, "count": len(results),
            "alive": sum(1 for r in results if r["tcp_ms"] is not None),
            "core_ok": sum(1 for r in results if r.get("core_ok"))}


def best_links(limit=5, require_core=True):
    """بهترین لینک‌ها بر اساس آخرین تست (برای پیشنهاد در پنل)"""
    items = [i for i in load_links() if i.get("score")]
    if require_core:
        items = [i for i in items if (i.get("test") or {}).get("core_ok") is not False]
    items.sort(key=lambda i: -float(i.get("score") or 0))
    return [{"id": i.get("id"), "name": i.get("name"), "host": i.get("host"),
             "port": i.get("port"), "protocol": i.get("protocol"),
             "score": i.get("score"), "tcp_ms": i.get("ping_ms")}
            for i in items[:limit]]


def ping_all(max_workers=12):
    """پینگ همه لینک‌ها به‌صورت موازی"""
    from concurrent.futures import ThreadPoolExecutor
    items = load_links()

    def job(i):
        ms = real_delay(i.get("host"), i.get("port"))
        return {"id": i["id"], "ms": ms,
                "status": "ok" if ms is not None else "fail"}

    with ThreadPoolExecutor(max_workers=max_workers) as ex:
        results = list(ex.map(job, items))

    by_id = {r["id"]: r for r in results}
    for i in items:
        r = by_id.get(i["id"], {})
        i["ping_ms"] = r.get("ms")
        i["ping_status"] = r.get("status", "fail")
        i["ping_at"] = int(time.time())
    save_links(items)
    return results

def egress_ip():
    """IP خروجی فعلی از طریق تونل (از SOCKS لوکال)"""
    try:
        r = subprocess.run(
            ["curl", "-s", "--max-time", "12", "--socks5-hostname",
             f"127.0.0.1:{_socks_port()}", "https://api.ipify.org"],
            capture_output=True, text=True, timeout=20)
        return r.stdout.strip() or None
    except Exception:
        return None

def tunnel_test():
    """تست کامل: اتصال از طریق تونل به یک مقصد اینترنتی"""
    out = {}
    out["egress_ip"] = egress_ip()
    try:
        t0 = time.time()
        r = subprocess.run(
            ["curl", "-s", "-o", os.devnull, "-w", "%{http_code}",
             "--max-time", "15", "--socks5-hostname", f"127.0.0.1:{_socks_port()}",
             "https://www.gstatic.com/generate_204"],
            capture_output=True, text=True, timeout=25)
        out["http_code"] = r.stdout.strip()
        out["latency_ms"] = round((time.time() - t0) * 1000)
        out["ok"] = out["http_code"] in ("204", "200")
    except Exception as ex:
        out["ok"] = False
        out["error"] = str(ex)
    return out


def _tunnel_http_ok(timeout=6):
    try:
        r = subprocess.run(
            ["curl", "-s", "-o", os.devnull, "-w", "%{http_code}",
             "--max-time", str(timeout), "--socks5-hostname",
             f"127.0.0.1:{_socks_port()}", "https://www.gstatic.com/generate_204"],
            capture_output=True, text=True, timeout=timeout + 4)
        return r.stdout.strip() in ("204", "200")
    except Exception:
        return False

# ============================================================
#  سایفون و CDN لبه
# ============================================================
def socks_alive(port=1080, timeout=1.5):
    return tcp_ping("127.0.0.1", port, timeout) is not None

def cdn_candidates():
    """
    دامنه‌های لبه CDN پرکاربرد برای fronting.
    برای هر لینک، اگر SNI/Host خالی باشد می‌توان از این‌ها استفاده کرد.
    """
    return [
        {"id": "cloudflare",  "label": "Cloudflare",       "domains": ["cloudflare.com"]},
        {"id": "fastly",      "label": "Fastly",           "domains": ["fastly.com", "global.ssl.fastly.net"]},
        {"id": "akamai",      "label": "Akamai",           "domains": ["akamai.com", "akamaized.net"]},
        {"id": "google",      "label": "Google CDN",       "domains": ["google.com", "gstatic.com"]},
        {"id": "amazon",      "label": "Amazon CloudFront","domains": ["cloudfront.net", "aws.amazon.com"]},
        {"id": "microsoft",   "label": "Microsoft Azure",  "domains": ["azureedge.net", "microsoft.com"]},
        {"id": "arvan",       "label": "ArvanCloud (IR)",  "domains": ["arvancloud.ir", "arvancloud.com"]},
    ]

def cdn_ping():
    """پینگ سریع دامنه‌های CDN (TCP 443)"""
    from concurrent.futures import ThreadPoolExecutor
    jobs = []
    for c in cdn_candidates():
        for d in c["domains"][:1]:
            jobs.append((c["id"], c["label"], d))
    def job(j):
        cid, label, d = j
        ms = real_delay(d, 443, rounds=2, timeout=2.5)
        return {"id": cid, "label": label, "domain": d, "ms": ms}
    with ThreadPoolExecutor(max_workers=10) as ex:
        return list(ex.map(job, jobs))

# ============================================================
#  وضعیت کلی
# ============================================================
def status():
    return {
        "xray_installed": os.path.exists(XRAY_BIN),
        "xray_version":   installed_version(),
        "xray_latest":    latest_version(),
        "active":         active_outbound(),
        "links":          len(load_links()),
        "subs":           len(load_subs()),
        "socks_up":       socks_alive(_socks_port()),
    }

if __name__ == "__main__":
    import sys
    cmd = sys.argv[1] if len(sys.argv) > 1 else "status"
    if cmd == "status":
        print(json.dumps(status(), indent=2, ensure_ascii=False))
    elif cmd == "update":
        print(json.dumps(install_or_update(force="--force" in sys.argv), ensure_ascii=False))
    elif cmd == "ping":
        print(json.dumps(ping_all(), ensure_ascii=False))
    elif cmd == "test":
        print(json.dumps(tunnel_test(), indent=2, ensure_ascii=False))
    elif cmd == "cdn":
        print(json.dumps(cdn_ping(), indent=2, ensure_ascii=False))
    else:
        print("usage: xray_manager.py [status|update|ping|test|cdn]")


# ============================================================
#  سایفون - تنظیم دستی/اتوماتیک IP لبه و کشور خروجی
# ============================================================
PSIPHON_CFG = f"{BASE}/psiphon.config"
PSIPHON_EDGE = f"{BASE}/psiphon_edges.json"

# کشورهای پشتیبانی‌شده توسط Psiphon (EgressRegion)
PSIPHON_REGIONS = [
    {"code": "",   "name": "خودکار (بهترین)", "name_en": "Auto"},
    {"code": "AT", "name": "اتریش",            "name_en": "Austria"},
    {"code": "AU", "name": "استرالیا",         "name_en": "Australia"},
    {"code": "BE", "name": "بلژیک",            "name_en": "Belgium"},
    {"code": "BG", "name": "بلغارستان",        "name_en": "Bulgaria"},
    {"code": "BR", "name": "برزیل",            "name_en": "Brazil"},
    {"code": "CA", "name": "کانادا",           "name_en": "Canada"},
    {"code": "CH", "name": "سوئیس",            "name_en": "Switzerland"},
    {"code": "CZ", "name": "چک",               "name_en": "Czechia"},
    {"code": "DE", "name": "آلمان",            "name_en": "Germany"},
    {"code": "DK", "name": "دانمارک",          "name_en": "Denmark"},
    {"code": "ES", "name": "اسپانیا",          "name_en": "Spain"},
    {"code": "FI", "name": "فنلاند",           "name_en": "Finland"},
    {"code": "FR", "name": "فرانسه",           "name_en": "France"},
    {"code": "GB", "name": "بریتانیا",         "name_en": "United Kingdom"},
    {"code": "HU", "name": "مجارستان",         "name_en": "Hungary"},
    {"code": "IE", "name": "ایرلند",           "name_en": "Ireland"},
    {"code": "IN", "name": "هند",              "name_en": "India"},
    {"code": "IR", "name": "ایران",            "name_en": "Iran"},
    {"code": "IT", "name": "ایتالیا",          "name_en": "Italy"},
    {"code": "JP", "name": "ژاپن",             "name_en": "Japan"},
    {"code": "NL", "name": "هلند",             "name_en": "Netherlands"},
    {"code": "NO", "name": "نروژ",             "name_en": "Norway"},
    {"code": "PL", "name": "لهستان",           "name_en": "Poland"},
    {"code": "RO", "name": "رومانی",           "name_en": "Romania"},
    {"code": "SE", "name": "سوئد",             "name_en": "Sweden"},
    {"code": "SG", "name": "سنگاپور",          "name_en": "Singapore"},
    {"code": "TR", "name": "ترکیه",            "name_en": "Turkey"},
    {"code": "US", "name": "آمریکا",           "name_en": "United States"},
]

def load_psiphon_cfg():
    return _read_json(PSIPHON_CFG, {})

def save_psiphon_cfg(cfg):
    _write_json(PSIPHON_CFG, cfg)

def psiphon_set_region(code):
    """تنظیم کشور خروجی سایفون (EgressRegion)"""
    valid = {r["code"] for r in PSIPHON_REGIONS}
    code = (code or "").upper()
    if code not in valid:
        return {"ok": False, "msg": "کد کشور نامعتبر"}
    cfg = load_psiphon_cfg()
    cfg["EgressRegion"] = code
    save_psiphon_cfg(cfg)
    return {"ok": True, "region": code,
            "msg": "کشور خروجی تنظیم شد" if code else "خروجی خودکار شد"}

def psiphon_set_ports(socks=1080, http=1081):
    cfg = load_psiphon_cfg()
    cfg["LocalSocksProxyPort"] = int(socks)
    cfg["LocalHttpProxyPort"] = int(http)
    save_psiphon_cfg(cfg)
    return {"ok": True}

def load_psiphon_edges():
    return _read_json(PSIPHON_EDGE, {"mode": "auto", "manual_ip": "", "manual_port": 443,
                                     "manual_sni": "", "fronting": "", "list": []})

def save_psiphon_edges(d):
    _write_json(PSIPHON_EDGE, d)

def psiphon_set_edge(mode="auto", ip="", port=443, sni="", fronting=""):
    """سایفون IP لبه CDN ندارد؛ سرورهایش را از فهرست امضاشدهٔ خودش می‌گیرد.
    فقط حالت «خودکار» پذیرفته می‌شود و تنظیم‌های قدیمی (لیست دست‌ساز بدون
    امضا و کلیدهای ناموجود) پاک می‌شوند."""
    if mode != "auto":
        return {"ok": False,
                "msg": "سایفون IP لبه CDN ندارد؛ IP تمیز کلودفلر را در «اسکن IP کلودفلر» روی لینک Xray اعمال کن"}
    d = load_psiphon_edges()
    d.update({"mode": "auto", "manual_ip": "", "manual_port": 443,
              "manual_sni": "", "fronting": "", "list": []})
    save_psiphon_edges(d)
    cfg = load_psiphon_cfg()
    changed = False
    for k in ("FrontingDomain", "UpstreamProxyUrl", "DisableRemoteServerListFetcher"):
        if k in cfg:
            cfg.pop(k, None)
            changed = True
    if changed:
        save_psiphon_cfg(cfg)
    # فایل دست‌ساز remote_server_list امضا ندارد و سایفون آن را رد می‌کند
    try:
        bad = f"{BASE}/remote_server_list"
        if os.path.isfile(bad):
            os.remove(bad)
    except Exception:
        pass
    return {"ok": True, "mode": "auto", "msg": "سایفون روی حالت خودکار است"}

def psiphon_ping_edge(ip, port=443, timeout=4.0):
    return tcp_ping(ip, port, timeout)

def psiphon_discover_edges(limit=8):
    """کشف دستی لبه برای سایفون پشتیبانی نمی‌شود (فهرست سرورها امضاشده است)."""
    return {"ok": False, "edges": [],
            "msg": "سایفون سرورهایش را از فهرست امضاشدهٔ خودش می‌گیرد؛ کشف دستی لبه ندارد"}

PSIPHON_BIN = "/usr/local/bin/psiphon-tunnel-core"
PSIPHON_URL = ("https://github.com/Psiphon-Labs/psiphon-tunnel-core-binaries/"
               "raw/master/linux/psiphon-tunnel-core-x86_64")


def psiphon_installed():
    return os.path.isfile(PSIPHON_BIN) and os.access(PSIPHON_BIN, os.X_OK)


def install_psiphon(force=False):
    """دانلود باینری psiphon-tunnel-core (linux/amd64) اگر نصب نباشد.
    سایفون بدون این باینری کار نمی‌کند و سرویس بالا نمی‌آید."""
    if psiphon_installed() and not force:
        return {"ok": True, "msg": "سایفون از قبل نصب است", "installed": True}
    if os.geteuid() != 0:
        return _via_root("install-psiphon")
    if os.uname().machine not in ("x86_64", "amd64"):
        return {"ok": False, "msg": "باینری آماده‌ی سایفون فقط برای amd64 موجود است؛ "
                                    "روی این معماری دستی نصب کنید"}
    try:
        blob = _http_get(PSIPHON_URL, timeout=240)
    except Exception as ex:
        return {"ok": False, "msg": f"دانلود سایفون ناموفق: {ex}"}
    if len(blob) < 100000:
        return {"ok": False, "msg": "فایل دریافتی معتبر نیست"}
    try:
        fd, tmp = tempfile.mkstemp(dir=os.path.dirname(PSIPHON_BIN), prefix=".fg-")
        with os.fdopen(fd, "wb") as f:
            f.write(blob)
        os.chmod(tmp, 0o755)
        os.replace(tmp, PSIPHON_BIN)
    except Exception as ex:
        return {"ok": False, "msg": f"نصب سایفون ناموفق: {ex}"}
    if not psiphon_installed():
        return {"ok": False, "msg": "فایل نصب شد ولی اجرایی نیست"}
    return {"ok": True, "msg": "psiphon-tunnel-core نصب شد", "installed": True}


def psiphon_status():
    cfg = load_psiphon_cfg()
    return {
        "region": cfg.get("EgressRegion", ""),
        "socks_port": cfg.get("LocalSocksProxyPort", 1080),
        "http_port": cfg.get("LocalHttpProxyPort", 1081),
        "socks_up": socks_alive(cfg.get("LocalSocksProxyPort", 1080)),
        "installed": psiphon_installed(),
        "path": cfg.get("RemoteServerListDownloadFilename", "remote_server_list"),
    }



# ============================================================
#  زنجیره پشتیبان (fallback chain)
# ============================================================
FALLBACK_STATE = f"{BASE}/fallback_state.json"


def _load_fallback_state():
    try:
        return json.load(open(FALLBACK_STATE, encoding="utf-8"))
    except Exception:
        return {"current": None, "fails": 0, "since": 0}


def _save_fallback_state(d):
    _write_json(FALLBACK_STATE, d)


def health_check(link, timeout=4.0):
    """تست سالم بودن یک خروجی با اتصال TCP به میزبان:پورت"""
    import socket
    host, port = link.get("host"), int(link.get("port") or 443)
    if not host:
        return False
    try:
        t0 = time.time()
        s = socket.create_connection((host, port), timeout)
        s.close()
        return (time.time() - t0) * 1000
    except Exception:
        return False


def fallback_tick():
    """یک دور بررسی: اگر خروجی فعال مرد، به سالم بعدی سوییچ کن"""
    if _cfg_get("FALLBACK_ENABLED", "1") != "1":
        return {"ok": True, "action": "disabled"}

    fails_needed = int(_cfg_get("FALLBACK_FAILS", "3") or 3)
    items = load_links()
    if not items:
        return {"ok": False, "action": "no_links"}

    act = active_outbound() or {}
    cur_id = act.get("id")
    st = _load_fallback_state()

    # اگر خروجی فعال لینک نیست (مثل WARP یا حالت خالی)، fallback دخالت نکند
    if not cur_id:
        return {"ok": True, "action": "no_active"}
    cur = next((i for i in items if i.get("id") == cur_id), None)
    if cur is None:
        return {"ok": True, "action": "not_a_link"}
    if health_check(cur) and _tunnel_http_ok():
        if st.get("fails"):
            st["fails"] = 0
            _save_fallback_state(st)
        return {"ok": True, "action": "healthy", "id": cur_id}

    # ناموفق
    if st.get("current") == cur_id:
        st["fails"] = int(st.get("fails", 0)) + 1
    else:
        st["current"] = cur_id
        st["fails"] = 1
    _save_fallback_state(st)

    if st["fails"] < fails_needed:
        return {"ok": False, "action": "waiting", "fails": st["fails"]}

    # سوییچ به اولین خروجی سالم دیگر
    for cand in sorted(items, key=lambda x: x.get("ping_ms") or 99999):
        if cand.get("id") == cur_id:
            continue
        if health_check(cand):
            r = apply_link(cand["id"])
            if not r.get("ok"):
                # کانفیگ نامعتبر بود؛ سراغ گزینه بعدی برو
                continue
            _save_fallback_state({"current": cand["id"], "fails": 0,
                                  "since": int(time.time())})
            _log_event(f"fallback: switched {cur_id} -> {cand['id']}")
            return {"ok": True, "action": "switched", "to": cand.get("name"),
                    "apply": r}

    return {"ok": False, "action": "all_down"}


def _log_event(msg):
    try:
        with open(f"{BASE}/logs/events.log", "a", encoding="utf-8") as f:
            f.write(f"[{time.strftime('%Y-%m-%d %H:%M:%S')}] {msg}\n")
    except Exception:
        pass

# ============================================================
#  WARP (Cloudflare) — خروجی wireguard
# ============================================================
WARP_CFG = f"{BASE}/warp.json"
WARP_KEYS = f"{BASE}/warp_keys.json"
WARP_API = "https://api.cloudflareclient.com/v0a2158"


def _warp_http(method, url, body=None, headers=None, timeout=25):
    import urllib.request
    h = {
        "User-Agent": "okhttp/3.12.1",
        "CF-Client-Version": "a-6.10-2158",
        "Content-Type": "application/json",
        "Accept": "application/json",
    }
    if headers:
        h.update(headers)
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, headers=h, method=method)
    with urllib.request.urlopen(req, timeout=timeout) as r:
        raw = r.read().decode("utf-8", "ignore")
        return json.loads(raw) if raw.strip().startswith("{") else raw


def _b64_key(raw):
    import base64
    return base64.b64encode(raw).decode()


def _gen_wg_keys():
    """تولید کلید WireGuard با پایتون خالص (X25519)"""
    import base64, os as _os
    try:
        from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
        from cryptography.hazmat.primitives import serialization
        priv = X25519PrivateKey.generate()
        priv_raw = priv.private_bytes(encoding=serialization.Encoding.Raw,
                                      format=serialization.PrivateFormat.Raw,
                                      encryption_algorithm=serialization.NoEncryption())
        pub_raw = priv.public_key().public_bytes(encoding=serialization.Encoding.Raw,
                                                 format=serialization.PublicFormat.Raw)
        return _b64_key(priv_raw), _b64_key(pub_raw)
    except Exception:
        pass
    # جایگزین: wg genkey
    r = subprocess.run(["wg", "genkey"], capture_output=True, text=True, timeout=15)
    if r.returncode != 0 or not r.stdout.strip():
        raise RuntimeError("تولید کلید WireGuard ناموفق (cryptography یا wg لازم است)")
    priv = r.stdout.strip()
    p = subprocess.run(["wg", "pubkey"], input=priv + "\n",
                       capture_output=True, text=True, timeout=15)
    return priv, p.stdout.strip()


def warp_register():
    """ثبت‌نام رایگان در WARP و ذخیره پروفایل WireGuard"""
    import base64
    try:
        priv, pub = _gen_wg_keys()
    except Exception as ex:
        return {"ok": False, "msg": str(ex)}

    body = {
        "key": pub,
        "install_id": "",
        "fcm_token": "",
        "tos": time.strftime("%Y-%m-%dT%H:%M:%S.000Z", time.gmtime()),
        "model": "PC",
        "type": "Linux",
        "locale": "en_US",
    }
    try:
        res = _warp_http("POST", f"{WARP_API}/reg", body)
    except Exception as ex:
        return {"ok": False, "msg": f"ثبت‌نام WARP ناموفق: {ex}"}

    if not isinstance(res, dict) or "config" not in res:
        return {"ok": False, "msg": "پاسخ نامعتبر از Cloudflare"}

    try:
        cfg = res["config"]["peers"][0]
        ep = cfg["endpoint"]
        port0 = (ep.get("ports") or [2408])[0]
        prof = {
        "private_key": priv,
        "public_key": pub,
        "peer_public_key": cfg["public_key"],
        "endpoint": ep["host"],
        "endpoint_port": port0,
        "client_id": base64.b64decode(res["client_id"] + "==").decode("utf-8", "ignore")
                     if res.get("client_id") else "",
        "client_id_raw": res.get("client_id", ""),
        "address_v4": cfg["local_addresses"]["v4"],
        "address_v6": cfg["local_addresses"].get("v6", ""),
        "reserved": list(base64.b64decode(res["client_id"] + "=="))[:3]
                    if res.get("client_id") else [0, 0, 0],
        "device_id": res.get("id", ""),
        "token": res.get("token", ""),
        "created": int(time.time()),
        }
    except Exception as ex:
        return {"ok": False, "msg": f"پاسخ Cloudflare کامل نبود: {ex}"}
    _write_json(WARP_KEYS, prof)
    try:
        os.chmod(WARP_KEYS, 0o600)   # کلید خصوصی WireGuard
    except Exception:
        pass
    _write_json(WARP_CFG, {"ok": True, "profile": {k: v for k, v in prof.items()
                                                   if k not in ("private_key", "token")}})
    return {"ok": True, "msg": "WARP ثبت شد", "profile": warp_public(prof)}


def warp_public(prof=None):
    if prof is None:
        try:
            prof = json.load(open(WARP_KEYS, encoding="utf-8"))
        except Exception:
            return None
    out = {k: v for k, v in prof.items() if k not in ("private_key", "token")}
    out["has_key"] = bool(prof.get("private_key"))
    return out


def warp_status():
    prof = warp_public()
    active = False
    try:
        r = subprocess.run(["ip", "-o", "link", "show", "wg-warp"],
                           capture_output=True, text=True, timeout=10)
        active = (r.returncode == 0 and "wg-warp" in r.stdout)
    except Exception:
        pass
    return {"registered": bool(prof), "profile": prof, "active": active,
            "iface": "wg-warp" if active else ""}


def warp_build_outbound(tag="warp"):
    """ساخت outbound wireguard برای Xray از پروفایل WARP"""
    try:
        prof = json.load(open(WARP_KEYS, encoding="utf-8"))
    except Exception:
        raise RuntimeError("پروفایل WARP ثبت نشده — اول «ثبت WARP» را بزنید")

    peer = {
        "publicKey": prof["peer_public_key"],
        "endpoint": f"{prof['endpoint']}:{prof.get('endpoint_port', 2408)}",
    }
    if prof.get("reserved"):
        peer["reserved"] = prof["reserved"]

    return {
        "tag": tag,
        "protocol": "wireguard",
        "settings": {
            "secretKey": prof["private_key"],
            "address": [a for a in (prof.get("address_v4"), prof.get("address_v6")) if a],
            "peers": [peer],
            "mtu": 1280,
            "reserved": prof.get("reserved") or [0, 0, 0],
        },
    }


def warp_xray_config(socks_port=1080, http_port=1081):
    """کانفیگ کامل Xray که کل ترافیک را از WARP می‌برد"""
    cfg = build_xray_config({"protocol": "vless", "host": "127.0.0.1", "port": 1,
                             "uuid": "0" * 8 + "-0000-0000-0000-" + "0" * 12},
                            socks_port, http_port)
    cfg["outbounds"] = [warp_build_outbound("proxy"),
                        {"tag": "direct", "protocol": "freedom"},
                        {"tag": "block", "protocol": "blackhole"}]
    _mark_outbounds(cfg)
    return cfg


def warp_apply(socks_port=1080, http_port=1081):
    """فعال‌سازی WARP به‌عنوان خروجی اصلی Xray"""
    try:
        cfg = warp_xray_config(socks_port, http_port)
    except Exception as ex:
        return {"ok": False, "msg": str(ex)}
    ok, msg = validate_config(cfg)
    if not ok:
        return {"ok": False, "msg": "کانفیگ WARP نامعتبر: " + msg}
    _write_json(XRAY_CFG, cfg)
    _write_json(ACTIVE, {"id": "warp", "name": "Cloudflare WARP", "protocol": "warp",
                         "host": "warp", "port": 0})
    return {"ok": True, "msg": "WARP فعال شد (کل ترافیک از Cloudflare)"}


def warp_wg_conf():
    """تولید متن wg-quick برای اتصال سیستمی (اختیاری)"""
    try:
        prof = json.load(open(WARP_KEYS, encoding="utf-8"))
    except Exception:
        return {"ok": False, "msg": "پروفایل WARP ثبت نشده"}
    lines = ["[Interface]",
             f"PrivateKey = {prof['private_key']}",
             f"Address = {prof.get('address_v4','')}",
             "DNS = 1.1.1.1, 1.0.0.1",
             "MTU = 1280", "", "[Peer]",
             f"PublicKey = {prof['peer_public_key']}",
             f"AllowedIPs = 0.0.0.0/0, ::/0",
             f"Endpoint = {prof['endpoint']}:{prof.get('endpoint_port',2408)}"]
    if prof.get("reserved"):
        lines.append(f"Reserved = {','.join(str(x) for x in prof['reserved'])}")
    return {"ok": True, "conf": "\n".join(lines) + "\n"}
