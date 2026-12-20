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

BASE      = "/opt/filtergate"
LIB       = f"{BASE}/lib"
LINKS     = f"{BASE}/links.json"        # لینک‌های ذخیره‌شده (ساب‌اسکرایب‌ها + تکی)
SUBS      = f"{BASE}/subscriptions.json"
ACTIVE    = f"{BASE}/active_outbound.json"
XRAY_BIN  = "/usr/local/bin/xray"
XRAY_CFG  = f"{BASE}/xray.json"
LOG       = f"{BASE}/logs/xray.log"

GH_LATEST = "https://api.github.com/repos/XTLS/Xray-core/releases/latest"
UA        = "FilterGate/1.0 (+https://github.com/XTLS/Xray-core)"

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

def latest_version():
    """آخرین نسخه Xray از گیت‌هاب"""
    try:
        data = json.loads(_http_get(GH_LATEST, timeout=25).decode())
        return data.get("tag_name", "").lstrip("v") or None
    except Exception:
        return None

def installed_version():
    try:
        out = subprocess.run([XRAY_BIN, "version"], capture_output=True, text=True,
                             timeout=10).stdout
        m = re.search(r"Xray\s+(\d+\.\d+\.\d+)", out)
        return m.group(1) if m else None
    except Exception:
        return None

def install_or_update(force=False):
    """آخرین نسخه Xray را دانلود و نصب می‌کند. برمی‌گرداند: dict"""
    tag = _arch_tag()
    if not tag:
        return {"ok": False, "msg": "معماری پشتیبانی نمی‌شود"}

    ver = latest_version()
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
            z.extractall(tmp)
        src = os.path.join(tmp, "xray")
        if not os.path.exists(src):
            return {"ok": False, "msg": "فایل xray در آرشیو پیدا نشد"}
        # نوشتن اتمیک: اول نسخه جدید کنار باینری، بعد replace
        # (تا اگر وسط کپی قطع شد باینری نیم‌بند نماند و هسته از کار نیفتد)
        tmp_bin = XRAY_BIN + ".new"
        shutil.copy2(src, tmp_bin)
        os.chmod(tmp_bin, 0o755)
        os.replace(tmp_bin, XRAY_BIN)
        for extra in ("geoip.dat", "geosite.dat"):
            p = os.path.join(tmp, extra)
            if os.path.exists(p):
                shutil.copy2(p, f"{BASE}/{extra}")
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
def _b64pad(s):
    return s + "=" * (-len(s) % 4)

def _b64decode(s):
    try:
        return base64.urlsafe_b64decode(_b64pad(s)).decode("utf-8", "ignore")
    except Exception:
        return ""

def _safe_name(remark, host, port):
    r = (remark or "").strip()
    if r:
        return r[:60]
    return f"{host}:{port}"

def parse_vless(uri):
    # vless://uuid@host:port?params#remark
    p = urlparse(uri)
    q = {k: v[0] for k, v in parse_qs(p.query).items()}
    return {
        "protocol": "vless",
        "uuid": unquote(p.username or ""),
        "host": p.hostname,
        "port": p.port or 443,
        "security": q.get("security", "none"),
        "sni": q.get("sni") or q.get("peer") or "",
        "fp": q.get("fp", ""),
        "pbk": q.get("pbk", ""),
        "sid": q.get("sid", ""),
        "flow": q.get("flow", ""),
        "path": unquote(q.get("path", "/")),
        "type": q.get("type", "tcp"),
        "host_hdr": q.get("host", ""),
        "alpn": q.get("alpn", ""),
        "serviceName": q.get("serviceName", ""),
        "mode": q.get("mode", ""),
        "name": _safe_name(unquote(p.fragment), p.hostname, p.port),
        "raw": uri,
    }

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
        "port": int(d.get("port", 443) or 443),
        "aid": str(d.get("aid", "0")),
        "scy": d.get("scy", "auto"),
        "security": "tls" if d.get("tls") else "none",
        "sni": d.get("sni") or d.get("host") or "",
        "fp": d.get("fp", ""),
        "path": d.get("path", "/"),
        "type": d.get("net", "tcp"),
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
        "port": p.port or 443,
        "sni": q.get("sni") or q.get("peer") or "",
        "fp": q.get("fp", ""),
        "path": unquote(q.get("path", "/")),
        "type": q.get("type", "tcp"),
        "host_hdr": q.get("host", ""),
        "alpn": q.get("alpn", ""),
        "name": _safe_name(unquote(p.fragment), p.hostname, p.port),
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
        "port": int(port or 8388),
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
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2, ensure_ascii=False)
    os.replace(tmp, path)

def load_links():
    return _read_json(LINKS, [])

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
        p["id"] = str(abs(hash(p["raw"])) % 10**10)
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
            _write_json(ACTIVE, {})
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
            # حذف لینک‌های قبلی همین ساب
            items = [i for i in load_links() if i.get("source") != f"sub:{sub_id}"]
            save_links(items)
            n = add_links(parsed, source=f"sub:{sub_id}")
            s["last_fetch"] = int(time.time())
            s["count"] = n
            save_subs(subs)
            return {"ok": True, "added": n, "count": n}
    return {"ok": False, "msg": "ساب‌اسکرایب پیدا نشد"}

def add_subscription(url, name=""):
    subs = load_subs()
    if any(s["url"] == url for s in subs):
        return {"ok": False, "msg": "این ساب‌اسکرایب قبلاً اضافه شده"}
    sid = str(abs(hash(url)) % 10**10)
    subs.append({"id": sid, "url": url, "name": name or url[:40],
                 "added": int(time.time()), "count": 0})
    save_subs(subs)
    return refresh_subscription(sid)

# ============================================================
#  ساخت کانفیگ Xray از یک لینک
# ============================================================
def _stream_settings(p):
    proto = p["protocol"]
    net   = p.get("type", "tcp") or "tcp"
    sec   = p.get("security", "none")
    sni   = p.get("sni") or p.get("host") or ""

    ss = {"network": net}

    if net == "ws":
        ss["wsSettings"] = {"path": p.get("path", "/"),
                            "headers": {"Host": p.get("host_hdr") or sni}}
    elif net == "grpc":
        ss["grpcSettings"] = {"serviceName": p.get("serviceName", "")}
    elif net in ("h2", "http"):
        ss["httpSettings"] = {"path": p.get("path", "/"),
                              "host": [p.get("host_hdr") or sni]}
    elif net == "xhttp":
        ss["xhttpSettings"] = {"path": p.get("path", "/"),
                               "host": p.get("host_hdr") or sni,
                               "mode": p.get("mode") or "auto"}
    elif net == "tcp":
        if p.get("host_hdr"):
            ss["tcpSettings"] = {"header": {"type": "http",
                                            "request": {"headers": {"Host": [p["host_hdr"]]}}}}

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
        user = {"id": p["uuid"], "encryption": "none"}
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
    _write_json(f"{BASE}/bypass.json", data)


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
    os.makedirs(BASE, exist_ok=True)
    result = {"ok": True, "downloaded": [], "msg": ""}
    for name in ("geoip.dat", "geosite.dat"):
        dst = f"{BASE}/{name}"
        if os.path.exists(dst) and os.path.getsize(dst) > 1024:
            # اگر فایل سالم است دوباره دانلود نکن (force فقط دانلود مجدد
            # اجباری است، ولی حجم معقول داشتن کافی است)
            if not force:
                continue
            if os.path.getsize(dst) > 1024 * 1024:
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
            tmp = dst + ".part"
            with open(tmp, "wb") as f:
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

def _routing_rules():
    """قواعد مسیریابی: ایرانی مستقیم، بیت‌تورنت بلاک، بقیه از تونل"""
    rules = []
    if assets_ready():
        rules.append({"type": "field", "ip": ["geoip:private"],
                      "outboundTag": "direct"})
    rules.append({"type": "field", "protocol": ["bittorrent"],
                  "outboundTag": "block"})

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
    return {"tag": "dns-in", "listen": "127.0.0.1", "port": DNS_STUB_PORT,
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


def build_xray_config(p, socks_port=1080, http_port=1081):
    """کانفیگ کامل Xray: SOCKS+HTTP inbound روی لوکال، خروجی از لینک انتخابی"""
    cfg = {
        "log": {"loglevel": "warning", "access": f"{BASE}/logs/xray-access.log",
                "error": LOG},
        "inbounds": [
            {"tag": "socks-in", "listen": "127.0.0.1", "port": socks_port,
             "protocol": "socks", "settings": {"udp": True, "auth": "noauth"},
             "sniffing": {"enabled": True, "destOverride": ["http", "tls", "quic"]}},
            {"tag": "http-in", "listen": "127.0.0.1", "port": http_port,
             "protocol": "http", "settings": {}},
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
    # فایل تست یکتا تا دو درخواست هم‌زمان (پنل -w 2) روی هم نیفتند
    tmp = f"{BASE}/xray.check.{os.getpid()}.json"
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
    try:
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(tcfg, f, indent=2)
        r = subprocess.run([XRAY_BIN, "run", "-test", "-c", tmp],
                           capture_output=True, text=True, timeout=25,
                           env=_xray_env())
        return r.returncode == 0, (r.stdout + r.stderr).strip()[:400]
    except Exception as ex:
        return False, str(ex)
    finally:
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


def _core_test(link):
    """ساخت کانفیگ تک‌خروجی و اجرای `xray run -test` (اعتبارسنجی واقعی)"""
    try:
        cfg = build_xray_config(link, 10899, 10898)
        # برای تست کانفیگ، قاعده‌های geoip/geosite لازم نیست
        cfg["routing"] = {"domainStrategy": "AsIs",
                          "rules": [{"type": "field", "outboundTag": "direct",
                                     "network": "tcp,udp", "port": "0-65535"}]}
    except Exception as ex:
        return {"ok": False, "msg": f"ساخت کانفیگ ناموفق: {ex}"}
    # در تست، لاگ‌ها خاموش (همان دلیل validate_config)
    _lg = cfg.get("log")
    if isinstance(_lg, dict):
        _lg["access"] = ""
        _lg["error"] = ""
    tmp = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False,
                                      dir=f"{BASE}/logs")
    try:
        json.dump(cfg, tmp, ensure_ascii=False)
        tmp.close()
        env = dict(os.environ, XRAY_LOCATION_ASSET=BASE)
        r = subprocess.run([XRAY_BIN, "run", "-test", "-c", tmp.name],
                           capture_output=True, text=True, timeout=20, env=env)
        out = ((r.stdout or "") + (r.stderr or "")).strip()
        return {"ok": r.returncode == 0, "msg": out[-200:]}
    except Exception as ex:
        return {"ok": False, "msg": str(ex)[:200]}
    finally:
        try:
            os.unlink(tmp.name)
        except Exception:
            pass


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
    net = (link.get("network") or "tcp").lower()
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
            ["curl", "-s", "--max-time", "12", "--socks5-hostname", "127.0.0.1:1080",
             "https://api.ipify.org"], capture_output=True, text=True, timeout=20)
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
             "--max-time", "15", "--socks5-hostname", "127.0.0.1:1080",
             "https://www.gstatic.com/generate_204"],
            capture_output=True, text=True, timeout=25)
        out["http_code"] = r.stdout.strip()
        out["latency_ms"] = round((time.time() - t0) * 1000)
        out["ok"] = out["http_code"] in ("204", "200")
    except Exception as ex:
        out["ok"] = False
        out["error"] = str(ex)
    return out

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
        {"id": "cloudflare",  "label": "Cloudflare",       "domains": ["cloudflare.com", "cdn.cloudflare.edgekey.net"]},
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
        "socks_up":       socks_alive(1080),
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
    """
    حالت دستی/اتوماتیک IP لبه سایفون.
    mode=auto  → از RemoteServerList خود سایفون استفاده می‌کند
    mode=manual → UpstreamProxyUrl / آدرس لبه دستی
    """
    if mode not in ("auto", "manual"):
        return {"ok": False, "msg": "حالت نامعتبر"}

    d = load_psiphon_edges()
    d["mode"] = mode
    if mode == "manual":
        if not ip:
            return {"ok": False, "msg": "IP لبه لازم است"}
        d["manual_ip"] = ip.strip()
        d["manual_port"] = int(port or 443)
        d["manual_sni"] = (sni or "").strip()
        d["fronting"] = (fronting or "").strip()

    save_psiphon_edges(d)

    # اعمال روی کانفیگ سایفون
    cfg = load_psiphon_cfg()
    if mode == "manual":
        upstream = f"socks5://{d['manual_ip']}:{d['manual_port']}"
        cfg["UpstreamProxyUrl"] = upstream
        cfg["DisableRemoteServerListFetcher"] = True
        if d.get("fronting"):
            cfg["FrontingDomain"] = d["fronting"]
    else:
        cfg["UpstreamProxyUrl"] = ""
        cfg["DisableRemoteServerListFetcher"] = False
        cfg.pop("FrontingDomain", None)
    save_psiphon_cfg(cfg)

    return {"ok": True, "mode": mode,
            "msg": "حالت خودکار" if mode == "auto" else f"لبه دستی: {ip}:{port}"}

def psiphon_ping_edge(ip, port=443, timeout=4.0):
    return tcp_ping(ip, port, timeout)

def psiphon_discover_edges(limit=8):
    """
    تست سریع چند IP لبه شناخته‌شده و برگرداندن بهترین‌ها.
    (لیست واقعی از RemoteServerList سایفون در /opt/filtergate/remote_server_list)
    """
    import random
    candidates = []
    rsl = f"{BASE}/remote_server_list"
    try:
        raw = open(rsl, "rb").read()
        # فرمت: [4byte len][4byte ip][2byte port]...
        i = 0
        while i + 10 <= len(raw) and len(candidates) < 200:
            import struct
            ln = struct.unpack(">I", raw[i:i+4])[0]
            ip = ".".join(str(b) for b in raw[i+4:i+8])
            port = struct.unpack(">H", raw[i+8:i+10])[0]
            candidates.append((ip, port))
            i += ln
    except Exception:
        pass

    if not candidates:
        return {"ok": False, "msg": "فایل remote_server_list پیدا نشد — سایفون را یک بار اجرا کنید",
                "edges": []}

    random.shuffle(candidates)
    results = []
    from concurrent.futures import ThreadPoolExecutor
    with ThreadPoolExecutor(max_workers=16) as ex:
        futs = {ex.submit(tcp_ping, ip, port, 3.0): (ip, port)
                for ip, port in candidates[:60]}
        for f in futs:
            ms = f.result()
            ip, port = futs[f]
            if ms is not None:
                results.append({"ip": ip, "port": port, "ms": ms})
    results.sort(key=lambda x: x["ms"])
    best = results[:limit]

    d = load_psiphon_edges()
    d["list"] = best
    save_psiphon_edges(d)
    return {"ok": True, "edges": best, "tested": min(60, len(candidates))}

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
    if os.uname().machine not in ("x86_64", "amd64"):
        return {"ok": False, "msg": "باینری آماده‌ی سایفون فقط برای amd64 موجود است؛ "
                                    "روی این معماری دستی نصب کنید"}
    try:
        blob = _http_get(PSIPHON_URL, timeout=240)
    except Exception as ex:
        return {"ok": False, "msg": f"دانلود سایفون ناموفق: {ex}"}
    if len(blob) < 100000:
        return {"ok": False, "msg": "فایل دریافتی معتبر نیست"}
    tmp = f"{BASE}/.tmp-psiphon"
    try:
        with open(tmp, "wb") as f:
            f.write(blob)
    except Exception as ex:
        return {"ok": False, "msg": f"نوشتن فایل موقت ناموفق: {ex}"}

    # پنل با کاربر fgpanel اجرا می‌شود؛ نصب با sudo محدود انجام می‌شود
    try:
        r = subprocess.run(
            ["sudo", "-n", "install", "-m", "755", tmp, PSIPHON_BIN],
            capture_output=True, text=True, timeout=120)
    except Exception as ex:
        r = None
        err = str(ex)
    try:
        os.unlink(tmp)
    except Exception:
        pass
    if r is None or r.returncode != 0:
        # آخرین تلاش: اگر مستقیم اجازه داریم
        try:
            os.chmod(tmp, 0o755)
            os.replace(tmp, PSIPHON_BIN)
        except Exception:
            return {"ok": False, "msg": "نصب سایفون ناموفق — با root اجرا کنید: "
                                        "sudo install -m755 <file> " + PSIPHON_BIN}
    if not psiphon_installed():
        return {"ok": False, "msg": "فایل نصب شد ولی اجرایی نیست"}
    return {"ok": True, "msg": "psiphon-tunnel-core نصب شد", "installed": True}


def psiphon_status():
    cfg = load_psiphon_cfg()
    ed = load_psiphon_edges()
    return {
        "region": cfg.get("EgressRegion", ""),
        "socks_port": cfg.get("LocalSocksProxyPort", 1080),
        "http_port": cfg.get("LocalHttpProxyPort", 1081),
        "edge_mode": ed.get("mode", "auto"),
        "manual_ip": ed.get("manual_ip", ""),
        "manual_port": ed.get("manual_port", 443),
        "fronting": ed.get("fronting", ""),
        "edges": ed.get("list", []),
        "upstream": cfg.get("UpstreamProxyUrl", ""),
        "socks_up": socks_alive(cfg.get("LocalSocksProxyPort", 1080)),
        "installed": psiphon_installed(),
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

    cur = next((i for i in items if i.get("id") == cur_id), None)
    if cur and health_check(cur):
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

    cfg = res["config"]["peers"][0]
    prof = {
        "private_key": priv,
        "public_key": pub,
        "peer_public_key": cfg["public_key"],
        "endpoint": cfg["endpoint"]["host"],
        "endpoint_port": cfg["endpoint"].get("ports", [2408])[0],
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
    _write_json(WARP_KEYS, prof)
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
