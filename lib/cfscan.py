#!/usr/bin/env python3
# ============================================================
#  FilterGate - اسکن IP تمیز کلودفلر
#  فراتر از پینگ: TLS handshake، سرعت دانلود، تاخیر واقعی HTTP،
#  تشخیص Colo (مرکز داده)، بررسی آلودگی (CAPTCHA/403) و رتبه‌بندی.
#  مسیر: /opt/filtergate/lib/cfscan.py
#  منابع رنج IP: رسمی کلودفلر + منابع غیررسمی (GitHub/Cloudflare Radar)
#  و رنج دستی کاربر؛ کاربر می‌تواند تعیین کند کدام رنج‌ها اسکن شوند.
# ============================================================
import os, re, json, time, socket, ssl, random, subprocess, ipaddress
from concurrent.futures import ThreadPoolExecutor

BASE = "/opt/filtergate"
RESULT = os.environ.get("FG_CFSCAN_FILE") or f"{BASE}/cfscan.json"
CF_V4 = "https://www.cloudflare.com/ips-v4"
CF_V6 = "https://www.cloudflare.com/ips-v6"
CF_TRACE = "https://www.cloudflare.com/cdn-cgi/trace"
TEST_HOSTS = ["cloudflare.com", "speed.cloudflare.com", "www.cloudflare.com"]
UA = "FilterGate/1.0"

# پورت‌های رایج کلودفلر (HTTPS و HTTP و چند پورت جایگزین)
PORTS = [443, 2053, 2083, 2087, 2096, 8443, 80, 8080, 8880, 2052, 2082, 2086, 2095]

DEFAULT_RANGES = [
    "173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22",
    "141.101.64.0/18", "108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20",
    "197.234.240.0/22", "198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13",
    "104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
]

# منابع رنج IP: رسمی و غیررسمی (هر کدام آدرس متنی/JSON با لیست CIDR)
# type: plain = هر خط یک CIDR | json = آرایه یا فیلدهای شناخته‌شده | api = POST
SOURCES = [
    {"id": "official-v4", "label": "کلودفلر رسمی (ips-v4)", "official": True,
     "url": CF_V4, "type": "plain"},
    {"id": "official-v6", "label": "کلودفلر رسمی (ips-v6)", "official": True,
     "url": CF_V6, "type": "plain"},
    {"id": "cf-api-ips", "label": "کلودفلر API (client/v4/ips)", "official": True,
     "url": "https://api.cloudflare.com/client/v4/ips", "type": "cfapi"},
    {"id": "github-cloud-ips", "label": "GitHub — jonhadfield/cloud-ips (غیررسمی)",
     "official": False,
     "url": "https://raw.githubusercontent.com/jonhadfield/cloud-ips/main/cloudflare.json",
     "type": "json"},
    {"id": "gh-cm-ranges", "label": "GitHub — jwyGithub/cloudflare-best-ip (رنج‌های CM، غیررسمی)",
     "official": False,
     "url": "https://raw.githubusercontent.com/jwyGithub/cloudflare-best-ip/main/config/source/cm.txt",
     "type": "plain"},
    {"id": "gh-extra-ranges", "label": "GitHub — cloudflare-best-ip (رنج‌های اضافه، غیررسمی)",
     "official": False,
     "url": "https://raw.githubusercontent.com/jwyGithub/cloudflare-best-ip/main/config/source/cloudflare.txt",
     "type": "plain"},
    {"id": "gh-ipv6-as209242", "label": "GitHub — رنج‌های IPv6 (AS209242، غیررسمی)",
     "official": False,
     "url": "https://raw.githubusercontent.com/jwyGithub/cloudflare-best-ip/main/config/source/AS209242%E5%88%97%E8%A1%A8v6.txt",
     "type": "plain"},
    {"id": "hostmonit-v4", "label": "HostMonit — IPهای تمیز (v4، غیررسمی)", "official": False,
     "url": "https://api.hostmonit.com/get_optimization_ip", "type": "hostmonit",
     "payload": {"key": "iDetkOys"}},
    {"id": "hostmonit-v6", "label": "HostMonit — IPهای تمیز (v6، غیررسمی)", "official": False,
     "url": "https://api.hostmonit.com/get_optimization_ip", "type": "hostmonit",
     "payload": {"key": "iDetkOys", "type": "v6"}},
    {"id": "cfclean-vfarid", "label": "GitHub — vfarid/cf-clean-ips (لیست IP تمیز، غیررسمی)",
     "official": False,
     "url": "https://raw.githubusercontent.com/vfarid/cf-clean-ips/main/list.json",
     "type": "cleanlist"},
    {"id": "ircf-cf2dns", "label": "GitHub — ircfspace/cf2dns (لیست IP تمیز، غیررسمی)",
     "official": False,
     "url": "https://raw.githubusercontent.com/ircfspace/cf2dns/master/list/ipv4.json",
     "type": "cleanlist"},
]

CF_RANGES_CACHE = os.environ.get("FG_CF_RANGES") or f"{BASE}/cf_ranges.json"
CF_SOURCES_CACHE = os.environ.get("FG_CF_SOURCES") or f"{BASE}/cf_sources.json"
CF_SELECTED = os.environ.get("FG_CF_SELECTED") or f"{BASE}/cf_selected.json"


# ---------- ابزار ----------
def _http_get(url, timeout=25):
    import urllib.request
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read().decode("utf-8", "ignore")


def _parse_cidrs(txt, kind="plain"):
    """استخراج CIDR از متن (خطی، JSON، API کلودفلر یا لیست IP تمیز)"""
    out = []
    if kind == "cfapi":
        try:
            d = json.loads(txt)
            r = (d.get("result") or {}) if isinstance(d, dict) else {}
            out += [str(x).strip() for x in (r.get("ipv4_cidrs") or [])]
            out += [str(x).strip() for x in (r.get("ipv6_cidrs") or [])]
        except Exception:
            pass
    elif kind in ("json", "cleanlist"):
        try:
            d = json.loads(txt)
            items = d
            if isinstance(d, dict):
                items = (d.get("ranges") or d.get("ipv4") or d.get("ips")
                         or d.get("data") or d.get("info") or [])
                if not items:
                    for k in ("v4", "result", "ipv6"):
                        if d.get(k):
                            items = d[k]
                            break
            for it in (items or []):
                if isinstance(it, str):
                    out.append(it.strip())
                elif isinstance(it, dict):
                    c = it.get("cidr") or it.get("ip") or it.get("range")
                    if c:
                        out.append(str(c).strip())
        except Exception:
            pass
    if not out:
        out = [l.strip() for l in txt.splitlines() if l.strip()]
    good = []
    for c in out:
        c = c.split("#")[0].strip()
        if re.match(r"^\d+\.\d+\.\d+\.\d+/\d+$", c) or re.match(r"^[0-9a-fA-F:]+/\d+$", c):
            good.append(c)
        elif re.match(r"^\d+\.\d+\.\d+\.\d+$", c) or re.match(r"^[0-9a-fA-F:]+:[0-9a-fA-F:]*$", c):
            # IP تک: به /32 یا /128 تبدیل می‌شود
            try:
                ipaddress.ip_address(c)
                good.append(c + ("/32" if "." in c else "/128"))
            except Exception:
                pass
    return good


def sources_list(refresh=False):
    """
    فهرست منابع رنج IP با وضعیت کش و تعداد رنج.
    خروجی: [{id,label,official,url,type,count,ts,ok}]
    """
    cache = {}
    try:
        cache = json.load(open(CF_SOURCES_CACHE, encoding="utf-8"))
    except Exception:
        cache = {}
    out = []
    for s in SOURCES:
        c = cache.get(s["id"], {})
        out.append({
            "id": s["id"], "label": s["label"], "official": s["official"],
            "url": s["url"], "type": s["type"],
            "count": len(c.get("ranges", [])), "ts": c.get("ts", 0),
            "ok": bool(c.get("ranges")),
        })
    if refresh:
        out = [dict(x, **{}) for x in out]
    return out


def fetch_source(sid, timeout=20):
    """دانلود رنج‌های یک منبع مشخص و ذخیره در کش"""
    src = next((s for s in SOURCES if s["id"] == sid), None)
    if not src:
        return {"ok": False, "msg": "منبع ناشناخته", "ranges": []}
    try:
        if src["type"] == "hostmonit":
            # API نیاز به POST با کلید دارد (رنج نیست: IPهای تمیز → /32 و /128)
            data = json.dumps(src.get("payload") or {}).encode()
            req = __import__("urllib.request", fromlist=["Request"]).Request(
                src["url"], data=data,
                headers={"User-Agent": UA, "Content-Type": "application/json",
                         "Origin": "https://stock.hostmonit.com",
                         "Referer": "https://stock.hostmonit.com/CloudFlareYes"})
            with __import__("urllib.request", fromlist=["urlopen"]).urlopen(req, timeout=timeout) as r:
                txt = r.read().decode("utf-8", "ignore")
            rng = _parse_cidrs(txt, "cleanlist")
        else:
            txt = _http_get(src["url"], timeout=timeout)
            rng = _parse_cidrs(txt, src["type"])
        if not rng:
            return {"ok": False, "msg": "هیچ CIDR معتبری یافت نشد", "ranges": []}
        cache = {}
        try:
            cache = json.load(open(CF_SOURCES_CACHE, encoding="utf-8"))
        except Exception:
            pass
        cache[sid] = {"ts": int(time.time()), "ranges": rng, "url": src["url"]}
        json.dump(cache, open(CF_SOURCES_CACHE, "w", encoding="utf-8"), ensure_ascii=False, indent=1)
        return {"ok": True, "msg": f"{len(rng)} رنج از {src['label']}", "ranges": rng}
    except Exception as ex:
        return {"ok": False, "msg": str(ex)[:120], "ranges": []}


def fetch_all_sources(timeout=20):
    """دانلود همه‌ی منابع (رسمی + غیررسمی)"""
    res = []
    for s in SOURCES:
        r = fetch_source(s["id"], timeout=timeout)
        res.append({"id": s["id"], "label": s["label"], "ok": r["ok"],
                    "msg": r["msg"], "count": len(r.get("ranges", []))})
    return res


def all_ranges(use_sources=True, ipv4_only=False):
    """
    همه‌ی رنج‌های شناخته‌شده (رسمی + غیررسمی + پیش‌فرض داخلی).
    خروجی: لیست یکتای CIDR مرتب‌شده.
    """
    out = list(DEFAULT_RANGES)
    if use_sources:
        try:
            cache = json.load(open(CF_SOURCES_CACHE, encoding="utf-8"))
            for sid, c in cache.items():
                for r in c.get("ranges", []):
                    out.append(r)
        except Exception:
            pass
    seen, uniq = set(), []
    for r in out:
        if r in seen:
            continue
        seen.add(r)
        if ipv4_only and ":" in r:
            continue
        uniq.append(r)
    return uniq


def ranges():
    """CIDRهای فعلی کلودفلر (کش می‌شود؛ در نبود اینترنت از لیست پیش‌فرض)"""
    try:
        d = json.load(open(CF_RANGES_CACHE, encoding="utf-8"))
        if time.time() - d.get("ts", 0) < 86400 * 7 and d.get("v4"):
            return d["v4"], "cache"
    except Exception:
        pass
    try:
        txt = _http_get(CF_V4, timeout=20)
        v4 = _parse_cidrs(txt, "plain")
        if v4:
            json.dump({"ts": int(time.time()), "v4": v4}, open(CF_RANGES_CACHE, "w"))
            return v4, "online"
    except Exception:
        pass
    return DEFAULT_RANGES, "builtin"


# ---------- انتخاب رنج توسط کاربر ----------
def load_selected():
    """رنج‌های انتخاب‌شده برای اسکن (خالی = همه)"""
    try:
        d = json.load(open(CF_SELECTED, encoding="utf-8"))
        return d.get("ranges") or []
    except Exception:
        return []


def save_selected(rngs):
    """ذخیره‌ی رنج‌های انتخاب‌شده (اعتبارسنجی CIDR)"""
    clean = []
    for r in (rngs or []):
        r = str(r).strip()
        if not r:
            continue
        try:
            ipaddress.ip_network(r, strict=False)
            clean.append(r)
        except Exception:
            continue
    json.dump({"ts": int(time.time()), "ranges": clean},
              open(CF_SELECTED, "w", encoding="utf-8"), ensure_ascii=False, indent=1)
    return clean


def gen_ips(count=200, cidrs=None, use_selected=True):
    """انتخاب تصادفی IP از رنج‌های کلودفلر (با وزن به رنج‌های پرکاربرد)"""
    if not cidrs:
        cidrs = load_selected() if use_selected else []
    if not cidrs:
        cidrs = all_ranges()
    if not cidrs:
        cidrs = ranges()[0]
    out = set()
    guard = 0
    while len(out) < count and guard < count * 20:
        guard += 1
        c = random.choice(cidrs)
        try:
            net = ipaddress.ip_network(c, strict=False)
        except Exception:
            continue
        if net.num_addresses < 3:
            continue
        # IPهای لبه معمولاً در میانه‌ی رنج هستند
        n = random.randint(1, max(1, net.num_addresses - 2))
        ip = net.network_address + n
        if ip.version != 4:
            continue          # اسکن TCP/TLS فعلاً IPv4 است
        out.add(str(ip))
    return sorted(out)


# ---------- مسیر خروج (تونل) ----------
# اسکن باید فقط از اینترنتِ ورودیِ فیلترشده (تونل Xray) رد شود، نه مستقیم از WAN.
SOCKS_HOST = os.environ.get("FG_SOCKS_HOST", "127.0.0.1")
SOCKS_PORT = int(os.environ.get("FG_SOCKS_PORT", "1080") or 1080)
USE_TUNNEL = os.environ.get("FG_CFSCAN_TUNNEL", "1") not in ("0", "false", "no", "")


def tunnel_ok(timeout=3.0):
    """آیا SOCKS5 لوکال (Xray) زنده است؟"""
    try:
        s = socket.create_connection((SOCKS_HOST, SOCKS_PORT), timeout)
        s.sendall(b"\x05\x01\x00")
        rep = s.recv(2)
        s.close()
        return bool(rep) and rep[0] == 5 and rep[1] == 0
    except Exception:
        return False


def _socks_open(ip, port, timeout=4.0):
    """اتصال TCP به (ip,port) از طریق SOCKS5 لوکال — خروجی: سوکت متصل"""
    s = socket.create_connection((SOCKS_HOST, SOCKS_PORT), timeout)
    s.settimeout(timeout)
    s.sendall(b"\x05\x01\x00")
    rep = s.recv(2)
    if not rep or rep[0] != 5 or rep[1] != 0:
        s.close()
        raise OSError("socks auth failed")
    try:
        addr = socket.inet_aton(ip)
        req = b"\x05\x01\x00\x01" + addr + int(port).to_bytes(2, "big")
    except Exception:
        host = ip.encode()
        req = b"\x05\x01\x00\x03" + bytes([len(host)]) + host + int(port).to_bytes(2, "big")
    s.sendall(req)
    rep = s.recv(4)
    if len(rep) < 2 or rep[0] != 5:
        s.close()
        raise OSError("socks bad reply")
    if rep[1] != 0:
        s.close()
        raise OSError(f"socks connect failed ({rep[1]})")
    # دور ریختن آدرس برگشتی
    atyp = rep[3] if len(rep) > 3 else 1
    if atyp == 1:
        s.recv(4 + 2)
    elif atyp == 3:
        n = s.recv(1)[0]
        s.recv(n + 2)
    else:
        s.recv(16 + 2)
    return s


# ---------- تست‌ها ----------
def _open(ip, port, timeout=4.0):
    """اتصال به مقصد: از طریق تونل (SOCKS5 لوکال) یا مستقیم (اگر تونل خاموش باشد)"""
    if USE_TUNNEL:
        return _socks_open(ip, port, timeout)
    return socket.create_connection((ip, port), timeout)


def tcp_ms(ip, port=443, timeout=2.5):
    try:
        t0 = time.time()
        s = _open(ip, port, timeout)
        s.close()
        return round((time.time() - t0) * 1000, 1)
    except Exception:
        return None


def tls_ms(ip, sni="cloudflare.com", port=443, timeout=4.0, tries=2):
    """TLS handshake واقعی + بررسی اعتبار گواهی (با تلاش مجدد؛
    بعضی IPهای کلودفلر در لبه‌ی ایران ناپایدارند و بار اول timeout می‌دهند)"""
    last = None
    for _ in range(max(1, tries)):
        try:
            ctx = ssl.create_default_context()
            t0 = time.time()
            sock = _open(ip, port, timeout)
            with sock:
                with ctx.wrap_socket(sock, server_hostname=sni) as ss:
                    ms = round((time.time() - t0) * 1000, 1)
                    cert = ss.getpeercert() or {}
                    cn = ""
                    for t in cert.get("subject", ()):
                        for k, v in t:
                            if k == "commonName":
                                cn = v
                    return {"ms": ms, "cn": cn,
                            "issuer": str(cert.get("issuer", ""))[:80],
                            "notAfter": cert.get("notAfter", "")}
        except Exception as ex:
            last = ex
    return {"error": str(last)[:120]}


def _curl_base():
    """سوئیچ‌های مشترک curl: در حالت تونل از SOCKS5 لوکال رد شود"""
    if USE_TUNNEL:
        return ["--socks5-hostname", f"{SOCKS_HOST}:{SOCKS_PORT}"]
    return []


def http_trace(ip, sni="cloudflare.com", port=443, timeout=6):
    """درخواست /cdn-cgi/trace از IP مشخص: کد وضعیت، Colo، زمان کل، آلودگی"""
    try:
        t0 = time.time()
        r = subprocess.run(
            ["curl", "-s"] + _curl_base() +
            ["--max-time", str(timeout), "--resolve", f"{sni}:{port}:{ip}",
             "-w", "\n%{http_code} %{time_total}", f"https://{sni}/cdn-cgi/trace"],
            capture_output=True, text=True, timeout=timeout + 4)
        body = r.stdout or ""
        parts = body.strip().rsplit("\n", 1)
        code, total = "", 0.0
        if len(parts) == 2:
            body, tail = parts
            p = tail.split()
            if len(p) >= 2:
                code, total = p[0], float(p[1])
        d = {}
        for line in body.splitlines():
            if "=" in line:
                k, v = line.split("=", 1)
                d[k.strip()] = v.strip()
        return {"code": code, "sec": round(total, 3),
                "colo": d.get("colo", ""), "loc": d.get("loc", ""),
                "http": d.get("http", ""), "warp": d.get("warp", "")}
    except Exception as ex:
        return {"error": str(ex)[:100]}


def speed_mbps(ip, sni="speed.cloudflare.com", port=443, seconds=8):
    """سرعت دانلود واقعی از یک IP مشخص (بایت/ثانیه → Mbps)"""
    try:
        r = subprocess.run(
            ["curl", "-sS", "-o", os.devnull] + _curl_base() +
            ["--max-time", str(seconds),
             "--resolve", f"{sni}:{port}:{ip}",
             "-w", "SIZE=%{size_download} TIME=%{time_total}",
             f"https://{sni}/__down?bytes=10000000"],
            capture_output=True, text=True, timeout=seconds + 12)
        out = r.stdout or ""
        m1 = re.search(r"SIZE=(\d+)", out)
        m2 = re.search(r"TIME=([0-9.]+)", out)
        size = float(m1.group(1)) if m1 else None
        sec = float(m2.group(1)) if m2 else None
        if size is None:
            m = re.search(r"(\d+) out of", r.stderr or "")
            size = float(m.group(1)) if m else None
        if size is None:
            return None
        if not sec:
            m = re.search(r"after (\d+) milliseconds", r.stderr or "")
            sec = float(m.group(1)) / 1000 if m else float(seconds)
        # با --max-time دانلود نیمه‌کاره قطع می‌شود؛ همان بایت‌های دریافت‌شده
        # هم سرعت واقعی را نشان می‌دهند.
        # نکته: در حالت تونل (SOCKS5) گاهی درخواست ۱۰ مگابایتی با «SIZE=1»
        # برمی‌گردد (قطع زودهنگام). آن را یک بار با حجم کمتر دوباره امتحان می‌کنیم.
        if size is None or size < 20000:
            r2 = subprocess.run(
                ["curl", "-sS", "-o", os.devnull] + _curl_base() +
                ["--max-time", str(seconds),
                 "--resolve", f"{sni}:{port}:{ip}",
                 "-w", "SIZE=%{size_download} TIME=%{time_total}",
                 f"https://{sni}/__down?bytes=2000000"],
                capture_output=True, text=True, timeout=seconds + 12)
            out2 = r2.stdout or ""
            m1 = re.search(r"SIZE=(\d+)", out2)
            m2 = re.search(r"TIME=([0-9.]+)", out2)
            if m1:
                size = float(m1.group(1))
            if m2:
                sec = float(m2.group(1))
        if size is not None and size > 2000 and sec > 0:
            return round((size * 8) / (sec * 1_000_000), 2)
    except Exception:
        pass
    return None


def is_dirty(ip, sni="cloudflare.com", port=443, timeout=6):
    """آلودگی: پاسخ 403/1020/CAPTCHA یا عدم پاسخ trace"""
    try:
        r = subprocess.run(
            ["curl", "-s", "-o", os.devnull] + _curl_base() +
            ["--max-time", str(timeout),
             "--resolve", f"{sni}:{port}:{ip}", "-w", "%{http_code}",
             f"https://{sni}/"], capture_output=True, text=True, timeout=timeout + 4)
        code = (r.stdout or "").strip()
        if code in ("403", "429", "503", "000", ""):
            return True, code
        return False, code
    except Exception:
        return True, "000"


def score_row(row):
    """امتیاز نهایی: پینگ و TLS و سرعت و Colo"""
    s = 0.0
    if row.get("tcp_ms"):
        s += max(0, 40 - min(row["tcp_ms"], 400) / 10)      # حداکثر ۴۰
    if row.get("tls_ms"):
        s += max(0, 30 - min(row["tls_ms"], 600) / 20)      # حداکثر ۳۰
    if row.get("http_sec"):
        s += max(0, 20 - min(row["http_sec"], 2.0) * 10)    # حداکثر ۲۰
    if row.get("speed_mbps"):
        sp = row["speed_mbps"]
        # زیر ۰٫۵ مگابیت عملاً اتصال مرده است (تلگرام/واتساپ باز نمی‌شود)
        s += min(30.0, sp) if sp >= 0.5 else max(0.0, sp - 2)
    if row.get("colo"):
        s += 5
    if row.get("dirty"):
        s -= 40
    return round(max(0.0, s), 1)


# ---------- اسکن ----------
def scan(count=100, ports=None, deep=8, timeout=2.5, do_speed=True, progress=None,
         cidrs=None, use_selected=True):
    """
    مرحله ۱: TCP روی پورت‌ها → مرحله ۲: TLS برای بهترین‌ها →
    مرحله ۳: trace (Colo/آلودگی) → مرحله ۴: سرعت برای «deep» مورد برتر
    cidrs: لیست CIDR برای اسکن (None = انتخاب کاربر یا همه‌ی رنج‌ها)
    """
    ports = ports or [443]
    used = cidrs or (load_selected() if use_selected else [])
    if not used:
        used = all_ranges(ipv4_only=True)
    ips = gen_ips(count, cidrs=used)
    rows = []
    if progress:
        progress(f"{len(ips)} IP از {len(used)} رنج انتخاب شد — تست TCP روی پورت {','.join(map(str, ports))}")

    def job(ip):
        best = None
        for p in ports:
            ms = tcp_ms(ip, p, timeout)
            if ms is not None and (best is None or ms < best[1]):
                best = (p, ms)
        if not best:
            return None
        return {"ip": ip, "port": best[0], "tcp_ms": best[1]}

    with ThreadPoolExecutor(max_workers=48) as ex:
        for r in ex.map(job, ips):
            if r:
                rows.append(r)
    rows.sort(key=lambda r: r["tcp_ms"])
    if progress:
        progress(f"{len(rows)} IP پاسخ داد — تست TLS")
    if not rows:
        return {"ok": False, "msg": "هیچ IP‌ای پاسخ نداد (اینترنت/فایروال را چک کنید)", "rows": []}

    # TLS برای بهترین‌ها
    top = rows[:max(deep * 3, 24)]

    def tls_job(r):
        t = tls_ms(r["ip"], TEST_HOSTS[0], r["port"])
        if isinstance(t, dict) and t.get("ms"):
            r["tls_ms"] = t["ms"]
            r["cert_cn"] = t.get("cn", "")
        else:
            r["tls_ms"] = None
            r["tls_err"] = (t or {}).get("error", "")
        return r

    with ThreadPoolExecutor(max_workers=8) as ex:
        top = list(ex.map(tls_job, top))
    alive = [r for r in top if r.get("tls_ms")]
    # اگر تعداد سالم‌ها کم بود، از بقیه‌ی IPهای پاسخ‌داده هم TLS بگیر
    # (در ایران بخشی از IPهای لبه handshake را timeout می‌کنند)
    tried = len(top)
    rounds = 0
    while len(alive) < min(deep * 2, 16) and len(rows) > tried and rounds < 3:
        rest = rows[tried:tried + 40]
        tried += len(rest)
        rounds += 1
        if progress:
            progress(f"فقط {len(alive)} IP سالم — تست TLS روی {len(rest)} IP دیگر")
        with ThreadPoolExecutor(max_workers=8) as ex:
            rest = list(ex.map(tls_job, rest))
        alive += [r for r in rest if r.get("tls_ms")]
    # اگر باز هم نتیجه کم بود، یک دور دیگر با تلاش مجدد بیشتر
    if len(alive) < 3 and len(rows) > tried:
        rest = rows[tried:tried + 60]
        tried += len(rest)
        if progress:
            progress(f"تعداد سالم کم است — دور نهایی TLS روی {len(rest)} IP")
        with ThreadPoolExecutor(max_workers=6) as ex:
            rest = list(ex.map(lambda r: tls_job(r), rest))
        alive += [r for r in rest if r.get("tls_ms")]
    if progress:
        progress(f"{len(alive)} IP با TLS سالم — بررسی Colo و آلودگی")

    def trace_job(r):
        tr = http_trace(r["ip"], TEST_HOSTS[0], r["port"])
        if "error" not in tr:
            r["colo"] = tr.get("colo", "")
            r["loc"] = tr.get("loc", "")
            r["http_sec"] = tr.get("sec")
            r["http_code"] = tr.get("code", "")
            r["dirty"] = tr.get("code") in ("403", "1020", "429", "503")
        else:
            r["dirty"] = True
            r["http_code"] = "000"
        r["score"] = score_row(r)
        return r

    with ThreadPoolExecutor(max_workers=12) as ex:
        alive = list(ex.map(trace_job, alive))

    alive.sort(key=lambda r: -r.get("score", 0))
    # سرعت برای بهترین‌ها
    if do_speed and alive:
        if progress:
            progress(f"سنجش سرعت دانلود برای {min(deep, len(alive))} IP برتر")
        for r in alive[:deep]:
            r["speed_mbps"] = speed_mbps(r["ip"], TEST_HOSTS[1], r["port"])
            r["score"] = score_row(r)
        alive.sort(key=lambda r: -r.get("score", 0))

    out = {"ok": True, "ts": int(time.time()), "tested": len(ips),
           "answered": len(rows), "rows": alive[:60],
           "ranges_source": ranges()[1],
           "ranges_used": len(used),
           "ranges_selected": len(load_selected()),
           "ranges_list": used[:400],
           "best": alive[0] if alive else None}
    try:
        json.dump(out, open(RESULT, "w", encoding="utf-8"), ensure_ascii=False, indent=1)
    except Exception:
        pass
    if progress:
        progress("پایان اسکن")
    return out


def cached():
    try:
        return json.load(open(RESULT, encoding="utf-8"))
    except Exception:
        return {"ok": False, "rows": [], "msg": "هنوز اسکنی انجام نشده"}


def recommend_hosts(limit=5):
    """IPهای پیشنهادی برای استفاده در لینک (SNI/Host کلودفلر)"""
    c = cached()
    return [{"ip": r["ip"], "port": r.get("port", 443),
             "score": r.get("score", 0), "colo": r.get("colo", ""),
             "speed_mbps": r.get("speed_mbps")}
            for r in (c.get("rows") or [])[:limit]]


if __name__ == "__main__":
    import sys
    cmd = sys.argv[1] if len(sys.argv) > 1 else "scan"
    if cmd == "scan":
        n = int(sys.argv[2]) if len(sys.argv) > 2 else 100
        print(json.dumps(scan(n, progress=lambda m: print(m, file=sys.stderr)),
                         ensure_ascii=False, indent=1)[:4000])
    elif cmd == "cache":
        print(json.dumps(cached(), ensure_ascii=False, indent=1)[:4000])
    elif cmd == "ranges":
        r, src = ranges()
        print(json.dumps({"source": src, "count": len(r), "ranges": r}, indent=1))
    elif cmd == "sources":
        print(json.dumps(sources_list(), ensure_ascii=False, indent=1))
    elif cmd == "fetch":
        sid = sys.argv[2] if len(sys.argv) > 2 else "official-v4"
        print(json.dumps(fetch_source(sid), ensure_ascii=False, indent=1)[:4000])
    elif cmd == "allranges":
        r = all_ranges()
        print(json.dumps({"count": len(r), "ranges": r}, ensure_ascii=False, indent=1)[:4000])
    elif cmd == "selected":
        print(json.dumps({"ranges": load_selected()}, ensure_ascii=False, indent=1))
