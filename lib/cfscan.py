#!/usr/bin/env python3
# ============================================================
#  FilterGate - اسکن IP تمیز کلودفلر
#  مخصوص شرایط فیلترینگ شدید: تست TCP چند پورت، TLS با SNI واقعی،
#  trace (Colo/آلودگی)، تست پایداری و سرعت دانلود.
#  حالت اسکن:
#    direct = مستقیم از این سرور (برای سرور داخل ایران؛ کاربر fgscan)
#    tunnel = از طریق SOCKS5 لوکال Xray (برای سرور خارج از ایران)
# ============================================================
import os, re, json, time, socket, ssl, random, subprocess, ipaddress, tempfile, threading
from concurrent.futures import ThreadPoolExecutor

BASE = "/opt/filtergate"
RESULT = os.environ.get("FG_CFSCAN_FILE") or f"{BASE}/cfscan.json"
CF_V4 = "https://www.cloudflare.com/ips-v4"
CF_V6 = "https://www.cloudflare.com/ips-v6"
TEST_HOST = "cloudflare.com"
SPEED_HOST = "speed.cloudflare.com"
UA = "FilterGate/1.3"

# پورت‌های رایج HTTPS/HTTP کلودفلر (در ایران پورت‌های 2053/2083/2087/2096/8443
# معمولاً کمتر فیلتر می‌شوند)
PORTS = [443, 2053, 2083, 2087, 2096, 8443, 80, 8080, 8880, 2052, 2082, 2086, 2095]
DEFAULT_PORTS = [443, 2053, 2083, 2087, 2096, 8443]

DEFAULT_RANGES = [
    "173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22",
    "141.101.64.0/18", "108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20",
    "197.234.240.0/22", "198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13",
    "104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
]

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
_CACHE_LOCK = threading.Lock()


# ---------- ابزار ----------
def _cfg_get(key, default=""):
    try:
        for line in open(f"{BASE}/config.env", encoding="utf-8"):
            line = line.strip()
            if line.startswith(key + "="):
                return line.split("=", 1)[1].strip()
    except Exception:
        pass
    return default


def _atomic_json(path, data, mode=0o644):
    """نوشتن اتمیک JSON؛ اگر اجازه نبود (worker با کاربر fgscan) خطا را بالا نمی‌دهد."""
    d = os.path.dirname(path) or "."
    fd, tmp = tempfile.mkstemp(dir=d, prefix=".fg-cf-")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False, indent=1)
        try:
            os.chmod(tmp, mode)
        except Exception:
            pass
        os.replace(tmp, path)
        return True
    except Exception:
        try:
            os.unlink(tmp)
        except Exception:
            pass
        return False


def _http_get(url, timeout=20):
    import urllib.request
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read().decode("utf-8", "ignore")


def _canon_cidr(c):
    c = str(c or "").strip().strip('"').strip("'")
    c = c.split("#")[0].strip()
    if not c:
        return None
    try:
        return str(ipaddress.ip_network(c, strict=False))
    except Exception:
        try:
            return str(ipaddress.ip_network(ipaddress.ip_address(c)))
        except Exception:
            return None


def _norm_cidrs(rngs):
    out, seen = [], set()
    for c in (rngs or []):
        n = _canon_cidr(c)
        if n and n not in seen:
            seen.add(n)
            out.append(n)
    return out


def _walk_strings(o, out, depth=0):
    if depth > 6:
        return
    if isinstance(o, str):
        out.append(o)
    elif isinstance(o, list):
        for x in o:
            _walk_strings(x, out, depth + 1)
    elif isinstance(o, dict):
        for v in o.values():
            _walk_strings(v, out, depth + 1)


def _parse_cidrs(txt, kind="plain"):
    """استخراج و اعتبارسنجی CIDR/IP از متن یا JSON (ساختارهای مختلف منابع)."""
    raw = []
    if kind == "cfapi":
        try:
            d = json.loads(txt)
            r = (d.get("result") or {}) if isinstance(d, dict) else {}
            raw += [str(x).strip() for x in (r.get("ipv4_cidrs") or [])]
            raw += [str(x).strip() for x in (r.get("ipv6_cidrs") or [])]
        except Exception:
            pass
    elif kind in ("json", "cleanlist"):
        try:
            _walk_strings(json.loads(txt), raw)
        except Exception:
            pass
    if not raw:
        raw = [l.strip() for l in txt.splitlines() if l.strip()]
    # فقط رشته‌هایی که شبیه IP/CIDR هستند بررسی می‌شوند
    cand = []
    for s in raw:
        s = s.strip()
        if not s:
            continue
        c = s.split("#")[0].strip()
        # IP با پورت (مثل 104.16.1.2:443) هم پذیرفته می‌شود؛ فقط IP نگه داشته می‌شود
        m = re.match(r"^(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})(?::\d{1,5})?$", c)
        if m:
            cand.append(m.group(1))
            continue
        if re.match(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}/\d{1,2}$", c) or \
           (":" in c and re.match(r"^[0-9a-fA-F:]+(/\d{1,3})?$", c)):
            cand.append(c)
    return _norm_cidrs(cand)


# ---------- منابع رنج ----------
def _load_sources_cache():
    try:
        with open(CF_SOURCES_CACHE, encoding="utf-8") as f:
            d = json.load(f)
        return d if isinstance(d, dict) else {}
    except Exception:
        return {}


def sources_list():
    cache = _load_sources_cache()
    out = []
    for s in SOURCES:
        c = cache.get(s["id"], {})
        out.append({
            "id": s["id"], "label": s["label"], "official": s["official"],
            "url": s["url"], "type": s["type"],
            "count": len(c.get("ranges", [])), "ts": c.get("ts", 0),
            "ok": bool(c.get("ranges")),
        })
    return out


def fetch_source(sid, timeout=18):
    src = next((s for s in SOURCES if s["id"] == sid), None)
    if not src:
        return {"ok": False, "msg": "منبع ناشناخته", "ranges": []}
    try:
        if src["type"] == "hostmonit":
            import urllib.request
            data = json.dumps(src.get("payload") or {}).encode()
            req = urllib.request.Request(
                src["url"], data=data,
                headers={"User-Agent": UA, "Content-Type": "application/json",
                         "Origin": "https://stock.hostmonit.com",
                         "Referer": "https://stock.hostmonit.com/CloudFlareYes"})
            with urllib.request.urlopen(req, timeout=timeout) as r:
                txt = r.read().decode("utf-8", "ignore")
            rng = _parse_cidrs(txt, "cleanlist")
        else:
            txt = _http_get(src["url"], timeout=timeout)
            rng = _parse_cidrs(txt, src["type"])
        if not rng:
            return {"ok": False, "msg": "هیچ CIDR معتبری یافت نشد", "ranges": []}
        # چند منبع هم‌زمان دانلود می‌شوند؛ خواندن/نوشتن کش باید قفل داشته باشد
        # وگرنه نتیجه‌ی بعضی منابع روی هم می‌نویسند و از دست می‌رود.
        with _CACHE_LOCK:
            cache = _load_sources_cache()
            cache[sid] = {"ts": int(time.time()), "ranges": rng, "url": src["url"]}
            _atomic_json(CF_SOURCES_CACHE, cache)
        return {"ok": True, "msg": f"{len(rng)} رنج از {src['label']}", "ranges": rng}
    except Exception as ex:
        return {"ok": False, "msg": str(ex)[:120], "ranges": []}


def fetch_all_sources(timeout=15):
    """دانلود موازی همه‌ی منابع (به‌جای یکی‌یکی که خیلی طول می‌کشید)."""
    def job(s):
        r = fetch_source(s["id"], timeout=timeout)
        return {"id": s["id"], "label": s["label"], "ok": r["ok"],
                "msg": r["msg"], "count": len(r.get("ranges", []))}
    with ThreadPoolExecutor(max_workers=6) as ex:
        return list(ex.map(job, SOURCES))


def all_ranges(use_sources=True, ipv4_only=False):
    out = list(DEFAULT_RANGES)
    if use_sources:
        for _sid, c in _load_sources_cache().items():
            out.extend(c.get("ranges", []) if isinstance(c, dict) else [])
    uniq = _norm_cidrs(out)
    if ipv4_only:
        uniq = [r for r in uniq if ":" not in r]
    return uniq


def ranges():
    """CIDRهای فعلی کلودفلر (کش ۷ روزه؛ در نبود اینترنت لیست پیش‌فرض)."""
    try:
        with open(CF_RANGES_CACHE, encoding="utf-8") as f:
            d = json.load(f)
        if time.time() - d.get("ts", 0) < 86400 * 7 and d.get("v4"):
            return _norm_cidrs(d["v4"]), "cache"
    except Exception:
        pass
    try:
        txt = _http_get(CF_V4, timeout=15)
        v4 = [r for r in _parse_cidrs(txt, "plain") if ":" not in r]
        if v4:
            _atomic_json(CF_RANGES_CACHE, {"ts": int(time.time()), "v4": v4})
            return v4, "online"
    except Exception:
        pass
    return DEFAULT_RANGES, "builtin"


# ---------- انتخاب رنج / IP ----------
def load_selected():
    try:
        with open(CF_SELECTED, encoding="utf-8") as f:
            d = json.load(f)
        return _norm_cidrs(d.get("ranges") or [])
    except Exception:
        return []


def save_selected(rngs):
    clean = _norm_cidrs(rngs)[:5000]
    _atomic_json(CF_SELECTED, {"ts": int(time.time()), "ranges": clean})
    return clean


def gen_ips(count=200, cidrs=None, use_selected=True):
    """انتخاب IP نسخه ۴ از رنج‌ها؛ IP تکی (/32) هم پشتیبانی می‌شود.
    رنج‌های کوچک (تا /24) و IPهای /32 لیست‌های تمیز ۷۵٪ سهم می‌گیرند تا در
    میان رنج‌های بزرگ /13 گم نشوند. برای بقیه، وزن هر رنج جذر تعداد آدرس‌هاست."""
    if not cidrs:
        cidrs = load_selected() if use_selected else []
    if not cidrs:
        cidrs = all_ranges(ipv4_only=True)
    nets = []
    for c in _norm_cidrs(cidrs):
        try:
            n = ipaddress.ip_network(c, strict=False)
        except Exception:
            continue
        if n.version == 4:
            nets.append(n)
    if not nets:
        return []
    small = [n for n in nets if n.num_addresses <= 256]
    big = [n for n in nets if n.num_addresses > 256]

    def pick(pool):
        weights = [max(1.0, n.num_addresses) ** 0.5 for n in pool]
        net = random.choices(pool, weights=weights, k=1)[0]
        if net.num_addresses <= 2:
            return str(net.network_address)
        return str(net.network_address + random.randint(1, net.num_addresses - 2))

    target_small = int(count * 0.75) if small and big else count
    out = set()
    guard = 0
    while len(out) < count and guard < max(200, count * 30):
        guard += 1
        if small and (not big or len(out) < target_small):
            out.add(pick(small))
        else:
            out.add(pick(big))
    return sorted(out)


# ---------- مسیر خروج (مستقیم یا تونل) ----------
SOCKS_HOST = os.environ.get("FG_SOCKS_HOST", "127.0.0.1")
try:
    SOCKS_PORT = int(os.environ.get("FG_SOCKS_PORT") or _cfg_get("SOCKS_PORT", "1080") or 1080)
except Exception:
    SOCKS_PORT = 1080
_ev = os.environ.get("FG_CFSCAN_TUNNEL")
USE_TUNNEL = False if _ev is None else (_ev not in ("0", "false", "no", ""))


def _via(via=None):
    if via is None:
        return "tunnel" if USE_TUNNEL else "direct"
    return "tunnel" if str(via).lower() in ("tunnel", "socks", "xray") else "direct"


def tunnel_ok(timeout=3.0):
    try:
        s = socket.create_connection((SOCKS_HOST, SOCKS_PORT), timeout)
        s.sendall(b"\x05\x01\x00")
        rep = s.recv(2)
        s.close()
        return bool(rep) and rep[0] == 5 and rep[1] == 0
    except Exception:
        return False


def _recv_exact(s, n):
    buf = b""
    while len(buf) < n:
        chunk = s.recv(n - len(buf))
        if not chunk:
            raise OSError("socks closed")
        buf += chunk
    return buf


def _socks_open(ip, port, timeout=4.0):
    s = socket.create_connection((SOCKS_HOST, SOCKS_PORT), timeout)
    try:
        s.settimeout(timeout)
        s.sendall(b"\x05\x01\x00")
        rep = _recv_exact(s, 2)
        if rep[0] != 5 or rep[1] != 0:
            raise OSError("socks auth failed")
        try:
            addr = socket.inet_aton(ip)
            req = b"\x05\x01\x00\x01" + addr + int(port).to_bytes(2, "big")
        except Exception:
            host = ip.encode()
            req = b"\x05\x01\x00\x03" + bytes([len(host)]) + host + int(port).to_bytes(2, "big")
        s.sendall(req)
        rep = _recv_exact(s, 4)
        if rep[0] != 5 or rep[1] != 0:
            raise OSError(f"socks connect failed ({rep[1]})")
        atyp = rep[3]
        if atyp == 1:
            _recv_exact(s, 4 + 2)
        elif atyp == 3:
            n = _recv_exact(s, 1)[0]
            _recv_exact(s, n + 2)
        else:
            _recv_exact(s, 16 + 2)
        return s
    except Exception:
        try:
            s.close()
        except Exception:
            pass
        raise


def _open(ip, port, timeout=4.0, via=None):
    if _via(via) == "tunnel":
        return _socks_open(ip, port, timeout)
    return socket.create_connection((ip, port), timeout)


# ---------- تست‌ها ----------
def tcp_ms(ip, port=443, timeout=2.5, via=None):
    try:
        t0 = time.time()
        s = _open(ip, port, timeout, via)
        s.close()
        return round((time.time() - t0) * 1000, 1)
    except Exception:
        return None


def tls_ms(ip, sni=TEST_HOST, port=443, timeout=4.0, tries=2, via=None):
    """TLS واقعی با اعتبارسنجی گواهی و نام میزبان (تشخیص قطع DPI)."""
    last = None
    for _ in range(max(1, int(tries))):
        try:
            ctx = ssl.create_default_context()
            try:
                ctx.minimum_version = ssl.TLSVersion.TLSv1_2
            except Exception:
                pass
            t0 = time.time()
            sock = _open(ip, port, timeout, via)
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
                            "notAfter": cert.get("notAfter", ""),
                            "tls_version": ss.version() or ""}
        except Exception as ex:
            last = ex
    return {"error": str(last)[:120]}


def _curl_base(via=None):
    """در حالت تونل از SOCKS5 لوکال؛ socks5 (نه hostname) تا --resolve روی IP اعمال شود."""
    if _via(via) == "tunnel":
        return ["--socks5", f"{SOCKS_HOST}:{SOCKS_PORT}"]
    return []


def http_trace(ip, sni=TEST_HOST, port=443, timeout=6, via=None):
    """درخواست /cdn-cgi/trace از IP مشخص: کد وضعیت، Colo، زمان کل."""
    try:
        t0 = time.time()
        r = subprocess.run(
            ["curl", "-s", "--http1.1"] + _curl_base(via) +
            ["--connect-timeout", str(max(2, int(timeout))),
             "--max-time", str(timeout),
             "--resolve", f"{sni}:{port}:{ip}",
             "-A", UA,
             "-w", "\n%{http_code} %{time_total}",
             f"https://{sni}/cdn-cgi/trace"],
            capture_output=True, text=True, timeout=timeout + 5)
        body = r.stdout or ""
        parts = body.strip().rsplit("\n", 1)
        code, total = "", 0.0
        if len(parts) == 2:
            body, tail = parts
            p = tail.split()
            if len(p) >= 2:
                try:
                    code, total = p[0], float(p[1])
                except Exception:
                    code, total = p[0], 0.0
        d = {}
        for line in body.splitlines():
            if "=" in line:
                k, v = line.split("=", 1)
                d[k.strip()] = v.strip()
        out = {"code": code, "sec": round(total, 3),
               "colo": d.get("colo", ""), "loc": d.get("loc", ""),
               "http": d.get("http", ""), "warp": d.get("warp", "")}
        if "error" in r.stderr.lower() and not body:
            out["error"] = (r.stderr or "").strip()[-100:]
        return out
    except Exception as ex:
        return {"error": str(ex)[:100]}


def speed_mbps(ip, sni=SPEED_HOST, port=443, seconds=6, via=None, speed_host=None):
    """سرعت دانلود واقعی از یک IP؛ فقط پاسخ 200/206 پذیرفته می‌شود."""
    host = speed_host or sni
    for size_req, min_ok in ((10000000, 50000), (2000000, 20000)):
        try:
            r = subprocess.run(
                ["curl", "-sS", "-o", os.devnull, "--http1.1"] + _curl_base(via) +
                ["--connect-timeout", "4", "--max-time", str(seconds),
                 "--resolve", f"{host}:{port}:{ip}",
                 "-A", UA,
                 "-w", "SIZE=%{size_download} TIME=%{time_total} CODE=%{http_code}",
                 f"https://{host}/__down?bytes={size_req}"],
                capture_output=True, text=True, timeout=seconds + 12)
            out = r.stdout or ""
            m1 = re.search(r"SIZE=(\d+)", out)
            m2 = re.search(r"TIME=([0-9.]+)", out)
            m3 = re.search(r"CODE=(\d+)", out)
            if not (m1 and m2 and m3):
                continue
            size, sec = float(m1.group(1)), float(m2.group(1))
            code = m3.group(1)
            if code not in ("200", "206") or size < min_ok or sec <= 0:
                continue
            return round((size * 8) / (sec * 1_000_000), 2)
        except Exception:
            continue
    return None


def is_dirty(ip, sni=TEST_HOST, port=443, timeout=6, via=None):
    """بررسی پاسخ ریشه: 403/429/503/1020/بدون‌پاسخ = آلوده."""
    try:
        r = subprocess.run(
            ["curl", "-s", "-o", os.devnull] + _curl_base(via) +
            ["--connect-timeout", "4", "--max-time", str(timeout),
             "--resolve", f"{sni}:{port}:{ip}", "-A", UA,
             "-w", "%{http_code}", f"https://{sni}/"],
            capture_output=True, text=True, timeout=timeout + 4)
        code = (r.stdout or "").strip()
        return code in ("403", "429", "503", "1020", "000", ""), code
    except Exception:
        return True, "000"


# ---------- امتیاز ----------
def score_row(row):
    """امتیاز نهایی: TCP، TLS، HTTP، سرعت، Colo و پایداری."""
    s = 0.0
    if row.get("tcp_ms") is not None:
        s += max(0.0, 30 - min(row["tcp_ms"], 600) / 20)
    if row.get("tls_ms") is not None:
        s += max(0.0, 25 - min(row["tls_ms"], 900) / 36)
    if row.get("http_sec"):
        s += max(0.0, 20 - min(row["http_sec"], 2.0) * 10)
    if row.get("speed_mbps") is not None:
        sp = row["speed_mbps"]
        # زیر ۰٫۵ مگابیت عملاً اتصال مرده است
        s += min(25.0, sp) if sp >= 0.5 else max(0.0, sp - 2)
    if row.get("colo"):
        s += 5
    if row.get("stable") is False:
        s -= 15
    if row.get("dirty"):
        s -= 100
    return round(max(0.0, s), 1)


# ---------- اسکن ----------
def scan(count=120, ports=None, deep=8, timeout=3.0, do_speed=True, progress=None,
         cidrs=None, use_selected=True, via="direct", sni=TEST_HOST,
         concurrency=64, retries=2, speed_seconds=6, min_speed=0.0, stability=True):
    """
    مرحله ۱: TCP روی همه‌ی پورت‌ها (موازی) → مرحله ۲: TLS با SNI واقعی →
    مرحله ۳: trace (Colo/آلودگی) → تست پایداری → سرعت برای «deep» مورد برتر.
    """
    t_start = time.time()
    mode = _via(via)

    def say(m):
        if progress:
            try:
                progress(m)
            except Exception:
                pass

    sni = (sni or TEST_HOST).strip().lower().rstrip(".")
    if not re.match(r"^[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?$", sni):
        sni = TEST_HOST

    clean_ports = []
    for p in (ports or DEFAULT_PORTS):
        try:
            pi = int(p)
        except Exception:
            continue
        if 1 <= pi <= 65535 and pi not in clean_ports:
            clean_ports.append(pi)
    ports = clean_ports[:8] or [443]

    used = _norm_cidrs(cidrs) if cidrs else (load_selected() if use_selected else [])
    if not used:
        used = all_ranges(ipv4_only=True)
    if not any(":" not in c for c in used):
        return {"ok": False, "msg": "هیچ رنج IPv4‌ای انتخاب نشده است", "rows": []}
    try:
        concurrency = max(8, min(128, int(concurrency)))
    except Exception:
        concurrency = 64
    try:
        retries = max(1, min(4, int(retries)))
    except Exception:
        retries = 2
    try:
        timeout = float(timeout)
    except Exception:
        timeout = 3.0
    timeout = max(1.0, min(10.0, timeout))
    deep = max(1, min(20, int(deep)))
    try:
        speed_seconds = max(3, min(20, int(speed_seconds)))
    except Exception:
        speed_seconds = 6
    try:
        min_speed = max(0.0, float(min_speed or 0))
    except Exception:
        min_speed = 0.0

    ips = gen_ips(count, cidrs=used)
    if not ips:
        return {"ok": False, "msg": "IPی برای اسکن ساخته نشد (رنج را بررسی کنید)", "rows": []}
    say(f"{len(ips)} IP از {len(used)} رنج — مسیر: {'تونل Xray' if mode == 'tunnel' else 'مستقیم'} — "
        f"TCP روی {len(ports)} پورت")

    # مرحله ۱: TCP روی ترکیب IP×پورت (موازی)
    pairs = [(ip, p) for ip in ips for p in ports]

    def tcp_job(pair):
        ip, p = pair
        ms = tcp_ms(ip, p, timeout, mode)
        if ms is not None:
            return ip, p, ms
        return None

    best = {}
    done = 0
    with ThreadPoolExecutor(max_workers=concurrency) as ex:
        for r in ex.map(tcp_job, pairs):
            done += 1
            if r:
                ip, p, ms = r
                best.setdefault(ip, []).append((ms, p))
            if progress and done % max(50, concurrency * 2) == 0:
                say(f"TCP: {done}/{len(pairs)} تست — {len(best)} IP پاسخ داد")
    rows = []
    for ip, lst in best.items():
        lst.sort()
        rows.append({"ip": ip, "port": lst[0][1], "tcp_ms": lst[0][0],
                     "open": [(p, ms) for ms, p in lst[:4]]})
    rows.sort(key=lambda r: r["tcp_ms"])
    say(f"{len(rows)} IP پاسخ داد — تست TLS با SNI {sni}")
    if not rows:
        return {"ok": False, "msg": "هیچ IP‌ای پاسخ نداد (فیلترینگ/مسیر را چک کنید)", "rows": []}

    # مرحله ۲: TLS
    def tls_job(r):
        # اگر TLS روی پورت اول رد شد، پورت‌های باز دیگر همان IP هم امتحان می‌شوند
        err = ""
        for p, ms in (r.get("open") or [(r.get("port", 443), r.get("tcp_ms"))]):
            t = tls_ms(r["ip"], sni, p, max(3.5, timeout), retries, mode)
            if isinstance(t, dict) and t.get("ms"):
                r["port"] = p
                if ms is not None:
                    r["tcp_ms"] = ms
                r["tls_ms"] = t["ms"]
                r["cert_cn"] = t.get("cn", "")
                r["tls_version"] = t.get("tls_version", "")
                return r
            err = (t or {}).get("error", "")
        r["tls_ms"] = None
        r["tls_err"] = err
        return r

    top = rows[:max(deep * 3, 24)]
    with ThreadPoolExecutor(max_workers=min(16, concurrency)) as ex:
        top = list(ex.map(tls_job, top))
    alive = [r for r in top if r.get("tls_ms")]
    tried = len(top)
    rounds = 0
    # اگر تعداد سالم کم بود، بقیه IPها را هم TLS کن (فیلترینگ شدید)
    while len(alive) < min(deep * 2, 16) and len(rows) > tried and rounds < 4:
        rest = rows[tried:tried + 60]
        tried += len(rest)
        rounds += 1
        say(f"فقط {len(alive)} IP سالم — تست TLS روی {len(rest)} IP دیگر")
        with ThreadPoolExecutor(max_workers=min(12, concurrency)) as ex:
            rest = list(ex.map(tls_job, rest))
        alive += [r for r in rest if r.get("tls_ms")]
    say(f"{len(alive)} IP با TLS سالم — بررسی Colo و آلودگی")

    # مرحله ۳: trace + آلودگی
    def trace_job(r):
        tr = http_trace(r["ip"], sni, r["port"], max(5, int(timeout) + 2), mode)
        if "error" in tr:
            r["dirty"] = True
            r["dirty_reason"] = "trace_error"
            r["http_code"] = "000"
        else:
            r["colo"] = tr.get("colo", "")
            r["loc"] = tr.get("loc", "")
            r["http_sec"] = tr.get("sec")
            r["http_code"] = tr.get("code", "")
            code = str(tr.get("code") or "")
            if code in ("403", "1020", "429", "503") or not tr.get("colo"):
                r["dirty"] = True
                r["dirty_reason"] = ("http_" + code) if code not in ("200", "204") else "no_colo"
            else:
                r["dirty"] = code not in ("200", "204")
        r["score"] = score_row(r)
        return r

    with ThreadPoolExecutor(max_workers=min(16, concurrency)) as ex:
        alive = list(ex.map(trace_job, alive))
    clean = [r for r in alive if not r.get("dirty")]
    dirty_count = len(alive) - len(clean)
    clean.sort(key=lambda r: -r.get("score", 0))

    # تست پایداری: trace دوباره برای بهترین‌ها (قطعی‌های فیلترینگ را رد می‌کند)
    if stability and clean:
        n_stab = min(len(clean), max(deep * 2, 12))

        def stab_job(r):
            tr = http_trace(r["ip"], sni, r["port"], max(5, int(timeout) + 2), mode)
            ok = ("error" not in tr and str(tr.get("code") or "") in ("200", "204")
                  and bool(tr.get("colo")))
            r["stable"] = ok
            if ok and tr.get("sec"):
                try:
                    r["http_sec"] = round((float(r.get("http_sec") or 0) +
                                           float(tr["sec"])) / 2, 3)
                except Exception:
                    pass
            r["score"] = score_row(r)
            return r

        with ThreadPoolExecutor(max_workers=min(8, concurrency)) as ex:
            clean[:n_stab] = list(ex.map(stab_job, clean[:n_stab]))
        clean.sort(key=lambda r: -r.get("score", 0))

    # سرعت دانلود (موازی)
    if do_speed and clean:
        targets = [r for r in clean[:deep]]
        say(f"سنجش سرعت دانلود برای {len(targets)} IP برتر")
        speed_host = SPEED_HOST if sni in (TEST_HOST, "www.cloudflare.com") else sni

        def sp_job(r):
            r["speed_mbps"] = speed_mbps(r["ip"], sni, r["port"], speed_seconds, mode,
                                         speed_host=speed_host)
            r["score"] = score_row(r)
            return r

        with ThreadPoolExecutor(max_workers=min(4, len(targets))) as ex:
            done_rows = list(ex.map(sp_job, targets))
        by_ip = {r["ip"]: r for r in done_rows}
        clean = [by_ip.get(r["ip"], r) for r in clean]
        clean.sort(key=lambda r: -r.get("score", 0))

    if min_speed > 0:
        clean = [r for r in clean if (r.get("speed_mbps") or 0) >= min_speed]
    clean.sort(key=lambda r: -r.get("score", 0))
    for i, r in enumerate(clean):
        r["rank"] = i + 1

    for r in clean:
        r.pop("open", None)
    out = {"ok": bool(clean) or bool(alive), "ts": int(time.time()),
           "via": mode, "sni": sni, "ports": ports,
           "tested": len(ips), "answered": len(rows),
           "tls_ok": len(alive), "clean": len(clean), "dirty_count": dirty_count,
           "rows": clean[:80], "best": clean[0] if clean else None,
           "elapsed": round(time.time() - t_start, 1),
           "ranges_used": len(used), "ranges_selected": len(load_selected()),
           "ranges_source": ranges()[1], "ranges_list": used[:400],
           "msg": "" if clean else "IP سالمی پیدا نشد؛ SNI/پورت/رنج را عوض کنید"}
    if not clean:
        out["ok"] = False
    try:
        _atomic_json(RESULT, out)
    except Exception:
        pass
    say("پایان اسکن")
    return out


def save_result(r):
    return _atomic_json(RESULT, r)


def cached():
    try:
        with open(RESULT, encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return {"ok": False, "rows": [], "msg": "هنوز اسکنی انجام نشده"}


def recommend_hosts(limit=5):
    c = cached()
    return [{"ip": r["ip"], "port": r.get("port", 443),
             "score": r.get("score", 0), "colo": r.get("colo", ""),
             "speed_mbps": r.get("speed_mbps")}
            for r in (c.get("rows") or [])[:limit]]


def _worker_main():
    """اجرای اسکن در پروسه‌ی جدا (fg-root آن را با کاربر fgscan اجرا می‌کند)."""
    import sys
    try:
        req = json.load(sys.stdin)
        if not isinstance(req, dict):
            req = {}
    except Exception as ex:
        print(json.dumps({"ok": False, "msg": f"ورودی نامعتبر: {ex}", "rows": []},
                         ensure_ascii=False))
        return 1

    def prog(m):
        print(m, file=sys.stderr, flush=True)

    try:
        r = scan(count=int(req.get("count", 120) or 120),
                 ports=req.get("ports"),
                 deep=int(req.get("deep", 8) or 8),
                 timeout=float(req.get("timeout", 3.0) or 3.0),
                 do_speed=bool(req.get("do_speed", True)),
                 progress=prog,
                 cidrs=req.get("cidrs") or None,
                 via=req.get("via", "direct"),
                 sni=req.get("sni", TEST_HOST) or TEST_HOST,
                 concurrency=int(req.get("concurrency", 64) or 64),
                 retries=int(req.get("retries", 2) or 2),
                 speed_seconds=int(req.get("speed_seconds", 6) or 6),
                 min_speed=float(req.get("min_speed", 0) or 0))
    except Exception as ex:
        print(json.dumps({"ok": False, "msg": str(ex)[:300], "rows": []}, ensure_ascii=False))
        return 1
    print(json.dumps(r, ensure_ascii=False))
    return 0 if r.get("ok") else 2


if __name__ == "__main__":
    import sys
    cmd = sys.argv[1] if len(sys.argv) > 1 else "scan"
    if cmd == "worker":
        sys.exit(_worker_main())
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
