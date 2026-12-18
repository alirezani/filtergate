#!/usr/bin/env python3
# ============================================================
#  FilterGate - اسکن IP تمیز کلودفلر
#  فراتر از پینگ: TLS handshake، سرعت دانلود، تاخیر واقعی HTTP،
#  تشخیص Colo (مرکز داده)، بررسی آلودگی (CAPTCHA/403) و رتبه‌بندی.
#  مسیر: /opt/filtergate/lib/cfscan.py
#  منابع رایگان: لیست رسمی CIDRهای کلودفلر (cloudflare.com/ips-v4)
# ============================================================
import os, re, json, time, socket, ssl, random, subprocess, ipaddress
from concurrent.futures import ThreadPoolExecutor

BASE = "/opt/filtergate"
RESULT = os.environ.get("FG_CFSCAN_FILE") or f"{BASE}/cfscan.json"
CF_V4 = "https://www.cloudflare.com/ips-v4"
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


# ---------- ابزار ----------
def _http_get(url, timeout=25):
    import urllib.request
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read().decode("utf-8", "ignore")


def ranges():
    """CIDRهای فعلی کلودفلر (کش می‌شود؛ در نبود اینترنت از لیست پیش‌فرض)"""
    cache = os.environ.get("FG_CF_RANGES") or f"{BASE}/cf_ranges.json"
    try:
        d = json.load(open(cache, encoding="utf-8"))
        if time.time() - d.get("ts", 0) < 86400 * 7 and d.get("v4"):
            return d["v4"], "cache"
    except Exception:
        pass
    try:
        txt = _http_get(CF_V4, timeout=20)
        v4 = [l.strip() for l in txt.splitlines() if re.match(r"^\d+\.\d+\.\d+\.\d+/\d+$", l.strip())]
        if v4:
            json.dump({"ts": int(time.time()), "v4": v4}, open(cache, "w"))
            return v4, "online"
    except Exception:
        pass
    return DEFAULT_RANGES, "builtin"


def gen_ips(count=200, cidrs=None):
    """انتخاب تصادفی IP از رنج‌های کلودفلر (با وزن به رنج‌های پرکاربرد)"""
    cidrs = cidrs or ranges()[0]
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
        out.add(str(net.network_address + n))
    return sorted(out)


# ---------- تست‌ها ----------
def tcp_ms(ip, port=443, timeout=2.5):
    try:
        t0 = time.time()
        s = socket.create_connection((ip, port), timeout)
        s.close()
        return round((time.time() - t0) * 1000, 1)
    except Exception:
        return None


def tls_ms(ip, sni="cloudflare.com", port=443, timeout=4.0):
    """TLS handshake واقعی + بررسی اعتبار گواهی"""
    try:
        ctx = ssl.create_default_context()
        t0 = time.time()
        with socket.create_connection((ip, port), timeout) as sock:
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
        return {"error": str(ex)[:120]}


def http_trace(ip, sni="cloudflare.com", port=443, timeout=6):
    """درخواست /cdn-cgi/trace از IP مشخص: کد وضعیت، Colo، زمان کل، آلودگی"""
    try:
        t0 = time.time()
        r = subprocess.run(
            ["curl", "-s", "--max-time", str(timeout), "--resolve", f"{sni}:{port}:{ip}",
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
            ["curl", "-sS", "-o", os.devnull, "--max-time", str(seconds),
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
        # هم سرعت واقعی را نشان می‌دهند (حداقل ۲۰ کیلوبایت = اتصال زنده)
        if size > 20000 and sec > 0:
            return round((size * 8) / (sec * 1_000_000), 2)
    except Exception:
        pass
    return None


def is_dirty(ip, sni="cloudflare.com", port=443, timeout=6):
    """آلودگی: پاسخ 403/1020/CAPTCHA یا عدم پاسخ trace"""
    try:
        r = subprocess.run(
            ["curl", "-s", "-o", "/dev/null", "--max-time", str(timeout),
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
def scan(count=100, ports=None, deep=8, timeout=2.5, do_speed=True, progress=None):
    """
    مرحله ۱: TCP روی پورت‌ها → مرحله ۲: TLS برای بهترین‌ها →
    مرحله ۳: trace (Colo/آلودگی) → مرحله ۴: سرعت برای «deep» مورد برتر
    """
    ports = ports or [443]
    ips = gen_ips(count)
    rows = []
    if progress:
        progress(f"{len(ips)} IP انتخاب شد — تست TCP روی پورت {','.join(map(str, ports))}")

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

    with ThreadPoolExecutor(max_workers=16) as ex:
        top = list(ex.map(tls_job, top))
    alive = [r for r in top if r.get("tls_ms")]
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
