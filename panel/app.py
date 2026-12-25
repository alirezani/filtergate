#!/usr/bin/env python3
# ============================================================
#  FilterGate Web Panel
#  مسیر: /opt/filtergate/panel/app.py
# ============================================================
import os, sys, json, subprocess, time, re, secrets, threading, shutil, hashlib
from functools import wraps
from flask import Flask, request, session, redirect, render_template, jsonify
from urllib.parse import urlsplit
from werkzeug.security import check_password_hash, generate_password_hash

BASE     = "/opt/filtergate"
sys.path.insert(0, f"{BASE}/lib")
import priv

AUTH     = f"{BASE}/panel_auth.json"
CFG_FILE = f"{BASE}/config.env"
LOGDIR   = f"{BASE}/logs"
CLIENTS  = f"{BASE}/clients"
SECRET   = f"{BASE}/panel_secret"

os.makedirs(LOGDIR, exist_ok=True)
os.makedirs(CLIENTS, exist_ok=True)

try:
    import xray_manager as xm
except Exception as ex:          # هسته هنوز نصب نشده
    xm = None
    print("xray_manager import failed:", ex, file=sys.stderr)

try:
    import net_manager as nm
except Exception as ex:
    nm = None
    print("net_manager import failed:", ex, file=sys.stderr)

try:
    import vpn_manager as vm
except Exception as ex:
    vm = None
    print("vpn_manager import failed:", ex, file=sys.stderr)

def _opt(name):
    try:
        return __import__(name)
    except Exception as ex:
        print(f"{name} import failed: {ex}", file=sys.stderr)
        return None

limits   = _opt("limits")
backup   = _opt("backup")
security = _opt("security")
notifier = _opt("notifier")
pupdate  = _opt("panel_update")
history  = _opt("history")
i18n     = _opt("i18n")
ddns     = _opt("ddns")
cfscan   = _opt("cfscan")
egress   = _opt("egress")

# ---- secret ----
if os.path.exists(SECRET):
    app_secret = open(SECRET, "rb").read()
else:
    app_secret = secrets.token_bytes(32)
    open(SECRET, "wb").write(app_secret)
    os.chmod(SECRET, 0o600)

app = Flask(__name__)
app.secret_key = app_secret
# کوکی Secure مطابق تنظیم TLS پنل؛ HttpOnly و SameSite=Lax همیشه فعال‌اند.
_panel_https = False
try:
    for _line in open(CFG_FILE, encoding="utf-8"):
        if _line.strip().startswith("PANEL_HTTPS="):
            _panel_https = _line.strip().split("=", 1)[1].strip() == "1"
            break
except OSError:
    pass
app.config.update(
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SECURE=_panel_https,
    SESSION_COOKIE_NAME="filtergate_session",
)

DIRECT_FLAG = f"{BASE}/direct_mode"
STOPPED_FLAG = f"{BASE}/core_stopped"
# در حالت مستقیم هیچ خروجی‌ای نباید فعال شود
_PROXY_ACTIONS = re.compile(
    r"^/api/(links/[^/]+/activate|outbounds/auto|core/(start|restart)|psiphon/(start|restart|region|edge)"
    r"|cfscan/apply|warp/apply|vpn/[^/]+/up)$")

@app.before_request
def _csrf_and_direct_mode_guard():
    # همه‌ی POSTهای پنل فقط از origin خود پنل پذیرفته شوند. این کنترل برای
    # فرم ورود هم فعال است و به کتابخانه‌ی جانبی نیاز ندارد.
    if request.method == "POST":
        origin = request.headers.get("Origin", "")
        referer = request.headers.get("Referer", "")
        candidate = origin or referer
        if not candidate:
            return jsonify(ok=False, msg="درخواست بدون Origin/Referer پذیرفته نیست"), 403
        try:
            parsed = urlsplit(candidate)
            if parsed.netloc.lower() != request.host.lower() or parsed.scheme not in ("http", "https"):
                return jsonify(ok=False, msg="درخواست بین‌دامنه‌ای مسدود شد"), 403
        except Exception:
            return jsonify(ok=False, msg="Origin نامعتبر است"), 403

    if (request.method == "POST" and session.get("user") and os.path.exists(DIRECT_FLAG)
            and _PROXY_ACTIONS.match(request.path)):
        return jsonify(ok=False, msg="حالت «اینترنت مستقیم» روشن است؛ اول آن را خاموش کنید"), 409


# ============================================================
#  helpers
# ============================================================
def env():
    d = {}
    try:
        for line in open(CFG_FILE):
            line = line.strip()
            if line and not line.startswith("#") and "=" in line:
                k, v = line.split("=", 1)
                d[k.strip()] = v.strip()
    except FileNotFoundError:
        pass
    return d

ALLOWED_SUDO = {
    "start_core":   ["/bin/systemctl", "start", "filtergate-xray"],
    "stop_core":    ["/bin/systemctl", "stop", "filtergate-xray"],
    "restart_core": ["/bin/systemctl", "restart", "filtergate-xray"],
    "status_core":  ["/bin/systemctl", "is-active", "filtergate-xray"],
    "start_psi":    ["/bin/systemctl", "start", "filtergate-psiphon"],
    "stop_psi":     ["/bin/systemctl", "stop", "filtergate-psiphon"],
    "restart_psi":  ["/bin/systemctl", "restart", "filtergate-psiphon"],
    "status_psi":   ["/bin/systemctl", "is-active", "filtergate-psiphon"],
    "restart_dns":  ["/bin/systemctl", "restart", "dnsmasq"],
    "restart_rs":   ["/bin/systemctl", "restart", "redsocks"],
    "net_setup":    ["/opt/filtergate/setup-net.sh"],
    "ap_restart":   ["/bin/systemctl", "restart", "hostapd"],
    "ap_stop":      ["/bin/systemctl", "stop", "hostapd"],
    "ap_start":     ["/bin/systemctl", "start", "hostapd"],
    "ap_status":    ["/bin/systemctl", "is-active", "hostapd"],
    "detect_net":   ["/opt/filtergate/detect-net.sh", "--apply"],
    "dhcp_restart": ["/bin/systemctl", "restart", "dnsmasq"],
    "ddns_restart": ["/bin/systemctl", "restart", "filtergate-ddns"],
    "power_schedule": ["/opt/filtergate/power.sh"],
    "power_cancel":   ["/opt/filtergate/power.sh", "cancel"],
}

def sudo_run(key, timeout=30):
    if key not in ALLOWED_SUDO:
        raise ValueError(f"دستور مجاز نیست: {key}")
    try:
        return subprocess.run(["sudo", "-n"] + ALLOWED_SUDO[key],
                              capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return subprocess.CompletedProcess([], 124, "", "timeout")
    except Exception as ex:
        return subprocess.CompletedProcess([], 1, "", str(ex))

def run(cmd_list, timeout=10):
    try:
        return subprocess.run(cmd_list, capture_output=True, text=True, timeout=timeout)
    except Exception as ex:
        return subprocess.CompletedProcess([], 1, "", str(ex))

def _int(v, default, lo=None, hi=None):
    """تبدیل امن ورودی به عدد صحیح با محدوده؛ ورودی خراب خطای ۵۰۰ نمی‌دهد."""
    try:
        n = int(v)
    except Exception:
        n = default
    if lo is not None:
        n = max(lo, n)
    if hi is not None:
        n = min(hi, n)
    return n

def _auth_stamp():
    """اثر انگشت فایل کاربران: با تغییر/حذف کاربر یا رمز، نشست‌های قبلی باطل می‌شوند."""
    try:
        return hashlib.sha256(open(AUTH, "rb").read()).hexdigest()[:16]
    except Exception:
        return ""


def login_required(f):
    @wraps(f)
    def w(*a, **k):
        if not session.get("user"):
            return redirect("/login")
        if session.get("auth_stamp") != _auth_stamp():
            session.clear()
            return redirect("/login")
        return f(*a, **k)
    return w

def load_users():
    try:
        return json.load(open(AUTH))
    except Exception:
        return {}

def save_users(u):
    json.dump(u, open(AUTH, "w"))
    try:
        os.chmod(AUTH, 0o600)   # هش رمزها
    except Exception:
        pass

def core_required(f):
    @wraps(f)
    def w(*a, **k):
        if xm is None:
            return jsonify(ok=False, msg="ماژول مدیریت هسته بارگذاری نشده"), 500
        return f(*a, **k)
    return w

def vpn_required(f):
    @wraps(f)
    def w(*a, **k):
        if vm is None:
            return jsonify(ok=False, msg="ماژول VPN بارگذاری نشده"), 500
        return f(*a, **k)
    return w

def net_required(f):
    @wraps(f)
    def w(*a, **k):
        if nm is None:
            return jsonify(ok=False, msg="ماژول شبکه بارگذاری نشده"), 500
        return f(*a, **k)
    return w

# ============================================================
#  auth
# ============================================================
def _client_ip():
    # X-Forwarded-For فقط وقتی پذیرفته می‌شود که TRUST_PROXY=1 باشد و درخواست از
    # پروکسی محلی آمده باشد؛ وگرنه با هدر جعلی قفل ورود دور می‌خورد.
    peer = request.remote_addr or "0.0.0.0"
    if peer in ("127.0.0.1", "::1") and env().get("TRUST_PROXY", "0") == "1":
        xf = request.headers.get("X-Forwarded-For", "")
        if xf:
            return xf.split(",")[0].strip()
    return peer


@app.route("/login", methods=["GET", "POST"])
def login():
    ip = _client_ip()
    if request.method == "POST":
        # --- قفل پس از تلاش‌های ناموفق ---
        if security:
            st = security.check(ip)
            if st.get("locked"):
                return render_template("index.html", login=True,
                                       lang=session.get("lang", "fa"),
                                       t=(i18n.strings(session.get("lang", "fa")) if i18n else {}),
                                       dir=(i18n.direction(session.get("lang", "fa")) if i18n else "rtl"),
                                       error=f"ورود قفل است — {st['seconds']} ثانیه صبر کنید")

        u = request.form.get("username", "").strip()
        p = request.form.get("password", "")
        users = load_users()
        if u in users and check_password_hash(users[u], p):
            session.clear()  # چرخش session برای جلوگیری از session fixation
            session["user"] = u
            session["auth_stamp"] = _auth_stamp()
            if security:
                security.success(ip)
                security.audit("login_ok", f"user={u} ip={ip}")
            return redirect("/")

        left = ""
        if security:
            r = security.fail(ip, u)
            security.audit("login_fail", f"user={u} ip={ip}")
            left = f" — {r['left']} تلاش باقی مانده" if not r.get("locked") \
                   else f" — {r['seconds']} ثانیه قفل شد"
        lang = session.get("lang", "fa")
        return render_template("index.html", login=True,
                               lang=lang,
                               t=(i18n.strings(lang) if i18n else {}),
                               dir=(i18n.direction(lang) if i18n else "rtl"),
                               error=(i18n.get("login.error", lang) if i18n
                                      else "نام کاربری یا رمز اشتباه است") + left)
    lang = session.get("lang", "fa")
    return render_template("index.html", login=True, lang=lang,
                           t=(i18n.strings(lang) if i18n else {}),
                           dir=(i18n.direction(lang) if i18n else "rtl"))

@app.route("/api/mode", methods=["GET", "POST"])
@login_required
def api_mode():
    if request.method == "POST":
        d = request.get_json(silent=True)
        if not isinstance(d, dict) or not isinstance(d.get("direct"), bool):
            return jsonify(ok=False, msg="مقدار direct لازم است"), 400
        r = priv.call("direct", "on" if d["direct"] else "off", timeout=110)
        if security:
            security.audit("direct_mode", f"on={d['direct']} rc={r.returncode} user={session.get('user')}")
        if r.returncode != 0:
            return jsonify(ok=False, direct=os.path.exists(DIRECT_FLAG),
                           msg=(r.stderr or r.stdout or "ناموفق").strip()[-300:]), 500
    return jsonify(ok=True, direct=os.path.exists(DIRECT_FLAG))

@app.route("/logout", methods=["POST"])
def logout():
    session.clear()
    return jsonify(ok=True)

@app.route("/")
@login_required
def index():
    lang = session.get("lang", "fa")
    return render_template("index.html", login=False, cfg=env(),
                           user=session["user"], lang=lang,
                           t=(i18n.strings(lang) if i18n else {}),
                           dir=(i18n.direction(lang) if i18n else "rtl"))

# ============================================================
#  API: status / traffic / system
# ============================================================
_state = {"t": 0, "rx": 0, "tx": 0}

@app.route("/api/status")
@login_required
def api_status():
    e   = env()
    wan = e.get("WAN_IF", "eth0")
    def rb(d):
        try: return int(open(f"/sys/class/net/{wan}/statistics/{d}_bytes").read())
        except Exception: return 0
    rx, tx = rb("rx"), rb("tx")
    now = time.time()
    rate = {"rx": 0, "tx": 0}
    if _state["t"]:
        dt = max(now - _state["t"], 0.1)
        rate["rx"] = max(0, (rx - _state["rx"]) / dt)
        rate["tx"] = max(0, (tx - _state["tx"]) / dt)
    _state.update(t=now, rx=rx, tx=tx)
    st = sudo_run("status_core").stdout.strip()
    return jsonify(status=st, rx=rx, tx=tx, rate=rate,
                   links=run(["ip", "-br", "addr"]).stdout)

def _cpu_times():
    """خواندن /proc/stat (total, idle)"""
    try:
        with open("/proc/stat", encoding="utf-8") as f:
            parts = f.readline().split()
        vals = [int(x) for x in parts[1:]]
        idle = vals[3] + (vals[4] if len(vals) > 4 else 0)
        return sum(vals), idle
    except Exception:
        return 0, 0

_CPU_LAST = {"t": 0, "i": 0}


def cpu_percent():
    """درصد مصرف CPU با مقایسه دو نمونه"""
    t1, i1 = _cpu_times()
    if t1 == 0:
        return 0.0
    lt, li = _CPU_LAST["t"], _CPU_LAST["i"]
    _CPU_LAST["t"], _CPU_LAST["i"] = t1, i1
    if lt == 0:
        # نمونه اول: مقدار لحظه‌ای بر اساس از ابتدای بوت
        return round(max(0.0, min(100.0, (1 - i1 / t1) * 100)), 1)
    dt, di = t1 - lt, i1 - li
    if dt <= 0:
        return 0.0
    return round(max(0.0, min(100.0, (1 - di / dt) * 100)), 1)


def mem_info():
    """اطلاعات حافظه از /proc/meminfo"""
    out = {}
    try:
        with open("/proc/meminfo", encoding="utf-8") as f:
            for line in f:
                k, _, v = line.partition(":")
                out[k.strip()] = int(v.strip().split()[0]) * 1024
    except Exception:
        pass
    total = out.get("MemTotal", 0)
    avail = out.get("MemAvailable", out.get("MemFree", 0))
    used = max(0, total - avail)
    swap_total = out.get("SwapTotal", 0)
    swap_free = out.get("SwapFree", 0)
    pct = round((used / total) * 100, 1) if total else 0.0
    return {
        "total": total, "used": used, "available": avail,
        "percent": pct,
        "swap_total": swap_total,
        "swap_used": max(0, swap_total - swap_free),
    }


def load_avg():
    try:
        with open("/proc/loadavg", encoding="utf-8") as f:
            return [float(x) for x in f.read().split()[:3]]
    except Exception:
        return [0.0, 0.0, 0.0]


def cpu_temp():
    """دمای CPU از sensors یا /sys/class/thermal"""
    import glob
    for p in glob.glob("/sys/class/thermal/thermal_zone*/temp"):
        try:
            v = int(open(p, encoding="utf-8").read().strip())
            if v > 1000:
                v = v / 1000.0
            if 0 < v < 150:
                return round(v, 1)
        except Exception:
            pass
    for p in glob.glob("/sys/class/hwmon/hwmon*/temp*_input"):
        try:
            v = int(open(p, encoding="utf-8").read().strip()) / 1000.0
            if 0 < v < 150:
                return round(v, 1)
        except Exception:
            pass
    return None


def net_rate():
    """نرخ لحظه‌ای WAN (بایت بر ثانیه) با دو نمونه"""
    e = env()
    wan = e.get("WAN_IF", "eth0")

    def rb(d):
        try:
            return int(open(f"/sys/class/net/{wan}/statistics/{d}_bytes").read())
        except Exception:
            return 0

    now = time.time()
    rx, tx = rb("rx_bytes"), rb("tx_bytes")
    last = NET_LAST.get("t")
    prx, ptx = NET_LAST.get("rx", rx), NET_LAST.get("tx", tx)
    NET_LAST.update(t=now, rx=rx, tx=tx)
    if not last:
        return {"rx": 0, "tx": 0, "rx_total": rx, "tx_total": tx, "wan": wan}
    dt = max(0.001, now - last)
    return {
        "rx": max(0, int((rx - prx) / dt)),
        "tx": max(0, int((tx - ptx) / dt)),
        "rx_total": rx, "tx_total": tx, "wan": wan,
    }


NET_LAST = {}


@app.route("/api/system/stats")
@login_required
def api_system_stats():
    m = mem_info()
    la = load_avg()
    return jsonify(
        cpu  = cpu_percent(),
        cores = os.cpu_count() or 1,
        mem  = m,
        load = la,
        temp = cpu_temp(),
    )


@app.route("/api/system/update", methods=["GET", "POST"])
@login_required
def api_system_update():
    """آپدیت سیستم‌عامل (apt/dnf/pacman)"""
    if request.method == "GET":
        return jsonify(available = _pkg_updates(), manager = _pkg_manager(),
                       last_check = UPDATE_STATE.get("last", ""),
                       running = UPDATE_STATE.get("running", False),
                       log = (UPDATE_STATE.get("log") or "")[-4000:])
    d = request.get_json(force=True) or {}
    action = d.get("action", "check")
    if action == "check":
        return jsonify(available = _pkg_updates(force=True), manager = _pkg_manager())
    if action == "upgrade":
        return jsonify(_do_upgrade(d.get("core", True), d.get("full", False)))
    return jsonify(ok=False, msg="action نامعتبر"), 400


UPDATE_STATE = {"running": False, "log": "", "last": ""}


def _pkg_manager():
    for m in ("apt-get", "dnf", "yum", "pacman"):
        if shutil.which(m):
            return m
    return ""


def _pkg_updates(force=False):
    """تعداد بسته‌های قابل آپدیت (با کش ۵ دقیقه‌ای تا هر GET سیستم را کند نکند)"""
    mgr = _pkg_manager()
    if not mgr:
        return 0
    now = time.time()
    if not force and "avail" in UPDATE_STATE and now - UPDATE_STATE.get("avail_ts", 0) < 300:
        return UPDATE_STATE["avail"]
    n = 0
    try:
        if mgr == "apt-get":
            r = run(["apt-get", "-s", "-o", "Debug::NoLocking=1", "upgrade"],
                    timeout=90)
            n = sum(1 for l in r.stdout.splitlines() if l.startswith("Inst "))
        elif mgr in ("dnf", "yum"):
            r = run([mgr, "check-update"], timeout=90)
            n = sum(1 for l in r.stdout.splitlines()
                    if l and not l.startswith(("Loaded", "Last", "Security", " ")))
        elif mgr == "pacman":
            r = run(["pacman", "-Qu"], timeout=60)
            n = len([l for l in r.stdout.splitlines() if l.strip()])
    except Exception:
        n = 0
    UPDATE_STATE["avail"] = n
    UPDATE_STATE["avail_ts"] = now
    return n


def _do_upgrade(core=True, full=False):
    """اجرای آپدیت — در پس‌زمینه"""
    if UPDATE_STATE.get("running"):
        return {"ok": False, "msg": "آپدیت دیگری در حال اجراست"}
    mgr = _pkg_manager()
    if not mgr:
        return {"ok": False, "msg": "مدیر بسته پیدا نشد"}

    cmd = priv.argv("pkg-upgrade")

    def worker():
        UPDATE_STATE["running"] = True
        UPDATE_STATE["log"] = ""
        try:
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=900)
            UPDATE_STATE["log"] = (r.stdout or "")[-6000:] + (r.stderr or "")[-2000:]
            UPDATE_STATE["ok"] = (r.returncode == 0)
        except Exception as ex:
            UPDATE_STATE["log"] = f"خطا: {ex}"
            UPDATE_STATE["ok"] = False
        finally:
            UPDATE_STATE["running"] = False
            UPDATE_STATE["last"] = time.strftime("%Y-%m-%d %H:%M:%S")

    threading.Thread(target=worker, daemon=True).start()
    return {"ok": True, "msg": "آپدیت در حال اجرا — چند دقیقه طول می‌کشد"}


@app.route("/api/ping/free", methods=["POST"])
@login_required
def api_ping_free():
    """پینگ آزاد: آدرس یا دامنه دلخواه"""
    d = request.get_json(force=True) or {}
    host = (d.get("host") or "").strip()
    count = _int(d.get("count"), 4, 1, 20)
    if not host:
        return jsonify(ok=False, msg="آدرس لازم است"), 400

    # اگر آدرس وب بود، دامنه را استخراج کن (اول این کار، بعد از اعتبارسنجی)
    m = re.match(r"^(?:https?|ftp)://([^/:]+)", host)
    if m:
        host = m.group(1)
    if host.startswith("-") or not re.match(r"^[A-Za-z0-9_.:\-\[\]]+$", host):
        return jsonify(ok=False, msg="آدرس نامعتبر"), 400

    r = run(["ping", "-c", str(count), "-W", "3", host], timeout=count * 4 + 8)
    out = r.stdout or ""
    ms = re.findall(r"time[=<]\s*([0-9.]+)", out)
    vals = [float(x) for x in ms if x]
    st = re.search(r"([0-9]+) received", out)
    recv = int(st.group(1)) if st else 0
    stats = re.search(r"min/avg/max[^=]*=\s*([0-9.]+)/([0-9.]+)/([0-9.]+)", out)
    loss = 100.0
    if "/" in out and "packet loss" in out:
        lm = re.search(r"([0-9.]+)% packet loss", out)
        loss = float(lm.group(1)) if lm else 100.0
    return jsonify(
        ok = recv > 0,
        host = host,
        sent = count,
        received = recv,
        loss = loss,
        min_ms = float(stats.group(1)) if stats else (min(vals) if vals else None),
        avg_ms = float(stats.group(2)) if stats else (round(sum(vals) / len(vals), 2) if vals else None),
        max_ms = float(stats.group(3)) if stats else (max(vals) if vals else None),
        raw = out[-700:] or (r.stderr or "")[-200:],
    )


@app.route("/api/system")
@login_required
def api_system():
    e = env()
    return jsonify(
        uptime    = run(["uptime", "-p"]).stdout.strip(),
        core      = run(["systemctl", "is-active", "filtergate-xray"]).stdout.strip(),
        psiphon   = run(["systemctl", "is-active", "filtergate-psiphon"]).stdout.strip(),
        redsocks  = run(["systemctl", "is-active", "redsocks"]).stdout.strip(),
        dns       = run(["systemctl", "is-active", "dnsmasq"]).stdout.strip(),
        wan       = e.get("WAN_IF", ""),
        lan       = e.get("LAN_IF", ""),
        lan_ip    = e.get("LAN_IP", ""),
        core_type = e.get("CORE", "xray"),
    )

_hist = []
@app.route("/api/traffic")
@login_required
def api_traffic():
    e   = env()
    wan = e.get("WAN_IF", "eth0")
    def rb(d):
        try: return int(open(f"/sys/class/net/{wan}/statistics/{d}_bytes").read())
        except Exception: return 0
    now, r, t = time.time(), rb("rx"), rb("tx")
    _hist.append((now, r, t))
    del _hist[:-60]
    pts = []
    for i in range(1, len(_hist)):
        t0, r0, x0 = _hist[i-1]; t1, r1, x1 = _hist[i]
        dt = max(t1 - t0, 0.1)
        pts.append({"t": t1,
                    "rx": max(0, (r1 - r0) / dt),
                    "tx": max(0, (x1 - x0) / dt)})
    return jsonify(points=pts)

# ============================================================
#  API: هسته Xray
# ============================================================
@app.route("/api/core/status")
@login_required
@core_required
def api_core_status():
    st = xm.status()
    try:
        st["assets_ready"] = xm.assets_ready()
    except Exception:
        st["assets_ready"] = None
    return jsonify(st)

@app.route("/api/core/geodata", methods=["POST"])
@login_required
@core_required
def api_core_geodata():
    """دانلود/بازسازی geoip.dat و geosite.dat — خطای
    «failed to open geoip.dat» با همین رفع می‌شود."""
    return jsonify(xm.ensure_geodata(force=True))

@app.route("/api/core/update", methods=["POST"])
@login_required
@core_required
def api_core_update():
    force = bool((request.get_json(silent=True) or {}).get("force"))
    r = xm.install_or_update(force=force)
    if r.get("ok") and r.get("updated"):
        sudo_run("restart_core", timeout=40)
    return jsonify(r)

@app.route("/api/core/<action>", methods=["POST"])
@login_required
def api_core_action(action):
    m = {"start": "start_core", "stop": "stop_core", "restart": "restart_core"}
    if action not in m:
        return jsonify(ok=False, msg="دستور نامعتبر"), 400
    try:
        r = sudo_run(m[action], timeout=45)
    except ValueError as ex:
        return jsonify(ok=False, msg=str(ex)), 403
    if r.returncode == 0:
        if action == "stop":
            open(STOPPED_FLAG, "w").close()
        elif os.path.exists(STOPPED_FLAG):
            os.remove(STOPPED_FLAG)
    return jsonify(ok=(r.returncode == 0), msg=(r.stderr or r.stdout).strip()[:500])

@app.route("/api/psiphon/<action>", methods=["POST"])
@login_required
def api_psiphon(action):
    m = {"start": "start_psi", "stop": "stop_psi", "restart": "restart_psi"}
    if action not in m:
        return jsonify(ok=False, msg="دستور نامعتبر"), 400
    try:
        r = sudo_run(m[action], timeout=60)
    except ValueError as ex:
        return jsonify(ok=False, msg=str(ex)), 403
    return jsonify(ok=(r.returncode == 0), msg=(r.stderr or r.stdout).strip()[:500])

# ============================================================
#  API: لینک‌ها
# ============================================================
@app.route("/api/links", methods=["GET", "POST"])
@login_required
@core_required
def api_links():
    if request.method == "GET":
        items = xm.load_links()
        act = xm.active_outbound() or {}
        for i in items:
            i["active"] = (i.get("id") == act.get("id"))

        # ---------- فیلتر و جستجو ----------
        q = (request.args.get("q") or "").strip().lower()
        proto = (request.args.get("proto") or "").strip().lower()
        alive = (request.args.get("alive") or "").strip()
        src = (request.args.get("source") or "").strip()

        if proto and proto != "all":
            items = [i for i in items if (i.get("protocol") or "").lower() == proto]
        if alive == "yes":
            items = [i for i in items if i.get("ping_ms") is not None]
        elif alive == "no":
            items = [i for i in items if i.get("ping_ms") is None]
        if src == "sub":
            items = [i for i in items if str(i.get("source", "")).startswith("sub")]
        elif src == "manual":
            items = [i for i in items if i.get("source") == "manual"]
        if q:
            def hit(i):
                blob = " ".join(str(i.get(k, "")) for k in
                                ("name", "host", "protocol", "remark", "source", "port"))
                return q in blob.lower()
            items = [i for i in items if hit(i)]

        # ---------- مرتب‌سازی ----------
        sort = (request.args.get("sort") or "ping").strip()
        if sort == "name":
            items.sort(key=lambda i: (i.get("name") or "").lower())
        elif sort == "proto":
            items.sort(key=lambda i: (i.get("protocol") or "", i.get("name") or ""))
        elif sort == "new":
            items.sort(key=lambda i: str(i.get("id", "")), reverse=True)
        else:   # ping
            items.sort(key=lambda i: (i.get("ping_ms") is None,
                                      i.get("ping_ms") or 99999))

        return jsonify(items)

    d = request.get_json(force=True) or {}
    text = (d.get("text") or "").strip()
    if not text:
        return jsonify(ok=False, msg="لینک یا متن ساب‌اسکرایب لازم است"), 400
    # اگر چند خط است، به عنوان ساب‌اسکرایب پارس شود
    parsed = []
    for ln in text.splitlines():
        ln = ln.strip()
        if not ln:
            continue
        p = xm.parse_any_link(ln)
        if p:
            parsed.append(p)
    if not parsed:
        parsed = xm.parse_subscription(text)
    if not parsed:
        return jsonify(ok=False, msg="هیچ لینک معتبری پیدا نشد"), 400
    n = xm.add_links(parsed)
    return jsonify(ok=True, added=n, total=len(xm.load_links()))

@app.route("/api/links/<link_id>", methods=["DELETE"])
@login_required
@core_required
def api_link_delete(link_id):
    r = xm.delete_link(link_id)
    if r.get("ok") and r.get("was_active"):
        # خروجی فعال حذف شد؛ هسته باید با کانفیگ خالی دوباره بالا بیاید
        sudo_run("restart_core", timeout=45)
    return jsonify(r)

@app.route("/api/links/<link_id>/activate", methods=["POST"])
@login_required
@core_required
def api_link_activate(link_id):
    r = xm.apply_link(link_id)
    if r.get("ok"):
        sudo_run("restart_core", timeout=45)
    return jsonify(r)

@app.route("/api/links/ping", methods=["POST"])
@login_required
@core_required
def api_links_ping():
    res = xm.ping_all()
    return jsonify(ok=True, results=res, links=xm.load_links())

@app.route("/api/links/<link_id>/ping", methods=["POST"])
@login_required
@core_required
def api_link_ping(link_id):
    items = xm.load_links()
    it = next((i for i in items if i.get("id") == link_id), None)
    if not it:
        return jsonify(ok=False, msg="لینک پیدا نشد"), 404
    ms = xm.real_delay(it.get("host"), it.get("port"))
    return jsonify(ok=True, ms=ms)

# ============================================================
#  API: ساب‌اسکرایب
# ============================================================
@app.route("/api/links/test", methods=["POST"])
@login_required
@core_required
def api_links_test():
    """تست کامل همه لینک‌ها: TCP + TLS + اعتبار کانفیگ با خود هسته"""
    d = request.get_json(force=True) or {}
    if d.get("id"):
        items = [i for i in xm.load_links() if i.get("id") == d["id"]]
        if not items:
            return jsonify(ok=False, msg="لینک پیدا نشد"), 404
        r = xm.test_link(items[0])
        # ذخیره نتیجه روی همان لینک
        allitems = xm.load_links()
        for i in allitems:
            if i.get("id") == r["id"]:
                i["test"] = r
                i["score"] = r["score"]
                i["ping_ms"] = r["tcp_ms"]
        xm.save_links(allitems)
        return jsonify(ok=True, results=[r], count=1)
    return jsonify(xm.test_all())

@app.route("/api/links/best")
@login_required
@core_required
def api_links_best():
    limit = _int(request.args.get("limit"), 5, 1, 100)
    return jsonify(items=xm.best_links(limit))

@app.route("/api/subs", methods=["GET", "POST"])
@login_required
@core_required
def api_subs():
    if request.method == "GET":
        return jsonify(xm.load_subs())
    d = request.get_json(force=True) or {}
    url = (d.get("url") or "").strip()
    if not re.match(r"^https?://", url):
        return jsonify(ok=False, msg="آدرس ساب‌اسکرایب نامعتبر"), 400
    r = xm.add_subscription(url, d.get("name", ""))
    return jsonify(r)

@app.route("/api/subs/<sid>/refresh", methods=["POST"])
@login_required
@core_required
def api_sub_refresh(sid):
    return jsonify(xm.refresh_subscription(sid))

@app.route("/api/subs/<sid>", methods=["DELETE"])
@login_required
@core_required
def api_sub_delete(sid):
    subs = [s for s in xm.load_subs() if s.get("id") != sid]
    xm.save_subs(subs)
    items = xm.load_links()
    doomed = [i for i in items if i.get("source") == f"sub:{sid}"]
    rest = [i for i in items if i.get("source") != f"sub:{sid}"]
    xm.save_links(rest)
    # اگر خروجی فعال از همین ساب‌اسکرایب بود، خالی شود تا Xray خطا ندهد
    act = xm.active_outbound() or {}
    if any(str(i.get("id")) == str(act.get("id")) for i in doomed):
        try:
            xm.clear_active()
        except Exception:
            pass
        sudo_run("restart_core", timeout=45)
        return jsonify(ok=True, msg="ساب‌اسکرایب و لینک‌هایش حذف شد؛ خروجی فعال خالی شد")
    return jsonify(ok=True, msg="ساب‌اسکرایب و لینک‌هایش حذف شد")

# ============================================================
#  API: تست اتصال و CDN
# ============================================================
@app.route("/api/test", methods=["POST"])
@login_required
@core_required
def api_test():
    return jsonify(xm.tunnel_test())

@app.route("/api/cdn", methods=["GET"])
@login_required
@core_required
def api_cdn():
    return jsonify(cdn=xm.cdn_candidates(), ping=xm.cdn_ping())

# ============================================================
#  API: خروجی فعال (سوییچ)
# ============================================================
@app.route("/api/outbounds")
@login_required
@core_required
def api_outbounds():
    act = xm.active_outbound()
    items = xm.load_links()
    good = [i for i in items if i.get("ping_status") == "ok"]
    good.sort(key=lambda x: x.get("ping_ms") or 99999)
    return jsonify(
        active=act,
        best=good[:5],
        total=len(items),
        alive=len(good),
        socks_up=xm.socks_alive(),
    )

@app.route("/api/outbounds/auto", methods=["POST"])
@login_required
@core_required
def api_outbound_auto():
    items = [i for i in xm.load_links() if i.get("ping_status") == "ok"]
    if not items:
        xm.ping_all()
        items = [i for i in xm.load_links() if i.get("ping_status") == "ok"]
    if not items:
        return jsonify(ok=False, msg="هیچ خروجی سالمی پیدا نشد")
    items.sort(key=lambda x: x.get("ping_ms") or 99999)
    best = items[0]
    r = xm.apply_link(best["id"])
    if r.get("ok"):
        sudo_run("restart_core", timeout=45)
    r["name"] = best.get("name")
    r["ms"] = best.get("ping_ms")
    return jsonify(r)

# ============================================================
#  API: سرویس‌ها / config
# ============================================================
@app.route("/api/restart/<svc>", methods=["POST"])
@login_required
def api_restart(svc):
    m = {"dns": "restart_dns", "redsocks": "restart_rs", "net": "net_setup"}
    if svc not in m:
        return jsonify(ok=False, msg="سرویس نامعتبر"), 400
    try:
        r = sudo_run(m[svc], timeout=30)
    except ValueError as ex:
        return jsonify(ok=False, msg=str(ex)), 403
    return jsonify(ok=(r.returncode == 0), msg=(r.stderr or r.stdout).strip()[:500])

@app.route("/api/config", methods=["GET", "POST"])
@login_required
def api_config():
    path = f"{BASE}/xray.json"
    if request.method == "GET":
        try:
            return jsonify(json.load(open(path)))
        except Exception as ex:
            return jsonify(ok=False, msg=str(ex)), 400
    data = request.get_json(force=True)
    if not isinstance(data, dict) or "outbounds" not in data:
        return jsonify(ok=False, msg="کلید outbounds لازم است"), 400
    if xm is None:
        return jsonify(ok=False, msg="ماژول هسته بارگذاری نشده"), 500
    ok, msg = xm.validate_config(data)
    if not ok:
        return jsonify(ok=False, msg=msg), 400
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2, ensure_ascii=False)
    return jsonify(ok=True, msg="ذخیره و اعتبارسنجی شد ✓")


# ============================================================
#  API: کارت‌های شبکه (LAN / WAN / Wi-Fi)
# ============================================================
@app.route("/api/net/interfaces")
@login_required
@net_required
def api_net_interfaces():
    cfg = nm.load_network()
    data = nm.interfaces_by_type()
    return jsonify(
        interfaces=data["all"],
        ethernet=data["ethernet"],
        wifi=data["wifi"],
        bridge=data["bridge"],
        roles=cfg.get("roles", {}),
        aliases=cfg.get("aliases", {}),
        wan=cfg.get("wan", {}),
        lan=cfg.get("lan", {}),
        wifi_cfg=nm.load_wifi(),
        wifi_caps=nm.wifi_capabilities(),
        ap=nm.ap_status(),
    )

@app.route("/api/net/alias", methods=["POST"])
@login_required
@net_required
def api_net_alias():
    """تغییر نام نمایشی کارت شبکه"""
    d = request.get_json(force=True) or {}
    ifname = (d.get("ifname") or "").strip()
    if not re.match(r"^[A-Za-z0-9_.:-]{1,15}$", ifname):
        return jsonify(ok=False, msg="نام کارت نامعتبر"), 400
    return jsonify(nm.set_alias(ifname, d.get("alias", "")))

@app.route("/api/net/role", methods=["POST"])
@login_required
@net_required
def api_net_role():
    d = request.get_json(force=True) or {}
    return jsonify(nm.set_role(d.get("ifname", ""), d.get("role", "none")))

@app.route("/api/net/ip", methods=["POST"])
@login_required
@net_required
def api_net_ip():
    """تنظیم دستی/اتوماتیک IP و DNS یک کارت"""
    d = request.get_json(force=True) or {}
    ifname = (d.get("ifname") or "").strip()
    if not re.match(r"^[A-Za-z0-9_.:-]{1,15}$", ifname):
        return jsonify(ok=False, msg="نام کارت نامعتبر"), 400

    mode = d.get("mode", "auto")
    dns  = d.get("dns") or []
    if isinstance(dns, str):
        dns = [x.strip() for x in dns.replace(",", " ").split() if x.strip()]

    r = nm.set_ip(ifname,
                  mode,
                  ip=(d.get("ip") or "").strip(),
                  netmask=str(d.get("netmask") or "24"),
                  gw=(d.get("gw") or "").strip(),
                  dns=dns,
                  auto_dns=bool(d.get("auto_dns", True)))

    # ذخیره در network.json
    cfg = nm.load_network()
    role = cfg.get("roles", {}).get(ifname)
    if role in ("wan", "lan"):
        key = "wan" if role == "wan" else "lan"
        cfg[key]["mode"] = mode
        if mode == "static":
            cfg[key]["ip"] = d.get("ip", "")
            cfg[key]["netmask"] = str(d.get("netmask") or "24")
            cfg[key]["gw"] = d.get("gw", "")
        cfg[key]["dns"] = dns
        nm.save_network(cfg)
    return jsonify(r)

@app.route("/api/net/dns", methods=["POST"])
@login_required
@net_required
def api_net_dns():
    d = request.get_json(force=True) or {}
    dns = d.get("dns") or []
    if isinstance(dns, str):
        dns = [x.strip() for x in dns.replace(",", " ").split() if x.strip()]
    return jsonify(nm.apply_dns(dns))

# ---------- DHCP Server (LAN و Wi-Fi) ----------
@app.route("/api/dns/suggest")
@login_required
@net_required
def api_dns_suggest():
    extra = (request.args.get("extra") or "").replace(",", " ").split()
    return jsonify(nm.dns_benchmark(extra=extra[:6]))

@app.route("/api/net/dhcp", methods=["GET"])
@login_required
@net_required
def api_net_dhcp_get():
    return jsonify(nm.dhcp_status())

@app.route("/api/net/dhcp", methods=["POST"])
@login_required
@net_required
def api_net_dhcp_save():
    d = request.get_json(force=True) or {}
    target = d.get("target", "both")
    return jsonify(nm.save_dhcp(target, d.get("config") or d))

@app.route("/api/net/dhcp/leases", methods=["GET"])
@login_required
@net_required
def api_net_dhcp_leases():
    st = nm.dhcp_status()
    return jsonify(leases=st.get("leases", []), count=st.get("lease_count", 0))

# ---------- شناسایی کارت شبکه جدید ----------
# ---------- DDNS ----------
@app.route("/api/ddns", methods=["GET", "POST"])
@login_required
def api_ddns():
    if ddns is None:
        return jsonify(ok=False, msg="ماژول DDNS بارگذاری نشده"), 500
    if request.method == "GET":
        return jsonify(ddns.status())
    d = request.get_json(force=True) or {}
    return jsonify(ddns.configure(d))

@app.route("/api/ddns/update", methods=["POST"])
@login_required
def api_ddns_update():
    if ddns is None:
        return jsonify(ok=False, msg="ماژول DDNS بارگذاری نشده"), 500
    return jsonify(ddns.update(force=True))

# ---------- اسکن IP کلودفلر ----------
CF_JOB = {"running": False, "log": [], "result": None, "via": "", "started": 0}


def _cfscan_direct_ready():
    """آیا کاربر fgscan (برای اسکن مستقیم WAN) ساخته شده است؟"""
    try:
        import pwd
        pwd.getpwnam("fgscan")
        return True
    except Exception:
        return False


def _cf_worker(req):
    """اجرای اسکن در پروسه‌ی جدا (fg-root → کاربر fgscan) با لاگ زنده."""
    p = subprocess.Popen(priv.argv("cfscan"), stdin=subprocess.PIPE,
                         stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    try:
        p.stdin.write(json.dumps(req, ensure_ascii=False))
        p.stdin.close()
    except Exception:
        pass
    for line in p.stderr:
        line = line.rstrip("\n")
        if line:
            CF_JOB["log"].append(line)
            if len(CF_JOB["log"]) > 300:
                del CF_JOB["log"][:100]
    out = (p.stdout.read() or "").strip()
    rc = p.wait()
    if not out:
        return None, f"اسکنر خروجی نداد (کد {rc})"
    try:
        r = json.loads(out.splitlines()[-1])
    except Exception as ex:
        return None, f"خروجی اسکن نامعتبر: {ex}"
    if not isinstance(r, dict):
        return None, "خروجی اسکن نامعتبر"
    return r, None


def _valid_cidr(c):
    """اعتبارسنجی CIDR/آی‌پی برای انتخاب رنج"""
    import ipaddress
    try:
        ipaddress.ip_network(str(c).strip(), strict=False)
        return True
    except Exception:
        return False

@app.route("/api/cfscan", methods=["GET"])
@login_required
def api_cfscan_cached():
    if cfscan is None:
        return jsonify(ok=False, msg="ماژول اسکن بارگذاری نشده"), 500
    return jsonify({"cached": cfscan.cached(), "job": CF_JOB,
                    "direct_ready": _cfscan_direct_ready(),
                    "defaults": {"via": "direct", "sni": "cloudflare.com",
                                 "ports": getattr(cfscan, "DEFAULT_PORTS", [443]),
                                 "count": 120, "deep": 8, "timeout": 3.0,
                                 "concurrency": 64, "retries": 2,
                                 "speed_seconds": 6, "min_speed": 0},
                    "ranges": {"source": cfscan.ranges()[1],
                               "count": len(cfscan.ranges()[0])},
                    "sources": cfscan.sources_list(),
                    "all": {"count": len(cfscan.all_ranges()),
                            "v4": len(cfscan.all_ranges(ipv4_only=True))},
                    "selected": cfscan.load_selected(),
                    "links": xm.cf_link_candidates()})

# ---------- منابع رنج IP کلودفلر ----------
@app.route("/api/cfscan/sources", methods=["GET"])
@login_required
def api_cfscan_sources():
    if cfscan is None:
        return jsonify(ok=False, msg="ماژول اسکن بارگذاری نشده"), 500
    return jsonify({"ok": True, "sources": cfscan.sources_list(),
                    "all": {"count": len(cfscan.all_ranges()),
                            "v4": len(cfscan.all_ranges(ipv4_only=True))}})

@app.route("/api/cfscan/sources", methods=["POST"])
@login_required
def api_cfscan_sources_fetch():
    """دانلود رنج‌ها: یک منبع (id) یا همه (all)"""
    if cfscan is None:
        return jsonify(ok=False, msg="ماژول اسکن بارگذاری نشده"), 500
    d = request.get_json(force=True) or {}
    sid = (d.get("id") or "").strip()
    if sid == "all" or not sid:
        res = cfscan.fetch_all_sources()
        return jsonify({"ok": True, "results": res,
                        "sources": cfscan.sources_list(),
                        "all": {"count": len(cfscan.all_ranges()),
                                "v4": len(cfscan.all_ranges(ipv4_only=True))}})
    r = cfscan.fetch_source(sid)
    return jsonify({"ok": r["ok"], "msg": r.get("msg", ""),
                    "id": sid, "count": len(r.get("ranges", [])),
                    "sources": cfscan.sources_list(),
                    "all": {"count": len(cfscan.all_ranges()),
                            "v4": len(cfscan.all_ranges(ipv4_only=True))}})

@app.route("/api/cfscan/ranges", methods=["GET"])
@login_required
def api_cfscan_ranges():
    """فهرست همه‌ی رنج‌ها + انتخاب فعلی"""
    if cfscan is None:
        return jsonify(ok=False, msg="ماژول اسکن بارگذاری نشده"), 500
    return jsonify({"ok": True, "ranges": cfscan.all_ranges(),
                    "v4": cfscan.all_ranges(ipv4_only=True),
                    "selected": cfscan.load_selected()})

@app.route("/api/cfscan/ranges", methods=["POST"])
@login_required
def api_cfscan_ranges_save():
    """ذخیره‌ی رنج‌های انتخاب‌شده (خالی = همه)"""
    if cfscan is None:
        return jsonify(ok=False, msg="ماژول اسکن بارگذاری نشده"), 500
    d = request.get_json(force=True) or {}
    rngs = d.get("ranges") or []
    if isinstance(rngs, str):
        rngs = [x.strip() for x in re.split(r"[\s,;]+", rngs) if x.strip()]
    clean = cfscan.save_selected(rngs)
    return jsonify({"ok": True, "selected": clean, "count": len(clean),
                    "msg": f"{len(clean)} رنج ذخیره شد" if clean else "انتخاب پاک شد (همه‌ی رنج‌ها اسکن می‌شوند)"})

@app.route("/api/cfscan", methods=["POST"])
@login_required
def api_cfscan_run():
    if cfscan is None:
        return jsonify(ok=False, msg="ماژول اسکن بارگذاری نشده"), 500
    if CF_JOB["running"]:
        return jsonify(ok=False, msg="یک اسکن در حال اجراست")
    d = request.get_json(force=True) or {}
    if not isinstance(d, dict):
        return jsonify(ok=False, msg="ساختار نامعتبر"), 400
    via = str(d.get("via") or "direct").strip().lower()
    if via not in ("direct", "tunnel"):
        via = "direct"
    if via == "tunnel" and not cfscan.tunnel_ok():
        return jsonify(ok=False, msg="تونل Xray فعال نیست — یا حالت «مستقیم» را انتخاب کنید")
    if via == "direct" and not _cfscan_direct_ready():
        return jsonify(ok=False,
                       msg="کاربر fgscan ساخته نشده؛ install.sh را دوباره اجرا کنید (یا فعلاً حالت تونل)")
    count = _int(d.get("count"), 120, 10, 20000)
    raw_ports = d.get("ports") or getattr(cfscan, "DEFAULT_PORTS", [443])
    if isinstance(raw_ports, str):
        raw_ports = re.split(r"[\s,;]+", raw_ports)
    ports = []
    for p in raw_ports:
        try:
            pi = int(str(p).strip())
        except Exception:
            continue
        if 1 <= pi <= 65535 and pi not in ports:
            ports.append(pi)
    ports = ports[:8] or [443]
    deep = _int(d.get("deep"), 8, 1, 20)
    speed = bool(d.get("speed", True))
    sni = str(d.get("sni") or "cloudflare.com").strip().lower().rstrip(".")[:253]
    if not re.match(r"^[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?$", sni):
        return jsonify(ok=False, msg="SNI/دامنه نامعتبر است (فقط نام دامنه، مثل cloudflare.com)"), 400
    try:
        timeout = max(1.0, min(10.0, float(d.get("timeout", 3.0))))
    except Exception:
        timeout = 3.0
    concurrency = _int(d.get("concurrency"), 64, 8, 128)
    retries = _int(d.get("retries"), 2, 1, 4)
    speed_seconds = _int(d.get("speed_seconds"), 6, 3, 20)
    try:
        min_speed = max(0.0, min(1000.0, float(d.get("min_speed", 0))))
    except Exception:
        min_speed = 0.0
    cidrs = d.get("ranges") if d.get("ranges") is not None else d.get("cidrs")
    if isinstance(cidrs, str):
        cidrs = [x.strip() for x in re.split(r"[\s,;]+", cidrs) if x.strip()]
    if cidrs:
        if not isinstance(cidrs, list):
            return jsonify(ok=False, msg="فهرست رنج نامعتبر"), 400
        cidrs = [c for c in cidrs if _valid_cidr(c)][:5000]
        if not cidrs:
            return jsonify(ok=False, msg="هیچ رنج/آی‌پی معتبری در ورودی نبود"), 400
    req = {"count": count, "ports": ports, "deep": deep, "do_speed": speed,
           "via": via, "sni": sni, "timeout": timeout, "concurrency": concurrency,
           "retries": retries, "speed_seconds": speed_seconds,
           "min_speed": min_speed, "cidrs": cidrs or None}

    def worker():
        CF_JOB.update(running=True, log=["شروع اسکن..."], result=None,
                      via=via, started=int(time.time()))
        try:
            r, err = _cf_worker(req)
            if r is not None:
                cfscan.save_result(r)
                CF_JOB["result"] = r
                if not r.get("ok") and r.get("msg"):
                    CF_JOB["log"].append(r["msg"])
            else:
                CF_JOB["log"].append("خطا: " + (err or "اسکن ناموفق"))
                CF_JOB["result"] = {"ok": False, "msg": err or "اسکن ناموفق",
                                    "rows": [], "ts": int(time.time())}
        except Exception as ex:
            CF_JOB["log"].append(f"خطا: {ex}")
        finally:
            CF_JOB["running"] = False

    threading.Thread(target=worker, daemon=True).start()
    return jsonify(ok=True,
                   msg=f"اسکن {count} IP شروع شد ({'مستقیم از WAN' if via == 'direct' else 'از تونل Xray'})")

@app.route("/api/cfscan/apply", methods=["POST"])
@login_required
def api_cfscan_apply():
    """اعمال IP تمیز کلودفلر روی یک لینک Xray (آدرس لینک عوض می‌شود)"""
    d = request.get_json(force=True) or {}
    if not isinstance(d, dict):
        return jsonify(ok=False, msg="ساختار نامعتبر"), 400
    r = xm.apply_cf_ip(d.get("ip", ""), d.get("port", 443),
                       sni=d.get("sni", ""), link_id=d.get("link_id") or None)
    if r.get("ok") and r.get("need_restart"):
        sudo_run("restart_core", timeout=45)
    return jsonify(r)

# ---------- مدیریت سرور: ری‌استارت / خاموشی ----------
POWER = f"{BASE}/power_request.json"

def _password_ok(pw):
    """تأیید رمز کاربر فعلی برای کارهای حساس (ری‌استارت/خاموشی)"""
    users = load_users()
    h = users.get(session.get("user") or "")
    return bool(h and pw and check_password_hash(h, pw))

@app.route("/api/system/power", methods=["POST"])
@login_required
def api_system_power():
    d = request.get_json(force=True) or {}
    action = (d.get("action") or "").strip()
    # «fire» فقط از خود power.sh (تایمر systemd) پذیرفته می‌شود، نه از HTTP
    if action not in ("reboot", "shutdown", "cancel"):
        return jsonify(ok=False, msg="عملیات نامعتبر"), 400
    if not _password_ok(d.get("password") or ""):
        return jsonify(ok=False, msg="رمز عبور اشتباه است"), 403
    if action == "cancel":
        try:
            os.unlink(POWER)
        except Exception:
            pass
        # تایمر systemd هم باید لغو شود، نه فقط فایل
        sudo_run("power_cancel", timeout=20)
        return jsonify(ok=True, msg="زمان‌بندی لغو شد")
    delay = _int(d.get("delay"), 30, 10, 3600)
    when = int(time.time()) + delay
    payload = {"action": action, "at": when, "by": session.get("user", "")}
    json.dump(payload, open(POWER, "w"), ensure_ascii=False)
    # اجرای واقعی با تایمر systemd (پنل اجازه‌ی shutdown مستقیم ندارد)
    try:
        if history:
            history.event("power", f"{action} scheduled by {session.get('user')} in {delay}s")
    except Exception:
        pass
    r = sudo_run("power_schedule", timeout=20)
    out = (getattr(r, "stdout", "") or "").strip()
    if r.returncode != 0 and not out:
        return jsonify(ok=False,
                       msg="زمان‌بندی ناموفق: " + ((getattr(r, "stderr", "") or "").strip()[:200]
                                                   or "power.sh خطا داد")), 500
    return jsonify(ok=True, when=when, delay=delay, detail=out,
                   msg=("سرور در %d ثانیه ری‌استارت می‌شود" % delay) if action == "reboot"
                       else ("سرور در %d ثانیه خاموش می‌شود" % delay))

@app.route("/api/system/power", methods=["GET"])
@login_required
def api_system_power_get():
    try:
        return jsonify(pending=json.load(open(POWER, encoding="utf-8")))
    except Exception:
        return jsonify(pending=None)

# ---------- گراف خروجی (VPN / V2Ray) ----------
@app.route("/api/egress")
@login_required
def api_egress():
    if egress is None:
        return jsonify(ok=False, msg="ماژول egress بارگذاری نشده"), 500
    kind = request.args.get("kind", "all")
    hours = _int(request.args.get("hours"), 24, 1, 24 * 14)
    return jsonify(series=egress.series(kind, hours),
                   last_vpn=egress.last("vpn"), last_v2ray=egress.last("v2ray"),
                   kind=egress.current_egress_kind())

@app.route("/api/egress/sample", methods=["POST"])
@login_required
def api_egress_sample():
    if egress is None:
        return jsonify(ok=False, msg="ماژول egress بارگذاری نشده"), 500
    d = request.get_json(force=True) or {}
    if d.get("all"):
        return jsonify(ok=True, results=egress.sample_all(speed=bool(d.get("speed", True))))
    return jsonify(egress.sample(speed=bool(d.get("speed", True))))

@app.route("/api/net/changes")
@login_required
@net_required
def api_net_changes():
    return jsonify(nm.interface_changes())

@app.route("/api/net/detect", methods=["POST"])
@login_required
@net_required
def api_net_detect():
    return jsonify(nm.detect_and_assign())

@app.route("/api/net/apply", methods=["POST"])
@login_required
def api_net_apply():
    """اعمال iptables/NAT با تنظیمات جدید"""
    r = sudo_run("net_setup", timeout=60)
    return jsonify(ok=(r.returncode == 0),
                   msg=(r.stderr or r.stdout or "اعمال شد").strip()[-800:])

@app.route("/api/net/traffic")
@login_required
@net_required
def api_net_traffic():
    """نرخ لحظه‌ای LAN / WAN / Wi-Fi برای نمودار داشبورد"""
    e = env()
    cfg = nm.load_network()
    roles = cfg.get("roles", {})
    wan  = e.get("WAN_IF", "") or next((k for k, v in roles.items() if v == "wan"), "")
    lan  = e.get("LAN_IF", "") or next((k for k, v in roles.items() if v == "lan"), "")
    wifi = next((k for k, v in roles.items() if v == "wifi"), "")
    if not wifi:
        w = nm.interfaces_by_type()["wifi"]
        wifi = w[0]["name"] if w else ""
    return jsonify(nm.traffic_sample(wan, lan, wifi))

# ============================================================
#  API: Wi-Fi و اکسس‌پوینت
# ============================================================
@app.route("/api/wifi/scan")
@login_required
@net_required
def api_wifi_scan():
    return jsonify(nm.list_wifi_networks(request.args.get("iface", "")))

@app.route("/api/wifi/config", methods=["GET", "POST"])
@login_required
@net_required
def api_wifi_config():
    if request.method == "GET":
        return jsonify(config=nm.load_wifi(), caps=nm.wifi_capabilities(),
                       status=nm.ap_status())
    d = request.get_json(force=True) or {}
    cfg = nm.load_wifi()
    if "mode" in d:
        cfg["mode"] = d["mode"] if d["mode"] in ("client", "ap") else "client"
    if "ap" in d and isinstance(d["ap"], dict):
        for k, v in d["ap"].items():
            if k in cfg["ap"]:
                cfg["ap"][k] = v
    if "client" in d and isinstance(d["client"], dict):
        for k, v in d["client"].items():
            if k in cfg["client"]:
                cfg["client"][k] = v
    nm.save_wifi(cfg)
    return jsonify(ok=True, msg="ذخیره شد", config=cfg)

@app.route("/api/wifi/ap/<action>", methods=["POST"])
@login_required
@net_required
def api_wifi_ap(action):
    if action == "start":
        return jsonify(nm.apply_ap())
    if action == "stop":
        return jsonify(nm.stop_ap())
    if action == "restart":
        r = nm.apply_ap()
        return jsonify(r)
    return jsonify(ok=False, msg="دستور نامعتبر"), 400

@app.route("/api/wifi/ap/clients")
@login_required
@net_required
def api_wifi_ap_clients():
    return jsonify(nm.ap_clients())

@app.route("/api/wifi/ap/preview")
@login_required
@net_required
def api_wifi_ap_preview():
    iface, conf = nm.generate_hostapd_conf()
    return jsonify(iface=iface, conf=conf)

# ============================================================
#  API: سایفون (کشور خروجی + IP لبه)
# ============================================================
@app.route("/api/psiphon/config")
@login_required
@core_required
def api_psiphon_config():
    return jsonify(status=xm.psiphon_status(), regions=xm.PSIPHON_REGIONS)

@app.route("/api/psiphon/region", methods=["POST"])
@login_required
@core_required
def api_psiphon_region():
    d = request.get_json(force=True) or {}
    r = xm.psiphon_set_region(d.get("region", ""))
    if r.get("ok"):
        sudo_run("restart_psi", timeout=60)
    return jsonify(r)

@app.route("/api/psiphon/edge", methods=["POST"])
@login_required
@core_required
def api_psiphon_edge():
    """تنظیم دستی/اتوماتیک IP لبه سایفون"""
    d = request.get_json(force=True) or {}
    r = xm.psiphon_set_edge(mode=d.get("mode", "auto"),
                            ip=d.get("ip", ""),
                            port=d.get("port", 443),
                            sni=d.get("sni", ""),
                            fronting=d.get("fronting", ""))
    if r.get("ok"):
        sudo_run("restart_psi", timeout=60)
    return jsonify(r)

@app.route("/api/psiphon/edge/discover", methods=["POST"])
@login_required
@core_required
def api_psiphon_edge_discover():
    return jsonify(xm.psiphon_discover_edges())

@app.route("/api/psiphon/edge/ping", methods=["POST"])
@login_required
@core_required
def api_psiphon_edge_ping():
    d = request.get_json(force=True) or {}
    ms = xm.psiphon_ping_edge(d.get("ip", ""), _int(d.get("port"), 443, 1, 65535))
    return jsonify(ok=ms is not None, ms=ms)



# ============================================================
#  API: Cloudflare WARP
# ============================================================
@app.route("/api/warp/status")
@login_required
@core_required
def api_warp_status():
    return jsonify(xm.warp_status())

@app.route("/api/warp/register", methods=["POST"])
@login_required
@core_required
def api_warp_register():
    return jsonify(xm.warp_register())

@app.route("/api/warp/apply", methods=["POST"])
@login_required
@core_required
def api_warp_apply():
    e = env()
    r = xm.warp_apply(int(e.get("SOCKS_PORT", 1080)), int(e.get("HTTP_PORT", 1081)))
    if r.get("ok"):
        sudo_run("restart_core", timeout=30)
        sudo_run("restart_rs", timeout=30)
    return jsonify(r)

@app.route("/api/warp/wgconf")
@login_required
@core_required
def api_warp_wgconf():
    return jsonify(xm.warp_wg_conf())

# ============================================================
#  API: خروجی‌های VPN (OpenVPN / L2TP / SSTP / OpenConnect / VPNGate)
# ============================================================
@app.route("/api/vpn/status")
@login_required
@vpn_required
def api_vpn_status():
    return jsonify(vm.vpn_status())

@app.route("/api/vpn/<vtype>", methods=["POST"])
@login_required
@vpn_required
def api_vpn_add(vtype):
    d = request.get_json(force=True) or {}
    if vtype == "openvpn":
        r = vm.openvpn_add(d.get("name", ""), d.get("config", ""),
                           d.get("username", ""), d.get("password", ""))
    elif vtype == "wireguard":
        r = vm.wireguard_add(d.get("name", ""), d.get("config", ""))
    elif vtype == "l2tp":
        r = vm.l2tp_add(d.get("name", ""), d.get("server", ""), d.get("username", ""),
                        d.get("password", ""), d.get("psk", ""))
    elif vtype == "sstp":
        r = vm.sstp_add(d.get("name", ""), d.get("server", ""), d.get("username", ""),
                        d.get("password", ""), d.get("port", 443))
    elif vtype == "openconnect":
        r = vm.openconnect_add(d.get("name", ""), d.get("server", ""), d.get("username", ""),
                               d.get("password", ""), d.get("protocol", "anyconnect"),
                               d.get("group", ""), d.get("cert", ""), d.get("insecure", False))
    else:
        return jsonify(ok=False, msg="نوع VPN نامعتبر"), 400
    return jsonify(r)

@app.route("/api/vpn/<pid>/up", methods=["POST"])
@login_required
@vpn_required
def api_vpn_up(pid):
    r = vm.vpn_up(pid)
    if r.get("ok"):
        sudo_run("restart_rs", timeout=30)
    return jsonify(r)

@app.route("/api/vpn/<pid>/down", methods=["POST"])
@login_required
@vpn_required
def api_vpn_down(pid):
    return jsonify(vm.vpn_down(pid))

@app.route("/api/vpn/<pid>", methods=["DELETE"])
@login_required
@vpn_required
def api_vpn_delete(pid):
    return jsonify(vm.vpn_delete(pid))

@app.route("/api/vpn/test", methods=["POST"])
@login_required
@vpn_required
def api_vpn_test():
    return jsonify(vm.vpn_test())

@app.route("/api/vpngate")
@login_required
@vpn_required
def api_vpngate():
    country = request.args.get("country", "")
    limit = _int(request.args.get("limit"), 40, 1, 200)
    return jsonify(vm.vpngate_list(limit=limit, country=country))

@app.route("/api/vpngate/best")
@login_required
@vpn_required
def api_vpngate_best():
    limit = _int(request.args.get("limit"), 20, 1, 100)
    return jsonify(vm.vpngate_best(limit=limit))

@app.route("/api/vpn/live")
@login_required
@vpn_required
def api_vpn_live():
    return jsonify(vm.vpn_probe(request.args.get("iface") or None))

@app.route("/api/vpngate/add", methods=["POST"])
@login_required
@vpn_required
def api_vpngate_add():
    d = request.get_json(force=True) or {}
    return jsonify(vm.vpngate_add(d.get("name", ""), d.get("server") or {}))


# ============================================================
#  API: whitelist کلاینت‌ها
# ============================================================
@app.route("/api/clients", methods=["GET", "POST", "DELETE"])
@login_required
def api_clients():
    if request.method == "GET":
        return jsonify(sorted(os.listdir(CLIENTS)))
        d = request.get_json(force=True) or {}
    ip = d.get("ip", "").strip()
    import ipaddress
    try:
        if str(ipaddress.IPv4Address(ip)) != ip:
            raise ValueError
    except Exception:
        return jsonify(ok=False, msg="IP نامعتبر"), 400
    path = os.path.join(CLIENTS, ip)
    if request.method == "POST":
        open(path, "w").write("active\n")
        return jsonify(ok=True)
    if os.path.exists(path):
        os.remove(path)
        return jsonify(ok=True, msg="کلاینت حذف شد")
    return jsonify(ok=False, msg="این کلاینت در لیست نبود")

# ============================================================
#  API: لاگ‌ها
# ============================================================
@app.route("/api/log")
@login_required
def api_log():
    which = request.args.get("which", "xray")
    fn = {
        "xray":     f"{LOGDIR}/xray.log",
        "console":  f"{LOGDIR}/xray-console.log",
        "redsocks": f"{LOGDIR}/redsocks.log",
        "dnsmasq":  f"{LOGDIR}/dnsmasq.log",
        "psiphon":  f"{LOGDIR}/psiphon.log",
    }.get(which)
    if not fn or not os.path.exists(fn):
        return jsonify(log="(خالی)")
    with open(fn, "rb") as f:
        f.seek(0, 2)
        sz = f.tell()
        f.seek(max(0, sz - 8000))
        txt = f.read().decode("utf-8", "ignore")
    return jsonify(log=txt)

# ============================================================
#  API: کاربران
# ============================================================
@app.route("/api/users", methods=["GET", "POST"])
@login_required
def api_users():
    users = load_users()
    if request.method == "GET":
        return jsonify(list(users.keys()))
    d = request.get_json(force=True) or {}
    u, p = d.get("username", "").strip(), d.get("password", "")
    if not u or len(p) < 8:
        return jsonify(ok=False, msg="نام کاربری لازم و رمز حداقل ۸ کاراکتر"), 400
    users[u] = generate_password_hash(p)
    save_users(users)
    return jsonify(ok=True)

@app.route("/api/users/<name>", methods=["DELETE"])
@login_required
def api_user_del(name):
    if name == "admin":
        return jsonify(ok=False, msg="admin قابل حذف نیست"), 400
    users = load_users()
    users.pop(name, None)
    save_users(users)
    return jsonify(ok=True)

# ============================================================
#  API: کنترل مصرف کلاینت‌ها
# ============================================================
@app.route("/api/limits")
@login_required
def api_limits():
    if not limits:
        return jsonify(ok=False, msg="ماژول limits بارگذاری نشده"), 500
    return jsonify(clients=limits.list_limits(),
                   enabled=env().get("CLIENT_LIMITS", "1") == "1")

@app.route("/api/limits", methods=["POST"])
@login_required
def api_limits_add():
    if not limits:
        return jsonify(ok=False, msg="ماژول limits بارگذاری نشده"), 500
    d = request.get_json(force=True) or {}
    r = limits.add_client(d.get("ip", ""), d.get("name", ""),
                          d.get("down_mbps", 0), d.get("up_mbps", 0),
                          d.get("quota_mb", 0))
    return jsonify(r)

@app.route("/api/limits/<ip>/speed", methods=["POST"])
@login_required
def api_limits_speed(ip):
    if not limits:
        return jsonify(ok=False, msg="ماژول limits بارگذاری نشده"), 500
    d = request.get_json(force=True) or {}
    return jsonify(limits.apply_speed(ip, d.get("down_mbps", 0), d.get("up_mbps", 0)))

@app.route("/api/limits/<ip>/block", methods=["POST"])
@login_required
def api_limits_block(ip):
    if not limits:
        return jsonify(ok=False, msg="ماژول limits بارگذاری نشده"), 500
    d = request.get_json(force=True) or {}
    return jsonify(limits.set_blocked(ip, bool(d.get("blocked", True))))

@app.route("/api/limits/<ip>/reset", methods=["POST"])
@login_required
def api_limits_reset(ip):
    if not limits:
        return jsonify(ok=False, msg="ماژول limits بارگذاری نشده"), 500
    return jsonify(limits.reset_usage(ip))

@app.route("/api/limits/<ip>", methods=["DELETE"])
@login_required
def api_limits_del(ip):
    if not limits:
        return jsonify(ok=False, msg="ماژول limits بارگذاری نشده"), 500
    return jsonify(limits.remove_client(ip))


# ============================================================
#  API: بکاپ و بازگردانی
# ============================================================
@app.route("/api/backup")
@login_required
def api_backup_list():
    if not backup:
        return jsonify(ok=False, msg="ماژول backup بارگذاری نشده"), 500
    return jsonify(items=backup.list_backups())

@app.route("/api/backup", methods=["POST"])
@login_required
def api_backup_create():
    if not backup:
        return jsonify(ok=False, msg="ماژول backup بارگذاری نشده"), 500
    d = request.get_json(force=True) or {}
    r = backup.create(d.get("note", ""))
    if security:
        security.audit("backup_created", r.get("file", ""))
    return jsonify(r)

@app.route("/api/backup/restore", methods=["POST"])
@login_required
def api_backup_restore():
    if not backup:
        return jsonify(ok=False, msg="ماژول backup بارگذاری نشده"), 500
    d = request.get_json(force=True) or {}
    r = backup.restore(d.get("file", ""))
    if security:
        security.audit("backup_restored", d.get("file", ""))
    return jsonify(r)

@app.route("/api/backup/<name>/download")
@login_required
def api_backup_download(name):
    from flask import send_from_directory
    if not backup:
        return jsonify(ok=False, msg="ماژول backup بارگذاری نشده"), 500
    if "/" in name or ".." in name:
        return jsonify(ok=False, msg="نام نامعتبر"), 400
    return send_from_directory(f"{BASE}/backups", name, as_attachment=True)


# ============================================================
#  API: امنیت پنل
# ============================================================
@app.route("/api/security")
@login_required
def api_security():
    return jsonify(
        cert=security.cert_info() if security else {},
        audit=(security.audit_tail(120) if security else ""),
        https=env().get("PANEL_HTTPS", "1") == "1",
        max_tries=int(env().get("LOGIN_MAX_TRIES", 5) or 5),
        lock_sec=int(env().get("LOGIN_LOCK_SEC", 600) or 600),
    )

@app.route("/api/security/cert", methods=["POST"])
@login_required
def api_security_cert():
    if not security:
        return jsonify(ok=False, msg="ماژول امنیت بارگذاری نشده"), 500
    r = security.ensure_cert()
    if security:
        security.audit("cert_generated", str(r.get("ok")))
    return jsonify(r)


# ============================================================
#  API: اعلان‌ها (تلگرام / وبهوک)
# ============================================================
@app.route("/api/notify")
@login_required
def api_notify_get():
    if not notifier:
        return jsonify(ok=False, msg="ماژول notifier بارگذاری نشده"), 500
    c = notifier.load_config()
    # توکن کامل برنگردان
    if c.get("token"):
        c["token_masked"] = c["token"][:10] + "…"
        c.pop("token", None)
    return jsonify(c)

@app.route("/api/notify", methods=["POST"])
@login_required
def api_notify_save():
    if not notifier:
        return jsonify(ok=False, msg="ماژول notifier بارگذاری نشده"), 500
    d = request.get_json(force=True) or {}
    if not isinstance(d, dict):
        return jsonify(ok=False, msg="ساختار نامعتبر"), 400
    clean = {}
    for k in ("token", "chat", "webhook"):
        if k in d:
            clean[k] = str(d.get(k) or "").strip()[:300]
    if "enabled" in d:
        clean["enabled"] = bool(d.get("enabled"))
    if isinstance(d.get("events"), dict):
        clean["events"] = {k: bool(v) for k, v in d["events"].items()
                           if k in ("core_down", "wan_down", "quota")}
    d = clean
    if not d.get("token"):
        d.pop("token", None)
    c = notifier.save_config(d)
    if security:
        security.audit("notify_saved", str(bool(c.get("token"))))
    return jsonify(ok=True, msg="ذخیره شد")

@app.route("/api/notify/test", methods=["POST"])
@login_required
def api_notify_test():
    if not notifier:
        return jsonify(ok=False, msg="ماژول notifier بارگذاری نشده"), 500
    return jsonify(notifier.test())


# ============================================================
#  API: به‌روزرسانی پنل
# ============================================================
@app.route("/api/panel/version")
@login_required
def api_panel_version():
    return jsonify(current=pupdate.current_version() if pupdate else "1.0.0",
                   repo=env().get("PANEL_REPO", "alirezani/filtergate"))

@app.route("/api/panel/check")
@login_required
def api_panel_check():
    if not pupdate:
        return jsonify(ok=False, msg="ماژول آپدیت بارگذاری نشده"), 500
    return jsonify(pupdate.check())

@app.route("/api/panel/update", methods=["POST"])
@login_required
def api_panel_update():
    if not pupdate:
        return jsonify(ok=False, msg="ماژول آپدیت بارگذاری نشده"), 500
    r = pupdate.apply()
    if security:
        security.audit("panel_update", str(r.get("ok")))
    return jsonify(r)


# ============================================================
#  API: مسیریابی هوشمند / لیست سفید
# ============================================================
@app.route("/api/bypass")
@login_required
@core_required
def api_bypass_get():
    return jsonify(xm.build_bypass_preview())

@app.route("/api/bypass", methods=["POST"])
@login_required
@core_required
def api_bypass_save():
    d = request.get_json(force=True) or {}
    data = {
        "enabled": bool(d.get("enabled", True)),
        "domains": [x.strip() for x in (d.get("domains") or []) if x.strip()],
        "ips": [x.strip() for x in (d.get("ips") or []) if x.strip()],
    }
    xm.save_bypass(data)
    return jsonify(ok=True, msg="لیست سفید ذخیره شد", bypass=data,
                   rules=xm.build_bypass_preview()["rules"])


# ============================================================
#  API: تاریخچه ترافیک
# ============================================================
@app.route("/api/history")
@login_required
def api_history():
    if not history:
        return jsonify(ok=False, msg="ماژول history بارگذاری نشده"), 500
    days = _int(request.args.get("days"), 7, 1, 90)
    return jsonify(daily=history.summary(days), hourly=history.hourly(24),
                   events=history.events(60))

@app.route("/api/stream/traffic")
@login_required
def api_stream_traffic():
    """Server-Sent Events: نرخ ترافیک زنده"""
    from flask import Response
    e = env()
    wan = e.get("WAN_IF", "eth0")
    lan = e.get("LAN_IF", "eth1")
    wifi = e.get("WIFI_IF", "")

    def stat(iface, d):
        try:
            return int(open(f"/sys/class/net/{iface}/statistics/{d}_bytes").read())
        except Exception:
            return 0

    def gen():
        prev = {}
        # حداکثر ~۴۵ ثانیه در هر اتصال (۲۲ نمونه × ۲ ثانیه). بیشتر از این
        # باعث می‌شد gunicorn با --timeout 60 کارگر را بکشد (WORKER TIMEOUT)؛
        # خود EventSource در مرورگر بعد از بسته شدن، اتصال را دوباره باز می‌کند.
        for _ in range(22):
            now = time.time()
            payload = {"t": int(now)}
            for key, iface in (("wan", wan), ("lan", lan), ("wifi", wifi)):
                if not iface:
                    continue
                rx, tx = stat(iface, "rx_bytes"), stat(iface, "tx_bytes")
                p = prev.get(key)
                if p:
                    dt = max(0.5, now - p[2])
                    payload[key] = {"if": iface,
                                    "rate_rx": int(max(0, rx - p[0]) / dt),
                                    "rate_tx": int(max(0, tx - p[1]) / dt),
                                    "rx": rx, "tx": tx}
                prev[key] = (rx, tx, now)
            if history and payload.get("wan"):
                try:
                    history.sample(wan, payload["wan"]["rx"], payload["wan"]["tx"])
                except Exception:
                    pass
            yield f"data: {json.dumps(payload)}\n\n"
            time.sleep(2)

    return Response(gen(), mimetype="text/event-stream",
                    headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


# ============================================================
#  API: اعلان آپدیت در هدر + وضعیت پشتیبان
# ============================================================
@app.route("/api/fallback/status")
@login_required
@core_required
def api_fallback_status():
    try:
        st = json.load(open(f"{BASE}/fallback_state.json", encoding="utf-8"))
    except Exception:
        st = {"current": None, "fails": 0, "since": 0}
    return jsonify(state=st,
                   enabled=env().get("FALLBACK_ENABLED", "1") == "1",
                   interval=int(env().get("FALLBACK_CHECK_SEC", 60) or 60))


@app.route("/api/udp/status")
@login_required
def api_udp_status():
    binp = env().get("TUN2SOCKS_BIN", "/usr/local/bin/tun2socks")
    try:
        r = subprocess.run(["systemctl", "is-active", "tun2socks"],
                           capture_output=True, text=True, timeout=10)
        svc = (r.stdout or "").strip()
    except Exception:
        svc = "unknown"
    return jsonify(enabled=env().get("UDP_RELAY", "1") == "1",
                   installed=os.path.exists(binp),
                   service=svc)


# ============================================================
#  API: زبان
# ============================================================
@app.route("/api/lang", methods=["GET", "POST"])
def api_lang():
    if request.method == "POST":
        d = request.get_json(force=True) or {}
        lang = d.get("lang", "fa")
        session["lang"] = "en" if lang == "en" else "fa"
        return jsonify(ok=True, lang=session["lang"])
    return jsonify(lang=session.get("lang", "fa"),
                   strings=(i18n.strings(session.get("lang", "fa")) if i18n else {}))


if __name__ == "__main__":
    env_data = env()
    port = int(env_data.get("PANEL_PORT", 8080))
    host = env_data.get("PANEL_BIND", "0.0.0.0")

    ssl_ctx = None
    if env_data.get("PANEL_HTTPS", "1") == "1" and security:
        c = security.ensure_cert()
        if c.get("ok"):
            ssl_ctx = (c["cert"], c["key"])

    if ssl_ctx:
        app.run(host=host, port=port, ssl_context=ssl_ctx, threaded=True)
    else:
        app.run(host=host, port=port, threaded=True)
