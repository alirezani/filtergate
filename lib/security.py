#!/usr/bin/env python3
"""
FilterGate — امنیت پنل: محدودیت تلاش ورود، لاگ ممیزی، HTTPS
"""
import os, json, time

BASE = "/opt/filtergate"
FAILS = f"{BASE}/login_fails.json"
AUDIT = f"{BASE}/logs/audit.log"


def _cfg(key, default=""):
    try:
        for line in open(f"{BASE}/config.env", encoding="utf-8"):
            line = line.strip()
            if line.startswith(key + "="):
                return line.split("=", 1)[1].strip()
    except Exception:
        pass
    return default


def _load():
    try:
        return json.load(open(FAILS, encoding="utf-8"))
    except Exception:
        return {}


def _save(d):
    tmp = FAILS + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(d, f)
    os.replace(tmp, FAILS)


def check(ip):
    """آیا این IP قفل است؟"""
    max_tries = int(_cfg("LOGIN_MAX_TRIES", "5") or 5)
    lock_sec = int(_cfg("LOGIN_LOCK_SEC", "600") or 600)
    d = _load()
    rec = d.get(ip)
    if not rec:
        return {"locked": False, "tries": 0, "left": max_tries}
    if rec.get("until", 0) > time.time():
        return {"locked": True, "seconds": int(rec["until"] - time.time()),
                "tries": rec.get("tries", 0), "left": 0}
    # قفل منقضی شده
    if rec.get("until"):
        d.pop(ip, None)
        _save(d)
        return {"locked": False, "tries": 0, "left": max_tries}
    return {"locked": False, "tries": rec.get("tries", 0),
            "left": max(0, max_tries - rec.get("tries", 0))}


def fail(ip, user=""):
    max_tries = int(_cfg("LOGIN_MAX_TRIES", "5") or 5)
    lock_sec = int(_cfg("LOGIN_LOCK_SEC", "600") or 600)
    d = _load()
    rec = d.setdefault(ip, {"tries": 0, "until": 0, "first": time.time()})
    rec["tries"] = rec.get("tries", 0) + 1
    locked = False
    if rec["tries"] >= max_tries:
        rec["until"] = time.time() + lock_sec
        locked = True
        audit("login_locked", f"ip={ip} user={user} tries={rec['tries']}")
    _save(d)
    return {"locked": locked, "tries": rec["tries"],
            "left": max(0, max_tries - rec["tries"]),
            "seconds": lock_sec if locked else 0}


def success(ip):
    d = _load()
    if ip in d:
        d.pop(ip)
        _save(d)
    return True


def audit(kind, detail=""):
    try:
        os.makedirs(f"{BASE}/logs", exist_ok=True)
        with open(AUDIT, "a", encoding="utf-8") as f:
            f.write(f"[{time.strftime('%Y-%m-%d %H:%M:%S')}] {kind} {detail}\n")
    except Exception:
        pass


def audit_tail(lines=200):
    try:
        with open(AUDIT, encoding="utf-8") as f:
            data = f.readlines()
        return "".join(data[-lines:])
    except Exception:
        return ""


def ensure_cert():
    """ساخت گواهی self-signed اگر نیست"""
    cert = f"{BASE}/ssl/panel.crt"
    key = f"{BASE}/ssl/panel.key"
    if os.path.exists(cert) and os.path.exists(key):
        return {"ok": True, "cert": cert, "key": key, "created": False}

    try:
        os.makedirs(f"{BASE}/ssl", exist_ok=True)
    except Exception:
        pass
    host = _cfg("LAN_IP", "192.168.10.1")
    domain = _cfg("PANEL_DOMAIN")
    cn = domain or host

    cmd = ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
           "-keyout", key, "-out", cert, "-days", "3650",
           "-subj", f"/CN={cn}",
           "-addext", f"subjectAltName=DNS:{cn},IP:{host},IP:127.0.0.1"]
    import subprocess
    # پنل با کاربر fgpanel اجرا می‌شود و sudo فقط برای openssl مجاز است
    cmd = ["sudo", "-n"] + cmd
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=90)
    if r.returncode != 0:
        return {"ok": False, "msg": (r.stderr or "openssl ناموفق")[-200:]}
    # openssl با sudo اجرا شد، پس فایل‌ها مال root هستند.
    # sudoers فقط همین دو دستور مشخص را مجاز می‌کند (بدون * ، چون
    # /bin/chown fgpanel:fgpanel * خطای نگارشی sudoers می‌دهد).
    import subprocess as _sp
    chown = _sp.run(["sudo", "-n", "chown", "fgpanel:fgpanel", cert, key],
                    capture_output=True, text=True, timeout=20)
    _sp.run(["sudo", "-n", "chmod", "600", key], capture_output=True, timeout=20)
    if chown.returncode != 0:
        return {"ok": False,
                "msg": "گواهی ساخته شد ولی مالکیت فایل‌ها تغییر نکرد: " +
                       (chown.stderr or "").strip()[-160:]}
    try:
        os.chmod(key, 0o600)
        os.chmod(cert, 0o644)
    except Exception:
        pass
    return {"ok": True, "cert": cert, "key": key, "created": True}


def cert_info():
    cert = f"{BASE}/ssl/panel.crt"
    if not os.path.exists(cert):
        return {"exists": False}
    import subprocess
    r = subprocess.run(["openssl", "x509", "-in", cert, "-noout", "-subject",
                        "-dates"], capture_output=True, text=True, timeout=20)
    return {"exists": True, "info": r.stdout.strip()}
