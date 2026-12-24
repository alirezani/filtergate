#!/usr/bin/env python3
"""
FilterGate - امنیت پنل
- CSRF/Origin/Referer هم‌دامنه
- کوکی نشست HttpOnly + SameSite=Lax (+Secure در HTTPS)
- session fixation protection
"""
import os, hmac, hashlib, time, secrets

BASE = "/opt/filtergate"
SECRET_FILE = f"{BASE}/panel_secret"


def _secret():
    if not os.path.exists(SECRET_FILE):
        with open(SECRET_FILE, "w") as f:
            f.write(secrets.token_hex(32))
        os.chmod(SECRET_FILE, 0o600)
    return open(SECRET_FILE).read().strip()


def sign(data):
    return hmac.new(_secret().encode(), data.encode(), hashlib.sha256).hexdigest()


def verify(data, sig):
    return hmac.compare_digest(sign(data), sig)


def token_for_session(sess_id):
    return sign(f"session:{sess_id}:{int(time.time()) // 3600}")


def cookie_flags(https=False):
    """پرچم‌های کوکی نشست"""
    flags = ["HttpOnly", "SameSite=Lax", "Path=/"]
    if https:
        flags.append("Secure")
    return "; ".join(flags)


def same_origin(request):
    """بررسی Origin/Referer هم‌دامنه برای POST"""
    origin = request.headers.get("Origin")
    referer = request.headers.get("Referer")
    host = request.headers.get("Host", "").split(":")[0]
    # اگر هیچ‌کدام نبود، بررسی نمی‌شود (کلاینت‌های غیرمرورگر)
    if not origin and not referer:
        return True
    # Origin بررسی
    if origin:
        try:
            from urllib.parse import urlparse
            o_host = urlparse(origin).hostname or ""
            if o_host and o_host != host:
                return False
        except Exception:
            return False
    if referer:
        try:
            from urllib.parse import urlparse
            r_host = urlparse(referer).hostname or ""
            if r_host and r_host != host:
                return False
        except Exception:
            return False
    return True


def new_session_id():
    return secrets.token_urlsafe(32)


def hash_password(pw):
    salt = secrets.token_hex(16)
    h = hashlib.pbkdf2_hmac("sha256", pw.encode(), salt.encode(), 100000)
    return f"{salt}:{h.hex()}"


def check_password(pw, stored):
    if not stored or ":" not in stored:
        return False
    salt, h = stored.split(":", 1)
    calc = hashlib.pbkdf2_hmac("sha256", pw.encode(), salt.encode(), 100000).hex()
    return hmac.compare_digest(calc, h)


if __name__ == "__main__":
    print("ok")
