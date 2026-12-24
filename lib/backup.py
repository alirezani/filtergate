#!/usr/bin/env python3
"""
FilterGate — بکاپ و بازگردانی
"""
import os, json, time, shutil, subprocess, glob, tempfile

BASE = "/opt/filtergate"
BACKUP_DIR = f"{BASE}/backups"

FILES = [
    "config.env", "xray.json", "psiphon.config", "network.json", "wifi.json",
    "links.json", "subscriptions.json", "active_outbound.json", "psiphon_edges.json",
    "vpn.json", "warp_keys.json", "panel_auth.json", "panel_secret",
    "bypass.json", "notify.json", "client_limits.json", "fallback_state.json",
    "ddns.json",
]


def _cfg(key, default=""):
    try:
        for line in open(f"{BASE}/config.env", encoding="utf-8"):
            line = line.strip()
            if line.startswith(key + "="):
                return line.split("=", 1)[1].strip()
    except Exception:
        pass
    return default


def create(note=""):
    """ساخت بکاپ zip از همه تنظیمات"""
    os.makedirs(BACKUP_DIR, exist_ok=True)
    ts = time.strftime("%Y%m%d-%H%M%S")
    name = f"filtergate-{ts}.zip"
    path = os.path.join(BACKUP_DIR, name)
    seq = 1
    while os.path.exists(path):
        name = f"filtergate-{ts}-{seq}.zip"
        path = os.path.join(BACKUP_DIR, name)
        seq += 1

    # پوشه موقت داخل BASE (نه /tmp) تا روی سیستم‌های بدون /tmp قابل نوشتن هم کار کند
    tmp = os.path.join(BASE, f".bk-{ts}")
    os.makedirs(tmp, exist_ok=True)
    copied = []
    try:
        for f in FILES:
            src = os.path.join(BASE, f)
            if os.path.exists(src):
                shutil.copy2(src, os.path.join(tmp, f))
                copied.append(f)
        # پوشه vpn (کانفیگ‌ها بدون رمزها امن نیستند، کامل کپی می‌شود)
        if os.path.isdir(f"{BASE}/vpn"):
            shutil.copytree(f"{BASE}/vpn", os.path.join(tmp, "vpn"), dirs_exist_ok=True)

        with open(os.path.join(tmp, "META.json"), "w", encoding="utf-8") as fh:
            json.dump({"created": ts, "note": note, "files": copied,
                       "version": _version()}, fh, ensure_ascii=False, indent=2)

        r = subprocess.run(["zip", "-rq", path, "."], cwd=tmp,
                           capture_output=True, text=True, timeout=120)
        if r.returncode != 0:
            # جایگزین: tar.gz
            path = path[:-4] + ".tar.gz"
            r2 = subprocess.run(["tar", "czf", path, "-C", tmp, "."],
                                capture_output=True, timeout=120)
            if r2.returncode != 0:
                raise RuntimeError("ساخت بکاپ (zip/tar) ناموفق بود")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    try:
        os.chmod(path, 0o600)
    except Exception:
        pass

    _prune()
    return {"ok": True, "file": os.path.basename(path), "size": os.path.getsize(path),
            "files": len(copied), "msg": "بکاپ ساخته شد"}


def _version():
    try:
        return open(f"{BASE}/VERSION", encoding="utf-8").read().strip()
    except Exception:
        return "1.0"


def list_backups():
    out = []
    for p in sorted(glob.glob(f"{BACKUP_DIR}/*.zip") + glob.glob(f"{BACKUP_DIR}/*.tar.gz"),
                    reverse=True):
        st = os.stat(p)
        out.append({"file": os.path.basename(p), "size": st.st_size,
                    "created": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(st.st_mtime))})
    return out


def _prune():
    keep = int(_cfg("BACKUP_KEEP", "14") or 14)
    files = sorted(glob.glob(f"{BACKUP_DIR}/*.zip") + glob.glob(f"{BACKUP_DIR}/*.tar.gz"),
                   key=os.path.getmtime, reverse=True)
    for old in files[keep:]:
        try:
            os.remove(old)
        except Exception:
            pass


def restore(name):
    """بازگردانی از یک بکاپ (قبلش از وضعیت فعلی بکاپ می‌گیرد)"""
    if not name or "/" in name or ".." in name:
        return {"ok": False, "msg": "نام فایل نامعتبر"}
    path = os.path.join(BACKUP_DIR, name)
    if not os.path.exists(path):
        return {"ok": False, "msg": "بکاپ پیدا نشد"}

    # بکاپ ایمنی از وضعیت فعلی
    safety = create("auto-before-restore")

    # پوشه موقت داخل BASE ساخته می‌شود (روی سیستم‌های بدون /tmp قابل نوشتن)
    tmp = os.path.join(BASE, f".restore-{int(time.time())}")
    os.makedirs(tmp, exist_ok=True)
    try:
        if name.endswith(".zip"):
            xr = subprocess.run(["unzip", "-qo", path, "-d", tmp], capture_output=True, timeout=120)
        else:
            xr = subprocess.run(["tar", "xzf", path, "-C", tmp], capture_output=True, timeout=120)
        if xr.returncode != 0:
            return {"ok": False,
                    "msg": "آرشیو قابل استخراج نیست: " + (xr.stderr or b"").decode("utf-8", "ignore")[:200]}
        # محتوای آرشیو بررسی شود: بدون symlink و بدون مسیر خارج از پوشه موقت
        real_tmp = os.path.realpath(tmp)
        for root, dirs, files in os.walk(tmp):
            for nm in dirs + files:
                fp = os.path.join(root, nm)
                if os.path.islink(fp) or not os.path.realpath(fp).startswith(real_tmp + os.sep):
                    return {"ok": False, "msg": "آرشیو شامل فایل/مسیر ناامن است؛ بازگردانی انجام نشد"}

        restored = []
        for f in FILES:
            if f == "config.env":
                continue    # توسط root خوانده می‌شود؛ از پنل بازگردانی نمی‌شود
            src = os.path.join(tmp, f)
            if os.path.exists(src):
                dst = os.path.join(BASE, f)
                fd, tp = tempfile.mkstemp(dir=BASE, prefix=".fg-restore-")
                os.close(fd)
                shutil.copyfile(src, tp)
                try:
                    os.chmod(tp, 0o600 if f in ("panel_secret", "panel_auth.json", "vpn.json",
                                                "ddns.json", "warp_keys.json", "notify.json",
                                                "links.json", "subscriptions.json") else 0o644)
                except Exception:
                    pass
                os.replace(tp, dst)
                restored.append(f)

        vpn_src = os.path.join(tmp, "vpn")
        if os.path.isdir(vpn_src):
            shutil.copytree(vpn_src, f"{BASE}/vpn", dirs_exist_ok=True)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    # ری‌استارت سرویس‌ها — فقط آن‌هایی که در sudoers مجازند.
    # توجه: بازگردانی از پنل با کاربر fgpanel اجرا می‌شود و sudoers
    # فقط restart «filtergate-xray / redsocks / dnsmasq» را دارد؛
    # restart filtergate-panel عمداً اینجا نیست (خود پنل در حال اجراست
    # و ری‌استارت آن از داخل خودش اتصال را می‌بُرد).
    for svc in ("filtergate-xray", "redsocks", "dnsmasq"):
        r = subprocess.run(["sudo", "-n", "/bin/systemctl", "restart", svc],
                           capture_output=True, text=True, timeout=30)
        if r.returncode != 0:
            print(f"[backup] restart {svc} ناموفق: {(r.stderr or '').strip()[:120]}")

    return {"ok": True, "restored": restored,
            "safety_backup": safety.get("file"),
            "msg": "بازگردانی انجام شد و سرویس‌ها ری‌استارت شدند"}


def auto_daily():
    """بکاپ روزانه اگر امروز گرفته نشده"""
    if _cfg("BACKUP_ENABLED", "1") != "1":
        return {"ok": True, "skipped": True}
    today = time.strftime("%Y%m%d")
    for b in list_backups():
        if b["file"].startswith(f"filtergate-{today}"):
            return {"ok": True, "skipped": True, "msg": "بکاپ امروز موجود است"}
    return create("daily-auto")


if __name__ == "__main__":
    import sys
    cmd = sys.argv[1] if len(sys.argv) > 1 else "list"
    if cmd == "create":
        print(json.dumps(create("cli"), ensure_ascii=False))
    elif cmd == "daily":
        print(json.dumps(auto_daily(), ensure_ascii=False))
    elif cmd == "list":
        print(json.dumps(list_backups(), ensure_ascii=False, indent=2))
