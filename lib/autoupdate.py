#!/usr/bin/env python3
# ============================================================
#  FilterGate - به‌روزرسانی خودکار هسته Xray
#  مسیر: /opt/filtergate/lib/autoupdate.py
#  اجرا توسط systemd timer یا cron
# ============================================================
import sys, os, json, subprocess, time

sys.path.insert(0, "/opt/filtergate/lib")
import xray_manager as xm

LOG = "/opt/filtergate/logs/autoupdate.log"


def log(msg):
    line = f"[{time.strftime('%Y-%m-%d %H:%M:%S')}] {msg}"
    print(line)
    try:
        with open(LOG, "a", encoding="utf-8") as f:
            f.write(line + "\n")
    except Exception:
        pass


def restart_core():
    r = subprocess.run(["systemctl", "restart", "filtergate-xray"],
                       capture_output=True, text=True, timeout=90)
    return r.returncode == 0, (r.stderr or r.stdout).strip()


def main():
    force = "--force" in sys.argv
    log("شروع بررسی به‌روزرسانی هسته")

    cur = xm.installed_version()
    latest = xm.latest_version()

    if not latest:
        log("✗ دریافت آخرین نسخه از گیت‌هاب ناموفق بود (اینترنت/فایروال)")
        return 1

    log(f"نسخه نصب‌شده: {cur or 'نامشخص'} | آخرین نسخه: {latest}")

    if cur == latest and not force:
        log("✓ هسته به‌روز است — کاری انجام نشد")
        return 0

    res = xm.install_or_update(force=force)
    if not res.get("ok"):
        log(f"✗ به‌روزرسانی ناموفق: {res.get('msg')}")
        return 1

    log(f"✓ {res.get('msg')}")

    ok, out = restart_core()
    if ok:
        log("✓ سرویس هسته ری‌استارت شد")
    else:
        log(f"✗ ری‌استارت سرویس ناموفق: {out}")

    # ری‌استارت redsocks تا اتصال‌ها تازه شوند
    try:
        rr = subprocess.run(["systemctl", "restart", "redsocks"],
                            capture_output=True, text=True, timeout=60)
        log("✓ redsocks ری‌استارت شد" if rr.returncode == 0
            else f"✗ ری‌استارت redsocks ناموفق: {(rr.stderr or rr.stdout).strip()[:120]}")
    except Exception as ex:
        log(f"✗ ری‌استارت redsocks ناموفق: {ex}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
