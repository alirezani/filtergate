#!/usr/bin/env python3
"""
FilterGate — نگهبان سلامت خروجی
هر N ثانیه خروجی فعال را تست می‌کند و در صورت خرابی خودکار سوییچ می‌کند.
اجرا: systemd (filtergate-watchdog.service)
"""
import os, sys, time, subprocess

BASE = "/opt/filtergate"
sys.path.insert(0, f"{BASE}/lib")

try:
    import xray_manager as xm
except Exception as ex:
    print(f"import failed: {ex}", flush=True)
    sys.exit(1)


def cfg(key, default=""):
    try:
        for line in open(f"{BASE}/config.env", encoding="utf-8"):
            line = line.strip()
            if line.startswith(key + "="):
                return line.split("=", 1)[1].strip()
    except Exception:
        pass
    return default


def notify(msg, kind=None):
    try:
        import notifier
        notifier.send(msg, kind=kind)
    except Exception:
        pass


def svc_restart(unit):
    cmd = ["/bin/systemctl", "restart", unit]
    if os.geteuid() != 0:
        cmd = ["sudo", "-n"] + cmd
    subprocess.run(cmd, capture_output=True, timeout=60)


def restart_core():
    svc_restart("filtergate-xray")


def main():
    try:
        interval = max(15, int(cfg("FALLBACK_CHECK_SEC", "60") or 60))
    except Exception:
        interval = 60
    print(f"watchdog started, interval={interval}s", flush=True)

    core_down_streak = 0
    last_egress = 0.0

    # نمونه‌گیری دوره‌ای کیفیت خروجی برای گراف داشبورد
    try:
        import egress
    except Exception:
        egress = None

    try:
        import limits
    except Exception:
        limits = None
    wan_down_notified = False

    while True:
        try:
            # حالت اینترنت مستقیم یا توقف دستی: به هسته دست نزن
            if os.path.exists(f"{BASE}/direct_mode") or os.path.exists(f"{BASE}/core_stopped"):
                time.sleep(interval)
                continue
            # هر ۵ دقیقه یک نمونه از کیفیت خروجی (v2ray/vpn) ثبت شود
            if egress is not None and (time.time() - last_egress) > 300:
                try:
                    egress.sample_all(speed=False)
                except Exception as ex:
                    print(f"egress sample failed: {ex}", flush=True)
                last_egress = time.time()

            # اگر هستهٔ Xray مرده باشد، fallback_tick نباید لینک‌ها را تست و
            # سوییچ کند (همه fail می‌شوند و بی‌دلیل خروجی عوض می‌شود)؛
            # اول هسته را بالا بیاوریم.
            core_ok = False
            try:
                core_ok = subprocess.run(["systemctl", "is-active", "--quiet", "filtergate-xray"],
                                         timeout=10).returncode == 0
            except Exception:
                pass
            if not core_ok:
                print("core not active — restarting", flush=True)
                restart_core()
                time.sleep(5)
                continue

            # اعمال سهمیه حجمی کلاینت‌ها (کنترل مصرف)
            if limits is not None:
                try:
                    limits.enforce_quotas()
                except Exception as ex:
                    print(f"quota enforce failed: {ex}", flush=True)

            r = xm.fallback_tick()
            action = r.get("action")

            if action == "switched":
                print(f"switched to {r.get('to')}", flush=True)
                restart_core()
                svc_restart("redsocks")
                notify(f"🔁 FilterGate: خروجی به «{r.get('to')}» تغییر کرد (خروجی قبلی پاسخ نمی‌داد)")

            elif action == "all_down":
                core_down_streak += 1
                print("all outbounds down", flush=True)
                if core_down_streak in (1, 5, 20):
                    notify("⚠️ FilterGate: هیچ خروجی سالمی نیست — اینترنت کلاینت‌ها قطع است",
                           kind="core_down")

            elif action == "healthy":
                if core_down_streak:
                    notify("✅ FilterGate: خروجی دوباره سالم شد")
                core_down_streak = 0

            # بررسی قطعی WAN
            if cfg("NOTIFY_WAN_DOWN", "1") == "1":
                wan = cfg("WAN_IF", "eth0")
                try:
                    state = open(f"/sys/class/net/{wan}/operstate").read().strip()
                    if state != "up":
                        if not wan_down_notified:
                            notify(f"🔌 FilterGate: کارت WAN ({wan}) لینک ندارد", kind="wan_down")
                            wan_down_notified = True
                    else:
                        wan_down_notified = False
                except Exception:
                    pass

        except Exception as ex:
            print(f"tick error: {ex}", flush=True)

        time.sleep(interval)


if __name__ == "__main__":
    main()
