#!/usr/bin/env python3
"""
FilterGate — watchdog (auto failover)
"""
import os, time, json, subprocess, urllib.request

BASE = "/opt/filtergate"
ACTIVE = f"{BASE}/active_outbound.json"
LOG = f"{BASE}/logs/watchdog.log"


def log(msg):
    try:
        with open(LOG, "a", encoding="utf-8") as f:
            f.write(f"{time.strftime('%Y-%m-%d %H:%M:%S')} {msg}\n")
    except Exception:
        pass


def _core_alive():
    try:
        r = subprocess.run(["pgrep", "-x", "xray"], capture_output=True, timeout=5)
        return r.returncode == 0
    except Exception:
        return False


def _socks_ok():
    try:
        import socket
        s = socket.create_connection(("127.0.0.1", 1080), 4)
        s.close()
        return True
    except Exception:
        return False


def _internet_ok():
    try:
        r = subprocess.run(["curl", "-s", "-o", "/dev/null", "-w", "%{http_code}",
                            "--max-time", "8", "--socks5-hostname", "127.0.0.1:1080",
                            "https://www.gstatic.com/generate_204"],
                           capture_output=True, text=True, timeout=12)
        return (r.stdout or "").strip() in ("204", "200")
    except Exception:
        return False


def _restart_xray():
    subprocess.run(["systemctl", "restart", "filtergate-xray"], capture_output=True, timeout=30)
    log("xray restarted")


def _switch_next():
    # TODO: انتخاب خروجی بعدی از subscriptions
    log("switch to next outbound (not implemented)")


def run():
    log("watchdog started")
    fails = 0
    while True:
        if not _core_alive() or not _socks_ok():
            log("core/socks down")
            _restart_xray()
            fails += 1
        elif not _internet_ok():
            fails += 1
            if fails >= 3:
                log("internet down x3 — switch")
                _switch_next()
                fails = 0
        else:
            fails = 0
        time.sleep(30)


if __name__ == "__main__":
    run()
