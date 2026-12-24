#!/usr/bin/env python3
"""
FilterGate — اعلان‌ها (تلگرام + وب‌هوک)
"""
import os, json, time, threading, urllib.request, urllib.parse, hashlib, hmac

BASE = "/opt/filtergate"
CFG = f"{BASE}/notify.json"


def load():
    try:
        return json.load(open(CFG, encoding="utf-8"))
    except Exception:
        return {"telegram_token": "", "telegram_chat": "",
                "webhook_url": "", "events": {"core_down": True, "wan_down": True,
                                            "quota": True, "update": False},
                "cooldown_min": 10}


def save(d):
    fd, tmp = __import__("tempfile").mkstemp(dir=BASE, prefix=".fg-notify-")
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(d, f, indent=2, ensure_ascii=False)
    os.replace(tmp, CFG)


def _cooldown_ok(kind):
    d = load()
    cd = int(d.get("cooldown_min") or 10) * 60
    last = d.get("_last", {}).get(kind, 0)
    return time.time() - last >= cd


def _mark(kind):
    d = load()
    d.setdefault("_last", {})[kind] = int(time.time())
    save(d)


def _telegram(token, chat, text):
    if not token or not chat:
        return False
    try:
        data = urllib.parse.urlencode({"chat_id": chat, "text": text,
                                       "parse_mode": "HTML", "disable_web_page_preview": "true"}).encode()
        req = urllib.request.Request(f"https://api.telegram.org/bot{token}/sendMessage",
                                    data=data, method="POST")
        with urllib.request.urlopen(req, timeout=12) as r:
            return r.status == 200
    except Exception:
        return False


def _webhook(url, payload):
    if not url:
        return False
    try:
        data = json.dumps(payload).encode()
        req = urllib.request.Request(url, data=data, method="POST",
                                    headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=12) as r:
            return 200 <= r.status < 300
    except Exception:
        return False


def send(text, kind="info", force=False):
    """ارسال پیام اعلان با کنترل cooldown"""
    d = load()
    if not force and not _cooldown_ok(kind):
        return {"ok": False, "skipped": True, "reason": "cooldown"}
    ev = d.get("events") or {}
    if kind in ("core_down", "wan_down", "quota") and not ev.get(kind, True):
        return {"ok": False, "skipped": True, "reason": "disabled"}
    ok_tg = _telegram(d.get("telegram_token", ""), d.get("telegram_chat", ""), text)
    ok_wh = _webhook(d.get("webhook_url", ""), {"kind": kind, "text": text,
                                                "ts": int(time.time())})
    if ok_tg or ok_wh:
        _mark(kind)
    return {"ok": ok_tg or ok_wh, "telegram": ok_tg, "webhook": ok_wh}


def test():
    return send("🔔 FilterGate: پیام تست", kind="test", force=True)


if __name__ == "__main__":
    import sys
    cmd = sys.argv[1] if len(sys.argv) > 1 else "test"
    if cmd == "test":
        print(json.dumps(test(), ensure_ascii=False))
    elif cmd == "send":
        print(json.dumps(send(" ".join(sys.argv[2:]), kind="info", force=True), ensure_ascii=False))
    else:
        print("usage: notifier.py [test|send TEXT]")
