#!/usr/bin/env python3
"""
FilterGate — ارسال اعلان (تلگرام / وب‌هوک)
تنظیمات از config.env: TELEGRAM_TOKEN، TELEGRAM_CHAT، NOTIFY_*
یا از /opt/filtergate/notify.json
"""
import os, json, time, tempfile, urllib.request, urllib.parse

BASE = "/opt/filtergate"
NOTIFY_CFG = f"{BASE}/notify.json"
LOG = f"{BASE}/logs/notify.log"


def _cfg_env(key, default=""):
    try:
        for line in open(f"{BASE}/config.env", encoding="utf-8"):
            line = line.strip()
            if line.startswith(key + "="):
                return line.split("=", 1)[1].strip()
    except Exception:
        pass
    return default


def load_config():
    cfg = {"token": _cfg_env("TELEGRAM_TOKEN"),
           "chat": _cfg_env("TELEGRAM_CHAT"),
           "webhook": "",
           "enabled": True,
           "events": {"core_down": _cfg_env("NOTIFY_CORE_DOWN", "1") == "1",
                      "wan_down": _cfg_env("NOTIFY_WAN_DOWN", "1") == "1",
                      "quota": _cfg_env("NOTIFY_QUOTA", "1") == "1"}}
    try:
        saved = json.load(open(NOTIFY_CFG, encoding="utf-8"))
        cfg.update({k: v for k, v in saved.items() if v not in (None, "")})
    except Exception:
        pass
    return cfg


def save_config(data):
    cur = load_config()
    cur.update(data)
    fd, tmp = tempfile.mkstemp(dir=BASE, prefix=".fg-notify-")
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(cur, f, indent=2, ensure_ascii=False)
    os.replace(tmp, NOTIFY_CFG)
    try:
        os.chmod(NOTIFY_CFG, 0o600)
    except Exception:
        pass
    return cur


def _log(msg):
    try:
        with open(LOG, "a", encoding="utf-8") as f:
            f.write(f"[{time.strftime('%Y-%m-%d %H:%M:%S')}] {msg}\n")
    except Exception:
        pass


def send(text, kind=None):
    """ارسال اعلان؛ kind یکی از core_down/wan_down/quota یا None"""
    cfg = load_config()
    if not cfg.get("enabled", True):
        return {"ok": False, "msg": "اعلان خاموش است"}

    if kind and not cfg.get("events", {}).get(kind, True):
        return {"ok": False, "msg": f"رویداد {kind} غیرفعال است"}

    sent = False
    err = ""

    token, chat = cfg.get("token"), cfg.get("chat")
    if token and chat:
        try:
            url = f"https://api.telegram.org/bot{token}/sendMessage"
            data = urllib.parse.urlencode({"chat_id": chat, "text": text,
                                           "disable_web_page_preview": "true"}).encode()
            req = urllib.request.Request(url, data=data)
            with urllib.request.urlopen(req, timeout=15) as r:
                sent = r.status == 200
        except Exception as ex:
            err = str(ex)

    hook = cfg.get("webhook")
    if hook:
        try:
            body = json.dumps({"text": text, "kind": kind}).encode()
            req = urllib.request.Request(hook, data=body,
                                         headers={"Content-Type": "application/json"})
            with urllib.request.urlopen(req, timeout=15) as r:
                sent = sent or (200 <= r.status < 300)
        except Exception as ex:
            err = err or str(ex)

    _log(("OK " if sent else "FAIL ") + text[:120] + (f" ({err})" if err else ""))
    if not sent and not err:
        err = "توکن یا chat id تنظیم نشده"
    return {"ok": sent, "msg": "ارسال شد" if sent else err}


def test():
    return send("🧪 FilterGate: پیام تست — اعلان‌ها کار می‌کنند ✅")


if __name__ == "__main__":
    import sys
    if len(sys.argv) > 1 and sys.argv[1] == "test":
        print(json.dumps(test(), ensure_ascii=False))
    else:
        print(json.dumps(load_config(), ensure_ascii=False, indent=2))
