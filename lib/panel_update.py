#!/usr/bin/env python3
"""
FilterGate — به‌روزرسانی خود پنل از گیت‌هاب
"""
import os, re, json, time, subprocess, urllib.request

import priv

BASE = "/opt/filtergate"
STATE = f"{BASE}/panel_update.json"


def _cfg(key, default=""):
    try:
        for line in open(f"{BASE}/config.env", encoding="utf-8"):
            line = line.strip()
            if line.startswith(key + "="):
                return line.split("=", 1)[1].strip()
    except Exception:
        pass
    return default


def current_version():
    try:
        return open(f"{BASE}/VERSION", encoding="utf-8").read().strip()
    except Exception:
        return "1.0.0"


def _api(url, timeout=20):
    req = urllib.request.Request(url, headers={"User-Agent": "FilterGate-Updater",
                                               "Accept": "application/vnd.github+json"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read().decode("utf-8", "ignore"))


def check():
    """آخرین نسخه در گیت‌هاب"""
    repo = _cfg("PANEL_REPO", "alirezani/filtergate")
    cur = current_version()
    try:
        rel = _api(f"https://api.github.com/repos/{repo}/releases/latest")
        latest = (rel.get("tag_name") or "").lstrip("v")
        url = rel.get("tarball_url") or ""
        notes = (rel.get("body") or "")[:2000]
        published = rel.get("published_at", "")
    except Exception:
        # اگر release نبود، از commit آخر main استفاده کن
        try:
            br = _api(f"https://api.github.com/repos/{repo}/commits/main")
            latest = br["sha"][:7]
            url = f"https://github.com/{repo}/archive/refs/heads/main.tar.gz"
            notes = br["commit"]["message"][:500]
            published = br["commit"]["author"]["date"]
        except Exception as ex:
            return {"ok": False, "msg": f"بررسی ناموفق: {ex}", "current": cur}

    # اگر release نبود و sha کامیت برگشت، آن را «نسخه جدیدتر» اعلام نکن
    newer = bool(re.match(r"^\d", latest or "")) and latest != cur
    st = {"ok": True, "current": cur, "latest": latest, "newer": newer,
          "notes": notes, "published": published, "url": url,
          "checked": time.strftime("%Y-%m-%d %H:%M:%S")}
    try:
        json.dump(st, open(STATE, "w", encoding="utf-8"), ensure_ascii=False, indent=2)
    except Exception:
        pass
    return st


def apply(url=None):
    """آپدیت توسط fg-root؛ آدرس فقط از config.env خوانده می‌شود."""
    r = priv.call("self-update", timeout=300)
    if r.returncode != 0:
        return {"ok": False, "msg": (r.stderr or "آپدیت ناموفق")[-300:]}
    return {"ok": True, "updated": [], "msg": "آپدیت شروع شد؛ پنل تا چند دقیقه دیگر ری‌استارت می‌شود"}


def auto_check():
    """بررسی خودکار روزانه"""
    if _cfg("AUTO_UPDATE_PANEL", "0") != "1":
        return {"ok": True, "skipped": True}
    return check()


if __name__ == "__main__":
    import sys
    cmd = sys.argv[1] if len(sys.argv) > 1 else "check"
    if cmd == "check":
        print(json.dumps(check(), ensure_ascii=False, indent=2))
    elif cmd == "apply":
        print(json.dumps(apply(), ensure_ascii=False))
