#!/usr/bin/env python3
"""
FilterGate — به‌روزرسانی خود پنل از گیت‌هاب
"""
import os, json, time, subprocess, urllib.request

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

    newer = (latest != cur)
    st = {"ok": True, "current": cur, "latest": latest, "newer": newer,
          "notes": notes, "published": published, "url": url,
          "checked": time.strftime("%Y-%m-%d %H:%M:%S")}
    try:
        json.dump(st, open(STATE, "w", encoding="utf-8"), ensure_ascii=False, indent=2)
    except Exception:
        pass
    return st


def apply(url=None):
    """دانلود و اعمال آپدیت (کد پنل، بدون دست‌زدن به تنظیمات)"""
    repo = _cfg("PANEL_REPO", "alirezani/filtergate")
    url = url or f"https://github.com/{repo}/archive/refs/heads/main.tar.gz"

    tmp = f"/tmp/fgupd-{int(time.time())}"
    os.makedirs(tmp, exist_ok=True)

    try:
        r = subprocess.run(["curl", "-fsSL", "--retry", "2", "--connect-timeout", "20",
                            "-o", f"{tmp}/p.tar.gz", url],
                           capture_output=True, text=True, timeout=180)
        if r.returncode != 0:
            return {"ok": False, "msg": f"دانلود ناموفق: {(r.stderr or '')[-150:]}"}

        subprocess.run(["tar", "xzf", f"{tmp}/p.tar.gz", "-C", tmp],
                       capture_output=True, timeout=120)
        dirs = [d for d in os.listdir(tmp) if os.path.isdir(os.path.join(tmp, d))]
        if not dirs:
            return {"ok": False, "msg": "بسته خراب است"}
        src = os.path.join(tmp, dirs[0])

        # فقط کد را کپی کن، تنظیمات کاربر را نگه دار
        skip = {"config.env", "xray.json", "psiphon.config", "network.json",
                "wifi.json", "links.json", "subscriptions.json",
                "active_outbound.json", "psiphon_edges.json", "vpn.json",
                "warp_keys.json", "panel_auth.json", "panel_secret", "vpn",
                "logs", "venv", "backups", "ssl", "clients", "history.db"}

        updated = []
        for name in os.listdir(src):
            if name in skip or name.startswith("."):
                continue
            s = os.path.join(src, name)
            d = os.path.join(BASE, name)
            if os.path.isdir(s):
                subprocess.run(["cp", "-r", s, d], capture_output=True, timeout=120)
            else:
                subprocess.run(["cp", s, d], capture_output=True, timeout=60)
            updated.append(name)

        # نسخه
        ver_file = os.path.join(src, "VERSION")
        if os.path.exists(ver_file):
            subprocess.run(["cp", ver_file, f"{BASE}/VERSION"], capture_output=True)

        # ری‌استارت پنل
        subprocess.run(["sudo", "-n", "systemctl", "restart", "filtergate-panel"],
                       capture_output=True, timeout=40)

        return {"ok": True, "updated": updated, "msg": "پنل به‌روزرسانی شد"}
    finally:
        subprocess.run(["rm", "-rf", tmp], capture_output=True)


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
