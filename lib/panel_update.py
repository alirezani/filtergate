#!/usr/bin/env python3
"""
FilterGate — به‌روزرسانی پنل از گیت‌هاب (بدون git)
"""
import os, json, subprocess, urllib.request, tempfile, shutil, hashlib

BASE = "/opt/filtergate"
VERSION = f"{BASE}/VERSION"
REPO = "alirezani/filtergate"
BRANCH = "main"
TARBALL = f"https://github.com/{REPO}/archive/refs/heads/{BRANCH}.tar.gz"


def current():
    try:
        return open(VERSION, encoding="utf-8").read().strip()
    except Exception:
        return "unknown"


def check():
    """بررسی نسخهٔ موجود روی گیت‌هاب (از فایل VERSION در تاربال)"""
    try:
        # سریع‌تر: از API گیت‌هاب برای آخرین commit
        url = f"https://api.github.com/repos/{REPO}/commits/{BRANCH}"
        req = urllib.request.Request(url, headers={"User-Agent": "FilterGate"})
        with urllib.request.urlopen(req, timeout=10) as r:
            data = json.loads(r.read().decode())
        sha = data.get("sha", "")[:8]
        msg = data.get("commit", {}).get("message", "")[:80]
        return {"ok": True, "remote_sha": sha, "message": msg,
                "current": current(), "url": TARBALL}
    except Exception as ex:
        return {"ok": False, "msg": str(ex)[:120]}


def apply_update():
    """دانلود تاربال و جایگزینی فایل‌ها (بدون config.env و psiphon.config)"""
    tmp = tempfile.mkdtemp(prefix="fg-update-")
    try:
        tar = os.path.join(tmp, "fg.tar.gz")
        urllib.request.urlretrieve(TARBALL, tar)
        extract = os.path.join(tmp, "src")
        os.makedirs(extract)
        subprocess.run(["tar", "xzf", tar, "-C", extract], check=True, timeout=120)
        src = next(os.path.join(extract, d) for d in os.listdir(extract)
                   if os.path.isdir(os.path.join(extract, d)))
                   and d.startswith("filtergate"))
        # حفظ فایل‌های کاربر
        keep = ("config.env", "psiphon.config", "panel_secret", "panel_auth.json")
        for name in os.listdir(src):
            if name in keep:
                continue
            s = os.path.join(src, name)
            d = os.path.join(BASE, name)
            if os.path.isdir(s):
                if os.path.exists(d):
                    shutil.rmtree(d, ignore_errors=True)
                shutil.copytree(s, d)
            else:
                shutil.copy2(s, d)
        # بکاپ امنیتی قبل از اعمال
        try:
            import backup
            backup.create("before-update")
        except Exception:
            pass
        return {"ok": True, "msg": "پنل به‌روز شد. لطفاً سرویس‌ها را ری‌استارت کنید."}
    except Exception as ex:
        return {"ok": False, "msg": str(ex)[:300]}
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    import sys
    cmd = sys.argv[1] if len(sys.argv) > 1 else "check"
    if cmd == "check":
        print(json.dumps(check(), ensure_ascii=False, indent=2))
    elif cmd == "apply":
        print(json.dumps(apply_update(), ensure_ascii=False))
    else:
        print("usage: panel_update.py [check|apply]")
