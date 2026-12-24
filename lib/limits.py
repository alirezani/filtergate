#!/usr/bin/env python3
"""
FilterGate — کنترل مصرف هر کلاینت
محدودیت سرعت با tc htb، سهمیه حجم با شمارش بایت‌های conntrack/iptables
"""
import os, json, time, subprocess, re, ipaddress, tempfile

import priv
BASE = "/opt/filtergate"
LIMITS = f"{BASE}/client_limits.json"
LOG = f"{BASE}/logs/limits.log"

LAN_IF_DEFAULT = "eth1"


def _cfg(key, default=""):
    try:
        for line in open(f"{BASE}/config.env", encoding="utf-8"):
            line = line.strip()
            if line.startswith(key + "="):
                return line.split("=", 1)[1].strip()
    except Exception:
        pass
    return default


def _run(cmd, sudo=False, timeout=30):
    if isinstance(cmd, str):
        cmd = cmd.split()
    if sudo:
        cmd = priv.wrap(cmd)
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    except Exception as ex:
        return subprocess.CompletedProcess(cmd, 1, "", str(ex))


def _log(msg):
    try:
        with open(LOG, "a", encoding="utf-8") as f:
            f.write(f"[{time.strftime('%Y-%m-%d %H:%M:%S')}] {msg}\n")
    except Exception:
        pass


def load_limits():
    try:
        return json.load(open(LIMITS, encoding="utf-8"))
    except Exception:
        return {}


def save_limits(d):
    fd, tmp = tempfile.mkstemp(dir=BASE, prefix=".fg-limits-")
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(d, f, indent=2, ensure_ascii=False)
    os.replace(tmp, LIMITS)


def list_limits():
    """لیست محدودیت‌ها با مصرف فعلی"""
    d = load_limits()
    out = []
    for ip, v in d.items():
        used = _usage_bytes(ip)
        quota = int(v.get("quota_mb") or 0) * 1024 * 1024
        out.append({
            "ip": ip,
            "name": v.get("name", ""),
            "down_mbps": v.get("down_mbps", 0),
            "up_mbps": v.get("up_mbps", 0),
            "quota_mb": v.get("quota_mb", 0),
            "used_mb": round(used / 1048576, 1),
            "percent": round(used / quota * 100, 1) if quota else 0,
            "blocked": v.get("blocked", False),
            "enabled": v.get("enabled", True),
        })
    out.sort(key=lambda x: x["ip"])
    return out


# ============================================================
#  شمارش مصرف
# ============================================================
def _usage_bytes(ip):
    """بایت‌های مصرفی از زنجیره iptables مخصوص این IP"""
    chain = "FGACCT_" + ip.replace(".", "_")
    r = _run(["iptables", "-t", "mangle", "-L", chain, "-v", "-n", "-x"], sudo=True)
    if r.returncode != 0:
        return 0
    total = 0
    for line in r.stdout.splitlines()[2:]:
        parts = line.split()
        # ستون‌ها: pkts bytes target ... — مصرف واقعی بایت است (parts[1])
        if len(parts) >= 2 and parts[0].isdigit() and parts[1].isdigit():
            total += int(parts[1])
    return total


def reset_usage(ip):
    chain = "FGACCT_" + ip.replace(".", "_")
    _run(["iptables", "-t", "mangle", "-Z", chain], sudo=True)
    d = load_limits()
    if ip in d:
        d[ip]["reset_at"] = int(time.time())
        save_limits(d)
    return {"ok": True, "msg": "شمارنده صفر شد"}


def _valid_ipv4(ip):
    try:
        return str(ipaddress.IPv4Address(ip)) == ip
    except Exception:
        return False


def _ensure_acct_chain(ip, lan_if=None):
    if not _valid_ipv4(ip):
        raise ValueError("آدرس IPv4 نامعتبر")
    chain = "FGACCT_" + ip.replace(".", "_")
    _run(["iptables", "-t", "mangle", "-N", chain], sudo=True)
    # شمارنده روی یک rule صریح RETURN ثبت می‌شود.
    if _run(["iptables", "-t", "mangle", "-C", chain, "-j", "RETURN"], sudo=True).returncode != 0:
        _run(["iptables", "-t", "mangle", "-A", chain, "-j", "RETURN"], sudo=True)
    for direction, addr in (("-s", ip), ("-d", ip)):
        rule = ["iptables", "-t", "mangle", "-C", "FORWARD", direction, addr, "-j", chain]
        if _run(rule, sudo=True).returncode != 0:
            _run(["iptables", "-t", "mangle", "-I", "FORWARD", direction, addr, "-j", chain], sudo=True)
    return chain


# ============================================================
#  محدودیت سرعت (tc)
# ============================================================
_TC_ROOT_HANDLE = "7fff:"
_TC_FILTER_PREF = "49152"


def _tc(cmd):
    return _run(["tc"] + cmd, sudo=True)


def _tc_root_is_ours(lan_if):
    r = _tc(["qdisc", "show", "dev", lan_if])
    if r.returncode != 0:
        return False
    for line in r.stdout.splitlines():
        if " root " in f" {line} ":
            return _TC_ROOT_HANDLE in line
    return False


def _remove_our_tc(lan_if):
    # هرگز qdisc متعلق به سرویس دیگر حذف نشود.
    if _tc_root_is_ours(lan_if):
        _tc(["qdisc", "del", "dev", lan_if, "root"])
    # clsact ممکن است متعلق به برنامه‌ی دیگری باشد؛ فقط filterهای با priority اختصاصی ما حذف شوند.
    base = int(_TC_FILTER_PREF)
    for i in range(0, 4096):
        r = _tc(["filter", "del", "dev", lan_if, "ingress", "pref", str(base + i)])
        if r.returncode != 0:
            break


def _rebuild_tc(lan_if, limits_data):
    """بازسازی فقط qdisc اختصاصی FilterGate؛ کلاس‌ها شناسه یکتا دارند."""
    if not re.fullmatch(r"[A-Za-z0-9_.:-]{1,15}", lan_if or ""):
        return {"ok": False, "msg": "نام کارت شبکه نامعتبر"}

    has_down = [(ip, v) for ip, v in limits_data.items()
                if _valid_ipv4(ip) and int(v.get("down_mbps") or 0) > 0]
    has_up = [(ip, v) for ip, v in limits_data.items()
               if _valid_ipv4(ip) and int(v.get("up_mbps") or 0) > 0]

    if has_down and not _tc_root_is_ours(lan_if):
        # اگر root موجود، متعلق به FilterGate نباشد، به QoS موجود دست نمی‌زنیم.
        q = _tc(["qdisc", "show", "dev", lan_if])
        root_lines = [x for x in q.stdout.splitlines() if " root " in f" {x} "]
        if root_lines and not all(("noqueue" in x or "pfifo_fast" in x) for x in root_lines):
            return {"ok": False, "msg": "روی کارت شبکه qdisc دیگری فعال است؛ برای جلوگیری از اختلال، محدودیت دانلود اعمال نشد."}

    _remove_our_tc(lan_if)

    if has_down:
        # محدودیت کلی برابر مجموع سقف‌های کاربران + حاشیه است.
        total_down = max(10, sum(int(v.get("down_mbps") or 0) for _, v in has_down))
        commands = [
            ["qdisc", "add", "dev", lan_if, "root", "handle", _TC_ROOT_HANDLE, "htb", "default", "1"],
            ["class", "add", "dev", lan_if, "parent", _TC_ROOT_HANDLE, "classid", "7fff:1",
             "htb", "rate", f"{total_down}mbit", "ceil", f"{total_down}mbit"],
        ]
        # تخصیص ترتیبی، بدون hash collision و در محدوده معتبر minor-id.
        for minor, (ip, v) in enumerate(sorted(has_down), start=10):
            if minor > 65500:
                return {"ok": False, "msg": "تعداد کلاینت‌های دارای محدودیت دانلود بیش از ظرفیت کلاس‌هاست"}
            rate = int(v.get("down_mbps") or 0)
            cid = f"7fff:{minor}"
            commands.extend([
                ["class", "add", "dev", lan_if, "parent", "7fff:1", "classid", cid,
                 "htb", "rate", f"{rate}mbit", "ceil", f"{rate}mbit"],
                ["filter", "add", "dev", lan_if, "protocol", "ip", "parent", "7fff:",
                 "prio", "10", "u32", "match", "ip", "dst", ip, "flowid", cid],
            ])
        for command in commands:
            result = _tc(command)
            if result.returncode != 0:
                _remove_our_tc(lan_if)
                return {"ok": False, "msg": (result.stderr or result.stdout or "خطای tc").strip()[-300:]}

    if has_up:
        # clsact را فقط در صورت نبودن ایجاد می‌کنیم؛ هرگز qdisc ingress/clsact کل کارت حذف نمی‌شود.
        q = _tc(["qdisc", "show", "dev", lan_if])
        if "clsact" not in q.stdout:
            r = _tc(["qdisc", "add", "dev", lan_if, "clsact"])
            if r.returncode != 0:
                return {"ok": False, "msg": (r.stderr or r.stdout or "ساخت clsact ناموفق").strip()[-300:]}
        for idx, (ip, v) in enumerate(sorted(has_up)):
            rate = int(v.get("up_mbps") or 0)
            # priority یکتا برای هر IP تا فیلترها روی هم نیفتند
            pref = str(int(_TC_FILTER_PREF) + idx)
            r = _tc(["filter", "add", "dev", lan_if, "ingress", "protocol", "ip",
                     "pref", pref, "u32", "match", "ip", "src", ip,
                     "police", "rate", f"{rate}mbit", "burst", "256k", "drop"])
            if r.returncode != 0:
                _remove_our_tc(lan_if)
                return {"ok": False, "msg": (r.stderr or r.stdout or "اعمال محدودیت آپلود ناموفق").strip()[-300:]}
    return {"ok": True, "msg": "تنظیمات سرعت بازسازی شد"}


def apply_speed(ip, down_mbps=0, up_mbps=0):
    """محدودیت سرعت؛ بازسازی فقط درخت اختصاصی FilterGate و حفظ qdiscهای دیگر."""
    if not _valid_ipv4(ip):
        return {"ok": False, "msg": "IP نامعتبر"}
    try:
        down_mbps, up_mbps = int(down_mbps or 0), int(up_mbps or 0)
        if down_mbps < 0 or up_mbps < 0 or down_mbps > 100000 or up_mbps > 100000:
            raise ValueError
    except (TypeError, ValueError):
        return {"ok": False, "msg": "سرعت باید عددی بین صفر تا 100000 باشد"}
    lan_if = _cfg("LAN_IF", LAN_IF_DEFAULT)
    d = load_limits()
    d.setdefault(ip, {})
    d[ip]["down_mbps"] = down_mbps
    d[ip]["up_mbps"] = up_mbps
    save_limits(d)
    result = _rebuild_tc(lan_if, d)
    _log(f"speed {'set' if result.get('ok') else 'error'} {ip} down={down_mbps} up={up_mbps}: {result.get('msg')}")
    if not result.get("ok"):
        return result
    return {"ok": True, "msg": f"محدودیت {down_mbps or '—'}/{up_mbps or '—'} Mbps اعمال شد"}


# ============================================================
#  بلاک / آنبلاک با سهمیه
# ============================================================
def _sync_block_chain(data):
    """مدیریت مسدودسازی فقط در زنجیره‌ی اختصاصی FilterGate."""
    chain = "FG_LIMITS"
    _run(["iptables", "-N", chain], sudo=True)
    _run(["iptables", "-F", chain], sudo=True)
    for ip, value in sorted(data.items()):
        if not _valid_ipv4(ip):
            continue
        # مهاجرت: DROPهای مستقیم نسخه‌های قبلی فقط برای IPهای ثبت‌شده حذف شوند.
        for direction in ("-s", "-d"):
            while _run(["iptables", "-C", "FORWARD", direction, ip, "-j", "DROP"], sudo=True).returncode == 0:
                _run(["iptables", "-D", "FORWARD", direction, ip, "-j", "DROP"], sudo=True)
        if value.get("blocked"):
            _run(["iptables", "-A", chain, "-s", ip, "-j", "DROP"], sudo=True)
            _run(["iptables", "-A", chain, "-d", ip, "-j", "DROP"], sudo=True)
    if _run(["iptables", "-C", "FORWARD", "-j", chain], sudo=True).returncode != 0:
        _run(["iptables", "-I", "FORWARD", "-j", chain], sudo=True)


def set_blocked(ip, blocked):
    if not _valid_ipv4(ip):
        return {"ok": False, "msg": "آدرس IPv4 نامعتبر"}
    d = load_limits()
    d.setdefault(ip, {})
    d[ip]["blocked"] = bool(blocked)
    save_limits(d)
    _sync_block_chain(d)
    _log(f"{'blocked' if blocked else 'unblocked'} {ip}")
    return {"ok": True, "msg": "مسدود شد" if blocked else "آزاد شد"}


def add_client(ip, name="", down_mbps=0, up_mbps=0, quota_mb=0):
    if not _valid_ipv4(ip):
        return {"ok": False, "msg": "IP نامعتبر"}
    d = load_limits()
    d.setdefault(ip, {})
    d[ip].update({"name": name, "quota_mb": int(quota_mb or 0),
                  "enabled": True, "added": d[ip].get("added") or int(time.time())})
    save_limits(d)
    _ensure_acct_chain(ip)
    if down_mbps or up_mbps:
        apply_speed(ip, down_mbps, up_mbps)
    return {"ok": True, "msg": "کلاینت اضافه شد"}


def remove_client(ip):
    # اعتبارسنجی IP تا نام زنجیره iptables دستکاری‌پذیر نباشد
    try:
        ipaddress.ip_address(ip)
    except Exception:
        return {"ok": False, "msg": "آدرس IP نامعتبر"}
    d = load_limits()
    if ip in d:
        set_blocked(ip, False)
        chain = "FGACCT_" + ip.replace(".", "_")
        _run(["iptables", "-t", "mangle", "-D", "FORWARD", "-s", ip, "-j", chain], sudo=True)
        _run(["iptables", "-t", "mangle", "-D", "FORWARD", "-d", ip, "-j", chain], sudo=True)
        _run(["iptables", "-t", "mangle", "-F", chain], sudo=True)
        _run(["iptables", "-t", "mangle", "-X", chain], sudo=True)
        d.pop(ip, None)
        save_limits(d)
        _sync_block_chain(d)
        _rebuild_tc(_cfg("LAN_IF", LAN_IF_DEFAULT), d)
    return {"ok": True, "msg": "کلاینت حذف شد"}


def enforce_quotas():
    """چک دوره‌ای: هر کلاینت که از سهمیه گذشت بلاک شود"""
    if _cfg("CLIENT_LIMITS", "1") != "1":
        return {"ok": True, "checked": 0}
    d = load_limits()
    acted = []
    for ip, v in d.items():
        quota = int(v.get("quota_mb") or 0)
        if not quota:
            continue
        # زنجیره‌ها بعد از ری‌بوت از بین می‌روند؛ هر بار بازسازی/تأیید شوند
        try:
            _ensure_acct_chain(ip)
        except Exception:
            pass
        used = _usage_bytes(ip)
        if used >= quota * 1024 * 1024 and not v.get("blocked"):
            set_blocked(ip, True)
            acted.append(ip)
            try:
                import notifier
                notifier.send(f"🚫 FilterGate: کلاینت {ip} به سهمیه {quota}MB رسید و قطع شد",
                              kind="quota")
            except Exception:
                pass
    return {"ok": True, "blocked": acted}


if __name__ == "__main__":
    import sys
    cmd = sys.argv[1] if len(sys.argv) > 1 else "list"
    if cmd == "list":
        print(json.dumps(list_limits(), ensure_ascii=False, indent=2))
    elif cmd == "enforce":
        print(json.dumps(enforce_quotas(), ensure_ascii=False))
