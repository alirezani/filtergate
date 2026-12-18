#!/usr/bin/env python3
"""
FilterGate — کنترل مصرف هر کلاینت
محدودیت سرعت با tc htb، سهمیه حجم با شمارش بایت‌های conntrack/iptables
"""
import os, json, time, subprocess, re, ipaddress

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
        cmd = ["sudo", "-n"] + cmd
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
    tmp = LIMITS + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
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
        if len(parts) >= 2 and parts[0].isdigit():
            total += int(parts[0])
    return total


def reset_usage(ip):
    chain = "FGACCT_" + ip.replace(".", "_")
    _run(["iptables", "-t", "mangle", "-Z", chain], sudo=True)
    d = load_limits()
    if ip in d:
        d[ip]["reset_at"] = int(time.time())
        save_limits(d)
    return {"ok": True, "msg": "شمارنده صفر شد"}


def _ensure_acct_chain(ip, lan_if=None):
    chain = "FGACCT_" + ip.replace(".", "_")
    lan_if = lan_if or _cfg("LAN_IF", LAN_IF_DEFAULT)
    _run(["iptables", "-t", "mangle", "-N", chain], sudo=True)
    # هر دو جهت
    _run(["iptables", "-t", "mangle", "-C", "FORWARD", "-s", ip, "-j", chain], sudo=True)
    if _run(["iptables", "-t", "mangle", "-C", "FORWARD", "-s", ip, "-j", chain],
            sudo=True).returncode != 0:
        _run(["iptables", "-t", "mangle", "-I", "FORWARD", "-s", ip, "-j", chain], sudo=True)
    if _run(["iptables", "-t", "mangle", "-C", "FORWARD", "-d", ip, "-j", chain],
            sudo=True).returncode != 0:
        _run(["iptables", "-t", "mangle", "-I", "FORWARD", "-d", ip, "-j", chain], sudo=True)
    return chain


# ============================================================
#  محدودیت سرعت (tc htb)
# ============================================================
def _clear_tc(ip, lan_if):
    """حذف محدودیت قبلی این IP"""
    _run(["tc", "qdisc", "del", "dev", lan_if, "root"], sudo=True)
    _run(["tc", "qdisc", "del", "dev", lan_if, "ingress"], sudo=True)


def apply_speed(ip, down_mbps=0, up_mbps=0):
    """محدودیت سرعت: down = دانلود کلاینت، up = آپلود کلاینت"""
    lan_if = _cfg("LAN_IF", LAN_IF_DEFAULT)
    d = load_limits()
    d.setdefault(ip, {})
    d[ip]["down_mbps"] = int(down_mbps or 0)
    d[ip]["up_mbps"] = int(up_mbps or 0)
    save_limits(d)

    # ساخت درخت tc برای کل کارت LAN
    _run(["tc", "qdisc", "del", "dev", lan_if, "root"], sudo=True)
    _run(["tc", "qdisc", "del", "dev", lan_if, "ingress"], sudo=True)

    if not down_mbps and not up_mbps:
        _log(f"speed cleared for {ip}")
        return {"ok": True, "msg": "محدودیت سرعت حذف شد"}

    # سقف کل کارت: مجموع همه محدودیت‌ها + ۲۰٪
    total_down = max(10, sum(int(v.get("down_mbps") or 0) for v in d.values()) or 100)
    _run(["tc", "qdisc", "add", "dev", lan_if, "root", "handle", "1:",
          "htb", "default", "30"], sudo=True)
    _run(["tc", "class", "add", "dev", lan_if, "parent", "1:", "classid", "1:1",
          "htb", "rate", f"{total_down}mbit", "ceil", f"{total_down}mbit"], sudo=True)

    if down_mbps:
        # کلاس برای این IP (دانلود = خروج به سمت کلاینت)
        cid = 10 + (sum(ord(c) for c in ip) % 80)
        _run(["tc", "class", "add", "dev", lan_if, "parent", "1:1",
              "classid", f"1:{cid}", "htb",
              "rate", f"{int(down_mbps)}mbit", "ceil", f"{int(down_mbps)}mbit"], sudo=True)
        _run(["tc", "filter", "add", "dev", lan_if, "protocol", "ip",
              "parent", "1:", "prio", "1", "u32",
              "match", "ip", "dst", ip, "flowid", f"1:{cid}"], sudo=True)

    if up_mbps:
        # آپلود: ingress policing
        _run(["tc", "qdisc", "add", "dev", lan_if, "handle", "ffff:",
              "ingress"], sudo=True)
        _run(["tc", "filter", "add", "dev", lan_if, "parent", "ffff:",
              "protocol", "ip", "prio", "1", "u32",
              "match", "ip", "src", ip,
              "police", "rate", f"{int(up_mbps)}mbit", "burst", "32k",
              "drop", "flowid", ":1"], sudo=True)

    _log(f"speed set {ip} down={down_mbps} up={up_mbps}")
    return {"ok": True, "msg": f"محدودیت {down_mbps or '—'}/{up_mbps or '—'} Mbps اعمال شد"}


# ============================================================
#  بلاک / آنبلاک با سهمیه
# ============================================================
def set_blocked(ip, blocked):
    lan_if = _cfg("LAN_IF", LAN_IF_DEFAULT)
    d = load_limits()
    d.setdefault(ip, {})
    d[ip]["blocked"] = bool(blocked)
    save_limits(d)

    if blocked:
        if _run(["iptables", "-C", "FORWARD", "-s", ip, "-j", "DROP"], sudo=True).returncode != 0:
            _run(["iptables", "-I", "FORWARD", "-s", ip, "-j", "DROP"], sudo=True)
        if _run(["iptables", "-C", "FORWARD", "-d", ip, "-j", "DROP"], sudo=True).returncode != 0:
            _run(["iptables", "-I", "FORWARD", "-d", ip, "-j", "DROP"], sudo=True)
        _log(f"blocked {ip}")
    else:
        _run(["iptables", "-D", "FORWARD", "-s", ip, "-j", "DROP"], sudo=True)
        _run(["iptables", "-D", "FORWARD", "-d", ip, "-j", "DROP"], sudo=True)
        _log(f"unblocked {ip}")
    return {"ok": True, "msg": "مسدود شد" if blocked else "آزاد شد"}


def add_client(ip, name="", down_mbps=0, up_mbps=0, quota_mb=0):
    if not re.match(r"^\d{1,3}(\.\d{1,3}){3}$", ip or ""):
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
        apply_speed(ip, 0, 0)
        chain = "FGACCT_" + ip.replace(".", "_")
        _run(["iptables", "-t", "mangle", "-D", "FORWARD", "-s", ip, "-j", chain], sudo=True)
        _run(["iptables", "-t", "mangle", "-D", "FORWARD", "-d", ip, "-j", chain], sudo=True)
        _run(["iptables", "-t", "mangle", "-F", chain], sudo=True)
        _run(["iptables", "-t", "mangle", "-X", chain], sudo=True)
        d.pop(ip, None)
        save_limits(d)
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
