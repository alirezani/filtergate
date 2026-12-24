#!/usr/bin/env python3
# ============================================================
#  FilterGate - سنجش خروجی (پینگ/تست/سرعت) برای گراف داشبورد
#  هر نمونه در history.db (جدول egress) ذخیره می‌شود تا نمودار
#  «آخرین خروجی VPN» و «آخرین خروجی V2Ray» از داده‌ی واقعی ساخته شود.
#  مسیر: /opt/filtergate/lib/egress.py
# ============================================================
import os, json, time, socket, subprocess

BASE = "/opt/filtergate"
ACTIVE = f"{BASE}/active_outbound.json"
VPNCFG = f"{BASE}/vpn.json"

SAMPLE_GAP = 300          # حداکثر هر ۵ دقیقه یک نمونه (پینگ سبک)
SPEED_GAP = 1800          # سنجش سرعت حداکثر هر نیم ساعت


def _socks_probe(port=1080, timeout=3.0):
    """پینگ پورت SOCKS5 لوکال — فقط وقتی هسته فعال است معنا دارد"""
    try:
        t0 = time.time()
        s = socket.create_connection(("127.0.0.1", port), timeout)
        s.close()
        return round((time.time() - t0) * 1000, 1)
    except Exception:
        return None


def _route(iface=None):
    """مسیر خروج curl: از کارت VPN یا از SOCKS5 ایکسری"""
    if iface:
        return ["--interface", iface]
    return ["--socks5-hostname", "127.0.0.1:1080"]


def _vpn_iface():
    try:
        import vpn_manager as vm
        act = vm.active_vpn()
        return (act or {}).get("iface") or None
    except Exception:
        return None


def _http_through_socks(url, timeout=12, iface=None):
    """درخواست HTTP از طریق SOCKS5 لوکال (Xray) یا کارت VPN"""
    try:
        r = subprocess.run(
            ["curl", "-s", "-o", os.devnull, "-w", "%{http_code} %{time_total}",
             "--max-time", str(timeout)] + _route(iface) + [url],
            capture_output=True, text=True, timeout=timeout + 6)
        parts = (r.stdout or "").split()
        if len(parts) >= 2:
            return {"code": parts[0], "sec": float(parts[1])}
    except Exception:
        pass
    return None


def _speed_test(timeout=20, iface=None):
    """دانلود ۱ مگابایت از طریق تونل و محاسبه سرعت (Mbps)"""
    url = "https://speed.cloudflare.com/__down?bytes=1000000"
    try:
        r = subprocess.run(
            ["curl", "-s", "-o", os.devnull, "-w", "%{size_download} %{time_total}",
             "--max-time", str(timeout)] + _route(iface) + [url],
            capture_output=True, text=True, timeout=timeout + 8)
        parts = (r.stdout or "").split()
        if len(parts) >= 2 and float(parts[1]) > 0:
            size = float(parts[0])
            sec = float(parts[1])
            if size > 0:
                return round((size * 8) / (sec * 1_000_000), 2)
    except Exception:
        pass
    return None


def current_egress_kind():
    """نوع خروجی فعال: v2ray | vpn | warp | psiphon | none"""
    try:
        act = json.load(open(ACTIVE, encoding="utf-8"))
    except Exception:
        act = {}
    if not isinstance(act, dict):
        act = {}
    proto = (act.get("protocol") or "").lower()
    if proto in ("vless", "vmess", "trojan", "shadowsocks", "warp", "socks"):
        return "v2ray", act.get("name") or proto
    if proto in ("openvpn", "wireguard", "l2tp", "sstp", "openconnect", "vpngate"):
        return "vpn", act.get("name") or proto
    # اگر active_outbound نبود، از وضعیت VPN بخوان
    try:
        cfg = json.load(open(VPNCFG, encoding="utf-8"))
        if isinstance(cfg, list) and cfg:
            return "vpn", cfg[0].get("name", "")
    except Exception:
        pass
    return "none", ""


def sample(speed=False, force_kind=None):
    """یک نمونه‌ی کامل: پینگ SOCKS، HTTP، IP خروجی، (اختیاری) سرعت
    force_kind: برای ثبت جداگانه‌ی v2ray و vpn وقتی هر دو فعال‌اند."""
    kind, name = current_egress_kind()
    if force_kind:
        kind = force_kind
    # برای خروجی VPN واقعاً از کارت VPN اندازه‌گیری کن، نه از SOCKS5 ایکسری
    iface = _vpn_iface() if kind == "vpn" else None
    out = {"ts": int(time.time()), "kind": kind, "name": name,
           "socks_ms": None if iface else _socks_probe(),
           "http_ms": None, "http_code": "", "speed_mbps": None, "egress_ip": ""}
    h = _http_through_socks("https://www.gstatic.com/generate_204", iface=iface)
    if h:
        out["http_code"] = h["code"]
        out["http_ms"] = round(h["sec"] * 1000)
    if speed:
        out["speed_mbps"] = _speed_test(iface=iface)
    try:
        r = subprocess.run(["curl", "-s", "--max-time", "8"] + _route(iface) +
                           ["https://api.ipify.org"],
                           capture_output=True, text=True, timeout=14)
        out["egress_ip"] = (r.stdout or "").strip()[:45]
    except Exception:
        pass
    _save(out)
    return out


def _save(row):
    """ذخیره در history.db (جدول egress)"""
    try:
        import sqlite3
        c = sqlite3.connect(f"{BASE}/history.db", timeout=10)
        c.execute("""CREATE TABLE IF NOT EXISTS egress (
            ts INTEGER NOT NULL, kind TEXT, name TEXT, socks_ms REAL,
            http_ms REAL, http_code TEXT, speed_mbps REAL, egress_ip TEXT)""")
        c.execute("CREATE INDEX IF NOT EXISTS idx_egress_ts ON egress(ts)")
        c.execute("INSERT INTO egress VALUES (?,?,?,?,?,?,?,?)",
                  (row["ts"], row["kind"], row["name"], row["socks_ms"],
                   row["http_ms"], row["http_code"], row["speed_mbps"],
                   row["egress_ip"]))
        # نگه‌داشتن ۱۴ روز
        c.execute("DELETE FROM egress WHERE ts < ?", (int(time.time()) - 14 * 86400,))
        c.commit()
        c.close()
        return True
    except Exception:
        return False


def series(kind="all", hours=24, limit=400):
    """سری زمانی برای نمودار"""
    try:
        import sqlite3
        c = sqlite3.connect(f"{BASE}/history.db", timeout=10)
        c.row_factory = sqlite3.Row
        since = int(time.time()) - hours * 3600
        if kind == "all":
            rows = c.execute("SELECT * FROM egress WHERE ts >= ? ORDER BY ts DESC LIMIT ?",
                             (since, limit)).fetchall()
        else:
            rows = c.execute("SELECT * FROM egress WHERE ts >= ? AND kind = ? "
                             "ORDER BY ts DESC LIMIT ?", (since, kind, limit)).fetchall()
        c.close()
        return [dict(r) for r in reversed(rows)]
    except Exception:
        return []


def last(kind="all"):
    s = series(kind, hours=24 * 14, limit=1)
    return s[-1] if s else None


def sample_all(speed=False):
    """نمونه‌گیری جداگانه برای هر خروجی فعال (v2ray و VPN) تا گراف هر دو پر شود"""
    out = []
    kinds = set()
    try:
        act = json.load(open(ACTIVE, encoding="utf-8")) or {}
        proto = (act.get("protocol") or "").lower()
        if proto in ("vless", "vmess", "trojan", "shadowsocks", "warp"):
            kinds.add("v2ray")
        elif proto in ("openvpn", "wireguard", "l2tp", "sstp", "openconnect", "vpngate"):
            if _vpn_iface():
                kinds.add("vpn")
    except Exception:
        pass
    if not kinds:
        k, _n = current_egress_kind()
        if k in ("v2ray", "vpn"):
            kinds.add(k)
    if not kinds:
        return [sample(speed=speed)]
    for kd in ("v2ray", "vpn"):
        if kd in kinds:
            out.append(sample(speed=speed, force_kind=kd))
    return out


def should_sample():
    """آیا وقت نمونه‌گیری خودکار رسیده؟"""
    try:
        import sqlite3
        c = sqlite3.connect(f"{BASE}/history.db", timeout=10)
        r = c.execute("SELECT ts FROM egress ORDER BY ts DESC LIMIT 1").fetchone()
        c.close()
        return (not r) or (int(time.time()) - r[0] >= SAMPLE_GAP)
    except Exception:
        return True


def should_speed():
    try:
        import sqlite3
        c = sqlite3.connect(f"{BASE}/history.db", timeout=10)
        r = c.execute("SELECT ts FROM egress WHERE speed_mbps IS NOT NULL "
                      "ORDER BY ts DESC LIMIT 1").fetchone()
        c.close()
        return (not r) or (int(time.time()) - r[0] >= SPEED_GAP)
    except Exception:
        return True


if __name__ == "__main__":
    import sys
    cmd = sys.argv[1] if len(sys.argv) > 1 else "sample"
    if cmd == "sample":
        print(json.dumps(sample("--speed" in sys.argv), ensure_ascii=False))
    elif cmd == "series":
        k = sys.argv[2] if len(sys.argv) > 2 else "all"
        print(json.dumps(series(k), ensure_ascii=False))
    elif cmd == "last":
        print(json.dumps(last(sys.argv[2] if len(sys.argv) > 2 else "all"),
                         ensure_ascii=False))
    else:
        print("usage: egress.py [sample [--speed]|series <kind>|last <kind>]")
