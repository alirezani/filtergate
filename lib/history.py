#!/usr/bin/env python3
"""
FilterGate — تاریخچه ترافیک در SQLite (برای گزارش روزانه/هفتگی)
"""
import os, sqlite3, time, threading

BASE = "/opt/filtergate"
DB = f"{BASE}/history.db"

_lock = threading.Lock()


def _conn():
    c = sqlite3.connect(DB, timeout=10)
    c.execute("PRAGMA journal_mode=WAL")
    return c


def init():
    with _lock, _conn() as c:
        c.execute("""CREATE TABLE IF NOT EXISTS traffic (
            ts      INTEGER NOT NULL,
            iface   TEXT NOT NULL,
            rx      INTEGER NOT NULL,
            tx      INTEGER NOT NULL
        )""")
        c.execute("CREATE INDEX IF NOT EXISTS idx_traffic_ts ON traffic(ts)")
        c.execute("""CREATE TABLE IF NOT EXISTS events (
            ts      INTEGER NOT NULL,
            kind    TEXT,
            msg     TEXT
        )""")
        c.execute("CREATE INDEX IF NOT EXISTS idx_events_ts ON events(ts)")
    return True


def sample(iface, rx, tx):
    """ثبت یک نمونه (حداکثر هر ۳۰ ثانیه یک ردیف)"""
    now = int(time.time())
    with _lock, _conn() as c:
        last = c.execute("SELECT ts FROM traffic ORDER BY ts DESC LIMIT 1").fetchone()
        if last and now - last[0] < 30:
            return False
        c.execute("INSERT INTO traffic(ts, iface, rx, tx) VALUES (?,?,?,?)",
                  (now, iface, int(rx), int(tx)))
        # هر ۱۰ هزار ردیف، ردیف‌های قدیمی‌تر از ۹۰ روز حذف
        if now % 600 < 30:
            c.execute("DELETE FROM traffic WHERE ts < ?", (now - 90 * 86400,))
    return True


def event(kind, msg):
    with _lock, _conn() as c:
        c.execute("INSERT INTO events(ts, kind, msg) VALUES (?,?,?)",
                  (int(time.time()), kind, msg[:500]))


def summary(days=7):
    """خلاصه مصرف روزانه"""
    since = int(time.time()) - days * 86400
    out = []
    with _lock, _conn() as c:
        rows = c.execute("""SELECT ts, iface, rx, tx FROM traffic
                            WHERE ts >= ? ORDER BY ts""", (since,)).fetchall()
    if not rows:
        return {"days": [], "total_rx": 0, "total_tx": 0}

    per_day = {}
    prev = {}
    for ts, iface, rx, tx in rows:
        d = time.strftime("%Y-%m-%d", time.localtime(ts))
        p = prev.get(iface)
        if p:
            drx = max(0, rx - p[0])
            dtx = max(0, tx - p[1])
            cur = per_day.setdefault(d, {"day": d, "rx": 0, "tx": 0})
            cur["rx"] += drx
            cur["tx"] += dtx
        prev[iface] = (rx, tx)

    days_list = sorted(per_day.values(), key=lambda x: x["day"])
    return {"days": days_list,
            "total_rx": sum(d["rx"] for d in days_list),
            "total_tx": sum(d["tx"] for d in days_list)}


def hourly(hours=24):
    """نمودار ساعتی"""
    since = int(time.time()) - hours * 3600
    with _lock, _conn() as c:
        rows = c.execute("""SELECT ts, iface, rx, tx FROM traffic
                            WHERE ts >= ? ORDER BY ts""", (since,)).fetchall()
    buckets = {}
    prev = {}
    for ts, iface, rx, tx in rows:
        p = prev.get(iface)
        h = time.strftime("%H:00", time.localtime(ts))
        b = buckets.setdefault(h, {"hour": h, "rx": 0, "tx": 0})
        if p:
            b["rx"] += max(0, rx - p[0])
            b["tx"] += max(0, tx - p[1])
        prev[iface] = (rx, tx)
    return sorted(buckets.values(), key=lambda x: x["hour"])


def events(limit=100):
    with _lock, _conn() as c:
        rows = c.execute("SELECT ts, kind, msg FROM events ORDER BY ts DESC LIMIT ?",
                         (limit,)).fetchall()
    return [{"ts": r[0], "time": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(r[0])),
             "kind": r[1], "msg": r[2]} for r in rows]


init()
