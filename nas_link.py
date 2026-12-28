"""Flow NAS link recorder. Host network, unprivileged, no packet capture."""
import json
import os
import socket
import sqlite3
import time
from pathlib import Path

ROOT = Path("/records")
NIC = os.environ.get("LINK_NIC", "eth0")
FIELDS = ("rx_packets", "tx_packets", "rx_errors", "rx_crc_errors", "rx_missed_errors",
          "rx_frame_errors", "rx_dropped", "tx_errors", "collisions")


def number(path):
    try:
        return int(path.read_text())
    except (ValueError, OSError):
        return None


def probe(address):
    start = time.monotonic()
    try:
        with socket.create_connection((address, 80), timeout=1.5):
            return round((time.monotonic() - start) * 1000, 2)
    except OSError:
        return None


def sample():
    net = Path("/sys/class/net")
    dev = net / NIC
    counts = {k: number(dev / "statistics" / k) for k in FIELDS}
    counts["bridge_rx"] = number(net / "bridge0/statistics/rx_packets")
    return dict(ts=int(time.time()), nic=NIC, carrier=number(dev / "carrier"),
                speed=number(dev / "speed"), changes=number(dev / "carrier_changes"),
                uptime=int(float(Path("/proc/uptime").read_text().split()[0])),
                counts=counts, main=probe(os.environ["LINK_MAIN"]),
                vm=probe(os.environ["LINK_VM"]))


def analyze(now, prev):
    fresh = not prev or prev["nic"] != now["nic"]
    reboot = not fresh and now["uptime"] < prev["uptime"]
    gap = not fresh and now["ts"] - prev["ts"] > 45
    delta = {}
    for k, value in now["counts"].items():
        old = None if fresh or gap or reboot else prev["counts"].get(k)
        delta[k] = value-old if old is not None and value is not None and value >= old else None
    now["delta"] = delta
    alerts = []
    if now["carrier"] == 0:
        alerts.append("物理链路断开")
    elif now["carrier"] is None or now["counts"]["rx_packets"] is None:
        alerts.append("无法读取网口")
    if now["main"] is None:
        alerts.append("主路由探测失败")
        if now["carrier"] and delta["rx_packets"] == 0 and now["vm"] is not None:
            alerts.append("物理口零收包，旁路由可达")
    if now["vm"] is None:
        alerts.append("旁路由探测失败")
    if any(delta[k] for k in FIELDS if k not in ("rx_packets", "tx_packets", "rx_dropped")):
        alerts.append("网卡错误增加")
    if not (fresh or reboot) and now["changes"] != prev["changes"]:
        alerts.append("链路状态发生切换")
    now["alerts"] = alerts
    if fresh:
        return "开始采集"
    if reboot:
        return "系统运行时间重置"
    if gap:
        return f"采样间隔 {now['ts']-prev['ts']} 秒"
    if alerts != prev["alerts"]:
        return "异常变化" if alerts else "恢复正常"
    return ""


def record(db, now):
    row = db.execute("SELECT payload FROM samples ORDER BY id DESC LIMIT 1").fetchone()
    now["event"] = analyze(now, json.loads(row[0]) if row else None)
    with db:
        db.execute("INSERT INTO samples(ts,event,payload) VALUES(?,?,?)",
                   (now["ts"], now["event"], json.dumps(now, ensure_ascii=False)))
        db.execute("DELETE FROM samples WHERE ts < ?", (now["ts"]-14*86400,))
    events = [json.loads(r[0]) for r in db.execute(
        "SELECT payload FROM samples WHERE event != '' ORDER BY id DESC LIMIT 30")]
    return {"latest": now, "events": events}


def setup(db):
    db.executescript("""
        CREATE TABLE IF NOT EXISTS samples(id INTEGER PRIMARY KEY, ts INTEGER, event TEXT, payload TEXT);
        CREATE INDEX IF NOT EXISTS by_time ON samples(ts);
        CREATE INDEX IF NOT EXISTS by_event ON samples(id) WHERE event != '';
    """)


if __name__ == "__main__":
    conn = sqlite3.connect(ROOT / "link.sqlite3")
    setup(conn)
    while True:
        start = time.monotonic()
        snapshot = record(conn, sample())
        temp = ROOT / "status.tmp"
        temp.write_text(json.dumps(snapshot, ensure_ascii=False))
        temp.replace(ROOT / "status.json")
        time.sleep(max(1, 15 - (time.monotonic()-start)))
