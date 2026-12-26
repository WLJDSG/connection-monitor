"""Read-only MiWiFi status collector. Its byte totals are independent of Mihomo."""
import hashlib
import json
import os
import re
import sqlite3
import time
from contextlib import closing
from pathlib import Path
from urllib.error import HTTPError, URLError

import device_identity
from miwifi_auth import LoginRejected, fetch, login

TOKEN_FILE = Path("/run/secrets/miwifi/session")
VERIFIER_FILE = TOKEN_FILE.with_name("verifier.json")
INTERVAL = 20
DEFAULT_MAX_MBPS = 2000
STATUS = {"last_ok": None, "error": None}


def max_bytes_per_sec():
    raw = os.environ.get("MAIN_ROUTER_MAX_MBPS", "").strip()
    if not raw:
        return DEFAULT_MAX_MBPS * 125_000
    try:
        mbps = int(raw)
    except ValueError:
        return DEFAULT_MAX_MBPS * 125_000
    return max(0, mbps) * 125_000
SCHEMA = """
CREATE TABLE IF NOT EXISTS main_router_baseline (
    device TEXT PRIMARY KEY, label TEXT NOT NULL, ip TEXT NOT NULL,
    upload INTEGER NOT NULL, download INTEGER NOT NULL, sampled INTEGER NOT NULL,
    uptime REAL NOT NULL
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS main_router_traffic (
    minute INTEGER NOT NULL, device TEXT NOT NULL,
    upload INTEGER NOT NULL, download INTEGER NOT NULL,
    PRIMARY KEY (minute, device)
) WITHOUT ROWID;
"""


def rows(payload, identities=None):
    if payload.get("code") != 0 or not isinstance(payload.get("dev"), list):
        raise ValueError("未能读取主路由状态，请检查会话")
    for device in payload["dev"]:
        mac = str(device.get("mac", "")).lower()
        counts = [str(device.get(key, "")) for key in ("upload", "download")]
        if not re.fullmatch(r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}", mac):
            continue
        if any(not re.fullmatch(r"[0-9]{1,18}", value) for value in counts):
            continue
        address = device.get("ip")
        ip = address if isinstance(address, str) else ""
        if isinstance(address, list):
            ips = (item.get("ip") if isinstance(item, dict) else item for item in address)
            ip = next((item for item in ips if isinstance(item, str) and item), "")
        known_label, known_ip = (identities or {}).get(mac, ("", ""))
        ip = ip or known_ip
        name = known_label or device_identity.device_name(device.get("devname"), mac)
        yield mac, name or ip or mac, ip[:128], *map(int, counts)


def store(db, payload, now, retention, identities=None, claims=None):
    current = list(rows(payload, identities))
    if payload["dev"] and not current:
        raise ValueError("主路由没有返回可用的设备字节计数")
    uptime = float(payload.get("upTime") or 0)
    minute = now // 60 * 60
    with db:
        if claims is None:
            device_identity.interrupt(db)
        else:
            device_identity.save(db, claims, now, retention)
        for device, label, ip, up, down in current:
            before = db.execute(
                "SELECT upload, download, sampled, uptime FROM main_router_baseline WHERE device=?",
                (device,),
            ).fetchone()
            if before:
                old_up, old_down, seen, old_uptime = before
                dt = now - seen
                if 0 < dt <= INTERVAL * 5 and uptime >= old_uptime and up >= old_up and down >= old_down:
                    cap = max_bytes_per_sec() * dt
                    d_up = up - old_up
                    d_down = down - old_down
                    if cap:
                        if d_up > cap:
                            d_up = 0
                        if d_down > cap:
                            d_down = 0
                    if d_up > 0 or d_down > 0:
                        db.execute("""
                            INSERT INTO main_router_traffic VALUES (?, ?, ?, ?)
                            ON CONFLICT(minute, device) DO UPDATE
                            SET upload=upload+excluded.upload, download=download+excluded.download
                        """, (minute, device, d_up, d_down))
            db.execute("""
                INSERT OR REPLACE INTO main_router_baseline VALUES (?, ?, ?, ?, ?, ?, ?)
            """, (device, label, ip, up, down, now, uptime))
        cutoff = now - retention * 86400
        db.execute("DELETE FROM main_router_traffic WHERE minute < ?", (cutoff,))
        db.execute("DELETE FROM main_router_baseline WHERE sampled < ?", (cutoff,))


class SessionExpired(ValueError):
    pass


def enabled():
    return TOKEN_FILE.is_file() or VERIFIER_FILE.is_file()


def snapshot(opener, token):
    if not re.fullmatch(r"[a-fA-F0-9]{32}", token):
        raise SessionExpired
    try:
        payload = json.loads(fetch(opener, f"/;stok={token}/api/misystem/status"))
    except HTTPError as error:
        if error.code in (302, 401, 403):
            raise SessionExpired from error
        raise
    if payload.get("code") in (401, 403, "401", "403"):
        raise SessionExpired
    return payload


def read_identities(opener, token):
    payload = json.loads(fetch(opener, f"/;stok={token}/api/misystem/devicelist"))
    if payload.get("code") != 0 or not isinstance(payload.get("list"), list):
        raise ValueError("主路由没有返回有效的在线设备表")
    identities = {}
    claims = []
    for device in payload["list"]:
        mac = str(device.get("mac", "")).lower()
        if not re.fullmatch(r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}", mac):
            continue
        label = (device_identity.device_name(device.get("name"), mac)
                 or device_identity.device_name(device.get("oname"), mac))
        addresses = device.get("ip") or []
        active = [entry["ip"] for entry in addresses if isinstance(entry, dict)
                  and entry.get("active") in (1, "1") and isinstance(entry.get("ip"), str) and entry["ip"]]
        identities[mac] = (label, active[0] if active else "")
        key = "@router:" + hashlib.sha256(mac.encode()).hexdigest()[:24]
        claims.extend((ip, key, label) for ip in active)
    return identities, claims


def collect(connect, opener, retention):
    token = ""
    rejected = None
    retry_after = 0
    identities = {}
    with closing(connect()) as db:
        with db:
            device_identity.interrupt(db)
        while True:
            try:
                if not token and TOKEN_FILE.is_file():
                    token = TOKEN_FILE.read_text().strip()
                try:
                    payload = snapshot(opener, token)
                except SessionExpired:
                    token = ""
                    if not VERIFIER_FILE.is_file():
                        raise
                    credential = VERIFIER_FILE.read_text()
                    if credential == rejected:
                        raise LoginRejected("主路由拒绝自动登录，请更新采集凭据")
                    if time.monotonic() < retry_after:
                        raise ValueError("等待主路由重新登录")
                    retry_after = time.monotonic() + 120
                    try:
                        token = login(opener, json.loads(credential))
                    except LoginRejected:
                        rejected = credential
                        raise
                    payload = snapshot(opener, token)
                claims = None
                try:
                    identities, claims = read_identities(opener, token)
                except (URLError, OSError, ValueError, TypeError, AttributeError):
                    pass
                now = int(time.time())
                store(db, payload, now, retention, identities, claims)
                STATUS.update(last_ok=now, error=None)
            except SessionExpired:
                STATUS["error"] = "主路由会话失效"
            except LoginRejected as error:
                STATUS["error"] = str(error)
            except HTTPError as error:
                STATUS["error"] = f"主路由 HTTP {error.code}"
            except (URLError, TimeoutError):
                STATUS["error"] = "无法连接主路由"
            except (OSError, ValueError, TypeError, AttributeError, sqlite3.Error):
                STATUS["error"] = "主路由会话或数据不可用"
            if STATUS["error"]:
                try:
                    with db:
                        device_identity.interrupt(db)
                except sqlite3.Error:
                    pass  # Stored associations expire even if the database is temporarily locked.
            time.sleep(INTERVAL)


def summary(db, start, end, step=300):
    if not enabled():
        return None
    timeline = [dict(row) for row in db.execute("""
        SELECT minute / ? * ? AS bucket, sum(upload) AS upload, sum(download) AS download
        FROM main_router_traffic WHERE minute>=? AND minute<? GROUP BY bucket ORDER BY bucket
    """, (step, step, start, end))]
    data = [dict(row) for row in db.execute("""
        WITH totals AS (
            SELECT device, sum(upload) AS upload, sum(download) AS download
            FROM main_router_traffic WHERE minute>=? AND minute<? GROUP BY device
        )
        SELECT b.label, b.ip, b.sampled, coalesce(t.upload,0) AS upload, coalesce(t.download,0) AS download
        FROM main_router_baseline AS b LEFT JOIN totals AS t ON b.device=t.device
        ORDER BY t.upload+t.download DESC, b.label
    """, (start, end))]
    return {"status": STATUS.copy(), "devices": data, "timeline": timeline,
            "upload": sum(row["upload"] for row in data),
            "download": sum(row["download"] for row in data)}
