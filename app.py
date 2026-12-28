import base64
import gzip
import hmac
import json
import logging
import os
import secrets
import sqlite3
import ssl
import threading
import time
from collections import defaultdict
from contextlib import closing
from datetime import datetime
from http.client import HTTPConnection, HTTPSConnection, HTTPException
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import parse_qs, urlsplit
from urllib.request import HTTPRedirectHandler, ProxyHandler, build_opener

import ai_routes
import device_identity
import dhcp_leases
import main_router
from services import identify

BASE = Path(__file__).parent
DB = Path(os.getenv("DATA_DIR", "/data")) / "traffic.sqlite3"
INTERVAL = max(0.5, float(os.getenv("POLL_SECONDS", "1")))
RETENTION = max(1, min(90, int(os.getenv("RETENTION_DAYS", "14"))))
API = os.getenv("MIHOMO_URL", "").rstrip("/")
LOCAL = os.getenv("FLOW_OPENCLASH") == "local"
REMOTE = os.getenv("FLOW_OPENCLASH") == "remote"
ALIASES = json.loads(os.getenv("DEVICE_ALIASES") or "{}")
DEVICE_TYPES = json.loads(os.getenv("DEVICE_TYPES") or "{}")
INTERNAL = "@mihomo"
UNKNOWN = "未知"
UNIDENTIFIED_APP = "@unidentified"
GCP_EGRESS_FILE = Path(os.getenv("GCP_EGRESS_FILE", "/run/gcp-egress/status.json"))
ALIASES.update({INTERNAL: "Mihomo 内核", UNKNOWN: "来源未记录"})
DEVICE_TYPES[INTERNAL] = "路由器内部流量"
STATUS = {"last_ok": None, "error": None}
ASSETS = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/style.css": ("style.css", "text/css; charset=utf-8"),
    "/app.js": ("app.js", "text/javascript; charset=utf-8"),
}


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def secret(name):
    value = Path(os.environ[name]).read_text().strip()
    if not value:
        raise ValueError(f"{name} is empty")
    return value


def read_gcp_egress():
    try:
        if not GCP_EGRESS_FILE.is_file():
            return None
        data = json.loads(GCP_EGRESS_FILE.read_text(encoding="utf-8"))
        if isinstance(data, dict) and isinstance(data.get("servers"), list) and data["servers"]:
            return data
    except (OSError, ValueError):
        return None
    return None


def save_egress(db, payload, now):
    cutoff = now - RETENTION * 86400 - 3600
    with db:
        for srv in (payload or {}).get("servers", []):
            stamp = srv.get("vnstat_updated")
            if not (srv.get("online") and stamp and srv.get("id") and cutoff <= stamp <= now+60):
                continue
            if srv.get("month") != time.strftime("%Y-%m", time.gmtime(stamp)):
                continue
            db.execute("INSERT OR IGNORE INTO egress_samples VALUES(?,?,?,?)",
                       (srv["id"], stamp, srv["tx_bytes"], srv["rx_bytes"]))
        db.execute("DELETE FROM egress_samples WHERE stamp < ?", (cutoff,))


def track_egress():
    # Independent of dashboard visits and the Mihomo collector.
    while True:
        try:
            with closing(connect()) as db:
                save_egress(db, read_gcp_egress(), int(time.time()))
        except (OSError, sqlite3.Error, TypeError, KeyError, ValueError):
            logging.exception("Cannot record server counters")
        time.sleep(30)


def egress_range(db, start, end, rolling):
    payload = read_gcp_egress()
    for server in (payload or {}).get("servers", []):
        # Sliding presets use completed five-minute buckets. Custom bounds
        # never include traffic outside the requested interval.
        lower = start // 300 * 300 if rolling else start
        rows = db.execute("""
            SELECT stamp,tx,rx FROM egress_samples
            WHERE server=? AND stamp BETWEEN ? AND ? ORDER BY stamp
        """, (server.get("id"), lower, end))
        prev = next(rows, None)
        tx = rx = duration = 0
        first = last = 0
        resolution = 0
        for row in rows:
            a, x, y = prev
            b, u, v = prev = row
            # Monthly counters restart at midnight UTC. Do not subtract
            # across resets or assign a fraction of an unobserved interval.
            if (time.gmtime(a)[:2] != time.gmtime(b)[:2] or u < x or v < y):
                continue
            first = first or a
            last = b
            tx += u-x
            rx += v-y
            duration += b-a
            resolution = max(resolution, b-a)
        server["period"] = dict(tx=tx, rx=rx, first=first, last=last, seconds=duration,
                                partial=duration < (end//300*300-lower) or not duration,
                                resolution=resolution)
    return payload


# Only cache completed hours. New traffic and recent ownership observations
# remain live. Cache values contain aggregates, never connection details.
_hour_cache = {}
_hour_lock = threading.Lock()


def traffic_summary(db, start, end, step, now, device):
    by_route, by_app, timeline = (defaultdict(lambda: [0, 0]) for _ in range(3))
    def read(a, b):
        routes = db.execute("""
            SELECT minute_device(device, minute),node,sum(upload),sum(download)
            FROM traffic WHERE minute>=? AND minute<? GROUP BY 1,2
        """, (a,b)).fetchall()
        apps = [] if device else db.execute("""
            SELECT application,sum(upload),sum(download) FROM app_traffic
            WHERE minute>=? AND minute<? GROUP BY application
        """, (a,b)).fetchall()
        series = db.execute("""
            SELECT minute / ? * ?,sum(upload),sum(download) FROM traffic
            WHERE minute>=? AND minute<? GROUP BY 1
        """, (min(step,300),min(step,300),a,b)).fetchall()
        return routes, apps, series

    a = start
    while a < end:
        b = min(end, (a//3600+1)*3600)
        cacheable = b-a == 3600 and b < now-120 and not device
        key = (DB, a, min(step,300))
        with _hour_lock:
            chunk = _hour_cache.get(key) if cacheable else None
        if chunk is None:
            chunk = read(a, b)
            if cacheable:
                with _hour_lock:
                    if len(_hour_cache) >= 480:
                        _hour_cache.pop(next(iter(_hour_cache)))
                    _hour_cache[key] = chunk
        for owner, node, up, down in chunk[0]:
            pair = by_route[owner, node]
            pair[0] += up
            pair[1] += down
        for dest, rows in ((by_app, chunk[1]), (timeline, chunk[2])):
            for label, up, down in rows:
                if dest is timeline:
                    label = label // step * step
                pair = dest[label]
                pair[0] += up
                pair[1] += down
        a = b
    if device:
        for label, up, down in db.execute("""
            SELECT application,sum(upload),sum(download) FROM app_traffic
            WHERE minute>=? AND minute<? AND minute_device(device,minute)=?
            GROUP BY application
        """, (start,end,device)):
            by_app[label] = [up,down]
    series = [dict(bucket=k,upload=u,download=d) for k,(u,d) in sorted(timeline.items())]
    return by_route, by_app, series


def service_label(domain, ip, port, process, inbound):
    return identify(domain, ip, port, process, inbound)[0]


def connect():
    connection = sqlite3.connect(DB, timeout=6)
    connection.execute('PRAGMA cache_size=-512')
    # Ranking queries can spill to disk, but the container has no writable /tmp.
    connection.execute('PRAGMA temp_store=MEMORY')
    connection.row_factory = sqlite3.Row
    connection.create_function("service_label", 5, service_label, deterministic=True)
    return connection


def initialize():
    DB.parent.mkdir(parents=True, exist_ok=True)
    with closing(connect()) as db:
        db.executescript("""
            PRAGMA journal_mode=WAL;
            CREATE TABLE IF NOT EXISTS connections (
                id TEXT PRIMARY KEY, started REAL NOT NULL, first_seen REAL NOT NULL,
                last_seen REAL NOT NULL, ended REAL, device TEXT NOT NULL,
                source_port TEXT NOT NULL, domain TEXT NOT NULL, ip TEXT NOT NULL,
                port TEXT NOT NULL, protocol TEXT NOT NULL, inbound TEXT NOT NULL,
                node TEXT NOT NULL, chain TEXT NOT NULL, providers TEXT NOT NULL,
                rule TEXT NOT NULL, process TEXT NOT NULL, upload INTEGER NOT NULL,
                download INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS connections_seen ON connections(last_seen);
            CREATE INDEX IF NOT EXISTS connections_active ON connections(ended);
            CREATE INDEX IF NOT EXISTS long_closed_seen ON connections(last_seen)
                WHERE ended IS NOT NULL AND last_seen-started>=300;
            CREATE TABLE IF NOT EXISTS closed_hours (
                hour INTEGER NOT NULL, device TEXT NOT NULL, node TEXT NOT NULL, n INTEGER NOT NULL,
                PRIMARY KEY (hour, device, node)
            ) WITHOUT ROWID;
            CREATE TABLE IF NOT EXISTS traffic (
                minute INTEGER NOT NULL, device TEXT NOT NULL, node TEXT NOT NULL,
                upload INTEGER NOT NULL, download INTEGER NOT NULL,
                PRIMARY KEY (minute, device, node)
            ) WITHOUT ROWID;
            CREATE TABLE IF NOT EXISTS app_traffic (
                minute INTEGER NOT NULL, application TEXT NOT NULL,
                device TEXT NOT NULL, node TEXT NOT NULL,
                upload INTEGER NOT NULL, download INTEGER NOT NULL,
                PRIMARY KEY (minute, application, device, node)
            ) WITHOUT ROWID;
            CREATE TABLE IF NOT EXISTS egress_samples (
                server TEXT NOT NULL, stamp INTEGER NOT NULL, tx INTEGER NOT NULL,
                rx INTEGER NOT NULL, PRIMARY KEY(server,stamp)
            ) WITHOUT ROWID;
            CREATE TABLE IF NOT EXISTS collection_metadata (
                key TEXT PRIMARY KEY, value INTEGER NOT NULL
            ) WITHOUT ROWID;
        """)
        seed = GCP_EGRESS_FILE.with_name("history-seed.json")
        if seed.is_file() and not db.execute("SELECT 1 FROM egress_samples LIMIT 1").fetchone():
            try:
                with db:
                    db.executemany("INSERT OR IGNORE INTO egress_samples VALUES(?,?,?,?)",
                                   json.loads(seed.read_text()))
            except (ValueError, OSError, TypeError, sqlite3.Error):
                logging.exception("Cannot import server history")
        db.executescript(main_router.SCHEMA)
        db.executescript(device_identity.SCHEMA)
        # Triggers keep the summary consistent with pruning and rare reopens,
        # even if a previous collector version is started on this volume.
        for action, ref, change in (("insert", "NEW", 1), ("delete", "OLD", -1),
                                    ("update", "OLD", -1), ("update", "NEW", 1)):
            db.execute(f"""
                CREATE TRIGGER IF NOT EXISTS hours_{action}_{ref} AFTER {action} ON connections
                WHEN {ref}.ended IS NOT NULL
                BEGIN
                    INSERT INTO closed_hours VALUES (
                        CAST({ref}.last_seen AS INTEGER)/3600*3600, {ref}.device, {ref}.node, {change}
                    ) ON CONFLICT(hour, device, node) DO UPDATE SET n=n+excluded.n;
                END
            """)
        with db:
            if not db.execute("SELECT 1 FROM collection_metadata WHERE key='hours_ready'").fetchone():
                db.execute("DELETE FROM closed_hours")
                db.execute("""
                    INSERT INTO closed_hours SELECT CAST(last_seen AS INTEGER)/3600*3600, device, node, count(*)
                    FROM connections WHERE ended IS NOT NULL GROUP BY 1,2,3
                """)
                db.execute("INSERT INTO collection_metadata VALUES ('hours_ready',1)")

        with db:
            if db.execute("SELECT 1 FROM collection_metadata WHERE key='inner_migrated'").fetchone():
                return
            former = db.execute("""
                SELECT count(*) AS total,
                       count(CASE WHEN lower(inbound) = 'inner' THEN 1 END) AS internal
                FROM connections WHERE device = ?
            """, (UNKNOWN,)).fetchone()
            if former["total"] and former["total"] == former["internal"]:
                db.execute("""
                    INSERT INTO traffic (minute, device, node, upload, download)
                    SELECT minute, ?, node, upload, download FROM traffic WHERE device = ?
                    ON CONFLICT(minute, device, node) DO UPDATE
                    SET upload=upload+excluded.upload, download=download+excluded.download
                """, (INTERNAL, UNKNOWN))
                db.execute("DELETE FROM traffic WHERE device = ?", (UNKNOWN,))
            db.execute("""
                UPDATE connections SET device = ? WHERE device = ? AND lower(inbound) = 'inner'
            """, (INTERNAL, UNKNOWN))
            db.execute("INSERT INTO collection_metadata VALUES ('inner_migrated', 1)")


def read_snapshot(client, path, headers):
    # Only the read-only snapshot GET may be repeated when an idle socket
    # has expired. Never follow redirects carrying the controller secret.
    limit = 24 * 1024 * 1024
    for attempt in range(2):
        reused = client.sock is not None
        try:
            client.request("GET", path, headers=headers)
            with client.getresponse() as response:
                if response.status != 200:
                    client.close()
                    raise HTTPError(API, response.status, "Mihomo", None, None)
                if response.length is not None and response.length > limit:
                    client.close()
                    raise ValueError("Mihomo snapshot exceeds 24 MiB")
                raw = response.read() if response.length is not None else response.read(limit + 1)
                if len(raw) > limit:
                    client.close()
                    raise ValueError("Mihomo snapshot exceeds 24 MiB")
            break
        except (HTTPException, OSError) as error:
            client.close()
            if attempt or not reused or isinstance(error, HTTPError):
                raise
    payload = json.loads(raw)
    rows = payload.get("connections")
    if "connections" not in payload or not isinstance(rows, (list, type(None))):
        raise ValueError("Invalid Mihomo snapshot")
    return rows or []


def connection_fields(item, now):
    metadata = item.get("metadata") or {}
    route = item.get("chains") or []
    raw_start = item.get("start") or ""
    try:
        started = min(now, datetime.fromisoformat(raw_start.replace("Z", "+00:00")).timestamp())
    except ValueError:
        started = now
    device = metadata.get("sourceIP")
    if not device:
        device = INTERNAL if (metadata.get("type") or "").lower() == "inner" else UNKNOWN
    return {
        "id": item["id"],
        "started": started,
        "first_seen": now,
        "last_seen": now,
        "device": device,
        "source_port": str(metadata.get("sourcePort") or ""),
        "domain": metadata.get("sniffHost") or metadata.get("host") or "",
        "ip": metadata.get("destinationIP") or "",
        "port": str(metadata.get("destinationPort") or ""),
        "protocol": metadata.get("network") or "",
        "inbound": metadata.get("type") or "",
        "node": route[0] if route else "未知",
        "chain": json.dumps(route, ensure_ascii=False),
        "providers": json.dumps(item.get("providerChains") or [], ensure_ascii=False),
        "rule": " · ".join(filter(None, [item.get("rule"), item.get("rulePayload")])),
        "process": metadata.get("process") or "",
        "upload": max(0, int(item.get("upload") or 0)),
        "download": max(0, int(item.get("download") or 0)),
    }


UPSERT = """
    INSERT INTO connections (id, started, first_seen, last_seen, device, source_port,
        domain, ip, port, protocol, inbound, node, chain, providers, rule, process, upload, download)
    VALUES (:id, :started, :first_seen, :last_seen, :device, :source_port,
        :domain, :ip, :port, :protocol, :inbound, :node, :chain, :providers, :rule, :process, :upload, :download)
    ON CONFLICT(id) DO UPDATE SET last_seen=excluded.last_seen, ended=NULL,
        domain=coalesce(nullif(excluded.domain, ''), connections.domain),
        ip=coalesce(nullif(excluded.ip, ''), connections.ip), node=excluded.node, chain=excluded.chain,
        providers=excluded.providers, rule=excluded.rule,
        process=coalesce(nullif(excluded.process, ''), connections.process),
        upload=excluded.upload, download=excluded.download
"""


def record_snapshot(db, items, now, previous_ok, cache=None):
    # The collector is the sole writer of connections. Publish the new cache only
    # after commit so a failed snapshot can be retried without losing increments.
    if cache is None:
        cache = {}
    before = cache.get("active")
    if before is None:
        before = {r[0]: (*r[1:], None) for r in db.execute(
            "SELECT id, upload, download, domain, ip, process FROM connections WHERE ended IS NULL"
        )}
        stamp = db.execute("SELECT value FROM collection_metadata WHERE key='observed'").fetchone()
        observed = stamp[0] if stamp else None
    else:
        observed = cache["observed"]
    active = {}
    changed = []
    increments = defaultdict(lambda: [0, 0])
    app_increments = defaultdict(lambda: [0, 0])
    for item in items:
        cid = item.get("id")
        if not cid or cid in active:
            continue
        old = before.get(cid)
        meta = item.get("metadata") or {}
        up, down = max(0, int(item.get("upload") or 0)), max(0, int(item.get("download") or 0))
        host = meta.get("sniffHost") or meta.get("host") or (old[2] if old else "")
        ip = meta.get("destinationIP") or (old[3] if old else "")
        process = meta.get("process") or (old[4] if old else "")
        signature = (up, down, host, ip, process, (item.get("chains"), item.get("providerChains"),
                     item.get("rule"), item.get("rulePayload")))
        if signature == old:
            active[cid] = old
            continue
        active[cid] = signature
        row = connection_fields(item, now)
        row.update(domain=host, ip=ip, process=process)
        changed.append(row)
        if old is None and (previous_ok is None or row["started"] < previous_ok):
            continue
        du, dd = (max(0, up - old[0]), max(0, down - old[1])) if old else (up, down)
        if not du and not dd:
            continue
        application = service_label(host, ip, row["port"], process, row["inbound"])
        for bucket in (increments[row["device"], row["node"]],
                       app_increments[application or UNIDENTIFIED_APP, row["device"], row["node"]]):
            bucket[0] += du
            bucket[1] += dd

    with db:
        if changed:
            db.executemany(UPSERT, changed)
        closed = before.keys() - active.keys()
        if closed:
            db.executemany(
                "UPDATE connections SET ended=coalesce(?,last_seen), last_seen=coalesce(?,last_seen) WHERE id=?",
                ((observed, observed, cid) for cid in closed),
            )
        # One shared clock replaces N last_seen writes. Closed rows freeze at
        # the last successful snapshot, including across a collector restart.
        db.execute("INSERT OR REPLACE INTO collection_metadata VALUES ('observed', ?)", (now,))
        minute = int(now) // 60 * 60
        db.executemany("""
            INSERT INTO traffic VALUES (?, ?, ?, ?, ?)
            ON CONFLICT(minute, device, node) DO UPDATE
            SET upload=upload+excluded.upload, download=download+excluded.download
        """, ((minute, device, node, *amount) for (device, node), amount in increments.items()
              if any(amount)))
        if previous_ok is None:
            db.execute("INSERT OR IGNORE INTO collection_metadata VALUES ('app_tracking_since', ?)", (int(now),))
        db.executemany("""
            INSERT INTO app_traffic VALUES (?, ?, ?, ?, ?, ?)
            ON CONFLICT(minute, application, device, node) DO UPDATE
            SET upload=upload+excluded.upload, download=download+excluded.download
        """, ((minute, application, device, node, *amount)
              for (application, device, node), amount in app_increments.items()))

    cache.update(active=active, observed=now)


def collect(key):
    endpoint = urlsplit(API)
    transport = HTTPSConnection if endpoint.scheme == "https" else HTTPConnection
    client = transport(endpoint.hostname, endpoint.port, timeout=3)
    path = endpoint.path + "/connections"
    headers = {"Authorization": f"Bearer {key}"}
    previous_ok = None
    prune_at = 0
    cache = {}
    with closing(connect()) as db:
        while True:
            began = time.monotonic()
            try:
                items = read_snapshot(client, path, headers)
                now = time.time()
                record_snapshot(db, items, now, previous_ok, cache)
                del items
                previous_ok = now
                if now >= prune_at:
                    cutoff = now - RETENTION * 86400
                    with db:
                        db.execute("DELETE FROM connections WHERE ended < ?", (cutoff,))
                        db.execute("DELETE FROM closed_hours WHERE n<=0")
                        db.execute("DELETE FROM traffic WHERE minute < ?", (cutoff,))
                        db.execute("DELETE FROM app_traffic WHERE minute < ?", (cutoff,))
                    prune_at = now + 3600
                STATUS.update(last_ok=now, error=None)
            except (HTTPException, URLError, OSError, ValueError, KeyError, TypeError, sqlite3.Error) as error:
                if isinstance(error, HTTPError):
                    message = f"Mihomo HTTP {error.code}"
                elif isinstance(error, (URLError, TimeoutError)):
                    message = "Mihomo 无法连接或超时"
                else:
                    message = f"采集失败（{type(error).__name__}）"
                if STATUS["error"] != message:
                    logging.warning("%s", message)
                STATUS["error"] = message
            time.sleep(max(0, INTERVAL - (time.monotonic() - began)))


def integer(value, default, low, high):
    try:
        return max(low, min(high, int(value)))
    except ValueError:
        return default


def warm_history():
    try:
        now = int(time.time())
        with closing(connect()) as db:
            db.execute("BEGIN")
            lookup = device_identity.IdentityLookup(db, now)
            db.create_function("minute_device", 2, lookup.minute_device, deterministic=True)
            end = (now-121)//3600*3600
            traffic_summary(db, end-min(RETENTION,7)*86400, end, 3600, now, "")
    except sqlite3.Error:
        logging.exception("History warmup failed")


def dashboard(query):
    def get(name, default=""):
        return query.get(name, [default])[0]

    hours = integer(get("hours", "24"), 24, 1, RETENTION * 24)
    page = integer(get("page", "1"), 1, 1, 10000)
    now = int(time.time())
    oldest = now - RETENTION * 86400
    end = integer(get("to"), now, oldest + 60, now)
    start = integer(get("from"), max(oldest, end - hours * 3600), oldest, end - 60)
    start_bucket = start // 60 * 60
    end_bucket = (end + 59) // 60 * 60
    step = 60 if end - start <= 3600 else 300 if end - start <= 86400 else 3600
    if get("source") == "router" and main_router.enabled():
        with closing(connect()) as db:
            db.execute("BEGIN")
            router = main_router.summary(db, start_bucket, end_bucket, step)
            if router is not None:
                return {"main_router": router, "from": start, "to": end, "step": step,
                        "retention_days": RETENTION, "aliases": ALIASES}
    device, node, term = get("device"), get("node"), get("q")[:200]
    application = get("application")[:200]
    order_column = {
        "recent": "last_seen",
        "traffic": "(upload+download)",
        "duration": "(last_seen-started)",
        "download": "download",
        "upload": "upload",
    }.get(get("sort"), "last_seen")
    with closing(connect()) as db:
        db.execute("BEGIN")
        lookup = device_identity.IdentityLookup(db, now)
        aliases = lookup.aliases(ALIASES)
        # Historical ranges never use a provisional online association.
        allow_current = end == now
        def match_device(source, started, ended):
            return lookup.connection(source, started, ended if allow_current else 0)

        db.create_function("identity_device", 3,
                           lambda source, started, ended: match_device(source, started, ended)[0],
                           deterministic=True)
        db.create_function("minute_device", 2, lookup.minute_device, deterministic=True)
        condition = ["1"]
        params = []
        if application:
            condition.append("service_label(domain, ip, port, process, inbound) = ?")
            params.append("" if application == UNIDENTIFIED_APP else application)
        for column, value in (("device", device), ("node", node)):
            if value:
                condition.append(("identity_device(device, started, ended)" if column == "device" else column) + " = ?")
                params.append(value)
        if term:
            original_term = term
            term = term.replace("!", "!!").replace("%", "!%").replace("_", "!_")
            matching_devices = [
                address for address, label in aliases.items()
                if original_term.casefold() in (label + " " + DEVICE_TYPES.get(address, "")).casefold()
            ]
            clause = """(domain || ' ' || ip || ' ' || device || ' ' || node || ' ' || rule || ' '
                        || process || ' ' || service_label(domain, ip, port, process, inbound)) LIKE ? ESCAPE '!'"""
            params.append(f"%{term}%")
            if matching_devices:
                clause += " OR identity_device(device, started, ended) IN (" + ",".join("?" for _ in matching_devices) + ")"
                params.extend(matching_devices)
            condition.append("(" + clause + ")")

        where = " AND ".join(condition)
        stamp = db.execute("SELECT value FROM collection_metadata WHERE key='observed'").fetchone()
        observed = stamp[0] if stamp else None
        # Separate active and closed ranges so SQLite can seek by last_seen.
        history = "ended IS NOT NULL AND last_seen >= ? AND started <= ?"
        live = "ended IS NULL AND coalesce(?,last_seen) >= ? AND started <= ?"
        windows = [(history, [start, end]), (live, [observed, start, end])]
        if end < now:
            # Any connection still visible five minutes beyond the end
            # must be long-lived. Seek those via the sparse partial index.
            windows = [(history + " AND last_seen<?", [start, end, end+300]),
                       ("ended IS NOT NULL AND last_seen-started>=300 AND last_seen>=? AND started<=?",
                        [end+300, end]), windows[-1]]
        selected = windows[-1:] if get("status") == "active" else windows[:-1] if get("status") == "ended" else windows
        # Complete hours are pre-counted. Only the leading partial hour and
        # currently open connections need inspection for rolling time ranges.
        options = {"device": set(), "node": set()}
        total = 0
        fast_count = not term and not application and not device
        for window, values in windows:
            if window == history and end == now and (observed is None or observed <= now + 1):
                boundary = (start + 3599) // 3600 * 3600
                groups = db.execute("""
                    SELECT device,node,n FROM closed_hours WHERE hour>=? AND n>0
                    UNION ALL
                    SELECT device,node,count(*) FROM connections
                    WHERE ended IS NOT NULL AND last_seen>=? AND last_seen<? GROUP BY device,node
                """, (boundary, start, boundary))
            elif end < now and window == windows[0][0] and end-start >= 7200:
                left = (start+3599)//3600*3600
                right = end//3600*3600
                groups = db.execute("""
                    SELECT device,node,n FROM closed_hours WHERE hour>=? AND hour<? AND n>0
                    UNION ALL
                    SELECT device,node,count(*) FROM connections
                    WHERE ended IS NOT NULL AND last_seen>=? AND last_seen<? GROUP BY device,node
                    UNION ALL
                    SELECT device,node,count(*) FROM connections
                    WHERE ended IS NOT NULL AND last_seen>=? AND last_seen<? AND started<=?
                    GROUP BY device,node
                """, (left,right,start,left,right,end+300,end))
            else:
                groups = db.execute(f"SELECT device,node,count(*) FROM connections WHERE {window} GROUP BY device,node", values)
            for address, route, count in groups:
                options["device"].add(address)
                options["node"].add(route)
                if fast_count and (window, values) in selected and (not device or device == address) and (not node or node == route):
                    total += count
            if not fast_count and (window, values) in selected:
                total += db.execute(f"SELECT count(*) FROM connections WHERE {window} AND {where}",
                                    (*values, *params)).fetchone()[0]
        for intervals in lookup.history.values():
            for first, last, identity, current in intervals:
                if first <= end and (last >= start or (current and allow_current and now - last <= device_identity.MAX_GAP)):
                    options["device"].add(identity)
        options = {field: sorted(labels, key=lambda label: aliases.get(label, label)) for field, labels in options.items()}
        page = min(page, max(1, (total + 49) // 50))
        parts, args = [], []
        for window, values in selected:
            column = order_column
            if window == live and "last_seen" in column:
                column = column.replace("last_seen", "coalesce(?,last_seen)")
                args.append(observed)
            parts.append(f"SELECT rowid AS rid, {column} AS priority, id FROM connections WHERE {window} AND {where}")
            args.extend((*values, *params))
        direction = "ASC" if get("direction") == "asc" else "DESC"
        rows = [dict(row) for row in db.execute(f"""
            WITH hits AS ({" UNION ALL ".join(parts)} ORDER BY priority {direction}, id LIMIT 50 OFFSET ?)
            SELECT c.* FROM hits JOIN connections c ON c.rowid=hits.rid ORDER BY hits.priority {direction}, hits.id
        """, (*args, (page - 1) * 50))]
        active = db.execute("SELECT count(*) FROM connections WHERE ended IS NULL").fetchone()[0]
        # Resolve historical device ownership before grouping by actual exit.
        devices, nodes = {}, {}
        routes = {"proxy": 0, "direct": 0, "other": 0}
        grouped, apps, timeline = traffic_summary(db, start_bucket, end_bucket, step, now, device)
        for (owner, node), (up, down) in grouped.items():
            if owner not in devices:
                devices[owner] = {"label": owner, "upload": 0, "download": 0,
                                  "routes": dict.fromkeys(routes, 0)}
            if node not in nodes:
                nodes[node] = {"label": node, "upload": 0, "download": 0}
            for entry in (devices[owner], nodes[node]):
                entry["upload"] += up
                entry["download"] += down
            if node == "DIRECT":
                kind = "direct"
            elif not node or node in (UNKNOWN, "REJECT", "REJECT-DROP", "REJECT_DROP", "PASS"):
                kind = "other"
            else:
                kind = "proxy"
            devices[owner]["routes"][kind] += up + down
            routes[kind] += up + down

        def rank_order(row):
            return -(row["upload"] + row["download"]), row["label"]

        totals = {key: sum(row[key] for row in devices.values()) for key in ("upload", "download")}
        rankings = {"node": sorted(nodes.values(), key=rank_order)[:6],
                    "device": sorted(devices.values(), key=rank_order)}
        for row in rankings["device"]:
            key = row["label"]
            if key in lookup.addresses and key not in lookup.names and key not in ALIASES:
                row["attribution"] = "未命名设备"
            elif key not in aliases and device_identity.normalize_ip(key):
                row["attribution"] = "归属未确认"
        app_where = "minute >= ? AND minute < ?"
        app_params = [start_bucket, end_bucket]
        if device:
            app_where += " AND minute_device(device, minute) = ?"
            app_params.append(device)
        rankings["application"] = sorted(
            (dict(label=k, upload=u, download=d) for k,(u,d) in apps.items()), key=rank_order)[:8]
        options["application"] = sorted(apps)
        since = db.execute("SELECT value FROM collection_metadata WHERE key = 'app_tracking_since'").fetchone()
        app_detail = None
        if application:
            nodes = [dict(row) for row in db.execute(f"""
                SELECT node, sum(upload) AS upload, sum(download) AS download
                FROM app_traffic WHERE {app_where} AND application = ?
                GROUP BY node ORDER BY sum(upload+download) DESC, node
            """, (*app_params, application))]
            app_detail = {
                "application": application, "nodes": nodes,
                "upload": sum(row["upload"] for row in nodes),
                "download": sum(row["download"] for row in nodes),
            }
        gcp = egress_range(db, start, end, not get("from") and not get("to"))
        if get("source") == "mihomo":
            router_summary = {"status": main_router.STATUS.copy()} if main_router.enabled() else None
        else:
            router_summary = main_router.summary(db, start_bucket, end_bucket, step)
    for row in rows:
        row["source_ip"] = row["device"]
        row["device"], row["device_basis"] = match_device(row["source_ip"], row["started"], row["ended"])
        if observed is not None and row["ended"] is None:
            row["last_seen"] = observed
        row["chain"] = json.loads(row["chain"])
        row["providers"] = json.loads(row["providers"])
        row["application"], row["application_basis"] = identify(
            row["domain"], row["ip"], row["port"], row["process"], row["inbound"]
        )
    return {"rows": rows, "total": total, "page": page, "totals": totals, "routes": routes,
            "active": active, "rankings": rankings, "options": options,
            "timeline": timeline, "step": step, "from": start, "to": end, "aliases": aliases,
            "app_tracking_since": since["value"] if since else None, "application_detail": app_detail,
            "device_types": DEVICE_TYPES, "status": STATUS.copy(), "main_router": router_summary,
            "gcp_egress": gcp,
            "retention_days": RETENTION, "interval": INTERVAL}


def dashboard_response(query):
    result = dashboard(query)
    if query.get("presets") == ["1"] and query.get("source") == ["mihomo"]:
        result["presets"] = {
            h: dashboard({"source": ["mihomo"], "hours": [h]})
            for h in ("1", "24", "168") if [h] != query.get("hours")
        }
    return result


def initial_page(nonce):
    # The authenticated document carries its first snapshot, so no separate
    # browser-to-gateway round trips are needed before the first paint.
    web = BASE / "web"
    html = (web / "index.html").read_text()
    css = (web / "style.css").read_text()
    js = (web / "app.js").read_text()
    try:
        data = dashboard_response({"source": ["mihomo"], "hours": ["24"], "presets": ["1"]})
    except sqlite3.Error:
        logging.exception("Initial dashboard unavailable")
        data = None
    # Never interpolate observed hostnames or labels into executable code.
    snapshot = json.dumps(data, ensure_ascii=False, separators=(",", ":")).replace("<", r"\u003c")
    html = html.replace('<link rel="stylesheet" href="/style.css">', f'<style nonce="{nonce}">{css}</style>')
    html = html.replace('<script src="/app.js" defer></script>', "")
    bundle = (f'<script type="application/json" id="initial-data" nonce="{nonce}">{snapshot}</script>'
              f'<script nonce="{nonce}">{js}</script>')
    return html.replace("</body>", bundle + "</body>").encode()


class Handler(BaseHTTPRequestHandler):
    def send(self, status, body, content_type, authenticate=False, nonce=None):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        if len(body) > 2048 and urlsplit(self.path).path in ("/", "/api/dashboard"):
            self.send_header("Vary", "Accept-Encoding")
            if "gzip" in (token.strip() for token in self.headers.get("Accept-Encoding", "").split(",")):
                body = gzip.compress(body, compresslevel=2)
                self.send_header("Content-Encoding", "gzip")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        inline = f" 'nonce-{nonce}'" if nonce else ""
        self.send_header("Content-Security-Policy",
                         f"default-src 'self'; script-src 'self'{inline}; style-src 'self'{inline}; "
                         "frame-ancestors 'none'; base-uri 'none'")
        if authenticate:
            self.send_header("WWW-Authenticate", 'Basic realm="Connection Monitor", charset="UTF-8"')
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        self.close_connection = True
        path = urlsplit(self.path).path
        action = {"/api/ai/selection":"select", "/api/ai/control":"control",
                  "/api/ai/anytls":"anytls"}.get(path)
        if not action:
            return self.send(404, b"Not found", "text/plain")
        if not hmac.compare_digest(self.headers.get("Authorization", "").encode(), self.server.authorization):
            return self.send(401, b"Authentication required", "text/plain", authenticate=True)
        origin = self.headers.get("Origin")
        if (self.headers.get("X-Flow-Action") != action or
                self.headers.get_content_type() != "application/json" or
                self.headers.get("Sec-Fetch-Site", "same-origin") != "same-origin" or
                (origin and origin not in ("http://" + self.headers.get("Host", ""),
                                            "https://" + self.headers.get("Host", "")))):
            return self.send(403, b"Forbidden", "text/plain")
        optimizer = getattr(self.server, "optimizer", None)
        if not optimizer or optimizer.mode != "auto":
            return self.send(403, b"Read only", "text/plain")
        try:
            size = int(self.headers.get("Content-Length", "0"))
            if not 0 < size <= 4096 or self.headers.get("Transfer-Encoding"):
                raise ValueError
            self.connection.settimeout(8)
            data = json.loads(self.rfile.read(size))
            if action in ("control","anytls"):
                if not optimizer.router:
                    return self.send(403, b"Unavailable", "text/plain")
                if action == "anytls":
                    if (not isinstance(data, dict) or set(data) != {"mode"} or
                            data["mode"] not in ("off", "observe", "auto")):
                        raise ValueError
                elif not isinstance(data, dict) or set(data) != {"enabled"} or type(data["enabled"]) is not bool:
                    raise ValueError
            elif (not isinstance(data, dict) or set(data) != {"service", "expected", "target"} or
                    not isinstance(data["service"], str) or
                    any(x is not None and (not isinstance(x, str) or not x) for x in data.values())):
                raise ValueError
        except (ValueError, OSError, RecursionError):
            return self.send(400, b"Invalid request", "text/plain")
        try:
            if action == "anytls":
                result = optimizer.change_anytls(**data)
            elif action == "control":
                result = optimizer.toggle(**data)
            else:
                result = optimizer.change(**data)
        except ValueError:
            return self.send(409, b"Invalid or changed selection", "text/plain")
        except Exception as exc:
            logging.warning("Selection pending verification (%s)", type(exc).__name__)
            return self.send(503, b"Check current selection", "text/plain")
        body = json.dumps(dict(result, router=main_router.enabled()), ensure_ascii=False).encode()
        self.send(200, body, "application/json; charset=utf-8")

    def do_GET(self):
        request = urlsplit(self.path)
        if request.path == "/health":
            self.send(200, b"ok", "text/plain")
            return
        optimizer = getattr(self.server, "optimizer", None)
        if request.path == "/health/ai":
            ok = optimizer and optimizer.healthy()
            self.send(200 if ok else 503, b"ok" if ok else b"waiting", "text/plain")
            return
        authorization = self.headers.get("Authorization", "")
        if not hmac.compare_digest(authorization.encode(), self.server.authorization):
            self.send(401, b"Authentication required", "text/plain", authenticate=True)
            return
        if request.path == "/api/ai":
            view = dict(optimizer.public_view(), router=main_router.enabled()) if optimizer else {"mode": "off"}
            view["gcp_egress"] = read_gcp_egress()
            self.send(200, json.dumps(view, ensure_ascii=False).encode(), "application/json; charset=utf-8")
        elif request.path == "/api/nas-link":
            directory = Path("/run/nas-link")
            if not directory.is_dir():
                self.send(204, b"", "application/json")
                return
            try:
                payload = (directory / "status.json").read_bytes()
            except OSError:
                self.send(503, b"{}", "application/json")
                return
            self.send(200, payload, "application/json; charset=utf-8")
        elif request.path == "/api/dashboard":
            result = dashboard_response(parse_qs(request.query))
            self.send(200, json.dumps(result, ensure_ascii=False, separators=(",", ":")).encode(),
                      "application/json; charset=utf-8")
        elif request.path == "/":
            nonce = secrets.token_urlsafe(24)
            self.send(200, initial_page(nonce), ASSETS["/"][1], nonce=nonce)
        elif request.path in ASSETS:
            asset, content_type = ASSETS[request.path]
            self.send(200, (BASE / "web" / asset).read_bytes(), content_type)
        else:
            self.send(404, b"Not found", "text/plain")

    def log_message(self, *_):
        pass


def main():
    global API
    if LOCAL or REMOTE:
        import router_flow
    if LOCAL:
        API, key, _ = router_flow.discover()
    else:
        key = secret("MIHOMO_SECRET_FILE")
    endpoint = urlsplit(API)
    if endpoint.scheme not in ("http", "https") or not endpoint.hostname or endpoint.username or endpoint.query:
        raise ValueError("MIHOMO_URL must be a bare HTTP(S) endpoint")
    account = os.getenv("WEB_USER", "monitor")
    if (LOCAL or REMOTE or os.getenv("FLOW_OPENCLASH") == "api") and not os.getenv("WEB_PASSWORD_FILE"):
        file = DB.parent / "web-password"
        if not file.exists():
            with os.fdopen(os.open(file, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), "w") as out:
                out.write(secrets.token_urlsafe(24) + "\n")
        os.environ["WEB_PASSWORD_FILE"] = str(file)
    password = secret("WEB_PASSWORD_FILE")
    initialize()
    server = ThreadingHTTPServer((os.getenv("FLOW_LISTEN", "127.0.0.1" if LOCAL else "0.0.0.0"), int(os.getenv("PORT", "8080"))), Handler)
    server.authorization = b"Basic " + base64.b64encode(f"{account}:{password}".encode())
    if os.getenv("TLS_CERT_FILE"):
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(os.environ["TLS_CERT_FILE"], os.environ["TLS_KEY_FILE"])
        server.socket = tls.wrap_socket(server.socket, server_side=True)
    threading.Thread(target=collect, args=(key,), daemon=True).start()
    threading.Thread(target=warm_history, daemon=True).start()
    if GCP_EGRESS_FILE.parent.is_dir():
        threading.Thread(target=track_egress, daemon=True).start()
    if main_router.enabled():
        opener = build_opener(ProxyHandler({}), NoRedirect())
        threading.Thread(target=main_router.collect, args=(connect, opener, RETENTION), daemon=True).start()
    elif dhcp_leases.enabled():
        threading.Thread(target=dhcp_leases.collect, args=(connect, RETENTION), daemon=True).start()
    mode = os.getenv("FLOW_AI_MODE", "off")
    if mode in ("observe", "auto"):
        client = ai_routes.Controller(API, key, build_opener(ProxyHandler({}), NoRedirect()))
        integration = (router_flow.Integration(client, DB.parent, remote=REMOTE)
                       if (LOCAL or REMOTE) and mode == "auto" else None)
        if REMOTE and mode == "auto" and os.getenv("FLOW_HOME_POLICY") == "1":
            from home_policy import HomeIntegration
            integration = HomeIntegration(client, DB.parent, remote=True)
        if not (LOCAL or REMOTE) and mode == "auto" and os.getenv("FLOW_AI_ALLOW_PAUSE") == "1":
            integration = ai_routes.RemotePause(client, DB.parent)
        server.optimizer = ai_routes.Optimizer(client, DB.parent, mode, integration)
        threading.Thread(target=server.optimizer.run, daemon=True).start()
    server.serve_forever()


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    main()
