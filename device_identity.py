"""Time-bounded IP ownership observed in the main router's active device list."""

from bisect import bisect_right
from collections import defaultdict
from functools import lru_cache
from ipaddress import ip_address

# The router is polled every 20 seconds. Longer gaps are left unassigned.
MAX_GAP = 45
SCHEMA = """
CREATE TABLE IF NOT EXISTS device_identity_intervals (
    ip TEXT NOT NULL, first_seen INTEGER NOT NULL, last_seen INTEGER NOT NULL,
    device TEXT NOT NULL, label TEXT NOT NULL, current INTEGER NOT NULL,
    PRIMARY KEY (ip, first_seen)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS identity_current ON device_identity_intervals(ip) WHERE current = 1;
CREATE INDEX IF NOT EXISTS identity_expiry ON device_identity_intervals(last_seen);
"""


@lru_cache(maxsize=4096)
def normalize_ip(value):
    try:
        address = ip_address(value)
    except ValueError:
        return ""
    return str(getattr(address, "ipv4_mapped", None) or address)


def device_name(value, mac=""):
    name = str(value or "").strip()
    if name in ("*", "-") or (mac and name.lower() == mac) or normalize_ip(name):
        return ""
    return name[:128]


def save(db, claims, now, retention):
    """Record an authoritative snapshot. Conflicting claims leave no active owner."""
    by_ip = defaultdict(dict)
    for ip, device, label in claims:
        address = normalize_ip(ip)
        if address:
            by_ip[address][device] = label
    pending = {ip: next(iter(owners.items())) for ip, owners in by_ip.items() if len(owners) == 1}
    for ip, first, last, device in db.execute("""
        SELECT ip, first_seen, last_seen, device FROM device_identity_intervals WHERE current = 1
    """).fetchall():
        claim = pending.get(ip)
        if claim and claim[0] == device and 0 <= now - last <= MAX_GAP:
            db.execute("""
                UPDATE device_identity_intervals SET last_seen = ?, label = coalesce(nullif(?, ''), label)
                WHERE ip = ? AND first_seen = ?
            """, (now, claim[1], ip, first))
            del pending[ip]
        else:
            db.execute("UPDATE device_identity_intervals SET current = 0 WHERE ip = ? AND first_seen = ?",
                       (ip, first))
    db.executemany("""
        INSERT OR IGNORE INTO device_identity_intervals VALUES (?, ?, ?, ?, ?, 1)
    """, ((ip, now, now, device, label) for ip, (device, label) in pending.items()))
    db.execute("DELETE FROM device_identity_intervals WHERE last_seen < ?", (now - retention * 86400,))


def interrupt(db):
    db.execute("UPDATE device_identity_intervals SET current = 0 WHERE current = 1")


class IdentityLookup:
    def __init__(self, db, now):
        self.now = now
        self.history = defaultdict(list)
        self.addresses = {}
        self.names = {}
        latest_labels = {}
        latest_names = {}
        for ip, first, last, device, label, current in db.execute("""
            SELECT ip, first_seen, last_seen, device, label, current
            FROM device_identity_intervals ORDER BY ip, first_seen
        """):
            self.history[ip].append((first, last, device, current))
            if last >= latest_labels.get(device, -1):
                self.addresses[device] = ip
                latest_labels[device] = last
            name = device_name(label)
            if name and last >= latest_names.get(device, -1):
                self.names[device] = name
                latest_names[device] = last
        self.starts = {ip: [entry[0] for entry in rows] for ip, rows in self.history.items()}

    def interval_at(self, source, stamp):
        ip = normalize_ip(source)
        begins = self.starts.get(ip)
        if begins:
            index = bisect_right(begins, stamp) - 1
            if index >= 0:
                return self.history[ip][index]
        return None

    def connection(self, source, started, ended):
        entry = self.interval_at(source, started)
        if entry:
            first, last, device, current = entry
            # Use an observed interval for history, or the fresh router snapshot for a live connection.
            if first <= started <= last:
                return device, "主路由历史归属"
            if ended is None and current and 0 <= self.now - last <= MAX_GAP:
                return device, "主路由当前归属"
        return source, ""

    def minute_device(self, source, minute):
        entry = self.interval_at(source, minute)
        if entry and minute + 60 <= entry[1]:
            return entry[2]
        return source

    def aliases(self, static):
        # A manually named IP cannot stand in for a device outside its observed ownership interval.
        return {**self.addresses, **self.names,
                **{key: label for key, label in static.items() if normalize_ip(key) not in self.history}}
