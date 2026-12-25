"""Read-only dnsmasq DHCP leases reader for router-agnostic device identification."""
import hashlib
import os
import re
import sqlite3
import time
from contextlib import closing
from pathlib import Path

import device_identity

LEASES_FILE = Path(os.getenv("DHCP_LEASES_FILE", "/run/dhcp.leases"))
INTERVAL = 20
STATUS = {"last_ok": None, "error": None}
MAC_RE = re.compile(r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}")


def enabled():
    return LEASES_FILE.is_file()


def parse_leases(text, now):
    """Parse standard dnsmasq dhcp.leases rows into (ip, device_id, label) claims."""
    claims = []
    for raw in text.splitlines():
        line = raw.strip()
        if not line:
            continue
        parts = line.split()
        if len(parts) < 4:
            continue
        try:
            expiry = int(parts[0])
        except ValueError:
            continue
        if expiry > 0 and expiry < now:
            continue
        mac = parts[1].lower()
        if not MAC_RE.fullmatch(mac):
            continue
        ip = device_identity.normalize_ip(parts[2])
        if not ip:
            continue
        label = device_identity.device_name(parts[3], mac)
        key = "@router:" + hashlib.sha256(mac.encode()).hexdigest()[:24]
        claims.append((ip, key, label))
    return claims


def sync_once(db, now, retention, path=None):
    source = Path(path) if path is not None else LEASES_FILE
    claims = parse_leases(source.read_text(encoding="utf-8", errors="ignore"), now)
    with db:
        device_identity.save(db, claims, now, retention)
    return claims


def collect(connect, retention):
    with closing(connect()) as db:
        with db:
            device_identity.interrupt(db)
        while True:
            try:
                now = int(time.time())
                sync_once(db, now, retention)
                STATUS.update(last_ok=now, error=None)
            except (OSError, ValueError, sqlite3.Error):
                STATUS["error"] = "DHCP 租约文件不可用"
                try:
                    with db:
                        device_identity.interrupt(db)
                except sqlite3.Error:
                    pass
            time.sleep(INTERVAL)
