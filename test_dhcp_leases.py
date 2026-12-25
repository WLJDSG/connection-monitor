"""Offline tests for router-agnostic dnsmasq DHCP lease device identification."""
import hashlib
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

os.environ.setdefault("MIHOMO_URL", "http://localhost")
import app
import dhcp_leases
import main_router


class DhcpLeasesTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.tmp = Path(temp.name)
        self.leases = self.tmp / "dhcp.leases"
        for mocked in (
            patch.object(app, "DB", self.tmp / "test.db"),
            patch.object(main_router, "enabled", return_value=False),
            patch.object(dhcp_leases, "LEASES_FILE", self.leases),
            patch("time.time", return_value=1999999999),
        ):
            mocked.start()
            self.addCleanup(mocked.stop)
        app.initialize()
        self.db = app.connect()
        self.addCleanup(self.db.close)

    def test_parse_leases_filters_and_normalizes(self):
        now = 2000
        text = "\n".join([
            "2500 AA:BB:CC:DD:EE:01 192.0.2.10 Laptop 01:aa:bb:cc:dd:ee:01",
            "0 aa:bb:cc:dd:ee:02 192.0.2.11 StaticBox *",
            "1500 aa:bb:cc:dd:ee:03 192.0.2.12 ExpiredPhone",
            "2500 aa:bb:cc:dd:ee:04 ::ffff:192.0.2.13 -",
            "2500 aa:bb:cc:dd:ee:05 192.0.2.14 aa:bb:cc:dd:ee:05",
            "bad-line",
            "notanint aa:bb:cc:dd:ee:06 192.0.2.15 BadExpiry",
            "2500 not-a-mac 192.0.2.16 BadMac",
            "2500 aa:bb:cc:dd:ee:07 not-an-ip BadIp",
            "2500 aa:bb:cc:dd:ee:08 192.0.2.18",
        ])
        claims = dhcp_leases.parse_leases(text, now)
        expected_id = lambda mac: "@router:" + hashlib.sha256(mac.encode()).hexdigest()[:24]
        self.assertEqual(claims, [
            ("192.0.2.10", expected_id("aa:bb:cc:dd:ee:01"), "Laptop"),
            ("192.0.2.11", expected_id("aa:bb:cc:dd:ee:02"), "StaticBox"),
            ("192.0.2.13", expected_id("aa:bb:cc:dd:ee:04"), ""),
            ("192.0.2.14", expected_id("aa:bb:cc:dd:ee:05"), ""),
        ])

    def test_enabled_reflects_leases_file(self):
        self.assertFalse(dhcp_leases.enabled())
        self.leases.write_text("", encoding="utf-8")
        self.assertTrue(dhcp_leases.enabled())

    def test_sync_once_and_dashboard_without_miwifi(self):
        now = 1999999999
        mac = "aa:bb:cc:dd:ee:10"
        dev_id = "@router:" + hashlib.sha256(mac.encode()).hexdigest()[:24]
        self.leases.write_text(f"{now + 3600} {mac} 192.0.2.20 WorkMac 01:aa:bb\n", encoding="utf-8")
        # Extend observed interval past minute + 60 so minute_device maps the full minute.
        dhcp_leases.sync_once(self.db, now - 80, 14)
        dhcp_leases.sync_once(self.db, now - 40, 14)
        dhcp_leases.sync_once(self.db, now - 10, 14)

        cache = {}
        app.record_snapshot(
            self.db,
            [{"id": "c1", "chains": ["DIRECT"], "upload": 100, "download": 500,
              "metadata": {"host": "example.com", "sourceIP": "192.0.2.20"}}],
            now - 70,
            cache.get("observed"),
            cache,
        )
        app.record_snapshot(
            self.db,
            [{"id": "c1", "chains": ["DIRECT"], "upload": 150, "download": 620,
              "metadata": {"host": "example.com", "sourceIP": "192.0.2.20"}}],
            now - 65,
            cache.get("observed"),
            cache,
        )
        data = app.dashboard({})
        self.assertIsNone(data["main_router"])
        self.assertEqual(data["aliases"][dev_id], "WorkMac")
        row = data["rows"][0]
        self.assertEqual(row["device"], dev_id)
        self.assertEqual(row["device_basis"], "路由器历史归属")
        self.assertEqual(data["rankings"]["device"][0]["label"], dev_id)

        # Live connection started after last lease poll shows current attribution.
        app.record_snapshot(
            self.db,
            [{"id": "c2", "chains": ["DIRECT"], "upload": 10, "download": 20,
              "metadata": {"host": "example.org", "sourceIP": "192.0.2.20"}}],
            now,
            cache.get("observed"),
            cache,
        )
        live_rows = {r["id"]: r for r in app.dashboard({})["rows"]}
        self.assertEqual(live_rows["c2"]["device_basis"], "路由器当前归属")

    def test_conflicting_ip_claims_rejected(self):
        now = 1999999999
        self.leases.write_text(
            f"{now + 3600} aa:bb:cc:dd:ee:21 192.0.2.30 DeviceA\n"
            f"{now + 3600} aa:bb:cc:dd:ee:22 192.0.2.30 DeviceB\n",
            encoding="utf-8",
        )
        dhcp_leases.sync_once(self.db, now, 14)
        rows = self.db.execute("SELECT * FROM device_identity_intervals WHERE current = 1").fetchall()
        self.assertEqual(rows, [])


if __name__ == "__main__":
    unittest.main()
