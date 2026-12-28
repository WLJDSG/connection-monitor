"""Offline checks using only temporary databases and synthetic devices."""
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

os.environ.setdefault("MIHOMO_URL", "http://localhost")
import app
import main_router


class MonitorTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        for mocked in (patch.object(app, "DB", Path(temp.name) / "test.db"),
                       patch.object(main_router, "enabled", return_value=True),
                       patch("time.time", return_value=1999999999)):
            mocked.start()
            self.addCleanup(mocked.stop)
        app.initialize()
        self.db = app.connect()
        self.addCleanup(self.db.close)
        self.cache = {}
        self.item = {"id": "x", "chains": ["DIRECT"], "upload": 12, "download": 500,
                     "metadata": {"host": "github.com", "sourceIP": "device-a"}}

    def record(self, when, *items):
        app.record_snapshot(self.db, items, when, self.cache.get("observed"), self.cache)

    def test_large_rankings_on_read_only_root(self):
        self.assertEqual(self.db.execute("PRAGMA temp_store").fetchone()[0], 2)
        minute = 1999999999 // 60 * 60
        with self.db:
            self.db.executemany("INSERT INTO traffic VALUES (?, ?, ?, ?, ?)",
                                ((minute - i * 60, f"device-{j}", "DIRECT", 1, 2)
                                 for i in range(1500) for j in range(16)))
        for hours, minutes in ((24, 1441), (168, 1500)):
            with self.subTest(hours=hours):
                data = app.dashboard({"source": ["mihomo"], "hours": [str(hours)]})
                self.assertEqual(data["totals"]["download"], minutes * 16 * 2)
                self.assertEqual(data["rankings"]["node"][0]["upload"], minutes * 16)
                self.assertEqual(len(data["rankings"]["device"]), 16)
                for row in data["rankings"]["device"]:
                    self.assertEqual(row["routes"], {"direct": minutes * 3, "proxy": 0, "other": 0})
                self.assertEqual(sum(row["download"] for row in data["timeline"]), minutes * 16 * 2)

    def test_routes_include_all_exits_in_window(self):
        minute = 1999999999 // 60 * 60
        with self.db:
            self.db.executemany("INSERT INTO traffic VALUES (?, 'device', ?, ?, ?)",
                                [(minute, f"proxy-{i}", 10, 20) for i in range(8)] +
                                [(minute, "DIRECT", 2, 3), (minute, "未知", 1, 0),
                                 (minute, "REJECT", 0, 2), (minute - 7200, "DIRECT", 0, 100)])
        data = app.dashboard({"hours": ["1"], "source": ["mihomo"]})
        self.assertEqual(len(data["rankings"]["node"]), 6)
        self.assertEqual(data["routes"], {"proxy": 240, "direct": 5, "other": 3})
        self.assertEqual(sum(data["routes"].values()), sum(data["totals"].values()))

    def test_device_routes_match_overview(self):
        minute = 1999999999 // 60 * 60
        with self.db:
            self.db.executemany("INSERT INTO traffic VALUES (?, ?, ?, ?, ?)", [
                (minute, "A", "DIRECT", 2, 3), (minute, "A", "node1", 10, 5),
                (minute, "A", "node2", 2, 1), (minute, "B", "node1", 1, 1),
                (minute, "B", "未知", 1, 0), (minute - 7200, "B", "DIRECT", 10, 10)])
        data = app.dashboard({"hours": ["1"], "source": ["mihomo"], "device": ["A"]})
        a, b = data["rankings"]["device"]
        self.assertEqual(a["routes"], {"proxy": 18, "direct": 5, "other": 0})
        self.assertEqual(b["routes"], {"proxy": 2, "direct": 0, "other": 1})
        for key, value in data["routes"].items():
            self.assertEqual(a["routes"][key] + b["routes"][key], value)
        self.assertEqual(data["rankings"]["node"][0]["upload"], 11)

    def test_custom_spanning_connections(self):
        end = 1999995000
        for i, (a,b) in enumerate([(-8000,-7000),(-100,299),(-60,300),(10,450),(20,40)]):
            self.record(end+a, dict(self.item,id=str(i)))
            self.record(end+b, dict(self.item,id=str(i)))
            self.record(end+b+1)
        data = app.dashboard({"from":[str(end-9000)], "to":[str(end)], "status":["ended"]})
        self.assertEqual(data["total"], 3)
        self.assertEqual({r["id"] for r in data["rows"]}, {"0","1","2"})

    def test_initial_page(self):
        html = app.initial_page("test").decode()
        self.assertIn('"presets":{"1":', html)
        self.assertIn('"168":', html)
        self.assertNotIn('src="/app.js"', html)
        self.assertEqual(html.count('nonce="test"'), 3)
        with patch.object(app, "dashboard_response", return_value={"label":"</script><img src=x>"}):
            html = app.initial_page("test").decode()
            self.assertNotIn("</script><img", html)
            self.assertIn(r"\u003c/script>", html)

    def test_idle_and_restart(self):
        self.record(1999990000, self.item)
        self.record(1999991000, self.item)
        self.assertEqual(app.dashboard({})["rows"][0]["last_seen"], 1999991000)
        self.cache.clear()
        self.record(1999995000)
        d = app.dashboard({"status": ["ended"]})
        self.assertEqual(d["rows"][0]["ended"], 1999991000)
        self.assertEqual(d["total"], 1)
        self.assertEqual(d["totals"]["download"], 0)
        self.assertEqual(app.dashboard({"from": ["1999992000"]})["total"], 0)
        self.db.execute("DELETE FROM connections")
        self.db.commit()
        self.assertEqual(app.dashboard({})["total"], 0)

    def test_delta_and_search(self):
        self.record(1999991000, self.item)
        self.record(1999991001, dict(self.item, upload=13, download=560, chains=["test"]))
        self.record(1999991002, dict(self.item, upload=0, download=0))
        self.record(1999991003)
        for query in ({}, {"q": ["GitHub"]}, {"node": ["DIRECT"]},
                      {"device": ["device-a"]}, {"application": ["GitHub"]}):
            result = app.dashboard(query)
            self.assertEqual(result["total"], 1)
            self.assertEqual(result["totals"], {"upload": 1, "download": 60})
            self.assertEqual(result["rankings"]["node"][0]["label"], "test")

    def test_independent_router(self):
        for i, n in enumerate([100, 200, 1, 21]):
            payload = {"code": 0, "dev": [{"mac": "00:00:00:00:00:01", "download": n, "upload": n*2}]}
            main_router.store(self.db, payload, 1999999000+20*i, 14)
        result = app.dashboard({"source": ["router"]})
        self.assertNotIn("rows", result)
        router = result["main_router"]
        self.assertEqual(router["upload"], 240)
        self.assertEqual(router["download"], 120)
        self.assertEqual(sum(b["download"] for b in router["timeline"]), 120)
        self.assertEqual(app.dashboard({})["totals"]["download"], 0)

    def test_rank_uses_device_alias_without_reassigning_old_ip_traffic(self):
        source = "192.0.2.2"
        first, second = "@router:first", "@router:second"
        minute = 1999995000
        with self.db:
            self.db.executemany("INSERT INTO device_identity_intervals VALUES (?, ?, ?, ?, ?, ?)", [
                (source, minute, minute + 70, first, "*", 0),
                (source, minute + 75, minute + 185, second, "Tablet", 1),
            ])
            self.db.executemany("INSERT INTO traffic VALUES (?, ?, 'DIRECT', 0, ?)", [
                (minute - 60, source, 200), (minute, source, 30),
                (minute + 60, source, 10), (minute + 120, source, 40),
            ])
        with patch.dict(app.ALIASES, {source: "Fixed IP label", first: "Laptop"}):
            result = app.dashboard({})
        rows = {row["label"]: row for row in result["rankings"]["device"]}
        self.assertEqual(result["aliases"][first], "Laptop")
        self.assertEqual(result["aliases"][second], "Tablet")
        self.assertNotIn(source, result["aliases"])
        self.assertEqual(rows[source]["attribution"], "归属未确认")
        self.assertEqual([rows[key]["download"] for key in (source, first, second)], [210, 30, 40])
        self.assertEqual([rows[key]["routes"]["direct"] for key in (source, first, second)], [210, 30, 40])
        self.assertEqual(result["totals"]["download"], 280)

    def test_router_placeholder_uses_original_name(self):
        payload = '{"code":0,"list":[{"mac":"00:00:00:00:00:01","name":"*",'
        payload += '"oname":"Laptop","ip":[{"active":1,"ip":"192.0.2.2"}]}]}'
        with patch.object(main_router, "fetch", return_value=payload):
            _, claims = main_router.read_identities(None, "")
        self.assertEqual([(ip, label) for ip, _, label in claims], [("192.0.2.2", "Laptop")])

    def test_router_spike_filter(self):
        mac = "00:00:00:00:00:09"
        base_t = 1999999000
        samples = [
            (1000, 1000),
            (1000 + 53_700_000_000, 1000 + 50_000_000),
            (1000 + 53_700_000_000 + 2_000_000, 1000 + 50_000_000 + 1_000_000),
        ]
        for i, (up, dn) in enumerate(samples):
            main_router.store(self.db, {"code": 0, "dev": [{"mac": mac, "upload": up, "download": dn}]},
                              base_t + 20 * i, 14)
        total_up, total_dn = self.db.execute(
            "SELECT sum(upload), sum(download) FROM main_router_traffic WHERE device=?", (mac,)
        ).fetchone()
        self.assertEqual(total_up, 2_000_000)
        self.assertEqual(total_dn, 51_000_000)

    def test_router_spike_filter_env_override(self):
        mac = "00:00:00:00:00:0a"
        base_t = 1999999200
        with patch.dict("os.environ", {"MAIN_ROUTER_MAX_MBPS": "0"}):
            self.assertEqual(main_router.max_bytes_per_sec(), 0)
            main_router.store(self.db, {"code": 0, "dev": [{"mac": mac, "upload": 0, "download": 0}]}, base_t, 14)
            main_router.store(self.db, {"code": 0, "dev": [{"mac": mac, "upload": 53_700_000_000, "download": 0}]},
                              base_t + 20, 14)
        with patch.dict("os.environ", {"MAIN_ROUTER_MAX_MBPS": "invalid"}):
            self.assertEqual(main_router.max_bytes_per_sec(), main_router.DEFAULT_MAX_MBPS * 125_000)
        total_up = self.db.execute(
            "SELECT sum(upload) FROM main_router_traffic WHERE device=?", (mac,)
        ).fetchone()[0]
        self.assertEqual(total_up, 53_700_000_000)


if __name__ == "__main__":
    unittest.main()
