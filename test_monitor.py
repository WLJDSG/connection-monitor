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


if __name__ == "__main__":
    unittest.main()
