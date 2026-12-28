import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import app


class GcpEgressTests(unittest.TestCase):
    def test_periods_and_reset(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "status.json"
            path.write_text(json.dumps({"servers":[{"id":"us"}]}))
            with mock.patch.object(app,"DB",Path(tmp)/"test.db"), mock.patch.object(app,"GCP_EGRESS_FILE",path):
                app.initialize()
                db = app.connect()
                self.addCleanup(db.close)
                start = 1798460100
                for i,x in enumerate([10,20,50,1,6]):
                    srv = dict(id="us", online=True, month="2026-12", vnstat_updated=start+300*i,
                               tx_bytes=x, rx_bytes=x*2)
                    app.save_egress(db, {"servers":[srv]}, start+300*i)
                def period(a,b):
                    return app.egress_range(db,start+a,start+b,False)["servers"][0]["period"]
                self.assertEqual(period(0,600)["tx"],40)
                self.assertEqual(period(300,600)["rx"],60)
                self.assertEqual(period(1,299)["seconds"],0)
                self.assertEqual(period(0,1200)["tx"],45)
                self.assertTrue(period(0,1200)["partial"])

    def test_missing_file_returns_none(self):
        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.object(app, "GCP_EGRESS_FILE", Path(tmp) / "missing.json"):
                self.assertIsNone(app.read_gcp_egress())

    def test_corrupt_json_returns_none(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "status.json"
            path.write_text("{not valid json", encoding="utf-8")
            with mock.patch.object(app, "GCP_EGRESS_FILE", path):
                self.assertIsNone(app.read_gcp_egress())

    def test_valid_payload_returned(self):
        sample = {
            "updated_at": 1798130400,
            "month": "2026-12",
            "servers": [
                {"id": "us", "host": "us-node-1", "remaining_soft_gib": 179.92, "remaining_free_gib": 199.92},
                {"id": "tw", "host": "tw-node-1", "remaining_soft_gib": 179.82, "remaining_free_gib": 199.82},
            ],
        }
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "status.json"
            path.write_text(json.dumps(sample), encoding="utf-8")
            with mock.patch.object(app, "GCP_EGRESS_FILE", path):
                result = app.read_gcp_egress()
                self.assertEqual(result, sample)

    def test_dashboard_includes_gcp_egress_key(self):
        sample = {
            "updated_at": 1798130400,
            "month": "2026-12",
            "servers": [{"id": "us", "host": "us-node-1"}],
        }
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "traffic.sqlite3"
            egress_path = Path(tmp) / "status.json"
            egress_path.write_text(json.dumps(sample), encoding="utf-8")
            with mock.patch.object(app, "DB", db_path), mock.patch.object(app, "GCP_EGRESS_FILE", egress_path):
                app.initialize()
                payload = app.dashboard({"hours": ["1"], "source": ["mihomo"]})
                self.assertIn("gcp_egress", payload)
                self.assertEqual(payload["gcp_egress"]["servers"][0]["host"], "us-node-1")


if __name__ == "__main__":
    unittest.main()
