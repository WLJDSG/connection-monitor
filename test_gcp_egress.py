import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import app


class GcpEgressTests(unittest.TestCase):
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
