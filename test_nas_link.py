import sqlite3
import unittest
import nas_link


class Recorder(unittest.TestCase):
    def setUp(self):
        self.db = sqlite3.connect(":memory:")
        self.addCleanup(self.db.close)
        nas_link.setup(self.db)

    def save(self, t, rx=1, **options):
        sample = dict(ts=t, uptime=t, nic="eth0", carrier=1, changes=1,
                      main=1, vm=1, counts=dict.fromkeys(nas_link.FIELDS, 0))
        sample["counts"]["rx_packets"] = rx
        sample.update(options)
        return nas_link.record(self.db, sample)

    def test_link(self):
        self.save(10)
        self.assertIn("物理口零收包，旁路由可达", self.save(25, main=None)["latest"]["alerts"])
        self.assertEqual(len(self.save(40, main=None)["events"]), 2)
        self.assertEqual(self.save(55, 5)["latest"]["event"], "恢复正常")
        self.assertIn("物理链路断开", self.save(70, carrier=0)["latest"]["alerts"])

    def test_gap_reset_and_retention(self):
        self.save(10)
        self.assertIn("间隔", self.save(100)["latest"]["event"])
        self.assertIn("重置", self.save(115, uptime=1)["latest"]["event"])
        self.assertEqual(len(self.save(16*86400)["events"]), 1)
