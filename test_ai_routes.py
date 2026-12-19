import time
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import Mock, patch
from datetime import datetime, timezone

import ai_routes as a


class TestAI(unittest.TestCase):
    def test_select_latency_limit_stale_and_failures(self):
        pool = {n: {"ms":100} for n in "abc"}
        samples = {n:[{"at":1000,"ms":ms}] for n,ms in zip("abc",[110,90,0])}
        def pick():
            return a.choose(pool, samples, "a", 1001)[0]
        self.assertEqual(pick(), "a")
        samples["b"][0]["ms"] = 89
        self.assertEqual(pick(), "b")
        self.assertEqual(a.choose(pool,samples,"a",1001,compare=False)[0],"a")
        samples["b"][0]["at"] = 1001-a.FRESH-1
        self.assertEqual(pick(), "a")
        pool["a"]["ms"] = 0
        self.assertEqual(pick(), a.PARENT)

    def test_http_status_is_checked(self):
        ctrl = a.Controller("http://localhost", "", None)
        ctrl.request = Mock(side_effect=[{"delay":30},{"extra":{"url":{"alive":False,"history":[{"delay":0,"time":datetime.now(timezone.utc).isoformat()}]}}}])
        self.assertEqual(ctrl.probe("A","url","200"),0)
        self.assertIn("expected=200",ctrl.request.call_args_list[0].args[0])
        self.assertRaises(ValueError,ctrl.select,"GLOBAL","a","b",False)

    def test_only_put_selector(self):
        opener = Mock()
        ctrl = a.Controller("http://localhost", "fake", opener)
        opener.open.return_value.__enter__ = Mock(return_value=Mock(read=lambda:b""))
        opener.open.return_value.__exit__ = Mock(return_value=False)
        ctrl.request("/proxies/test", {"name":"test"})
        self.assertEqual(opener.open.call_args.args[0].get_method(),"PUT")

    def test_feed_and_manual(self):
        def snapshot(nodes, selected, manual=False, partial=False):
            ts = datetime.now(timezone.utc).isoformat()
            result = {a.PARENT:{"all":[a.POOL]+nodes+["manual"],"type":"Selector","now":"manual" if manual else a.POOL},
                      a.POOL:{"type":"URLTest","all":nodes,"now":nodes[0],"testUrl":"204"}}
            for service in a.CHECKS:
                result[a.PREFERENCE+service] = {"type":"Selector","all":[a.POOL]+nodes,"now":a.POOL}
                result[a.PREFIX+service] = {"type":"Selector","all":[a.PARENT]+nodes,"now":selected}
            for n in nodes:
                result[n] = {"type":"Http","extra":{"204":{"history":[{"delay":100,"time":ts}]}}}
            if partial:
                result[n]["extra"] = {}
            return result
        api = Mock()
        api.probe.return_value = 120
        with TemporaryDirectory() as d:
            worker = a.Optimizer(api,Path(d),"observe")
            api.snapshot.return_value = snapshot(["a","b"],a.PARENT)
            worker.update()
            api.select.assert_not_called()
            self.assertEqual(worker.view["services"][0]["target"],"a")
            # Keep credentials private and persist validated history across restarts.
            saved = (Path(d)/"ai-routes.json").read_text()
            self.assertNotIn("https:", saved)
            restored = a.Optimizer(api,Path(d),"observe")
            self.assertEqual(restored.samples, worker.samples)
            worker.mode = "auto"
            api.snapshot.return_value = snapshot(["b","c"],a.PARENT,partial=True)
            worker.update()
            api.select.assert_not_called()
            api.snapshot.return_value = snapshot(["b","c"],a.PARENT)
            worker.update()
            self.assertEqual(api.select.call_count,3)
            self.assertNotIn("a",worker.samples["OpenAI"])
            self.assertTrue(worker.healthy())
            api.snapshot.return_value = snapshot(["b","c"],"b",manual=True)
            worker.update()
            api.select.assert_called_with("Claude","b",a.PARENT,True,a.POOL)

    def test_overrides_do_not_touch_other_services(self):
        stamp = datetime.now(timezone.utc).isoformat()
        nodes = ["east", "west"]
        live = {
            a.PARENT: {"type":"Selector", "now":a.POOL, "all":[a.POOL]+nodes},
            a.POOL: {"type":"URLTest","now":"east", "testUrl":"204", "all":nodes},
        }
        for n in nodes:
            live[n] = {"extra":{"204":{"history":[{"delay":90,"time":stamp}]}}}
        for s in a.CHECKS:
            live[a.PREFERENCE+s] = {"type":"Selector", "now":a.POOL, "all":[a.POOL]+nodes}
            live[a.PREFIX+s] = {"type":"Selector", "now":a.PARENT, "all":[a.PARENT]+nodes}
        api = a.Controller("http://unused", "", None)
        api.snapshot = lambda: live
        def put(name,target):
            live[name]["now"] = target
        api._write = put
        api.probe = lambda name,*args: 110 if name=="east" else 0
        with TemporaryDirectory() as d:
            worker = a.Optimizer(api,Path(d),"auto")
            worker.update()
            self.assertTrue(all(x["leaf"]=="east" for x in worker.view["services"]))
            worker.change("OpenAI",None,"west")
            remote = a.RemotePause(api,Path(d))
            remote.toggle(False)
            self.assertFalse(a.RemotePause(api, Path(d)).enabled)
            self.assertEqual(live[a.PREFIX+"OpenAI"]["now"],"west")
            self.assertEqual(live[a.PREFIX+"Gemini"]["now"],a.PARENT)
            remote.toggle(True)
            worker.update()
            self.assertEqual([x["leaf"] for x in worker.view["services"]], ["west","east","east"])
            self.assertRaises(ValueError,worker.change,"OpenAI",None,"east")
            self.assertRaises(ValueError,worker.change,"unknown",None,"east")
            self.assertRaises(ValueError,worker.change,"all",None,"DIRECT")
            worker.change("all",None,"east")
            self.assertRaises(ValueError,worker.change,"OpenAI","west",None)
            self.assertTrue(all(x["leaf"]=="east" for x in worker.view["services"]))
            worker = a.Optimizer(api,Path(d),"auto")
            worker.update()
            worker.change("all","east",None)
            self.assertEqual(worker.view["services"][0]["leaf"],"west")
            worker.change("OpenAI","west",None)
            self.assertIsNone(worker.view["services"][0]["pin"])
            self.assertTrue(all(x["leaf"]=="east" for x in worker.view["services"]))

    def test_scan_schedule_and_complete_coverage(self):
        now=50000
        pool={str(i):dict(ms=i+1 if i<128 else 0) for i in range(135)}
        active={s:"55" for s in a.CHECKS}
        with TemporaryDirectory() as d:
            worker=a.Optimizer(Mock(), Path(d), "auto")
            kind, pairs=worker.plan(pool,active,now)
            self.assertEqual((kind,len(set(pairs))),("full",405))
            self.assertIn(("Claude","134"),pairs)
            worker.full=worker.batch=now
            for s in a.CHECKS:
                worker.samples[s]["55"]=[dict(at=now,ms=175)]
                worker.samples[s]["108"]=[dict(at=now,ms=90)]
            self.assertEqual(worker.plan(pool,active,now+59),("active",[]))
            self.assertEqual(len(worker.plan(pool,active,now+60)[1]),3)
            kind,pairs=worker.plan(pool,active,now+600)
            self.assertEqual(kind,"top")
            self.assertEqual(len(pairs),60)
            self.assertIn(("Claude","108"),pairs)
            self.assertEqual(worker.plan(pool,active,now+3600)[0],"full")

    def test_failed_login_is_not_a_pass(self):
        with TemporaryDirectory() as d:
            api=Mock()
            api.probe.side_effect=[0,125]
            worker=a.Optimizer(api,Path(d),"observe")
            _,_,row=worker.test(("Claude","sample"))
            self.assertEqual(row["issues"],["status",None])
            self.assertEqual(row["checks"],[0,125])
            self.assertEqual(row["ms"],0)
            api.probe.side_effect=[a.ProbeFailure("timeout"),a.ProbeFailure("network")]
            self.assertEqual(worker.test(("Claude","sample"))[-1]["issues"],["timeout","network"])

    def test_time_and_unready(self):
        self.assertEqual(a.stamp({"time":"2026-12-20T00:00:00.123456789+08:00"}),
                         a.stamp({"time":"2026-12-19T16:00:00Z"}))
        data = {a.POOL:{"all":["n"],"testUrl":"u"},"n":{"extra":{}}}
        self.assertFalse(a.read_pool(data,time.time())["n"]["ready"])
