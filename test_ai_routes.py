import time
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import Mock, patch
from datetime import datetime, timezone

import ai_routes as a


class TestAI(unittest.TestCase):
    def test_select_latency_limit_stale_and_failures(self):
        pool = {n: {"ms": 100} for n in "abc"}
        samples = {n: [{"at": 1000, "ms": ms}] for n, ms in zip("abc", [120, 70, 0])}
        def pick():
            return a.choose(pool, samples, "a", 1001)[0]
        # Floor threshold is SLACK (50 ms): 120 -> 70 keeps "a", 120 -> 69 switches to "b".
        self.assertEqual(pick(), "a")
        samples["b"][0]["ms"] = 69
        self.assertEqual(pick(), "b")
        # Ratio threshold is SLACK_RATIO (20%): 400 -> 320 keeps "a", 400 -> 319 switches to "b".
        samples["a"][0]["ms"] = 400
        samples["b"][0]["ms"] = 320
        self.assertEqual(pick(), "a")
        samples["b"][0]["ms"] = 319
        self.assertEqual(pick(), "b")
        self.assertEqual(a.choose(pool, samples, "a", 1001, compare=False)[0], "a")
        samples["b"][0]["at"] = 1001 - a.FRESH - 1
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

    def _live(self, nodes, selected, pool_ms=100):
        ts = datetime.now(timezone.utc).isoformat()
        live = {
            a.PARENT: {"type": "Selector", "now": a.POOL, "all": [a.POOL] + nodes},
            a.POOL: {"type": "URLTest", "now": nodes[0], "testUrl": "204", "all": nodes},
        }
        for n in nodes:
            ms = pool_ms.get(n, 100) if isinstance(pool_ms, dict) else pool_ms
            live[n] = {"extra": {"204": {"history": [{"delay": ms, "time": ts}]}}}
        for s in a.CHECKS:
            sel = selected.get(s, a.PARENT) if isinstance(selected, dict) else selected
            live[a.PREFERENCE + s] = {"type": "Selector", "now": a.POOL, "all": [a.POOL] + nodes}
            live[a.PREFIX + s] = {"type": "Selector", "now": sel, "all": [a.PARENT] + nodes}
        return live

    def test_switch_cooldown_and_persistence(self):
        now = int(time.time())
        nodes = ["a", "b", "c"]
        api = Mock()
        live = self._live(nodes, {"OpenAI": "a", "Gemini": a.PARENT, "Claude": a.PARENT})
        api.snapshot.return_value = live
        with TemporaryDirectory() as d:
            worker = a.Optimizer(api, Path(d), "auto")
            worker.members = set(nodes)
            worker.samples["OpenAI"] = {
                "a": [{"at": now, "ms": 300, "checks": [300, 300], "issues": [None, None]}],
                "b": [{"at": now, "ms": 150, "checks": [150, 150], "issues": [None, None]}],
                "c": [{"at": now, "ms": 100, "checks": [100, 100], "issues": [None, None]}],
            }
            tested = {("OpenAI", n) for n in nodes}
            # Recent optimization switch puts OpenAI in cooldown.
            worker.last_switch["OpenAI"] = now - 60
            worker._update(context=(live, a.read_pool(live, now), {s: "a" for s in a.CHECKS}),
                           tested=tested, compare=True, save=True)
            api.select.assert_not_called()
            openai_svc = next(x for x in worker.view["services"] if x["name"] == "OpenAI")
            self.assertIn("切换冷却中", openai_svc["reason"])
            # Cooldown survives restart via ai-routes.json.
            restored = a.Optimizer(api, Path(d), "auto")
            self.assertEqual(restored.last_switch["OpenAI"], now - 60)
            # Once cooldown expires, faster candidate is selected and timestamp updates.
            restored.last_switch["OpenAI"] = now - a.SWITCH_COOLDOWN - 1
            restored._update(context=(live, a.read_pool(live, now), {s: "a" for s in a.CHECKS}),
                             tested=tested, compare=True, save=True)
            api.select.assert_called_with("OpenAI", "a", "c", False, a.POOL)
            self.assertGreaterEqual(restored.last_switch["OpenAI"], now)

    def test_single_failure_grace_and_second_failure_failover(self):
        now = int(time.time())
        nodes = ["a", "b"]
        api = Mock()
        live = self._live(nodes, {"OpenAI": "a", "Gemini": a.PARENT, "Claude": a.PARENT})
        with TemporaryDirectory() as d:
            worker = a.Optimizer(api, Path(d), "auto")
            worker.members = set(nodes)
            # Even during cooldown, 1st failure waits, 2nd failure fails over immediately.
            worker.last_switch["OpenAI"] = now - 10
            worker.samples["OpenAI"] = {
                "a": [
                    {"at": now - 60, "ms": 150, "checks": [150, 150], "issues": [None, None]},
                    {"at": now, "ms": 0, "checks": [0, 0], "issues": ["timeout", "timeout"]},
                ],
                "b": [{"at": now - 30, "ms": 180, "checks": [180, 180], "issues": [None, None]}],
            }
            tested = {("OpenAI", "a"), ("OpenAI", "b")}
            worker._update(context=(live, a.read_pool(live, now), {s: "a" for s in a.CHECKS}),
                           tested=tested, compare=False)
            api.select.assert_not_called()
            openai_svc = next(x for x in worker.view["services"] if x["name"] == "OpenAI")
            self.assertIn("当前出口单次复检异常", openai_svc["reason"])
            # Second consecutive failure triggers immediate failover despite cooldown.
            worker.samples["OpenAI"]["a"].append(
                {"at": now, "ms": 0, "checks": [0, 0], "issues": ["timeout", "timeout"]}
            )
            worker._update(context=(live, a.read_pool(live, now), {s: "a" for s in a.CHECKS}),
                           tested=tested, compare=False)
            api.select.assert_called_with("OpenAI", "a", "b", False, a.POOL)
            # If base pool probe also reports down (ms=0), skip grace and fail over immediately.
            api.select.reset_mock()
            live_down = self._live(nodes, {"OpenAI": "a", "Gemini": a.PARENT, "Claude": a.PARENT}, pool_ms={"a": 0, "b": 100})
            worker.samples["OpenAI"]["a"] = [
                {"at": now - 60, "ms": 150, "checks": [150, 150], "issues": [None, None]},
                {"at": now, "ms": 0, "checks": [0, 0], "issues": ["timeout", "timeout"]},
            ]
            worker._update(context=(live_down, a.read_pool(live_down, now), {s: "a" for s in a.CHECKS}),
                           tested=tested, compare=False)
            api.select.assert_called_with("OpenAI", "a", "b", False, a.POOL)

    def test_claude_api_only_fallback_and_full_pass_priority(self):
        now = int(time.time())
        nodes = ["fast_api", "slow_api"]
        api = Mock()
        live = self._live(nodes, a.PARENT)
        with TemporaryDirectory() as d:
            worker = a.Optimizer(api, Path(d), "auto")
            worker.members = set(nodes)
            worker.samples["Claude"] = {
                "fast_api": [{"at": now, "ms": 0, "checks": [0, 120], "issues": ["status", None]}],
                "slow_api": [{"at": now, "ms": 0, "checks": [0, 250], "issues": ["status", None]}],
            }
            tested = {("Claude", n) for n in nodes}
            worker._update(context=(live, a.read_pool(live, now), {s: None for s in a.CHECKS}),
                           tested=tested, compare=True)
            api.select.assert_called_with("Claude", a.PARENT, "fast_api", False, a.POOL)
            claude_svc = next(x for x in worker.view["services"] if x["name"] == "Claude")
            self.assertFalse(claude_svc["fallback"])
            self.assertEqual(claude_svc["passed"], 0)
            self.assertEqual(claude_svc["partial"], 2)
            self.assertEqual(claude_svc["api_only"], 2)
            self.assertIn("登录页未确认", claude_svc["reason"])
            # Node table keeps score=None so UI still reports "仅接口响应".
            fast_row = next(r for r in worker.view["nodes"] if r["name"] == "fast_api")
            self.assertIsNone(fast_row["services"]["Claude"]["score"])
            # In top-batch planning, Claude ranks by API fallback delay when no full pass exists.
            worker.full = now
            worker.batch = now - a.BATCH - 1
            pool = {str(i): {"ms": 100} for i in range(25)}
            worker.samples["Claude"] = {
                str(i): [{"at": now, "ms": 0, "checks": [0, 500 - i * 10], "issues": ["status", None]}]
                for i in range(25)
            }
            kind, pairs = worker.plan(pool, {s: "0" for s in a.CHECKS}, now)
            self.assertEqual(kind, "top")
            claude_picks = [n for s, n in pairs if s == "Claude"]
            self.assertIn("24", claude_picks)
            # When a node later passes both checks, it immediately beats faster API-only nodes.
            api.select.reset_mock()
            worker.samples["Claude"] = {
                "fast_api": [{"at": now, "ms": 0, "checks": [0, 80], "issues": ["status", None]}],
                "slow_api": [{"at": now, "ms": 180, "checks": [180, 180], "issues": [None, None]}],
            }
            live_cur = self._live(nodes, {"OpenAI": a.PARENT, "Gemini": a.PARENT, "Claude": "fast_api"})
            worker._update(context=(live_cur, a.read_pool(live_cur, now), {s: "fast_api" for s in a.CHECKS}),
                           tested=tested, compare=True)
            api.select.assert_called_with("Claude", "fast_api", "slow_api", False, a.POOL)
