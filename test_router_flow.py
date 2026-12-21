"""Synthetic fixtures only. Set FLOW_TEST_CORE to test a local isolated Mihomo binary."""
import threading
import copy
import anytls
import json
import os
import socket
import subprocess
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch, Mock
from urllib.request import build_opener, ProxyHandler

import yaml
import ai_routes as a
import router_flow as r


def fixture(port, node="west"):
    return yaml.safe_dump({
        "external-controller": f"127.0.0.1:{port}", "mode":"rule", "secret":"temporary-fixture",
        "dns":{"enable":True, "nameserver":["127.0.0.1"], "fallback":["127.0.0.2"]},
        "proxies":[dict(name=name, type="http", server="127.0.0.1", port=1) for name in ("east",node)],
        "proxy-groups":[dict(name="Original", type="select", proxies=["DIRECT","east"])],
        "rules":["DOMAIN,original.invalid,DIRECT","MATCH,Original"]
    })


POLICY = {"dns":{"remove_fallback":True, "ipv6":False, "real_ip":["+.office.invalid"],
                 "nameserver_policy":{"+.office.invalid":["127.0.0.1"]}, "store_fake_ip":True},
          "direct":["local.invalid"], "direct_cidrs":["192.0.2.0/24"],
          "proxy":["proxy.invalid"], "default_proxy":True}


class TestRouter(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.uci = self.root / "openclash.uci"
        self.path = self.root / "profile.yaml"
        for m in (patch.object(r, "UCI", self.uci), patch.object(r, "CONFIG", self.root)):
            m.start()
            self.addCleanup(m.stop)
        with socket.socket() as sock:
            sock.bind(("127.0.0.1",0))
            self.port = sock.getsockname()[1]
        self.path.write_text(fixture(self.port))
        self.uci.write_text(f"""
config openclash 'config'
 option config_path '/etc/openclash/config/profile.yaml'
 option cn_port '{self.port}'
 option enable '1'
 option dashboard_password 'temporary-fixture'
config other
 option cn_port '0'
""")
        (self.root/"policy.json").write_text(json.dumps(POLICY))
        base, key, path = r.discover()
        self.assertEqual(path,self.path)
        self.api = a.Controller(base, key, build_opener(ProxyHandler({})))

    def test_scoped_overlay(self):
        raw = self.path.read_text()
        source = yaml.safe_load(raw)
        doc, names, modules = r.render(raw,{})
        self.assertEqual(names, r.MANAGED)
        self.assertEqual(modules, ["AI 分流"])
        self.assertEqual(doc["dns"],source["dns"])
        self.assertEqual(doc["rules"][-2:],source["rules"])
        self.assertEqual(doc["proxies"],source["proxies"])
        self.assertEqual(doc["proxy-groups"][0],source["proxy-groups"][0])
        modified, _, modules = r.render(raw,POLICY)
        self.assertEqual(len(modules),4)
        self.assertNotIn("fallback",modified["dns"])
        self.assertEqual(modified["rules"][-1],"MATCH,"+r.GENERAL)
        self.assertIn("IP-CIDR,192.0.2.0/24,DIRECT,no-resolve",modified["rules"])
        self.assertRaises(a.SetupError,r.render,yaml.safe_dump(doc),{})
        self.assertRaises(a.SetupError,r.render,raw,{"direct":["a.invalid,PROXY"]})
        self.assertRaises(a.SetupError,r.render,raw,{"dns":{"ipv6":"false"}})
        self.assertEqual(raw,self.path.read_text())

    def test_region_policy(self):
        raw = self.path.read_text()
        doc, _, _ = r.render(raw, {"ai_regions":["east"], "default_proxy":True})
        groups = {g["name"]:g["proxies"] for g in doc["proxy-groups"]}
        self.assertEqual(groups[a.PARENT], [a.POOL,r.REGION+"east",r.REGION+"其他"])
        self.assertEqual(groups[r.GENERAL][1:],groups[a.PARENT][1:])
        self.assertEqual(groups[r.REGION+"其他"],["west"])
        filtered, _, _ = r.render(raw, {"excluded_nodes":["east"]})
        self.assertEqual(filtered["proxies"], doc["proxies"])
        self.assertEqual(filtered["proxy-groups"][0],doc["proxy-groups"][0])
        self.assertFalse(any("east" in g["proxies"] for g in filtered["proxy-groups"]
                             if g["name"] in r.MANAGED))
        self.assertRaises(a.SetupError,r.render,raw,{"excluded_nodes":["east","west"]})
        self.assertRaises(a.SetupError,r.render,raw,{"ai_regions":"east"})
        src = yaml.safe_load(raw)
        src["proxy-providers"] = {"remote":{}}
        self.assertRaises(a.SetupError,r.render,yaml.safe_dump(src),{"ai_regions":["east"]})

    def test_manual_region_recovery(self):
        region = r.REGION+"east"
        live = {a.PARENT:dict(now=region,all=[a.POOL,region]),
                a.POOL:dict(now="other",testUrl="url",all=["bad","backup","other"]),
                region:dict(type="Selector",now="bad",all=["bad","backup"])}
        def sample(ms):
            return dict(delay=ms,time=a.datetime.now().astimezone().isoformat())
        for n,ms in [("bad",0),("backup",90),("other",50)]:
            live[n] = dict(extra={"url":dict(history=[sample(ms),sample(ms)])})
        api = Mock()
        api.snapshot.return_value = live
        self.assertTrue(a.failed_baseline(live,"bad"))
        r.guard_regions(api,live)
        api._write.assert_called_once_with(region,"backup")
        live[region]["now"]="bad"
        live["backup"]["extra"]["url"]["history"]=[sample(0),sample(0)]
        r.guard_regions(api,live)
        api._write.assert_called_with(a.PARENT,a.POOL)
        live[a.PARENT]["now"]=region
        live["bad"]["extra"]["url"]["history"]=[sample(80),sample(0)]
        api.reset_mock()
        r.guard_regions(api,live)
        api._write.assert_not_called()

    @unittest.skipUnless(os.getenv("FLOW_TEST_CORE"),"optional Mihomo binary")
    def test_region_cycle(self):
        (self.root/"policy.json").write_text(json.dumps({"ai_regions":["e"],"default_proxy":True}))
        self.start_core()
        manager = r.Integration(self.api,self.root,remote=True)
        worker = a.Optimizer(self.api,self.root,"auto",manager)
        self.assertRaises(a.SetupError,worker._context)
        worker._context()
        self.api.set_preference("all",a.POOL,"west")
        self.assertEqual(a.leaf_of(self.api.snapshot(),a.PARENT),"west")
        self.api.set_preference("all",r.REGION+"e",a.POOL)
        worker.toggle(False)
        self.assertFalse(r.MANAGED.intersection(self.api.snapshot()))

    def test_standalone(self):
        live = {"outside":{"type":"Http"}, "x":{"type":"Vmess"}, "direct":{"type":"Direct"},
                "A":{"all":["x","B"]}, "B":{"all":["A","x","direct"]}}
        self.assertEqual(a.candidates(live,"A"),["x"])
        self.assertRaises(a.SetupError,a.candidates,live,"unknown")
        api = Mock()
        api.snapshot.return_value = live
        api.probe.return_value = 30
        worker = a.Optimizer(api,self.root,"observe")
        worker.source = "A"
        worker.update()
        self.assertEqual(len(worker.view["nodes"]),1)
        self.assertEqual(worker.view["services"][0]["passed"],1)
        api.select.assert_not_called()
        self.assertRaises(ValueError,worker.change,"all",None,"x")

    def test_provider_and_no_write(self):
        doc = yaml.safe_load(self.path.read_text())
        doc.pop("proxies")
        doc["proxy-providers"] = {"user":dict(type="file",path="./data.yaml")}
        out,_,_ = r.render(yaml.safe_dump(doc),{})
        self.assertTrue(all(g["use"]==["user"] for g in out["proxy-groups"][1:]))
        self.api.request = Mock()
        manager = r.Integration(self.api,self.root)
        self.assertRaises(a.SetupError, manager.ensure, {a.POOL:{}})
        self.api.request.assert_not_called()

    @unittest.skipUnless(os.getenv("FLOW_TEST_CORE"),"optional Mihomo binary")
    def test_provider_mihomo(self):
        doc = yaml.safe_load(self.path.read_text())
        (self.root/"nodes.yaml").write_text(yaml.safe_dump(dict(proxies=doc.pop("proxies"))))
        doc["proxy-providers"]={"user":{"type":"file","path":"./nodes.yaml"}}
        doc["proxy-groups"]=[dict(name="Original",type="select",use=["user"])]
        self.path.write_text(yaml.safe_dump(doc))
        self.start_core()
        manager = r.Integration(self.api,self.root)
        worker = a.Optimizer(self.api,self.root,"auto",manager)
        self.assertRaises(a.SetupError,worker._context)
        self.assertEqual(set(worker._context()[1]),{"east","west"})
        url="http://127.0.0.1:1/test"
        self.assertRaises(a.ProbeFailure,self.api.probe,"east",url,"204")
        self.assertIn(url,self.api.snapshot()["east"]["extra"])
        worker.toggle(False)
        self.assertFalse(r.MANAGED.intersection(self.api.snapshot()))

    @unittest.skipUnless(os.getenv("FLOW_TEST_CORE"),"optional Mihomo binary")
    def test_real_mihomo(self):
        original = self.start_core()
        self.verify_cycle(original)

    def start_core(self):
        proc = subprocess.Popen([os.environ["FLOW_TEST_CORE"],"-d",str(self.root),"-f",str(self.path)],
                                stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        self.addCleanup(proc.wait,5)
        self.addCleanup(proc.terminate)
        for _ in range(80):
            try:
                original = self.api.snapshot()
                break
            except OSError:
                time.sleep(.1)
        else:
            self.fail("fixture not started")
        return original

    @unittest.skipUnless(os.getenv("FLOW_TEST_CORE"),"optional Mihomo binary")
    def test_nas_full(self):
        original = self.start_core()
        with patch.object(r, "UCI", self.root/"not-mounted"), patch.dict(os.environ, {"FLOW_RUNTIME_PROFILE":"profile.yaml"}):
            self.verify_cycle(original,remote=True)

    def test_nas_fail_closed(self):
        manager = r.Integration(self.api,self.root,remote=True)
        self.assertEqual(manager.source()[-1],self.path)
        (self.root/"second.yaml").write_text("mode: rule")
        self.assertRaises(a.SetupError, manager.source)
        with patch.dict(os.environ, {"FLOW_RUNTIME_PROFILE":"../profile.yaml"}):
            self.assertRaises(a.SetupError, manager.source)
        self.api.request = Mock()
        self.assertRaises(a.SetupError,manager.verify,dict(secret="incorrect"),{})
        self.api.request.assert_not_called()

    def verify_cycle(self, original,remote=False):
        manager = r.Integration(self.api,self.root,remote=remote)
        worker = a.Optimizer(self.api,self.root,"auto",manager)
        manager.push = Mock(wraps=manager.push)
        self.assertRaises(a.SetupError, worker._context)
        _, pool, _ = worker._context()
        self.assertEqual(set(pool),{"east","west"})
        worker._context()
        self.assertEqual(manager.push.call_count,1)
        self.assertIn(r.GENERAL, self.api.snapshot())
        self.api.set_preference("all",a.POOL,"east")
        self.api.set_preference("all","east",a.POOL)
        self.assertTrue(any(x["proxy"]==a.PREFIX+"Claude" for x in self.api.request("/rules")["rules"]))
        resumed = r.Integration(self.api,self.root,remote=remote)
        self.assertRaises(a.SetupError,resumed.ensure,self.api.snapshot())
        resumed.ensure(self.api.snapshot())
        self.path.write_text(fixture(self.port,"new"))
        self.api.request("/configs?force=true",{"payload":self.path.read_text()})
        self.assertRaises(a.SetupError,worker._context)
        self.assertRaises(a.SetupError,worker._context)
        manager.next_put = 0
        self.assertEqual(set(worker._context()[1]),{"east","new"})
        self.assertEqual(manager.push.call_count,2)
        worker.toggle(False)
        self.assertEqual(worker.public_view()["mode"],"disabled")
        self.assertFalse(r.Integration(self.api,self.root).enabled)
        self.assertFalse(worker.healthy())
        worker.update()
        self.assertEqual(set(self.api.snapshot()),set(original)-{"west"}|{"new"})
        self.assertEqual(self.api.request("/rules")["rules"][-1]["proxy"],"Original")
        self.assertEqual(fixture(self.port,"new"),self.path.read_text())
        worker.toggle(True)
        manager.next_put = 0
        self.assertRaises(a.SetupError,worker._context)
        worker._context()
        self.assertTrue(r.MANAGED.issubset(self.api.snapshot()))
        worker.toggle(False)
        self.assertFalse(r.MANAGED.intersection(self.api.snapshot()))


    def anytls_fixture(self):
        doc = yaml.safe_load(self.path.read_text())
        node = {"name":"east","type":"anytls","server":"127.0.0.1","port":1,"password":"dummy",
                "sni":"origin.invalid","skip-cert-verify":False}
        doc["proxies"][0]=node
        self.path.write_text(yaml.safe_dump(doc))
        return doc

    def finish_batch(self, compat):
        for f in compat.batch["jobs"].values():
            f.result(timeout=10)
        compat.tick({})

    def test_anytls_scope_and_renewal(self):
        doc = self.anytls_fixture()
        node = doc["proxies"][0]
        c = anytls.Compatibility(self.root, self.api)
        self.assertEqual(c.mode, "observe")
        probe = Mock(side_effect=lambda n, u: int(n.startswith("relaxed-")))
        self.api.compat_probe = probe
        observed = copy.deepcopy(doc)
        c.activate(c.plan(observed))
        self.assertEqual(observed["proxies"], doc["proxies"])
        self.assertEqual(len(observed["proxy-providers"][a.COMPAT_PROVIDER]["payload"]), 2)
        c.tick({})
        self.finish_batch(c)
        self.assertEqual(probe.call_count, 6)
        self.assertEqual(c.view()["groups"]["failed"], ["east"])
        c.save("auto")
        c.activate(c.plan(copy.deepcopy(doc)))
        c.tick({})
        self.finish_batch(c)
        self.assertEqual(c.revision, 1)
        c = anytls.Compatibility(self.root, self.api)
        changed = [dict(node, **kw) for kw in (
            dict(port=2), dict(type="vless"), dict(password="changed"), dict(server="another.invalid"),
            dict(sni="updated.invalid"), dict(fingerprint="pinned"), {"skip-cert-verify":True})]
        before = copy.deepcopy(changed)
        updated = dict(proxies=[dict(node, name="renamed"), *changed])
        c.activate(c.plan(updated))
        self.assertEqual(updated["proxies"][0]["sni"], c.sni)
        self.assertTrue(updated["proxies"][0]["skip-cert-verify"])
        self.assertEqual(changed, before)
        self.assertEqual(len(c.nodes), 5)
        c.tick({})
        self.assertEqual(len(c.batch["jobs"]), 4)
        self.finish_batch(c)
        self.assertNotIn("dummy", c.state.read_text())
        c.activate(c.plan(dict(proxies=[dict(node, port=2)])))
        self.assertEqual(len(c.rows), 1)

    def test_anytls_priority_and_failures(self):
        c = anytls.Compatibility(self.root, self.api)
        stop = threading.Event()
        for success, expected, count in [
                ("original", "original", 3), ("sni", "sni", 6), ("relaxed", "relaxed", 9),
                ("none", "failed", 9)]:
            self.api.compat_probe = Mock(side_effect=lambda n, u: int(n.startswith(success)))
            row = c.compare("test", "auto", stop)
            self.assertEqual(row["result"], expected)
            self.assertEqual(self.api.compat_probe.call_count, count)
        self.api.compat_probe = Mock(side_effect=[0, 1, 0])
        self.assertEqual(c.compare("test", "auto", stop)["result"], "unstable")
        for error in (OSError(), a.ProbeFailure("missing")):
            self.api.compat_probe = Mock(side_effect=error)
            self.assertIsNone(c.compare("test", "auto", stop))
        stop.set()
        self.assertIsNone(c.compare("test", "auto", stop))

    def test_anytls_cadence_and_cancellation(self):
        c = anytls.Compatibility(self.root, self.api)
        doc = self.anytls_fixture()
        c.activate(c.plan(copy.deepcopy(doc)))
        key = next(iter(c.nodes))
        c.rows[key] = dict(mode="observe", result="failed", at=1)
        self.assertFalse(c.due(key, 3600, {}))
        self.assertTrue(c.due(key, 3601, {}))
        c.rows[key]["result"] = "original"
        self.assertFalse(c.due(key, 3601, {}))
        self.assertTrue(c.due(key, 86401, {}))
        self.api.compat_probe = Mock(return_value=1)
        c.tick({})
        batch = c.batch
        c.save("off")
        self.assertTrue(batch["stop"].is_set())
        self.assertFalse(c.batch)
        c.activate(c.plan(doc))
        self.assertNotIn("proxy-providers", doc)
        c.tick({})
        self.assertFalse(c.batch)

    def test_anytls_scope_groups_and_inline(self):
        c = anytls.Compatibility(self.root, self.api)
        doc = self.anytls_fixture()
        doc["proxy-groups"][0]["include-all"] = True
        c.activate(c.plan(doc))
        self.assertTrue(c.warning)
        self.assertNotIn("proxy-providers", doc)
        inline = {"proxy-providers":{"source":{"type":"inline","payload":doc["proxies"]}}}
        c.activate(c.plan(inline))
        self.assertEqual(len(c.nodes), 1)
        self.assertTrue(a.COMPAT_PROVIDER in inline["proxy-providers"])

    @unittest.skipUnless(os.getenv("FLOW_TEST_CORE"),"optional Mihomo binary")
    def test_anytls_toggle_real_core(self):
        doc = self.anytls_fixture()
        self.start_core()
        manager = r.Integration(self.api, self.root)
        worker = a.Optimizer(self.api, self.root, "auto", manager)
        manager.push = Mock(wraps=manager.push)
        self.api.compat_probe = Mock(side_effect=lambda n, u:int(n.startswith("relaxed")))
        self.assertRaises(a.SetupError, worker._context)
        worker._context()
        self.finish_batch(manager.anytls)
        self.assertEqual(manager.anytls.mode, "observe")
        for mode in ["auto", "off", "observe", "auto"]:
            worker.view["updated"] = time.time()
            result = worker.change_anytls(mode)
            self.assertEqual(result["anytls"]["mode"], mode)
            if manager.anytls.batch:
                self.finish_batch(manager.anytls)
            manager.next_put = 0
            if mode == "auto":
                self.assertRaises(a.SetupError, worker._context)
                worker._context()
            loaded = yaml.safe_load(manager.push.call_args.args[0])
            self.assertEqual(loaded["proxies"][0]["skip-cert-verify"], mode == "auto")
            self.assertEqual(loaded["proxies"][1], doc["proxies"][1])
            self.assertEqual(r.Integration(self.api, self.root).anytls.mode, mode)
            live = self.api.snapshot()
            self.assertFalse(any("-" in name and len(name.split("-")[-1]) == 24 for name in live))
            self.assertEqual(set(live[a.POOL]["all"]), {"east","west"})
            self.assertEqual(a.COMPAT_PROVIDER in self.api.request("/providers/proxies")["providers"], mode != "off")
        # A daily recheck can restore the original without operator intervention.
        self.api.compat_probe = Mock(return_value=1)
        for row in manager.anytls.rows.values():
            row["at"] = 0
        worker._context()
        self.finish_batch(manager.anytls)
        manager.next_put = 0
        self.assertRaises(a.SetupError, worker._context)
        worker._context()
        self.assertEqual(yaml.safe_load(manager.push.call_args.args[0])["proxies"], doc["proxies"])
        worker.toggle(False)
        self.assertEqual(yaml.safe_load(manager.push.call_args.args[0]), doc)
        self.assertNotIn(a.COMPAT_PROVIDER, self.api.request("/providers/proxies")["providers"])
        self.assertEqual(yaml.safe_load(self.path.read_text()), doc)
        self.assertRaises(ValueError, worker.change_anytls, "off")

    @unittest.skipUnless(os.getenv("FLOW_TEST_CORE"), "optional Mihomo binary")
    def test_anytls_auto_on_subscription_reload(self):
        # Real config load + provider creation. Synthetic network outcomes.
        doc = self.anytls_fixture()
        self.start_core()
        mgr = r.Integration(self.api, self.root, remote=True)
        mgr.anytls.save("auto")
        worker = a.Optimizer(self.api, self.root, "auto", mgr)
        mgr.push = Mock(wraps=mgr.push)
        self.api.compat_probe = Mock(side_effect=lambda n, u: int(n.startswith("relaxed")))
        def reconcile():
            mgr.next_put = 0
            self.assertRaises(a.SetupError, worker._context)
            worker._context()
            return yaml.safe_load(mgr.push.call_args.args[0])

        self.assertEqual(reconcile()["proxies"], doc["proxies"])
        self.finish_batch(mgr.anytls)
        self.assertTrue(reconcile()["proxies"][0]["skip-cert-verify"])
        doc["proxies"][0]["password"] = "rotated"
        doc["proxies"].append(dict(doc["proxies"][0], name="extra", port=2))
        self.path.write_text(yaml.safe_dump(doc))
        self.api.request("/configs?force=true", {"payload": self.path.read_text()})
        new_key = mgr.anytls.identity(doc["proxies"][2])
        self.api.compat_probe = Mock(side_effect=lambda n, u: int(n == "sni-" + new_key[:24]))
        self.assertEqual(reconcile()["proxies"], doc["proxies"])
        self.assertEqual(len(mgr.anytls.batch["jobs"]), 2)
        self.finish_batch(mgr.anytls)
        loaded = reconcile()
        self.assertEqual(loaded["proxies"][:2], doc["proxies"][:2])
        self.assertEqual(loaded["proxies"][2], dict(doc["proxies"][2], sni=mgr.anytls.sni))
        self.assertEqual(mgr.anytls.view()["relaxed"], 0)
        worker._context()
        self.assertEqual(mgr.push.call_count, 4)
        worker.toggle(False)
        self.assertEqual(yaml.safe_load(mgr.push.call_args.args[0]), doc)
        self.assertEqual(yaml.safe_load(self.path.read_text()), doc)
