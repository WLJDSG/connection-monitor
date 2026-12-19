"""AnyTLS comparisons on a dedicated Mihomo inline provider, outside routing groups."""
import hashlib
import hmac
import json
import os
import re
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from urllib.error import HTTPError

import ai_routes as a

URLS = (a.BASE_URL, "https://cp.cloudflare.com/generate_204", a.BASE_URL)
MODES = ("off", "observe", "auto")
VARIANTS = ("original", "sni", "relaxed")
HOURLY = 3600
DAILY = 86400


def write(path, data):
    with tempfile.NamedTemporaryFile(mode="w", dir=path.parent, delete=False) as out:
        json.dump(data, out, separators=(",", ":"))
        out.flush()
        os.fsync(out.fileno())
    os.replace(out.name, path)


def read(path):
    try:
        data = json.loads(path.read_bytes())
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


class Compatibility:
    def __init__(self, directory, api):
        self.api = api
        self.choice = directory / "anytls-mode.json"
        self.state = directory / "anytls-state.json"
        self.mode = read(self.choice).get("mode", os.getenv("FLOW_ANYTLS_MODE", "observe"))
        if self.mode not in MODES:
            self.mode = "off"
        self.sni = os.getenv("FLOW_ANYTLS_SNI", "www.microsoft.com")
        self.rows = read(self.state)
        self.nodes = {}
        self.applied = {}
        self.total = self.revision = 0
        self.warning = ""
        self.unsupported = False
        self.batch = None
        self.retry = 0

    def identity(self, node):
        # Names can change without changing the actual endpoint. Bind decisions
        # to every other field, the chosen alternative and this installation.
        values = {k: v for k, v in node.items() if k != "name"}
        raw = json.dumps([self.sni, values], sort_keys=True, default=str).encode()
        return hmac.new(self.api.key.encode(), raw, hashlib.sha256).hexdigest()

    def cancel(self):
        if self.batch:
            self.batch["stop"].set()
            self.batch = None

    def save(self, mode):
        if mode not in MODES:
            raise ValueError("Invalid mode")
        write(self.choice, {"mode": mode})
        self.cancel()
        self.mode = mode
        self.unsupported = False
        self.retry = 0

    def decision(self, key):
        row = self.rows.get(key)
        if not isinstance(row, dict) or self.mode != "auto":
            return "original"
        if (row.get("result") in ("sni", "relaxed") and row.get("mode") == "auto"
                and type(row.get("at")) is int and 0 <= time.time() - row["at"] < 2 * DAILY):
            return row["result"]
        return "original"

    def plan(self, doc):
        """Render from an unmodified source. Publish inventory only after validation."""
        providers = doc.get("proxy-providers") or {}
        entries = list(doc.get("proxies") or [])
        for p in providers.values():
            if p.get("type") == "inline" and not p.get("override"):
                entries.extend(p.get("payload") or [])
        targets = [p for p in entries if isinstance(p, dict) and str(p.get("type")).lower() == "anytls"]
        total = len(targets)
        warning = ""
        if self.mode == "off" or not total:
            return total, {}, {}, warning
        if self.unsupported:
            warning = "内核不支持独立探测，已暂停兼容检测"
        elif (a.COMPAT_PROVIDER in providers or
              any(g.get("include-all") or g.get("include-all-providers")
                  for g in doc.get("proxy-groups", []))):
            warning = "提供者名称冲突或分组自动收录所有提供者，已暂停兼容检测"
        elif not re.fullmatch(r"(?=.{1,253}$)[a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)+", self.sni):
            warning = "请检查 FLOW_ANYTLS_SNI"
        if warning:
            return total, {}, {}, warning
        nodes, applied, copies = {}, {}, []
        for node in targets:
            if (node.get("skip-cert-verify", False) is not False or
                    not all(node.get(k) for k in ("server", "port", "password", "name")) or
                    any(node.get(k) for k in ("fingerprint", "certificate", "private-key", "dialer-proxy"))):
                continue
            key = self.identity(node)
            if key not in nodes:
                nodes[key] = []
                for variant in VARIANTS:
                    if variant == "relaxed" and self.mode != "auto":
                        continue
                    copy = dict(node, name=variant + "-" + key[:24])
                    if variant != "original":
                        copy["sni"] = self.sni
                    if variant == "relaxed":
                        copy["skip-cert-verify"] = True
                    copies.append(copy)
            nodes[key].append(node["name"])
            action = self.decision(key)
            if action != "original":
                node["sni"] = self.sni
                if action == "relaxed":
                    node["skip-cert-verify"] = True
                applied[key] = action
        if copies:
            if not providers:
                doc["proxy-providers"] = providers
            providers[a.COMPAT_PROVIDER] = {"type": "inline", "payload": copies,
                                            "health-check": {"enable": False}}
        return total, nodes, applied, warning

    def activate(self, plan):
        self.cancel()
        self.total, self.nodes, self.applied, self.warning = plan
        if self.mode != "off" and not self.warning and self.rows.keys() - self.nodes.keys():
            self.rows = {k: v for k, v in self.rows.items() if k in self.nodes}
            write(self.state, self.rows)

    def due(self, key, now, live):
        row = self.rows.get(key)
        if not isinstance(row, dict) or row.get("mode") != self.mode or row.get("seed"):
            return True
        at = row.get("at")
        if type(at) not in (int, float) or not 0 <= now - at < DAILY:
            return True
        if now - at < HOURLY:
            return False
        if row.get("result") not in VARIANTS:
            return True
        url = live.get(a.POOL, {}).get("testUrl")
        for name in self.nodes[key]:
            recent = live.get(name, {}).get("extra", {}).get(url, {}).get("history", [])[-2:]
            if len(recent) == 2 and not any(x.get("delay") for x in recent):
                return True
        return False

    def compare(self, key, mode, stop):
        counts = {}
        for variant in VARIANTS:
            if variant == "relaxed" and mode != "auto":
                break
            hits = 0
            for url in URLS:
                if stop.is_set():
                    return None
                try:
                    hits += int(self.api.compat_probe(variant + "-" + key[:24], url) > 0)
                except a.ProbeFailure as exc:
                    if str(exc) not in ("network", "timeout"):
                        return None
                except (HTTPError, OSError, LookupError, ValueError, TypeError):
                    # A controller or provider error is not proof of a bad node.
                    return None
            counts[variant] = hits
            if hits >= 2:
                return dict(at=int(time.time()), mode=mode, result=variant, counts=counts)
            if hits:
                # A sporadic success is insufficient evidence to weaken TLS.
                return dict(at=int(time.time()), mode=mode, result="unstable", counts=counts)
        return dict(at=int(time.time()), mode=mode, result="failed", counts=counts)

    def tick(self, live):
        """Called serially by the optimizer. Worker threads never publish or reload."""
        now = int(time.time())
        if self.batch:
            jobs = self.batch["jobs"]
            if not all(f.done() for f in jobs.values()):
                return
            self.batch = None
            rows = dict(self.rows)
            self.warning = ""
            for key, future in jobs.items():
                result = None if future.exception() else future.result()
                if not result:
                    self.warning = "部分检测未完成，保留上次结果，稍后重试"
                    self.retry = now + 300
                    continue
                rows[key] = result
            write(self.state, rows)
            self.rows = rows
            if any(self.decision(k) != self.applied.get(k, "original") for k in self.nodes):
                self.revision += 1
            return
        if not self.nodes or now < self.retry:
            return
        due = [k for k in self.nodes if self.due(k, now, live)]
        if due:
            stop = threading.Event()
            pool = ThreadPoolExecutor(max_workers=4, thread_name_prefix="compat")
            jobs = {k: pool.submit(self.compare, k, self.mode, stop) for k in due}
            pool.shutdown(wait=False)
            self.batch = {"stop": stop, "jobs": jobs}

    def view(self):
        groups = {k: [] for k in (*VARIANTS, "failed", "unstable", "pending")}
        times = []
        for key, names in self.nodes.items():
            row = self.rows.get(key)
            status = "pending"
            if isinstance(row, dict) and row.get("mode") == self.mode and row.get("result") in groups:
                status = row["result"]
                if type(row.get("at")) is int:
                    times.append(row["at"])
            groups[status].extend(names)
        batch = self.batch
        jobs = batch["jobs"] if batch else {}
        return dict(mode=self.mode, total=self.total, groups=groups, warning=self.warning,
                    queued=any(self.decision(k) != self.applied.get(k, "original") for k in self.nodes),
                    eligible=sum(map(len, self.nodes.values())), last=max(times, default=0),
                    running=len(jobs), done=sum(f.done() for f in jobs.values()),
                    applied=sum(len(self.nodes[k]) for k in self.applied),
                    relaxed=sum(len(self.nodes[k]) for k, v in self.applied.items() if v == "relaxed"))
