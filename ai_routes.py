"""Outbound selection using the existing authenticated Mihomo control plane."""
import json
import logging
import os
import re
import threading
import time
from concurrent.futures import ThreadPoolExecutor, wait, FIRST_COMPLETED
from datetime import datetime
from statistics import median
from urllib.error import HTTPError
from urllib.parse import quote, urlencode
from urllib.request import Request

NAMESPACE = os.getenv("FLOW_AI_NAMESPACE") or "Flow"
PREFIX = NAMESPACE + " · "
COMPAT_PROVIDER = "flow-anytls-probes-v1"
PARENT = os.getenv("FLOW_AI_PARENT") or PREFIX + "AI"
POOL = os.getenv("FLOW_AI_POOL") or PREFIX + "Auto"
PREFERENCE = (os.getenv("FLOW_AI_PREFERENCE") or PREFIX + "Manual") + " · "
BASE_URL = "https://www.google.com/generate_204"
# HEAD only. No account, cookies, API keys, model requests or user content.
CHECKS = {
    "OpenAI": (("https://chatgpt.com/", "200"), ("https://api.openai.com/v1/models", "401")),
    "Gemini": (("https://gemini.google.com/app", "200"),),
    "Claude": (("https://claude.ai/login", "200"), ("https://api.anthropic.com/v1/models", "405")),
}
SLACK = 50
SLACK_RATIO = 0.20
SWITCH_COOLDOWN = 1800
FAIL_STREAK = 2
BATCH = 600
FULL = 3600
TOP = 20
FRESH = FULL + 600
ACTIVE = 60
WORKERS = 6
HEARTBEAT = 150


def stamp(item):
    return int(datetime.fromisoformat(re.sub(r"\.\d+", "", item["time"]).replace("Z", "+00:00")).timestamp())


class SetupError(Exception):
    """Fixed, safe to display setup messages only."""


def region_members(live):
    # Exclude the automatic pool itself from the manual reachability check.
    return {g: live[g]["all"] for g in live.get(PARENT, {}).get("all", [])[1:]
            if live.get(g, {}).get("type") == "Selector" and live[g].get("all")}


def failed_baseline(live, node):
    group = live.get(POOL, {})
    history = live.get(node, {}).get("extra", {}).get(group.get("testUrl"), {}).get("history", [])
    return (len(history) >= 2 and all(x["delay"] == 0 and 0 <= time.time()-stamp(x) < 600
                                      for x in history[-2:]))


def validate_groups(live):
    pool = live.get(POOL, {})
    nodes = set(pool.get("all", []))
    master = live.get(PARENT, {})
    if (pool.get("type") != "URLTest" or not pool.get("testUrl") or not nodes or
            master.get("type") != "Selector" or master.get("all", [])[:1] != [POOL] or
            not nodes.issubset(set(master.get("all", [])).union(*region_members(live).values()))):
        raise SetupError("未找到匹配的 AI 分组，请检查接管配置或使用仅检测模式")
    for s in CHECKS:
        for group, first in [(PREFIX+s, PARENT), (PREFERENCE+s, POOL)]:
            obj = live.get(group, {})
            if (obj.get("type") != "Selector" or obj.get("all", [])[:1] != [first] or
                    set(obj["all"]) != nodes | {first} or obj.get("now") not in obj["all"]):
                raise SetupError("AI 分组成员不一致，已暂停切换。请检查订阅和分组映射")


def candidates(live, root=""):
    if root and "all" not in live.get(root, {}):
        raise SetupError("未找到指定的检测分组，请核对 FLOW_AI_SOURCE")
    todo = [root] if root else list(live)
    seen, names = set(), []
    while todo:
        n = todo.pop()
        if n in seen or n not in live:
            continue
        seen.add(n)
        info = live[n]
        if "all" in info:
            todo.extend(info["all"])
        elif info.get("type", "").lower() not in {
                "direct", "reject", "rejectdrop", "reject-drop", "compatible", "pass", "passrule", "dns", ""}:
            names.append(n)
    if not names:
        raise SetupError("没有发现可检测的代理节点，请检查订阅是否已加载")
    return sorted(names)


def read_pool(proxies, now):
    group = proxies[POOL]
    result = {}
    for name in group["all"]:
        info = proxies.get(name, {})
        if "all" in info or not info or name in ("DIRECT", "REJECT"):
            continue
        history = info.get("extra", {}).get(group["testUrl"], {}).get("history", [])
        recent = [item["delay"] for item in history[-5:] if -15 <= now - stamp(item) < 1050]
        ready = bool(recent and now - stamp(history[-1]) < 420)
        result[name] = dict(delays=recent, ready=ready,
                            ms=round(median([x for x in recent if x])) if ready and recent[-1] else 0)
    return result


def improvement_needed(current_ms):
    return max(SLACK, round(current_ms * SLACK_RATIO))


def sample_ms(row, api_fallback=False):
    if not isinstance(row, dict):
        return 0
    if row.get("ms"):
        return row["ms"]
    if api_fallback:
        checks = row.get("checks") or ()
        if len(checks) > 1 and checks[1]:
            return checks[1]
    return 0


def score(history, now, api_fallback=False):
    if not history:
        return None
    latest = sample_ms(history[-1], api_fallback)
    if not latest or not 0 <= now - history[-1]["at"] <= FRESH:
        return None
    vals = [ms for h in history if (ms := sample_ms(h, api_fallback)) and 0 <= now - h["at"] <= FRESH]
    return round(median(vals)) if vals else None


def has_grace(history, pool_entry, now, api_fallback=False):
    """Allow transient failed checks (fewer than FAIL_STREAK) on the active exit before failing over."""
    if not history or not (pool_entry and pool_entry.get("ms")):
        return False
    streak = 0
    for row in reversed(history):
        if not 0 <= now - row["at"] <= FRESH:
            return False
        if sample_ms(row, api_fallback):
            return 0 < streak < FAIL_STREAK
        streak += 1
        if streak >= FAIL_STREAK:
            return False
    return False


def leaf_of(live, name):
    for _ in range(5):
        edge = live.get(name, {}).get("now")
        if not edge:
            break
        name = edge
    return name


def choose(pool, samples, current, now, compare=True, api_fallback=False):
    ranked = []
    for name, history in samples.items():
        value = score(history, now, api_fallback=api_fallback)
        if value and pool.get(name, {}).get("ms"):
            ranked.append((value, name))
    if not ranked:
        return PARENT, "没有最近通过全部检查的候选，跟随原生分组", {}
    best, target = min(ranked)
    scores = {n: ms for ms, n in ranked}
    if current in scores:
        diff = scores[current] - best
        need = improvement_needed(scores[current])
        if not compare and diff > need:
            return current, "等待同轮复测后比较延迟", scores
        if diff <= need:
            return current, "当前最快" if not diff else f"仅快 {diff} ms（未超阈值 {need} ms），保留当前出口", scores
        return target, f"目标服务探测快 {diff} ms", scores
    return target, "首次选优" if current == PARENT else "旧出口未通过复检或已下线", scores


class ProbeFailure(Exception):
    """Only these local codes are exposed to the UI."""


class Controller:
    def __init__(self, base, key, opener):
        self.base, self.key, self.opener = base, key, opener
        self.providers = {}
        self.include_providers = False

    def request(self, path, body=None):
        data = json.dumps(body).encode() if body is not None else None
        req = Request(self.base + path, data=data, method="PUT" if data is not None else "GET", headers={
            "Authorization": "Bearer " + self.key, "Content-Type": "application/json"})
        with self.opener.open(req, timeout=35 if path.startswith("/configs?") else 6) as response:
            return json.loads(response.read() or b"{}")

    def snapshot(self):
        live = self.request("/proxies")["proxies"]
        paths = {}
        if self.include_providers or any(n not in live for x in live.values() for n in x.get("all", [])):
            for provider, data in self.request("/providers/proxies")["providers"].items():
                if (data.get("vehicleType") == "Compatible" or
                        (provider == COMPAT_PROVIDER and data.get("vehicleType") == "Inline" and
                         all(re.fullmatch(r"(original|sni|relaxed)-[a-f0-9]{24}", x["name"])
                             for x in data.get("proxies", [])))):
                    continue
                for item in data.get("proxies") or []:
                    name = item["name"]
                    if name in live:
                        raise SetupError("不同来源的节点重名，请在提供者配置添加名称前缀")
                    paths[name] = "/providers/proxies/" + quote(provider, safe="") + "/"
                    live[name] = item
        self.providers = paths
        return live

    def compat_probe(self, name, url):
        return self._probe(name, url, "204", "/providers/proxies/" + COMPAT_PROVIDER + "/")

    def probe(self, name, url, expected):
        return self._probe(name, url, expected, self.providers.get(name))

    def _probe(self, name, url, expected, provider):
        path = (provider or "/proxies/") + quote(name, safe="")
        query = urlencode(dict(url=url, expected=expected, timeout=3000))
        start = int(time.time())
        try:
            self.request(path + ("/healthcheck?" if provider else "/delay?") + query)
        except HTTPError as exc:
            if exc.code in (503, 504):
                raise ProbeFailure("timeout" if exc.code == 504 else "network") from None
            raise
        # The delay endpoint can return a positive delay for a rejected status.
        state = self.request(path).get("extra", {}).get(url, {})
        history = state.get("history", [])
        if not history or stamp(history[-1]) < start - 5:
            raise ProbeFailure("missing")
        if not state.get("alive"):
            return 0
        return history[-1]["delay"]

    def set_preference(self, service, expected, target):
        if service != "all" and service not in CHECKS:
            raise ValueError("unknown service")
        name = PARENT if service == "all" else PREFERENCE + service
        live = self.snapshot()
        validate_groups(live)
        group = live[name]
        if (service == "all" and target in live[POOL]["all"] and target not in group["all"]
                and group["now"] == expected):
            matches = [g for g, members in region_members(live).items() if target in members]
            if len(matches) != 1:
                raise ValueError("missing or ambiguous region")
            region = matches[0]
            previous = live[region]["now"]
            if previous != target:
                self._write(region, target)
            if expected != region:
                try:
                    if self.snapshot()[PARENT]["now"] != expected:
                        raise ValueError("global selection changed")
                    self._write(PARENT, region)
                except Exception:
                    current = self.snapshot()
                    if (previous != target and current[region]["now"] == target
                            and current[PARENT]["now"] != region):
                        self._write(region, previous)
                    raise
            return
        if (group.get("type") != "Selector" or group["now"] != expected or
                target not in group["all"] or
                (target != POOL and target not in live[POOL]["all"])):
            raise ValueError("stale or invalid option")
        if service != "all" and live[PARENT]["now"] != POOL:
            raise ValueError("global override")
        self._write(name, target)

    def _write(self, name, target):
        path = "/proxies/" + quote(name, safe="")
        self.request(path, {"name": target})
        if self.request(path)["now"] != target:
            raise RuntimeError("verification failed")

    def select(self, service, old, target, manual, preference=POOL):
        if service not in CHECKS:
            raise ValueError("unmanaged group")
        name = PREFIX + service
        live = self.snapshot()
        validate_groups(live)
        group = live[name]
        if (live[PREFERENCE + service]["now"] != preference or
                (not manual and preference != POOL and target != preference and
                 not (target == PARENT and region_members(live) and failed_baseline(live, preference))) or
                group.get("type") != "Selector" or group["now"] != old or
                (live[PARENT]["now"] != POOL) != manual or target not in group["all"] or
                (target != PARENT and (manual or target not in live[POOL]["all"]))):
            raise RuntimeError("selection changed")
        self._write(name, target)


class RemotePause:
    """Optional pause for a remote deployment with already provisioned selectors."""
    can_restore = False

    def __init__(self, client, directory):
        self.api = client
        self.path = directory / "ai-paused.json"
        state = json.loads(self.path.read_text()) if self.path.exists() else {}
        self.enabled = not state.get("paused")
        self.unverified = state.get("unverified", False)

    @property
    def status(self):
        return ("仅管理 AI 出口，路由器保留原有覆写" if self.enabled else
                "自动出口交还路由器，保留手动固定和已有覆写" if not self.unverified else "暂停后回退结果待核对")

    def ensure(self, live):
        if not self.enabled:
            raise SetupError("选优已暂停")
        validate_groups(live)

    def persist(self, enabled, unverified):
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps(dict(paused=not enabled, unverified=unverified)))
        os.replace(tmp, self.path)
        self.enabled, self.unverified = enabled, unverified

    def toggle(self, enabled):
        self.persist(enabled, not enabled)
        if enabled:
            return
        live = self.api.snapshot()
        validate_groups(live)
        manual = live[PARENT]["now"] != POOL
        for service in CHECKS:
            old = live[PREFIX+service]["now"]
            preference = live[PREFERENCE+service]["now"]
            if old != PARENT and (manual or preference == POOL):
                self.api.select(service, old, PARENT, manual, preference)
        self.persist(False, False)


class Optimizer:
    def __init__(self, controller, directory, mode, router=None):
        self.lock = threading.Lock()
        self.api = controller
        self.api.include_providers = mode == "observe" or bool(router and router.can_restore)
        self.mode = mode
        self.router = router
        self.source = os.getenv("FLOW_AI_SOURCE", "")
        self.basic, self.baseline = 0, {}
        self.path = directory / "ai-routes.json"
        self.view = {"mode": mode, "services": [], "nodes": [], "events": [], "updated": 0}
        self.events = []
        self.samples = {s: {} for s in CHECKS}
        self.batch = self.full = self.completed = 0
        self.last_saved = 0
        self.scan = None
        self.generation = 0
        self.members = set()
        self.latest = {}
        self.last_switch = {}
        try:
            saved = json.loads(self.path.read_text())
            self.events = saved["events"][:40]
            if 0 <= time.time() - saved["at"] < FRESH:
                self.samples = {s: saved["samples"].get(s, {}) for s in CHECKS}
                self.basic = saved.get("basic", 0)
                self.baseline = saved.get("baseline", {})
                self.latest = saved.get("latest", {})
                self.members = set(saved.get("members", []))
                self.batch = saved.get("batch", 0)
                self.full = saved.get("full", 0)
                self.completed = saved.get("completed", 0)
                self.last_switch = {
                    s: int(ts) for s, ts in saved.get("last_switch", {}).items()
                    if s in CHECKS and isinstance(ts, (int, float))
                }
        except (OSError, KeyError, TypeError, ValueError):
            pass

    def healthy(self):
        return (self.mode == "auto" and (not self.router or self.router.enabled) and not self.view.get("error")
                and 0 <= time.time() - self.view["updated"] < HEARTBEAT)

    def test(self, pair, retry=False):
        service, name = pair
        results, issues = [], []
        for url, code in CHECKS.get(service, ((BASE_URL, "204"),)):
            try:
                delay = self.api.probe(name, url, code)
                error = None if delay else "status"
            except ProbeFailure as exc:
                delay, error = 0, str(exc)
            except (OSError, ValueError, KeyError):
                delay, error = 0, "controller"
            results.append(delay)
            issues.append(error)
        if retry and not all(results) and "controller" not in issues:
            return self.test(pair)
        return service, name, dict(at=int(time.time()), ms=max(results) if all(results) else 0,
                                   checks=results, issues=issues)

    def plan(self, pool, active, now):
        """One job per service and node. Even failed base probes join the hourly pass."""
        order = sorted(pool, key=lambda n: (pool[n]["ms"] or float("inf"), n))
        kind = "full" if not self.full or now-self.full >= FULL else (
            "top" if now-self.batch >= BATCH else "active")
        jobs = {}
        for service in CHECKS:
            history = self.samples[service]
            current = active[service]
            picks = []
            if kind == "full":
                picks = order
            elif kind == "top":
                ranked = [n for n in order if pool[n]["ms"]]
                use_fb = service == "Claude" and not any(score(history.get(n), now) for n in ranked)
                picks = sorted(ranked, key=lambda n: score(history.get(n), now, api_fallback=use_fb) or float("inf"))[:TOP]
            if current in pool and (kind != "active" or
                    now - history.get(current, [{}])[-1].get("at", 0) >= ACTIVE):
                picks = [current] + [n for n in picks if n != current]
            jobs[service] = picks
        if self.mode == "observe" and now - self.basic >= 180:
            jobs = {"Base": order, **jobs}
            if kind == "active":
                kind = "base"
        pairs = [(s, names[i]) for i in range(max(map(len, jobs.values())))
                 for s, names in jobs.items() if i < len(names)]
        return kind, pairs

    def _context(self):
        live = self.api.snapshot()
        now = int(time.time())
        observing = self.mode == "observe"
        if observing:
            pool = {}
            for n in candidates(live, self.source):
                hist = [x for x in self.baseline.get(n, []) if 0 <= now-x["at"] < 1050]
                delays = [x["ms"] for x in hist]
                fresh = bool(hist and now-hist[-1]["at"] < 420)
                pool[n] = dict(delays=delays, ready=fresh,
                               ms=round(median([x for x in delays if x])) if fresh and delays[-1] else 0)
            stamps = {n: [1] for n in pool}
        else:
            if self.router:
                self.router.ensure(live)
            validate_groups(live)
            pool = read_pool(live, now)
            if set(live[POOL]["all"]) != set(pool):
                raise SetupError("自动分组需要可单独测速的节点，已暂停选优")
            url = live[POOL]["testUrl"]
            stamps = {n: [stamp(x) for x in live[n].get("extra", {}).get(url, {}).get("history", [])]
                      for n in pool}
        if (self.members != set(pool) or
                (self.latest and not any(prev in stamps.get(n, []) for n, prev in self.latest.items()))):
            self.samples = {s: {} for s in CHECKS}
            self.batch = self.full = self.completed = 0
            self.basic, self.baseline = 0, {}
            self.generation += 1
            self.scan = None
            self.last_switch.clear()
        self.latest = {n: hist[-1] for n, hist in stamps.items() if hist}
        self.members = set(pool)
        active = {s: None if observing else leaf_of(live, PREFIX+s) for s in CHECKS}
        return live, pool, active

    def _record(self, rows):
        for s, n, row in rows:
            store = self.baseline if s == "Base" else self.samples[s]
            hist = store.get(n, [])
            store[n] = (hist + [row])[-5:]

    def public_view(self):
        view = dict(self.view)
        if self.router:
            view.update(control=self.router.enabled, can_restore=self.router.can_restore, integration=self.router.status)
            if getattr(self.router, "anytls", None):
                view["anytls"] = self.router.anytls.view()
            if self.router.unverified:
                view["error"] = "恢复结果未确认，请重试或核对 OpenClash 当前状态"
            if not self.router.enabled:
                view.update(mode="disabled", nodes=[], services=[], events=[], scan=None, manual=False, master=None)
        return view

    def toggle(self, enabled):
        with self.lock:
            if not self.router or self.mode != "auto":
                raise ValueError("not local")
            if enabled and self.router.enabled:
                raise ValueError("already managed")
            self.generation += 1
            self.scan = None
            self.last_switch.clear()
            self.view = dict(mode=self.mode, updated=0, services=[], nodes=[], events=[])
            self.full = self.batch = self.completed = 0
            self.members.clear()
            self.last_switch.clear()
            try:
                self.router.toggle(enabled)
            except Exception:
                self.view["error"] = "操作结果未确认，请检查存储权限和控制器状态"
                raise
            return self.public_view()

    def change_anytls(self, mode):
        with self.lock:
            if self.mode != "auto" or not self.healthy() or not getattr(self.router, "anytls", None):
                raise ValueError("Unavailable")
            self.router.change_anytls(mode)
            self.generation += 1
            self.scan = None
            self.last_switch.clear()
            self.members.clear()
            self.full = self.completed = self.batch = 0
            self.last_switch.clear()
            self.view = dict(mode=self.mode, updated=0, services=[], nodes=[], events=self.events)
            return self.public_view()

    def change(self, service, expected, target):
        if self.mode != "auto":
            raise ValueError("read only")
        if not self.lock.acquire(timeout=12):
            raise TimeoutError("busy")
        try:
            if self.router:
                if not self.router.enabled or not self.healthy():
                    raise ValueError("paused")
                self.router.ensure(self.api.snapshot())
            self.api.set_preference(service, expected or POOL, target or POOL)
            # Apply preferences even when a new subscription is still warming up.
            self._update(control=True)
            return self.public_view()
        finally:
            self.lock.release()

    def update(self):
        with self.lock:
            if self.router and not self.router.enabled:
                return
            ctx = self._context()
            live, pool, active = ctx
            start = int(time.time())
            kind, pairs = self.plan(pool, active, start)
            generation = self.generation
            if not pairs:
                self._update(context=ctx)
                return
            self.scan = dict(kind=kind, started=start, total=len(pairs), done=0)
            self._update(context=ctx, progress=True)

        # Do not hold the selection lock over network tests. Publish intermediate
        # results and refresh the heartbeat while the bounded queue drains.
        pending, finished, tested = {}, [], set()
        queue = list(reversed(pairs))
        published = time.monotonic()
        with ThreadPoolExecutor(max_workers=WORKERS) as executor:
            while queue or pending:
                if generation != self.generation:
                    return
                while queue and len(pending) < WORKERS:
                    pair = queue.pop()
                    s, n = pair
                    retry = self.mode == "auto" and live[PREFIX+s]["now"] == n and live[PREFERENCE+s]["now"] == POOL
                    pending[executor.submit(self.test, pair, retry)] = pair
                done, _ = wait(pending, timeout=1, return_when=FIRST_COMPLETED)
                for future in done:
                    pair = pending.pop(future)
                    tested.add(pair)
                    finished.append(future.result())
                end = not queue and not pending
                if not end and time.monotonic() - published < 4:
                    continue
                with self.lock:
                    if generation != self.generation:
                        return
                    ctx = self._context()
                    if generation != self.generation:
                        return
                    live, pool, active = ctx
                    self._record(finished)
                    finished.clear()
                    self.scan["done"] = len(tested)
                    if end:
                        self.scan = None
                        if any(s == "Base" for s, _ in tested):
                            self.basic = start
                            ctx = self._context()
                        if kind == "full":
                            self.full, self.completed = start, int(time.time())
                        if kind in ("full", "top"):
                            self.batch = start
                    self._update(context=ctx, progress=not end, tested=tested,
                                 compare=end and kind in ("full", "top"), save=end)
                    if not end:
                        # Give the actual exit priority even during long sweeps.
                        now = int(time.time())
                        for s, n in active.items():
                            pair = (s, n)
                            if n not in pool or pair in pending.values():
                                continue
                            last = self.samples[s].get(n, [{}])[-1].get("at", 0)
                            if now - last >= ACTIVE:
                                if pair in queue:
                                    queue.remove(pair)
                                queue.append(pair)
                    published = time.monotonic()

    def _update(self, control=False, context=None, progress=False, tested=(), compare=False, save=False):
        live, pool, active = context or self._context()
        observing = self.mode == "observe"
        master = POOL if observing else live[PARENT]["now"]
        manual = master != POOL
        preferences = {s: POOL if observing else live[PREFERENCE+s]["now"] for s in CHECKS}
        current = {s: PARENT if observing else live[PREFIX+s]["now"] for s in CHECKS}
        ready = sum(x["ready"] for x in pool.values())
        waiting = ready < len(pool)
        now = int(time.time())
        services = []
        rows = {n: dict(name=n, **pool[n], services={}) for n in pool}
        for s, old in current.items():
            samples = self.samples[s]
            # Compare only peers from the same full sweep. A one-minute health
            # check may trigger failover, never a race against old measurements.
            valid = {n: history for n, history in samples.items() if n in pool}
            peers = {n: h for n,h in valid.items() if (s,n) in tested} if compare else valid
            target, why, scores = choose(pool, peers, old, now, compare=compare)
            api_fallback = False
            if s == "Claude" and not scores and not any(
                    score(h, now) for n, h in valid.items() if pool.get(n, {}).get("ms")):
                fb_target, fb_why, fb_scores = choose(pool, peers, old, now, compare=compare, api_fallback=True)
                if fb_scores:
                    api_fallback = True
                    target, why, scores = fb_target, fb_why, fb_scores
            if old in scores and target != old:
                old_last = sample_ms(samples[old][-1], api_fallback)
                target_last = sample_ms(samples[target][-1], api_fallback)
                need = improvement_needed(old_last) if old_last else SLACK
                if ((s, target) not in tested or (s, old) not in tested or
                        not old_last or not target_last or target_last + need >= old_last):
                    target, why = old, f"本轮提升未超过 {need} ms，保留当前出口"
                elif not observing and not control and 0 <= now - self.last_switch.get(s, 0) < SWITCH_COOLDOWN:
                    remain = max(1, (SWITCH_COOLDOWN - (now - self.last_switch[s]) + 59) // 60)
                    target, why = old, f"切换冷却中（剩余约 {remain} 分钟），保留当前出口"
            pin = preferences[s]
            if (old != PARENT and old not in scores and old in valid
                    and has_grace(valid[old], pool.get(old), now, api_fallback=api_fallback)):
                target, why = old, "当前出口单次复检异常，等待下轮确认"
            if (not observing and not control and not progress and not waiting and not manual and pin == POOL and old not in scores
                    and target != PARENT and target != old and (s, target) not in tested):
                # A standby must pass again before taking live traffic.
                for candidate in sorted(scores, key=scores.get)[:3]:
                    _, _, row = self.test((s, candidate))
                    samples[candidate] = (samples[candidate] + [row])[-5:]
                    cand_ms = sample_ms(row, api_fallback)
                    if cand_ms:
                        scores[candidate] = cand_ms
                        target = candidate
                        break
                    scores.pop(candidate)
                else:
                    target, why = PARENT, "备用节点未通过复检，跟随原生分组"
            if progress and (old == PARENT or (s, old) not in tested or old in scores):
                target, why = old, "探测中，完成后比较延迟"
            if waiting and not observing:
                target, why = old, "等待基础探测完成"
            if manual:
                target, why = PARENT, "跟随 AI 网站的统一选择"
            elif pin != POOL:
                target = pin
                checked = valid.get(pin)
                if region_members(live) and failed_baseline(live, pin):
                    target, why = PARENT, "固定节点连续两次测速失败，暂用自动选择"
                elif (checked and not checked[-1]["ms"]) or (pool[pin]["ready"] and not pool[pin]["ms"]):
                    why = "探测未通过，仍保留手动选择"
                else:
                    why = "已手动固定" if pin in scores else "手动固定，等待复检"
            elif control and old != target:
                why = "恢复自动选优"
            if (api_fallback and not manual and pin == POOL and target != PARENT
                    and not progress and not waiting):
                if why == "首次选优":
                    why = "登录页未确认，按接口延迟选优"
                elif why == "当前最快":
                    why = "登录页未确认，按接口延迟保留当前出口"
                elif "登录页未确认" not in why:
                    why = "登录页未确认（按接口延迟）· " + why
            if old != target and self.mode == "auto":
                self.api.select(s, old, target, manual, pin)
                if not manual and pin == POOL and target != PARENT:
                    self.last_switch[s] = now
                self.events.insert(0, dict(at=now, service=s, before=old, after=target, reason=why))
                self.events = self.events[:40]
                old = target
            for n, history in valid.items():
                sample = history[-1]
                fresh = 0 <= now - sample["at"] <= FRESH
                rows[n]["services"][s] = dict(**sample, score=score(history, now), fresh=fresh,
                                               history=[h["ms"] for h in history])
            leaf = (target if target != PARENT else "暂无推荐") if observing else leaf_of(live, old)
            details = [r["services"][s] for r in rows.values() if s in r["services"]]
            recent = [row for row in details if row["fresh"]]
            partial = sum(1 for row in recent if not row["ms"] and any(row["checks"]))
            if s == "Claude" and target == PARENT and not manual and not progress and partial:
                why = "登录页未确认，跟随原生分组"
            leaf_ms = score(valid.get(leaf), now) or (score(valid.get(leaf), now, api_fallback=True) if api_fallback else None)
            services.append(dict(name=s, selected=old, fallback=old == PARENT, pin=None if pin == POOL else pin,
                                 leaf=leaf, target=target, reason=why, ms=leaf_ms,
                                 passed=sum(bool(row["ms"]) for row in recent), partial=partial,
                                 checked=len(recent), stale=len(details)-len(recent),
                                 api_only=sum(1 for row in recent if len(row["checks"])>1
                                              and not row["checks"][0] and row["checks"][1])))
        if save or self.events != self.view["events"] or (progress and now-self.last_saved >= 45):
            tmp = self.path.with_suffix(".tmp")
            tmp.write_text(json.dumps(dict(samples=self.samples, basic=self.basic, baseline=self.baseline, events=self.events, at=now,
                                           full=self.full, completed=self.completed,
                                           members=sorted(self.members), latest=self.latest, batch=self.batch,
                                           last_switch=self.last_switch)))
            os.replace(tmp, self.path)
            self.last_saved = now
        self.view = dict(mode=self.mode, group=PARENT, source=self.source if observing else POOL,
                         integration=self.router.status if self.router else "", updated=now, batch=self.batch, manual=manual, ready=ready,
                         full=self.full, completed=self.completed, scan=dict(self.scan) if self.scan else None,
                         master=master if manual else None,
                         services=services, nodes=list(rows.values()), events=list(self.events))

    def run(self):
        while True:
            try:
                self.update()
            except SetupError as exc:
                self.view = dict(self.view, error=str(exc), scan=None)
            except Exception as exc:
                logging.warning("AI routing update deferred (%s %s)", type(exc).__name__, getattr(exc, "code", ""))
                self.view = dict(self.view, error="等待旁路由分组和测速数据，暂缓切换")
            time.sleep(5)
