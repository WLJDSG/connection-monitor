"""OpenClash integration on a local router or a NAS with a read-only runtime mount. Never edits the host files."""
import hashlib
import ipaddress
import json
import os
import re
import shlex
import time
from pathlib import Path
from urllib.parse import urlsplit
from urllib.error import HTTPError
from anytls import Compatibility, MODES

import yaml
import ai_routes as a
from ai_routes import SetupError

UCI = Path("/run/openclash.uci")
CONFIG = Path("/openclash")
DOMAINS = {
    "OpenAI": ["openai.com", "chatgpt.com", "oaistatic.com", "oaiusercontent.com", "sora.com"],
    "Gemini": ["gemini.google.com", "aistudio.google.com", "generativelanguage.googleapis.com"],
    "Claude": ["anthropic.com", "claude.ai", "claude.com", "claudeusercontent.com"],
}
REGION = a.PREFIX + "Region · "
GENERAL = a.PREFIX + "Proxy"
FAST = a.PREFIX + "Fast"
MANAGED = {a.PARENT, a.POOL} | {p + s for s in a.CHECKS for p in (a.PREFERENCE, a.PREFIX)}
MISMATCH = "运行配置与控制器不一致，已暂停接管。请等待 OpenClash 完成加载"
COLLISION = "与已有策略组重名，请修改 FLOW_AI_NAMESPACE 后重建容器"


def discover():
    section, options = False, {}
    for line in UCI.read_text().splitlines():
        if line.strip().startswith("config "):
            section = shlex.split(line, comments=True)[-1:] == ["config"]
        elif section and re.match(r"\s*option\s+(config_path|cn_port|dashboard_password|enable)\s", line):
            kind, key, value = shlex.split(line, comments=True)
            options[key] = value
    port = int(options.get("cn_port", "9090"))
    path = Path(options.get("config_path", ""))
    token = options.get("dashboard_password", "")
    if (path.parent != Path("/etc/openclash/config") or path.suffix.lower() not in (".yaml", ".yml")
            or not 1 <= port <= 65535 or not token or options.get("enable") != "1"):
        raise SetupError("请启用 OpenClash、选择订阅并设置控制器密码")
    return "http://127.0.0.1:" + str(port), token, CONFIG / path.name


# Keep domain names, numeric passwords and timestamps as strings.
class Loader(yaml.SafeLoader):
    pass


Loader.yaml_implicit_resolvers = {
    k: [(tag, rx) for tag, rx in entries if not tag.endswith((":bool", ":timestamp", ":int"))]
    for k, entries in yaml.SafeLoader.yaml_implicit_resolvers.items()}
Loader.add_implicit_resolver("tag:yaml.org,2002:bool", re.compile(r"^(?:true|false)$", re.I), list("tfTF"))
Loader.add_implicit_resolver("tag:yaml.org,2002:int", re.compile(r"^-?(?:0|[1-9][0-9]*)$"), list("0123456789-"))


def strings(value):
    if not isinstance(value, list) or not all(isinstance(v, str) and v and not re.search(r"[,\s]", v) for v in value):
        raise SetupError("策略文件中的列表格式不正确")
    return list(dict.fromkeys(value))


def domains(value):
    values = strings(value)
    if any(not re.fullmatch(r"[a-zA-Z0-9.-]+", v) or "." not in v or v.startswith(".") for v in values):
        raise SetupError("策略文件域名格式错误")
    return values


def dns_policy(doc, prefs):
    if not isinstance(prefs, dict) or set(prefs) - {
            "remove_fallback", "ipv6", "real_ip", "nameserver_policy", "proxy_resolvers", "store_fake_ip"}:
        raise SetupError("DNS 策略格式错误")
    dns = doc.get("dns")
    if not isinstance(dns, dict) or not dns.get("enable"):
        raise SetupError("当前配置未开启内置 DNS，无法应用 DNS 策略")
    for option in ("remove_fallback", "ipv6", "store_fake_ip"):
        if option in prefs and not isinstance(prefs[option], bool):
            raise SetupError("DNS 开关应为布尔值")
    if prefs.get("remove_fallback"):
        if not dns.get("nameserver"):
            raise SetupError("缺少主 DNS，保留原配置")
        dns.pop("fallback", None)
        dns.pop("fallback-filter", None)
    if "ipv6" in prefs:
        dns["ipv6"] = prefs["ipv6"]
    if "store_fake_ip" in prefs:
        doc.setdefault("profile", {})["store-fake-ip"] = prefs["store_fake_ip"]
    if "proxy_resolvers" in prefs:
        servers = strings(prefs["proxy_resolvers"])
        if not servers:
            raise SetupError("节点解析服务器不可为空")
        dns["proxy-server-nameserver"] = servers
    for name, servers in prefs.get("nameserver_policy", {}).items():
        domains([name.removeprefix("+.")])
        if not strings(servers):
            raise SetupError("分域解析服务器不可为空")
        dns.setdefault("nameserver-policy", {})[name] = servers
    extra = strings(prefs.get("real_ip", []))
    if extra:
        if dns.get("fake-ip-filter-mode", "blacklist") != "blacklist":
            raise SetupError("当前 fake-ip 过滤模式不支持追加排除项")
        for section, key in [(dns, "fake-ip-filter"), (doc.get("sniffer"), "skip-domain")]:
            if isinstance(section, dict):
                section[key] = list(dict.fromkeys(section.get(key, []) + extra))


def render(raw, prefs):
    """Build from the latest runtime file, never from a previous generated configuration."""
    if not re.fullmatch(r"[\w .-]{1,32}", a.NAMESPACE) or a.NAMESPACE != a.NAMESPACE.strip():
        raise SetupError("请使用简短的中英文、数字、空格或横线作为分组前缀")
    if not isinstance(prefs, dict) or set(prefs) - {
            "dns", "direct", "direct_exact", "direct_cidrs", "proxy", "default_proxy", "ai_domains",
            "ai_regions", "excluded_nodes"}:
        raise SetupError("无法识别的策略项")
    doc = yaml.load(raw, Loader=Loader)
    if not isinstance(doc, dict) or str(doc.get("mode", "rule")).lower() != "rule":
        raise SetupError("仅支持规则模式，请先检查运行配置")
    groups = doc.setdefault("proxy-groups", [])
    rules = doc.setdefault("rules", [])
    inline = [item["name"] for item in doc.get("proxies") or [] if item["type"].lower() not in
              ("direct", "reject", "reject-drop", "pass", "dns")]
    providers = list(doc.get("proxy-providers") or {})
    if not inline and not providers:
        raise SetupError("运行配置未提供可用节点或节点提供者")
    labels = strings(prefs.get("ai_regions", []))
    excluded = prefs.get("excluded_nodes", [])
    if not isinstance(excluded, list) or not all(isinstance(n, str) and n.strip() for n in excluded):
        raise SetupError("排除节点应为完整名称列表")
    if providers and (labels or excluded):
        raise SetupError("地区分组和节点排除仅支持内联节点")
    inline = [n for n in inline if n not in excluded]
    if not inline and not providers:
        raise SetupError("排除后没有可用节点")
    regions = {}
    if labels:
        for node in inline:
            label = next((x for x in labels if x in node), "其他")
            regions.setdefault(REGION + label, []).append(node)
    general = prefs.get("default_proxy", False)
    if not isinstance(general, bool):
        raise SetupError("默认代理开关应为布尔值")
    reserved = MANAGED | ({GENERAL, FAST} if general or prefs.get("proxy") else set())
    occupied = {g["name"] for g in groups} | {x["name"] for x in doc.get("proxies") or []}
    if set(regions) & reserved:
        raise SetupError(COLLISION)
    reserved = reserved | set(regions)
    if occupied & reserved or len(MANAGED) != 8:
        raise SetupError(COLLISION)

    def group(name, first=None, hidden=True):
        obj = dict(name=name, hidden=hidden)
        if first:
            obj.update(type="select", proxies=[first] + inline)
        else:
            obj.update(type="url-test", url=a.BASE_URL, interval=180, tolerance=20,
                       lazy=False, timeout=3000, **{"expected-status": "204"})
            if inline:
                obj["proxies"] = inline.copy()
        if providers:
            obj["use"] = providers.copy()
        groups.append(obj)

    group(a.POOL)
    group(a.PARENT, a.POOL, False)
    if regions:
        groups[-1]["proxies"] = [a.POOL, *regions]
        groups.extend(dict(name=name, type="select", proxies=members)
                      for name, members in regions.items())
    for service in a.CHECKS:
        group(a.PREFERENCE + service, a.POOL)
        group(a.PREFIX + service, a.PARENT)
    modules = ["AI 分流"]
    first = []
    if "dns" in prefs:
        dns_policy(doc, prefs["dns"])
        modules.append("DNS")
    for key, kind in (("direct_exact", "DOMAIN"), ("direct", "DOMAIN-SUFFIX")):
        first += [f"{kind},{d},DIRECT" for d in domains(prefs.get(key, []))]
    for block in strings(prefs.get("direct_cidrs", [])):
        net = ipaddress.ip_network(block)
        first.append(f"IP-CIDR{'6' if net.version == 6 else ''},{net},DIRECT,no-resolve")
    if first:
        modules.append("直连")
    extensions = prefs.get("ai_domains", {})
    if set(extensions) - set(DOMAINS):
        raise SetupError("AI 服务名称无效")
    for service, defaults in DOMAINS.items():
        first += [f"DOMAIN-SUFFIX,{d},{a.PREFIX}{service}"
                  for d in defaults + domains(extensions.get(service, []))]
    if general or prefs.get("proxy"):
        modules.append("普通代理")
        group(FAST)
        group(GENERAL, FAST, False)
        if regions:
            groups[-1]["proxies"] = [FAST, *regions]
        first += [f"DOMAIN-SUFFIX,{d},{GENERAL}" for d in domains(prefs.get("proxy", []))]
        if general:
            if not rules or not re.fullmatch(r"(?i)(?:MATCH|FINAL),[^,]+", rules[-1]):
                raise SetupError("没有找到末尾兜底规则，保留原配置")
            rules[-1] = "MATCH," + GENERAL
    doc["rules"] = list(dict.fromkeys(first)) + rules
    doc.setdefault("profile", {}).setdefault("store-selected", True)
    return doc, reserved, modules


def guard_regions(api, live):
    """Only act on active manual regions with two recent failed health checks."""
    now = time.time()
    for parent, pool in ((a.PARENT, a.POOL), (GENERAL, FAST)):
        if parent not in live or pool not in live:
            continue
        region = live[parent]["now"]
        if not region.startswith(REGION) or region not in a.region_members(live):
            continue
        if region == pool or live.get(region, {}).get("type") != "Selector":
            continue
        node = live[region]["now"]
        url = live[pool]["testUrl"]

        def recent(name):
            history = live[name].get("extra", {}).get(url, {}).get("history", [])
            return [x["delay"] for x in history[-2:] if 0 <= now-a.stamp(x) < 750]

        if recent(node) != [0, 0]:
            continue
        allowed = set(live[pool]["all"])
        good = {n: max(h) for n in allowed if len(h := recent(n)) == 2 and min(h) > 0}
        local = good.keys() & set(live[region]["all"])
        if local:
            group, target = region, min(local, key=lambda n: (good[n], n))
        elif live[pool]["now"] in good:
            group, target = parent, pool
        else:
            continue
        current = api.snapshot()
        if (current[parent]["now"] == region and current[region]["now"] == node
                and target in current[group]["all"]):
            api._write(group, target)
            live[group]["now"] = target


class Integration:
    can_restore = True

    def __init__(self, client, directory, remote=False):
        self.api = client
        self.remote = remote
        self.policy = directory / "policy.json"
        self.anytls = Compatibility(directory, client)
        self.state = directory / "flow-control.json"
        state = json.loads(self.state.read_text()) if self.state.exists() else {"enabled": True}
        self.enabled = state["enabled"] is True
        self.applied = state.get("applied")
        self.unverified = state.get("unverified", False)
        self.status = "等待接管" if self.enabled else ("恢复结果未确认" if self.unverified else "已停用")
        self.last = self.pending = None
        self.next_put = 0
        self.attempts = []
        self.applied_revision = 0
        self.manage_regions = False

    def persist(self, enabled, applied, unverified=False):
        tmp = self.state.with_suffix(".tmp")
        tmp.write_text(json.dumps(dict(enabled=enabled, applied=applied, unverified=unverified)))
        os.replace(tmp, self.state)
        self.enabled, self.applied, self.unverified = enabled, applied, unverified

    def toggle(self, enabled):
        if enabled and self.unverified:
            raise SetupError("请先确认恢复结果")
        self.persist(enabled, self.applied, not enabled)
        self.pending = self.last = None
        self.attempts.clear()
        self.next_put = 0
        self.status = "等待接管" if enabled else "等待核对恢复结果"
        if not enabled:
            self.anytls.cancel()
            self.restore()
            self.persist(False, None)

    def change_anytls(self, mode):
        if not self.enabled or mode not in MODES or self.anytls.mode == mode:
            raise ValueError("Unavailable or changed")
        live = self.api.snapshot()
        self.ensure(live)
        before = self.anytls.mode
        self.anytls.save(mode)
        self.last = None
        self.next_put = 0
        self.attempts.clear()
        try:
            self.ensure(live)
        except Exception:
            self.anytls.save(before)
            self.last = None
            raise

    def source(self):
        if not self.remote:
            return discover()
        name = os.getenv("FLOW_RUNTIME_PROFILE", "")
        if not name:
            files = [p for p in CONFIG.iterdir()
                     if p.suffix.lower() in (".yaml", ".yml") and p.is_file() and not p.is_symlink()]
            if len(files) != 1:
                raise SetupError("请只挂载当前运行配置所在目录，或指定 FLOW_RUNTIME_PROFILE 文件名")
            name = files[0].name
        if Path(name).name != name or Path(name).suffix.lower() not in (".yaml", ".yml"):
            raise SetupError("运行配置必须是目录下的 YAML 文件名")
        return self.api.base, self.api.key, CONFIG / name

    def read(self):
        base, key, path = self.source()
        if (base != self.api.base or key != self.api.key or path.is_symlink() or
                path.stat().st_size > 8 * 1024 * 1024):
            raise SetupError(MISMATCH)
        raw = path.read_text()
        return raw, hashlib.sha256(raw.encode()).hexdigest()

    def validate_source(self, doc, live):
        return doc

    def validate_loaded(self, doc, live):
        pass

    def generate(self, raw, prefs):
        return render(raw, prefs)

    def verify(self, doc, live):
        endpoint = urlsplit(self.api.base)
        port = str(endpoint.port or (443 if endpoint.scheme == "https" else 80))
        if self.remote:
            port = os.getenv("FLOW_CONTROLLER_PORT") or port
        binds = {host+":"+port for host in ("0.0.0.0", "127.0.0.1", "", "[::]", endpoint.hostname)}
        if (doc.get("external-controller") not in binds
                or str(doc.get("secret", "")) != self.api.key
                or not self.api.request("/version").get("meta")
                or self.api.request("/configs").get("mode", "").lower() != "rule"):
            raise SetupError(MISMATCH)
        doc = self.validate_source(doc, live)
        listed = {obj["name"] for obj in (doc.get("proxies") or []) + (doc.get("proxy-groups") or [])}
        if listed - set(live):
            raise SetupError(MISMATCH)
        if self.remote:
            extras = set(live) - listed - MANAGED - {GENERAL, FAST, "DIRECT", "REJECT", "REJECT-DROP",
                                                    "GLOBAL", "PASS", "PASS-RULE", "COMPATIBLE", "DNS"}
            if MANAGED.issubset(live):
                extras -= {g for g in a.region_members(live) if g.startswith(REGION)}
            if any(not live[n].get("provider-name") for n in extras):
                raise SetupError(MISMATCH)

    def push(self, payload):
        # Only the configured authenticated controller receives the in-memory config.
        self.api.request("/configs?force=true", {"payload": payload})

    def restore(self):
        live = self.api.snapshot()
        if MANAGED & set(live):
            if not self.applied:
                raise SetupError(COLLISION)
            raw, digest = self.read()
            original = yaml.load(raw, Loader=Loader)
            if MANAGED & {g["name"] for g in original.get("proxy-groups", [])}:
                raise SetupError(COLLISION)
            self.verify(original, live)
            if digest != self.read()[1] or not MANAGED.issubset(live):
                raise SetupError(MISMATCH)
            self.push(raw)
            live = self.api.snapshot()
            if MANAGED & set(live):
                raise SetupError("恢复结果待核对，请在 OpenClash 重新应用配置")
            self.verify(original, live)
        if self.remote:
            self.validate_loaded(yaml.load(self.read()[0], Loader=Loader), live)
        self.status = "已恢复 OpenClash 原配置"
        self.applied = None

    def ensure(self, live):
        if not self.enabled:
            raise SetupError("接管已关闭")
        try:
            self._ensure(live)
            if self.manage_regions:
                guard_regions(self.api, live)
            self.anytls.tick(live)
        except SetupError:
            raise
        except (ValueError, KeyError, TypeError, AttributeError, OSError, yaml.YAMLError, RecursionError):
            raise SetupError("接入失败，请检查运行文件、控制器和 policy.json，已暂停操作") from None

    def _ensure(self, live):
        _, _, path = self.source()
        signature = (path.name, self.anytls.revision) + tuple((st.st_ino, st.st_size, st.st_mtime_ns) for st in
                          (path.stat(), None if self.remote else UCI.stat(),
                           self.policy.stat() if self.policy.exists() else None) if st)
        installed = MANAGED.issubset(live)
        if installed and self.last == signature:
            return
        if (installed and self.last and self.last[0] == signature[0]
                and self.last[2:] == signature[2:] and time.monotonic() < self.next_put):
            # A queued compatibility change must not interrupt normal AI scans
            # during the reload cooldown. Subscription changes still take priority.
            return
        if not installed and MANAGED & set(live):
            raise SetupError(COLLISION)
        if self.pending != signature or (not installed and self.last is not None):
            self.last = None
            self.pending = signature
            raise SetupError("已发现 OpenClash，等待运行配置稳定")
        raw, digest = self.read()
        original = yaml.load(raw, Loader=Loader)
        self.verify(original, live)
        prefs = json.loads(self.policy.read_text()) if self.policy.exists() else {}
        doc, reserved, modules = self.generate(raw, prefs)
        plan = self.anytls.plan(doc)
        payload = yaml.safe_dump(doc, allow_unicode=True, sort_keys=False, width=4096)
        marker = hashlib.sha256(payload.encode()).hexdigest()
        if installed:
            a.validate_groups(live)
            if self.applied is None:
                # After a restart only adopt our own previously verified payload.
                raise SetupError(COLLISION)
        elif reserved & set(live):
            raise SetupError(COLLISION)
        if not installed or marker != self.applied:
            if time.monotonic() < self.next_put:
                raise SetupError("配置刚刚加载过，暂缓重复覆写")
            if self.read()[1] != digest or (MANAGED & set(self.api.snapshot())) != (MANAGED & set(live)):
                raise SetupError(MISMATCH)
            now = time.monotonic()
            # A renewal may legitimately need one overlay and one follow-up
            # after the comparisons. Bound both types independently.
            repair = installed and self.anytls.revision != self.applied_revision
            self.attempts = [(at, kind) for at, kind in self.attempts if now-at < 1800]
            if sum(kind == repair for _, kind in self.attempts) >= 3:
                raise SetupError("检测到配置反复重载，暂缓接管。请检查是否有其他覆写任务")
            self.attempts.append((now, repair))
            self.next_put = now + 120
            try:
                self.push(payload)
            except HTTPError as exc:
                if exc.code != 400 or not plan[1]:
                    raise
                # Older cores may reject inline providers. Retry without probes,
                # from the same validated baseline, retaining the normal overlay.
                if self.read()[1] != digest:
                    raise SetupError(MISMATCH) from None
                self.anytls.unsupported = True
                doc, reserved, modules = self.generate(raw, prefs)
                plan = self.anytls.plan(doc)
                payload = yaml.safe_dump(doc, allow_unicode=True, sort_keys=False, width=4096)
                marker = hashlib.sha256(payload.encode()).hexdigest()
                self.push(payload)
            try:
                current = self.api.snapshot()
                a.validate_groups(current)
                if not reserved.issubset(current):
                    raise SetupError(MISMATCH)
                self.validate_loaded(doc, current)
                self.persist(True, marker)
            except Exception:
                self.persist(False, marker, True)
                if self.read()[1] != digest:
                    raise SetupError(MISMATCH) from None
                self.push(raw)
                if MANAGED & set(self.api.snapshot()):
                    raise SetupError("恢复结果待核对") from None
                self.persist(False, None)
                self.status = "接管校验失败，已回退到原配置"
                raise SetupError(self.status) from None
            live.clear()
            live.update(current)
        else:
            self.validate_loaded(doc, live)
        self.anytls.activate(plan)
        self.applied_revision = self.anytls.revision
        self.manage_regions = bool(prefs.get("ai_regions"))
        self.last = signature
        self.status = "已接管 · " + "、".join(modules)
