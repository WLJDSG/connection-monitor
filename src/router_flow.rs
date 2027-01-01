use crate::ai_routes::{
    parse_stamp, region_members, validate_groups, AiNames, Controller, RouterIntegration, BASE_URL,
    CHECKS,
};
use crate::anytls::{Compatibility, MODES};
use crate::util::{atomic_write, now_secs};
use ipnet::IpNet;
use regex::Regex;
use serde_json::{json, Value};
use serde_yaml::{Mapping, Value as YVal};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::env;
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::Instant;
use url::Url;

pub const UCI_PATH: &str = "/run/openclash.uci";
pub const CONFIG_DIR: &str = "/openclash";
pub const MISMATCH: &str = "运行配置与控制器不一致，已暂停接管。请等待 OpenClash 完成加载";
pub const COLLISION: &str = "与已有策略组重名，请修改 FLOW_AI_NAMESPACE 后重建容器";

const DEFAULT_AI_DOMAINS: &[(&str, &[&str])] = &[
    (
        "OpenAI",
        &["openai.com", "chatgpt.com", "oaistatic.com", "oaiusercontent.com", "sora.com"],
    ),
    (
        "Gemini",
        &["gemini.google.com", "aistudio.google.com", "generativelanguage.googleapis.com"],
    ),
    (
        "Claude",
        &["anthropic.com", "claude.ai", "claude.com", "claudeusercontent.com"],
    ),
];

pub fn discover() -> Result<(String, String, PathBuf), String> {
    let text = fs::read_to_string(UCI_PATH).map_err(|_| "无法读取 /run/openclash.uci".to_string())?;
    let mut in_section = false;
    let mut options: HashMap<String, String> = HashMap::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("config ") {
            let parts: Vec<&str> = trimmed.split_whitespace().collect();
            in_section = parts.last().map(|s| s.trim_matches('\'').trim_matches('"')) == Some("config");
        } else if in_section {
            let parts: Vec<&str> = trimmed.split_whitespace().collect();
            if parts.len() >= 3 && parts[0] == "option" {
                let key = parts[1];
                if matches!(key, "config_path" | "cn_port" | "dashboard_password" | "enable") {
                    let val = parts[2].trim_matches('\'').trim_matches('"').to_string();
                    options.insert(key.to_string(), val);
                }
            }
        }
    }
    let port: u16 = options
        .get("cn_port")
        .and_then(|s| s.parse().ok())
        .unwrap_or(9090);
    let path = PathBuf::from(options.get("config_path").cloned().unwrap_or_default());
    let token = options.get("dashboard_password").cloned().unwrap_or_default();
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    if path.parent() != Some(Path::new("/etc/openclash/config"))
        || !matches!(ext.as_str(), "yaml" | "yml")
        || port == 0
        || token.is_empty()
        || options.get("enable").map(|s| s.as_str()) != Some("1")
    {
        return Err("请启用 OpenClash、选择订阅并设置控制器密码".into());
    }
    let fname = path.file_name().ok_or("无效配置路径")?;
    Ok((format!("http://127.0.0.1:{port}"), token, Path::new(CONFIG_DIR).join(fname)))
}

pub fn unique_strings(items: Vec<String>) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for item in items {
        if seen.insert(item.clone()) {
            out.push(item);
        }
    }
    out
}

fn check_strings(val: Option<&Value>) -> Result<Vec<String>, String> {
    let Some(v) = val else {
        return Ok(Vec::new());
    };
    let Some(arr) = v.as_array() else {
        return Err("策略文件中的列表格式不正确".into());
    };
    let mut out = Vec::new();
    for item in arr {
        let Some(s) = item.as_str() else {
            return Err("策略文件中的列表格式不正确".into());
        };
        if s.is_empty() || s.contains(',') || s.chars().any(|c| c.is_whitespace()) {
            return Err("策略文件中的列表格式不正确".into());
        }
        out.push(s.to_string());
    }
    Ok(unique_strings(out))
}

fn check_domains(val: Option<&Value>) -> Result<Vec<String>, String> {
    let vals = check_strings(val)?;
    let dom_re = Regex::new(r"^[a-zA-Z0-9.-]+$").unwrap();
    for v in &vals {
        if !dom_re.is_match(v) || !v.contains('.') || v.starts_with('.') {
            return Err("策略文件域名格式错误".into());
        }
    }
    Ok(vals)
}

pub fn yk(s: &str) -> YVal {
    YVal::String(s.to_string())
}

pub fn y_str_vec(items: &[String]) -> YVal {
    YVal::Sequence(items.iter().map(|s| YVal::String(s.clone())).collect())
}

fn dns_policy(doc: &mut Mapping, prefs: &Value) -> Result<(), String> {
    let Some(obj) = prefs.as_object() else {
        return Err("DNS 策略格式错误".into());
    };
    let allowed = [
        "remove_fallback",
        "ipv6",
        "real_ip",
        "nameserver_policy",
        "proxy_resolvers",
        "store_fake_ip",
    ];
    if obj.keys().any(|k| !allowed.contains(&k.as_str())) {
        return Err("DNS 策略格式错误".into());
    }
    let dns_enabled = doc
        .get(yk("dns"))
        .and_then(|v| v.as_mapping())
        .and_then(|m| m.get(yk("enable")))
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    if !dns_enabled {
        return Err("当前配置未开启内置 DNS，无法应用 DNS 策略".into());
    }
    for opt in ["remove_fallback", "ipv6", "store_fake_ip"] {
        if let Some(v) = obj.get(opt) {
            if !v.is_boolean() {
                return Err("DNS 开关应为布尔值".into());
            }
        }
    }

    if let Some(dns) = doc.get_mut(yk("dns")).and_then(|v| v.as_mapping_mut()) {
        if obj.get("remove_fallback").and_then(|v| v.as_bool()).unwrap_or(false) {
            let has_ns = dns
                .get(yk("nameserver"))
                .and_then(|v| v.as_sequence())
                .is_some_and(|s| !s.is_empty());
            if !has_ns {
                return Err("缺少主 DNS，保留原配置".into());
            }
            dns.remove(yk("fallback"));
            dns.remove(yk("fallback-filter"));
        }
        if let Some(v) = obj.get("ipv6").and_then(|v| v.as_bool()) {
            dns.insert(yk("ipv6"), YVal::Bool(v));
        }
        if let Some(pr) = obj.get("proxy_resolvers") {
            let servers = check_strings(Some(pr))?;
            if servers.is_empty() {
                return Err("节点解析服务器不可为空".into());
            }
            dns.insert(yk("proxy-server-nameserver"), y_str_vec(&servers));
        }
        if let Some(nsp) = obj.get("nameserver_policy").and_then(|v| v.as_object()) {
            let np_key = yk("nameserver-policy");
            if !dns.contains_key(&np_key) {
                dns.insert(np_key.clone(), YVal::Mapping(Mapping::new()));
            }
            if let Some(np) = dns.get_mut(&np_key).and_then(|v| v.as_mapping_mut()) {
                for (name, servers_v) in nsp {
                    let dom = name.strip_prefix("+.").unwrap_or(name);
                    check_domains(Some(&json!([dom])))?;
                    let servers = check_strings(Some(servers_v))?;
                    if servers.is_empty() {
                        return Err("分域解析服务器不可为空".into());
                    }
                    np.insert(yk(name), y_str_vec(&servers));
                }
            }
        }
    }

    if let Some(v) = obj.get("store_fake_ip").and_then(|v| v.as_bool()) {
        let pk = yk("profile");
        if !doc.contains_key(&pk) {
            doc.insert(pk.clone(), YVal::Mapping(Mapping::new()));
        }
        if let Some(prof) = doc.get_mut(&pk).and_then(|v| v.as_mapping_mut()) {
            prof.insert(yk("store-fake-ip"), YVal::Bool(v));
        }
    }

    let extra = check_strings(obj.get("real_ip"))?;
    if !extra.is_empty() {
        let mode = doc
            .get(yk("dns"))
            .and_then(|v| v.as_mapping())
            .and_then(|m| m.get(yk("fake-ip-filter-mode")))
            .and_then(|v| v.as_str())
            .unwrap_or("blacklist");
        if mode != "blacklist" {
            return Err("当前 fake-ip 过滤模式不支持追加排除项".into());
        }
        for (sec, key) in [("dns", "fake-ip-filter"), ("sniffer", "skip-domain")] {
            if let Some(m) = doc.get_mut(yk(sec)).and_then(|v| v.as_mapping_mut()) {
                let mut cur: Vec<String> = m
                    .get(yk(key))
                    .and_then(|v| v.as_sequence())
                    .map(|s| {
                        s.iter()
                            .filter_map(|x| x.as_str().map(String::from))
                            .collect()
                    })
                    .unwrap_or_default();
                cur.extend(extra.iter().cloned());
                m.insert(yk(key), y_str_vec(&unique_strings(cur)));
            }
        }
    }
    Ok(())
}

pub fn render(
    raw: &str,
    prefs: &Value,
    names: &AiNames,
) -> Result<(Mapping, HashSet<String>, Vec<String>), String> {
    let ns_re = Regex::new(r"^[\w .-]{1,32}$").unwrap();
    if !ns_re.is_match(&names.namespace) || names.namespace != names.namespace.trim() {
        return Err("请使用简短的中英文、数字、空格或横线作为分组前缀".into());
    }
    let Some(prefs_obj) = prefs.as_object() else {
        return Err("无法识别的策略项".into());
    };
    let allowed = [
        "dns",
        "direct",
        "direct_exact",
        "direct_cidrs",
        "proxy",
        "default_proxy",
        "ai_domains",
        "ai_regions",
        "excluded_nodes",
    ];
    if prefs_obj.keys().any(|k| !allowed.contains(&k.as_str())) {
        return Err("无法识别的策略项".into());
    }

    let yval: YVal = serde_yaml::from_str(raw).map_err(|_| "YAML 解析失败".to_string())?;
    let mut doc = yval
        .as_mapping()
        .cloned()
        .ok_or("仅支持规则模式，请先检查运行配置")?;
    let mode = doc
        .get(yk("mode"))
        .and_then(|v| v.as_str())
        .unwrap_or("rule");
    if !mode.eq_ignore_ascii_case("rule") {
        return Err("仅支持规则模式，请先检查运行配置".into());
    }

    let mut inline: Vec<String> = doc
        .get(yk("proxies"))
        .and_then(|v| v.as_sequence())
        .map(|seq| {
            seq.iter()
                .filter_map(|p| {
                    let m = p.as_mapping()?;
                    let kind = m.get(yk("type"))?.as_str()?.to_ascii_lowercase();
                    if matches!(kind.as_str(), "direct" | "reject" | "reject-drop" | "pass" | "dns") {
                        return None;
                    }
                    m.get(yk("name"))?.as_str().map(String::from)
                })
                .collect()
        })
        .unwrap_or_default();

    let providers: Vec<String> = doc
        .get(yk("proxy-providers"))
        .and_then(|v| v.as_mapping())
        .map(|m| {
            m.keys()
                .filter_map(|k| k.as_str().map(String::from))
                .collect()
        })
        .unwrap_or_default();

    if inline.is_empty() && providers.is_empty() {
        return Err("运行配置未提供可用节点或节点提供者".into());
    }

    let labels = check_strings(prefs_obj.get("ai_regions"))?;
    let excluded: Vec<String> = match prefs_obj.get("excluded_nodes") {
        None => Vec::new(),
        Some(Value::Array(arr)) => {
            let mut v = Vec::new();
            for item in arr {
                let Some(s) = item.as_str() else {
                    return Err("排除节点应为完整名称列表".into());
                };
                if s.trim().is_empty() {
                    return Err("排除节点应为完整名称列表".into());
                }
                v.push(s.to_string());
            }
            v
        }
        _ => return Err("排除节点应为完整名称列表".into()),
    };
    if !providers.is_empty() && (!labels.is_empty() || !excluded.is_empty()) {
        return Err("地区分组和节点排除仅支持内联节点".into());
    }
    inline.retain(|n| !excluded.contains(n));
    if inline.is_empty() && providers.is_empty() {
        return Err("排除后没有可用节点".into());
    }

    let region_prefix = format!("{}Region · ", names.prefix);
    let general_name = format!("{}Proxy", names.prefix);
    let fast_name = format!("{}Fast", names.prefix);
    let mut regions: Vec<(String, Vec<String>)> = Vec::new();
    let mut region_idx: HashMap<String, usize> = HashMap::new();
    if !labels.is_empty() {
        for node in &inline {
            let lbl = labels
                .iter()
                .find(|x| node.contains(x.as_str()))
                .map(|s| s.as_str())
                .unwrap_or("其他");
            let key = format!("{region_prefix}{lbl}");
            if let Some(&idx) = region_idx.get(&key) {
                regions[idx].1.push(node.clone());
            } else {
                region_idx.insert(key.clone(), regions.len());
                regions.push((key, vec![node.clone()]));
            }
        }
    }

    let general = match prefs_obj.get("default_proxy") {
        None => false,
        Some(Value::Bool(b)) => *b,
        _ => return Err("默认代理开关应为布尔值".into()),
    };
    let has_proxy = prefs_obj
        .get("proxy")
        .and_then(|v| v.as_array())
        .is_some_and(|a| !a.is_empty());

    let managed = names.managed_set();
    let mut reserved = managed.clone();
    if general || has_proxy {
        reserved.insert(general_name.clone());
        reserved.insert(fast_name.clone());
    }
    let mut occupied: HashSet<String> = HashSet::new();
    if let Some(seq) = doc.get(yk("proxy-groups")).and_then(|v| v.as_sequence()) {
        for g in seq {
            if let Some(n) = g.as_mapping().and_then(|m| m.get(yk("name"))).and_then(|v| v.as_str()) {
                occupied.insert(n.to_string());
            }
        }
    }
    if let Some(seq) = doc.get(yk("proxies")).and_then(|v| v.as_sequence()) {
        for p in seq {
            if let Some(n) = p.as_mapping().and_then(|m| m.get(yk("name"))).and_then(|v| v.as_str()) {
                occupied.insert(n.to_string());
            }
        }
    }
    for (rname, _) in &regions {
        if reserved.contains(rname) {
            return Err(COLLISION.into());
        }
    }
    for (rname, _) in &regions {
        reserved.insert(rname.clone());
    }
    if !occupied.is_disjoint(&reserved) || managed.len() != 8 {
        return Err(COLLISION.into());
    }

    let make_group = |name: &str, first: Option<&str>, hidden: bool| -> YVal {
        let mut m = Mapping::new();
        m.insert(yk("name"), yk(name));
        m.insert(yk("hidden"), YVal::Bool(hidden));
        if let Some(f) = first {
            m.insert(yk("type"), yk("select"));
            let mut p = vec![f.to_string()];
            p.extend(inline.iter().cloned());
            m.insert(yk("proxies"), y_str_vec(&p));
        } else {
            m.insert(yk("type"), yk("url-test"));
            m.insert(yk("url"), yk(BASE_URL));
            m.insert(yk("interval"), YVal::Number(180.into()));
            m.insert(yk("tolerance"), YVal::Number(20.into()));
            m.insert(yk("lazy"), YVal::Bool(false));
            m.insert(yk("timeout"), YVal::Number(3000.into()));
            m.insert(yk("expected-status"), yk("204"));
            if !inline.is_empty() {
                m.insert(yk("proxies"), y_str_vec(&inline));
            }
        }
        if !providers.is_empty() {
            m.insert(yk("use"), y_str_vec(&providers));
        }
        YVal::Mapping(m)
    };

    let mut groups: Vec<YVal> = doc
        .get(yk("proxy-groups"))
        .and_then(|v| v.as_sequence())
        .cloned()
        .unwrap_or_default();

    groups.push(make_group(&names.pool, None, true));
    let mut parent_g = make_group(&names.parent, Some(&names.pool), false);
    if !regions.is_empty() {
        let mut p = vec![names.pool.clone()];
        p.extend(regions.iter().map(|(k, _)| k.clone()));
        if let Some(m) = parent_g.as_mapping_mut() {
            m.insert(yk("proxies"), y_str_vec(&p));
        }
    }
    groups.push(parent_g);
    for (rname, members) in &regions {
        let mut rm = Mapping::new();
        rm.insert(yk("name"), yk(rname));
        rm.insert(yk("type"), yk("select"));
        rm.insert(yk("proxies"), y_str_vec(members));
        groups.push(YVal::Mapping(rm));
    }
    for (s, _) in CHECKS {
        groups.push(make_group(&format!("{}{s}", names.preference), Some(&names.pool), true));
        groups.push(make_group(&format!("{}{s}", names.prefix), Some(&names.parent), true));
    }

    let mut modules = vec!["AI 分流".to_string()];
    let mut first_rules: Vec<String> = Vec::new();
    if let Some(dns_v) = prefs_obj.get("dns") {
        dns_policy(&mut doc, dns_v)?;
        modules.push("DNS".to_string());
    }
    for (key, kind) in [("direct_exact", "DOMAIN"), ("direct", "DOMAIN-SUFFIX")] {
        for d in check_domains(prefs_obj.get(key))? {
            first_rules.push(format!("{kind},{d},DIRECT"));
        }
    }
    for block in check_strings(prefs_obj.get("direct_cidrs"))? {
        let net: IpNet = block.parse().map_err(|_| "CIDR 格式错误".to_string())?;
        let kind = match net {
            IpNet::V4(_) => "IP-CIDR",
            IpNet::V6(_) => "IP-CIDR6",
        };
        first_rules.push(format!("{kind},{net},DIRECT,no-resolve"));
    }
    if !first_rules.is_empty() {
        modules.push("直连".to_string());
    }

    let extensions = prefs_obj
        .get("ai_domains")
        .and_then(|v| v.as_object())
        .cloned()
        .unwrap_or_default();
    for k in extensions.keys() {
        if !DEFAULT_AI_DOMAINS.iter().any(|(s, _)| *s == k.as_str()) {
            return Err("AI 服务名称无效".into());
        }
    }
    for (service, defaults) in DEFAULT_AI_DOMAINS {
        let mut doms: Vec<String> = defaults.iter().map(|s| (*s).to_string()).collect();
        doms.extend(check_domains(extensions.get(*service))?);
        for d in doms {
            first_rules.push(format!("DOMAIN-SUFFIX,{d},{}{service}", names.prefix));
        }
    }

    let mut rules: Vec<String> = doc
        .get(yk("rules"))
        .and_then(|v| v.as_sequence())
        .map(|s| {
            s.iter()
                .filter_map(|x| x.as_str().map(String::from))
                .collect()
        })
        .unwrap_or_default();

    if general || has_proxy {
        modules.push("普通代理".to_string());
        groups.push(make_group(&fast_name, None, true));
        let mut gen_g = make_group(&general_name, Some(&fast_name), false);
        if !regions.is_empty() {
            let mut p = vec![fast_name.clone()];
            p.extend(regions.iter().map(|(k, _)| k.clone()));
            if let Some(m) = gen_g.as_mapping_mut() {
                m.insert(yk("proxies"), y_str_vec(&p));
            }
        }
        groups.push(gen_g);
        for d in check_domains(prefs_obj.get("proxy"))? {
            first_rules.push(format!("DOMAIN-SUFFIX,{d},{general_name}"));
        }
        if general {
            let match_re = Regex::new(r"(?i)^(?:MATCH|FINAL),[^,]+$").unwrap();
            let Some(last) = rules.last_mut() else {
                return Err("没有找到末尾兜底规则，保留原配置".into());
            };
            if !match_re.is_match(last) {
                return Err("没有找到末尾兜底规则，保留原配置".into());
            }
            *last = format!("MATCH,{general_name}");
        }
    }

    let mut final_rules = unique_strings(first_rules);
    final_rules.extend(rules);
    doc.insert(yk("proxy-groups"), YVal::Sequence(groups));
    doc.insert(yk("rules"), y_str_vec(&final_rules));
    let pk = yk("profile");
    if !doc.contains_key(&pk) {
        doc.insert(pk.clone(), YVal::Mapping(Mapping::new()));
    }
    if let Some(prof) = doc.get_mut(&pk).and_then(|v| v.as_mapping_mut()) {
        prof.entry(yk("store-selected")).or_insert(YVal::Bool(true));
    }
    Ok((doc, reserved, modules))
}

pub fn guard_regions_generic(
    api: &Controller,
    live: &mut HashMap<String, Value>,
    pairs: &[(&str, &str)],
    region_prefix: Option<&str>,
    names: &AiNames,
) {
    let now = now_secs();
    for &(parent, pool) in pairs {
        if !live.contains_key(parent) || !live.contains_key(pool) {
            continue;
        }
        let region = live[parent]
            .get("now")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        if let Some(pref) = region_prefix {
            if !region.starts_with(pref) || !region_members(live, names).contains_key(&region) {
                continue;
            }
        }
        if region == pool
            || live
                .get(&region)
                .and_then(|v| v.get("type"))
                .and_then(|v| v.as_str())
                != Some("Selector")
        {
            continue;
        }
        let node = live[&region]
            .get("now")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let test_url = live[pool]
            .get("testUrl")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();

        let recent = |name: &str| -> Vec<i64> {
            live.get(name)
                .and_then(|v| v.get("extra"))
                .and_then(|e| e.get(&test_url))
                .and_then(|u| u.get("history"))
                .and_then(|h| h.as_array())
                .map(|h| {
                    let start = h.len().saturating_sub(2);
                    h[start..]
                        .iter()
                        .filter(|x| (0..750).contains(&(now - parse_stamp(x))))
                        .map(|x| x.get("delay").and_then(|d| d.as_i64()).unwrap_or(0))
                        .collect()
                })
                .unwrap_or_default()
        };

        if recent(&node) != vec![0, 0] {
            continue;
        }
        let allowed: Vec<String> = live[pool]
            .get("all")
            .and_then(|v| v.as_array())
            .map(|a| a.iter().filter_map(|v| v.as_str().map(String::from)).collect())
            .unwrap_or_default();
        let mut good: HashMap<String, i64> = HashMap::new();
        for n in &allowed {
            let h = recent(n);
            if h.len() == 2 && h.iter().all(|&d| d > 0) {
                good.insert(n.clone(), *h.iter().max().unwrap_or(&0));
            }
        }
        let region_all: HashSet<String> = live[&region]
            .get("all")
            .and_then(|v| v.as_array())
            .map(|a| a.iter().filter_map(|v| v.as_str().map(String::from)).collect())
            .unwrap_or_default();
        let mut local: Vec<(i64, String)> = good
            .iter()
            .filter(|(n, _)| region_all.contains(*n))
            .map(|(n, &ms)| (ms, n.clone()))
            .collect();
        local.sort();

        let (group, target) = if let Some((_, best)) = local.first() {
            (region.clone(), best.clone())
        } else if live[pool]
            .get("now")
            .and_then(|v| v.as_str())
            .is_some_and(|n| good.contains_key(n))
        {
            (parent.to_string(), pool.to_string())
        } else {
            continue;
        };

        if let Ok(current) = api.snapshot() {
            let target_in = current
                .get(&group)
                .and_then(|g| g.get("all"))
                .and_then(|v| v.as_array())
                .is_some_and(|a| a.iter().any(|x| x.as_str() == Some(target.as_str())));
            if current.get(parent).and_then(|v| v.get("now")).and_then(|v| v.as_str())
                == Some(region.as_str())
                && current.get(&region).and_then(|v| v.get("now")).and_then(|v| v.as_str())
                    == Some(node.as_str())
                && target_in
            {
                if api.write_proxy(&group, &target).is_ok() {
                    if let Some(obj) = live.get_mut(&group).and_then(|v| v.as_object_mut()) {
                        obj.insert("now".into(), json!(target));
                    }
                }
            }
        }
    }
}

pub fn file_sig(path: &Path) -> Option<(u64, u64, i64)> {
    let md = fs::metadata(path).ok()?;
    Some((md.ino(), md.size(), md.mtime_nsec()))
}

pub struct Integration {
    pub api: Controller,
    pub names: AiNames,
    pub remote: bool,
    pub policy: PathBuf,
    pub anytls: Compatibility,
    pub state_path: PathBuf,
    pub enabled: bool,
    pub applied: Option<String>,
    pub unverified: bool,
    pub status: String,
    pub last: Option<String>,
    pub pending: Option<String>,
    pub next_put: Option<Instant>,
    pub attempts: Vec<(Instant, bool)>,
    pub applied_revision: u64,
    pub manage_regions: bool,
}

impl Integration {
    pub fn new(api: Controller, names: AiNames, directory: &Path, remote: bool) -> Self {
        let policy = directory.join("policy.json");
        let state_path = directory.join("flow-control.json");
        let state: Value = fs::read_to_string(&state_path)
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_else(|| json!({"enabled": true}));
        let enabled = state.get("enabled").and_then(|v| v.as_bool()).unwrap_or(true);
        let applied = state.get("applied").and_then(|v| v.as_str()).map(String::from);
        let unverified = state.get("unverified").and_then(|v| v.as_bool()).unwrap_or(false);
        let status = if enabled {
            "等待接管"
        } else if unverified {
            "恢复结果未确认"
        } else {
            "已停用"
        }
        .to_string();
        let anytls = Compatibility::new(directory, api.clone());
        Self {
            api,
            names,
            remote,
            policy,
            anytls,
            state_path,
            enabled,
            applied,
            unverified,
            status,
            last: None,
            pending: None,
            next_put: None,
            attempts: Vec::new(),
            applied_revision: 0,
            manage_regions: false,
        }
    }

    pub fn persist(&mut self, enabled: bool, applied: Option<String>, unverified: bool) {
        let payload = json!({
            "enabled": enabled,
            "applied": applied,
            "unverified": unverified,
        });
        if let Ok(bytes) = serde_json::to_vec(&payload) {
            let _ = atomic_write(&self.state_path, &bytes, None);
        }
        self.enabled = enabled;
        self.applied = applied;
        self.unverified = unverified;
    }

    pub fn source(&self) -> Result<(String, String, PathBuf), String> {
        if !self.remote {
            return discover();
        }
        let mut name = env::var("FLOW_RUNTIME_PROFILE").unwrap_or_default();
        if name.is_empty() {
            let files: Vec<PathBuf> = fs::read_dir(CONFIG_DIR)
                .map_err(|_| "无法读取 /openclash".to_string())?
                .flatten()
                .map(|e| e.path())
                .filter(|p| {
                    let ext = p
                        .extension()
                        .and_then(|e| e.to_str())
                        .unwrap_or("")
                        .to_ascii_lowercase();
                    matches!(ext.as_str(), "yaml" | "yml")
                        && p.is_file()
                        && !p.symlink_metadata().is_ok_and(|m| m.file_type().is_symlink())
                })
                .collect();
            if files.len() != 1 {
                return Err("请只挂载当前运行配置所在目录，或指定 FLOW_RUNTIME_PROFILE 文件名".into());
            }
            name = files[0].file_name().unwrap().to_string_lossy().into_owned();
        }
        let p = Path::new(&name);
        let ext = p
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        if p.file_name().and_then(|f| f.to_str()) != Some(name.as_str())
            || !matches!(ext.as_str(), "yaml" | "yml")
        {
            return Err("运行配置必须是目录下的 YAML 文件名".into());
        }
        Ok((self.api.base.clone(), self.api.key.clone(), Path::new(CONFIG_DIR).join(name)))
    }

    pub fn read_raw(&self) -> Result<(String, String), String> {
        let (base, key, path) = self.source()?;
        let md = fs::symlink_metadata(&path).map_err(|_| MISMATCH.to_string())?;
        if base != self.api.base
            || key != self.api.key
            || md.file_type().is_symlink()
            || md.len() > 8 * 1024 * 1024
        {
            return Err(MISMATCH.into());
        }
        let raw = fs::read_to_string(&path).map_err(|_| MISMATCH.to_string())?;
        let digest = hex::encode(Sha256::digest(raw.as_bytes()));
        Ok((raw, digest))
    }

    pub fn verify_base(&self, doc: &Mapping, _live: &HashMap<String, Value>) -> Result<(), String> {
        let parsed = Url::parse(&self.api.base).map_err(|_| MISMATCH.to_string())?;
        let default_port = if parsed.scheme() == "https" { 443 } else { 80 };
        let mut port = parsed.port().unwrap_or(default_port).to_string();
        if self.remote {
            if let Ok(p) = env::var("FLOW_CONTROLLER_PORT") {
                if !p.is_empty() {
                    port = p;
                }
            }
        }
        let host = parsed.host_str().unwrap_or("");
        let binds = [
            format!("0.0.0.0:{port}"),
            format!("127.0.0.1:{port}"),
            format!(":{port}"),
            format!("[::]:{port}"),
            format!("{host}:{port}"),
        ];
        let ext_ctrl = doc
            .get(yk("external-controller"))
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let secret = match doc.get(yk("secret")) {
            Some(YVal::String(s)) => s.clone(),
            Some(YVal::Number(n)) => n.to_string(),
            _ => String::new(),
        };
        let meta = self
            .api
            .request("/version", None)
            .ok()
            .and_then(|v| v.get("meta").and_then(|m| m.as_bool()))
            .unwrap_or(false);
        let cfg_mode = self
            .api
            .request("/configs", None)
            .ok()
            .and_then(|v| v.get("mode").and_then(|m| m.as_str()).map(String::from))
            .unwrap_or_default();
        if !binds.iter().any(|b| b == ext_ctrl)
            || secret != self.api.key
            || !meta
            || !cfg_mode.eq_ignore_ascii_case("rule")
        {
            return Err(MISMATCH.into());
        }
        Ok(())
    }

    pub fn verify_members(&self, doc: &Mapping, live: &HashMap<String, Value>) -> Result<(), String> {
        let mut listed: HashSet<String> = HashSet::new();
        for key in ["proxies", "proxy-groups"] {
            if let Some(seq) = doc.get(yk(key)).and_then(|v| v.as_sequence()) {
                for obj in seq {
                    if let Some(n) = obj.as_mapping().and_then(|m| m.get(yk("name"))).and_then(|v| v.as_str()) {
                        listed.insert(n.to_string());
                    }
                }
            }
        }
        if listed.iter().any(|n| !live.contains_key(n)) {
            return Err(MISMATCH.into());
        }
        if self.remote {
            let managed = self.names.managed_set();
            let general_name = format!("{}Proxy", self.names.prefix);
            let fast_name = format!("{}Fast", self.names.prefix);
            let region_prefix = format!("{}Region · ", self.names.prefix);
            let mut skip: HashSet<String> = listed;
            skip.extend(managed.iter().cloned());
            skip.insert(general_name);
            skip.insert(fast_name);
            for s in [
                "DIRECT",
                "REJECT",
                "REJECT-DROP",
                "GLOBAL",
                "PASS",
                "PASS-RULE",
                "COMPATIBLE",
                "DNS",
            ] {
                skip.insert(s.to_string());
            }
            if managed.iter().all(|m| live.contains_key(m)) {
                for g in region_members(live, &self.names).keys() {
                    if g.starts_with(&region_prefix) {
                        skip.insert(g.clone());
                    }
                }
            }
            for (n, info) in live {
                if !skip.contains(n)
                    && info
                        .get("provider-name")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .is_empty()
                {
                    return Err(MISMATCH.into());
                }
            }
        }
        Ok(())
    }

    pub fn push(&self, payload: &str) -> Result<(), (u16, String)> {
        self.api
            .request("/configs?force=true", Some(json!({ "payload": payload })))
            .map(|_| ())
    }

    pub fn restore(&mut self) -> Result<(), String> {
        let live = self.api.snapshot()?;
        let managed = self.names.managed_set();
        if managed.iter().any(|m| live.contains_key(m)) {
            if self.applied.is_none() {
                return Err(COLLISION.into());
            }
            let (raw, digest) = self.read_raw()?;
            let orig: Mapping = serde_yaml::from_str::<YVal>(&raw)
                .ok()
                .and_then(|v| v.as_mapping().cloned())
                .ok_or(MISMATCH)?;
            if let Some(seq) = orig.get(yk("proxy-groups")).and_then(|v| v.as_sequence()) {
                if seq.iter().any(|g| {
                    g.as_mapping()
                        .and_then(|m| m.get(yk("name")))
                        .and_then(|v| v.as_str())
                        .is_some_and(|n| managed.contains(n))
                }) {
                    return Err(COLLISION.into());
                }
            }
            self.verify_base(&orig, &live)?;
            self.verify_members(&orig, &live)?;
            if self.read_raw()?.1 != digest || !managed.iter().all(|m| live.contains_key(m)) {
                return Err(MISMATCH.into());
            }
            self.push(&raw).map_err(|(_, m)| m)?;
            let after = self.api.snapshot()?;
            if managed.iter().any(|m| after.contains_key(m)) {
                return Err("恢复结果待核对，请在 OpenClash 重新应用配置".into());
            }
            self.verify_base(&orig, &after)?;
            self.verify_members(&orig, &after)?;
        }
        self.status = "已恢复 OpenClash 原配置".into();
        self.applied = None;
        Ok(())
    }

    pub fn build_signature(&self, path: &Path) -> String {
        let mut parts = vec![
            path.file_name().unwrap_or_default().to_string_lossy().into_owned(),
            self.anytls.revision.to_string(),
        ];
        for p in [
            Some(path),
            if self.remote { None } else { Some(Path::new(UCI_PATH)) },
            if self.policy.exists() {
                Some(self.policy.as_path())
            } else {
                None
            },
        ]
        .into_iter()
        .flatten()
        {
            if let Some((ino, sz, mt)) = file_sig(p) {
                parts.push(format!("{ino}:{sz}:{mt}"));
            }
        }
        parts.join("|")
    }
}

impl RouterIntegration for Integration {
    fn can_restore(&self) -> bool {
        true
    }
    fn enabled(&self) -> bool {
        self.enabled
    }
    fn unverified(&self) -> bool {
        self.unverified
    }
    fn status(&self) -> String {
        self.status.clone()
    }
    fn anytls_view(&self) -> Option<Value> {
        Some(self.anytls.view())
    }

    fn toggle(&mut self, enabled: bool) -> Result<(), String> {
        if enabled && self.unverified {
            return Err("请先确认恢复结果".into());
        }
        let applied = self.applied.clone();
        self.persist(enabled, applied, !enabled);
        self.pending = None;
        self.last = None;
        self.attempts.clear();
        self.next_put = None;
        self.status = if enabled {
            "等待接管".into()
        } else {
            "等待核对恢复结果".into()
        };
        if !enabled {
            self.anytls.cancel();
            self.restore()?;
            self.persist(false, None, false);
        }
        Ok(())
    }

    fn change_anytls(&mut self, mode: &str) -> Result<(), String> {
        if !self.enabled || !MODES.contains(&mode) || self.anytls.mode == mode {
            return Err("Unavailable or changed".into());
        }
        let mut live = self.api.snapshot()?;
        self.ensure(&mut live)?;
        let before = self.anytls.mode.clone();
        self.anytls.save(mode)?;
        self.last = None;
        self.next_put = None;
        self.attempts.clear();
        if let Err(e) = self.ensure(&mut live) {
            let _ = self.anytls.save(&before);
            self.last = None;
            return Err(e);
        }
        Ok(())
    }

    fn ensure(&mut self, live: &mut HashMap<String, Value>) -> Result<(), String> {
        if !self.enabled {
            return Err("接管已关闭".into());
        }
        let (_, _, path) = self.source()?;
        let sig = self.build_signature(&path);
        let managed = self.names.managed_set();
        let installed = managed.iter().all(|m| live.contains_key(m));
        if installed && self.last.as_deref() == Some(sig.as_str()) {
            if self.manage_regions {
                let general_name = format!("{}Proxy", self.names.prefix);
                let fast_name = format!("{}Fast", self.names.prefix);
                let rp = format!("{}Region · ", self.names.prefix);
                guard_regions_generic(
                    &self.api,
                    live,
                    &[
                        (&self.names.parent, &self.names.pool),
                        (&general_name, &fast_name),
                    ],
                    Some(&rp),
                    &self.names,
                );
            }
            self.anytls.tick(live, &self.names.pool);
            return Ok(());
        }
        if !installed && managed.iter().any(|m| live.contains_key(m)) {
            return Err(COLLISION.into());
        }
        if self.pending.as_deref() != Some(sig.as_str()) || (!installed && self.last.is_some()) {
            self.last = None;
            self.pending = Some(sig);
            return Err("已发现 OpenClash，等待运行配置稳定".into());
        }
        let (raw, digest) = self.read_raw()?;
        let orig: Mapping = serde_yaml::from_str::<YVal>(&raw)
            .ok()
            .and_then(|v| v.as_mapping().cloned())
            .ok_or(MISMATCH)?;
        self.verify_base(&orig, live)?;
        self.verify_members(&orig, live)?;
        let prefs: Value = if self.policy.exists() {
            serde_json::from_str(&fs::read_to_string(&self.policy).unwrap_or_default())
                .unwrap_or_else(|_| json!({}))
        } else {
            json!({})
        };
        let (mut doc, reserved, modules) = render(&raw, &prefs, &self.names)?;
        let mut plan = self.anytls.plan(&mut doc);
        let mut payload = serde_yaml::to_string(&doc).map_err(|_| "YAML 序列化失败".to_string())?;
        let mut marker = hex::encode(Sha256::digest(payload.as_bytes()));
        if installed {
            validate_groups(live, &self.names)?;
            if self.applied.is_none() {
                return Err(COLLISION.into());
            }
        } else if reserved.iter().any(|r| live.contains_key(r)) {
            return Err(COLLISION.into());
        }

        if !installed || self.applied.as_deref() != Some(marker.as_str()) {
            let now = Instant::now();
            if self.next_put.is_some_and(|t| now < t) {
                return Err("配置刚刚加载过，暂缓重复覆写".into());
            }
            if self.read_raw()?.1 != digest {
                return Err(MISMATCH.into());
            }
            let repair = installed && self.anytls.revision != self.applied_revision;
            self.attempts
                .retain(|(at, _)| now.duration_since(*at).as_secs() < 1800);
            if self.attempts.iter().filter(|(_, k)| *k == repair).count() >= 3 {
                return Err("检测到配置反复重载，暂缓接管。请检查是否有其他覆写任务".into());
            }
            self.attempts.push((now, repair));
            self.next_put = Some(now + std::time::Duration::from_secs(120));

            if let Err((code, msg)) = self.push(&payload) {
                if code != 400 || plan.nodes.is_empty() {
                    return Err(format!("推送配置失败: HTTP {code} {msg}"));
                }
                if self.read_raw()?.1 != digest {
                    return Err(MISMATCH.into());
                }
                self.anytls.unsupported = true;
                let (mut doc2, _, _) = render(&raw, &prefs, &self.names)?;
                plan = self.anytls.plan(&mut doc2);
                payload = serde_yaml::to_string(&doc2).map_err(|_| "YAML 序列化失败".to_string())?;
                marker = hex::encode(Sha256::digest(payload.as_bytes()));
                self.push(&payload).map_err(|(c, m)| format!("HTTP {c} {m}"))?;
            }

            match self.api.snapshot().and_then(|cur| {
                validate_groups(&cur, &self.names)?;
                if !reserved.iter().all(|r| cur.contains_key(r)) {
                    return Err(MISMATCH.into());
                }
                Ok(cur)
            }) {
                Ok(cur) => {
                    self.persist(true, Some(marker), false);
                    *live = cur;
                }
                Err(_) => {
                    self.persist(false, Some(marker), true);
                    if self.read_raw()?.1 != digest {
                        return Err(MISMATCH.into());
                    }
                    let _ = self.push(&raw);
                    if self
                        .api
                        .snapshot()
                        .is_ok_and(|c| managed.iter().any(|m| c.contains_key(m)))
                    {
                        return Err("恢复结果待核对".into());
                    }
                    self.persist(false, None, false);
                    self.status = "接管校验失败，已回退到原配置".into();
                    return Err(self.status.clone());
                }
            }
        }

        self.anytls.activate(plan);
        self.applied_revision = self.anytls.revision;
        self.manage_regions = prefs
            .get("ai_regions")
            .and_then(|v| v.as_array())
            .is_some_and(|a| !a.is_empty());
        self.last = Some(sig);
        self.status = format!("已接管 · {}", modules.join("、"));
        if self.manage_regions {
            let general_name = format!("{}Proxy", self.names.prefix);
            let fast_name = format!("{}Fast", self.names.prefix);
            let rp = format!("{}Region · ", self.names.prefix);
            guard_regions_generic(
                &self.api,
                live,
                &[
                    (&self.names.parent, &self.names.pool),
                    (&general_name, &fast_name),
                ],
                Some(&rp),
                &self.names,
            );
        }
        self.anytls.tick(live, &self.names.pool);
        Ok(())
    }
}
