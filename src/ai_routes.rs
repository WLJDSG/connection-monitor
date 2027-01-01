use crate::util::{atomic_write, now_secs};
use chrono::DateTime;
use regex::Regex;
use reqwest::blocking::Client;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, Instant};

pub const COMPAT_PROVIDER: &str = "flow-anytls-probes-v1";
pub const BASE_URL: &str = "https://www.google.com/generate_204";
pub const CHECKS: &[(&str, &[(&str, &str)])] = &[
    (
        "OpenAI",
        &[
            ("https://chatgpt.com/", "200"),
            ("https://api.openai.com/v1/models", "401"),
        ],
    ),
    ("Gemini", &[("https://gemini.google.com/app", "200")]),
    (
        "Claude",
        &[
            ("https://claude.ai/login", "200"),
            ("https://api.anthropic.com/v1/models", "405"),
        ],
    ),
];

const SLACK: i64 = 50;
const SLACK_RATIO: f64 = 0.20;
const SWITCH_COOLDOWN: i64 = 1800;
const FAIL_STREAK: usize = 2;
const BATCH: i64 = 600;
const FULL: i64 = 3600;
const TOP: usize = 20;
const FRESH: i64 = FULL + 600;
const ACTIVE: i64 = 60;
const WORKERS: usize = 6;
const HEARTBEAT: i64 = 150;

#[derive(Debug, Clone)]
pub struct AiNames {
    pub namespace: String,
    pub prefix: String,
    pub parent: String,
    pub pool: String,
    pub preference: String,
}

impl AiNames {
    pub fn from_env() -> Self {
        let namespace = env::var("FLOW_AI_NAMESPACE")
            .ok()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "Flow".into());
        let prefix = format!("{namespace} · ");
        let parent = env::var("FLOW_AI_PARENT")
            .ok()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| format!("{prefix}AI"));
        let pool = env::var("FLOW_AI_POOL")
            .ok()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| format!("{prefix}Auto"));
        let pref_base = env::var("FLOW_AI_PREFERENCE")
            .ok()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| format!("{prefix}Manual"));
        let preference = format!("{pref_base} · ");
        Self {
            namespace,
            prefix,
            parent,
            pool,
            preference,
        }
    }

    pub fn managed_set(&self) -> HashSet<String> {
        let mut set = HashSet::new();
        set.insert(self.parent.clone());
        set.insert(self.pool.clone());
        for (s, _) in CHECKS {
            set.insert(format!("{}{s}", self.preference));
            set.insert(format!("{}{s}", self.prefix));
        }
        set
    }
}

pub fn check_service_names() -> Vec<&'static str> {
    CHECKS.iter().map(|(s, _)| *s).collect()
}

pub fn parse_stamp(item: &Value) -> i64 {
    let raw = item.get("time").and_then(|v| v.as_str()).unwrap_or("");
    DateTime::parse_from_rfc3339(raw)
        .map(|dt| dt.timestamp())
        .unwrap_or(0)
}

pub fn region_members(live: &HashMap<String, Value>, names: &AiNames) -> HashMap<String, Vec<String>> {
    let mut out = HashMap::new();
    let Some(all) = live
        .get(&names.parent)
        .and_then(|v| v.get("all"))
        .and_then(|v| v.as_array())
    else {
        return out;
    };
    for g in all.iter().skip(1) {
        if let Some(gname) = g.as_str() {
            if let Some(info) = live.get(gname) {
                if info.get("type").and_then(|v| v.as_str()) == Some("Selector") {
                    if let Some(members) = info.get("all").and_then(|v| v.as_array()) {
                        if !members.is_empty() {
                            out.insert(
                                gname.to_string(),
                                members
                                    .iter()
                                    .filter_map(|x| x.as_str().map(String::from))
                                    .collect(),
                            );
                        }
                    }
                }
            }
        }
    }
    out
}

pub fn failed_baseline(live: &HashMap<String, Value>, names: &AiNames, node: &str) -> bool {
    let test_url = live
        .get(&names.pool)
        .and_then(|g| g.get("testUrl"))
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let Some(history) = live
        .get(node)
        .and_then(|v| v.get("extra"))
        .and_then(|e| e.get(test_url))
        .and_then(|u| u.get("history"))
        .and_then(|h| h.as_array())
    else {
        return false;
    };
    if history.len() < 2 {
        return false;
    }
    let now = now_secs();
    history.iter().rev().take(2).all(|x| {
        x.get("delay").and_then(|d| d.as_i64()).unwrap_or(-1) == 0
            && (0..600).contains(&(now - parse_stamp(x)))
    })
}

pub fn validate_groups(live: &HashMap<String, Value>, names: &AiNames) -> Result<(), String> {
    let pool = live.get(&names.pool);
    let nodes: HashSet<String> = pool
        .and_then(|g| g.get("all"))
        .and_then(|v| v.as_array())
        .map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect())
        .unwrap_or_default();
    let master = live.get(&names.parent);
    let master_all: Vec<String> = master
        .and_then(|g| g.get("all"))
        .and_then(|v| v.as_array())
        .map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect())
        .unwrap_or_default();
    let mut reachable: HashSet<String> = master_all.iter().cloned().collect();
    for members in region_members(live, names).values() {
        reachable.extend(members.iter().cloned());
    }

    if pool.and_then(|g| g.get("type")).and_then(|v| v.as_str()) != Some("URLTest")
        || pool
            .and_then(|g| g.get("testUrl"))
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .is_empty()
        || nodes.is_empty()
        || master.and_then(|g| g.get("type")).and_then(|v| v.as_str()) != Some("Selector")
        || master_all.first().map(|s| s.as_str()) != Some(names.pool.as_str())
        || !nodes.is_subset(&reachable)
    {
        return Err("未找到匹配的 AI 分组，请检查接管配置或使用仅检测模式".into());
    }

    for (s, _) in CHECKS {
        for (group, first) in [
            (format!("{}{s}", names.prefix), names.parent.as_str()),
            (format!("{}{s}", names.preference), names.pool.as_str()),
        ] {
            let obj = live.get(&group);
            let all: Vec<String> = obj
                .and_then(|o| o.get("all"))
                .and_then(|v| v.as_array())
                .map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect())
                .unwrap_or_default();
            let all_set: HashSet<String> = all.iter().cloned().collect();
            let mut expected = nodes.clone();
            expected.insert(first.to_string());
            let now_val = obj.and_then(|o| o.get("now")).and_then(|v| v.as_str());
            if obj.and_then(|o| o.get("type")).and_then(|v| v.as_str()) != Some("Selector")
                || all.first().map(|s| s.as_str()) != Some(first)
                || all_set != expected
                || now_val.is_none_or(|n| !all_set.contains(n))
            {
                return Err("AI 分组成员不一致，已暂停切换。请检查订阅和分组映射".into());
            }
        }
    }
    Ok(())
}

pub fn candidates(live: &HashMap<String, Value>, root: &str) -> Result<Vec<String>, String> {
    if !root.is_empty() && live.get(root).and_then(|v| v.get("all")).is_none() {
        return Err("未找到指定的检测分组，请核对 FLOW_AI_SOURCE".into());
    }
    let mut todo: Vec<String> = if !root.is_empty() {
        vec![root.to_string()]
    } else {
        live.keys().cloned().collect()
    };
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    while let Some(n) = todo.pop() {
        if !seen.insert(n.clone()) {
            continue;
        }
        let Some(info) = live.get(&n) else { continue };
        if let Some(all) = info.get("all").and_then(|v| v.as_array()) {
            for child in all {
                if let Some(cs) = child.as_str() {
                    todo.push(cs.to_string());
                }
            }
        } else {
            let kind = info
                .get("type")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_ascii_lowercase();
            if !matches!(
                kind.as_str(),
                "direct" | "reject" | "rejectdrop" | "reject-drop" | "compatible" | "pass" | "passrule" | "dns" | ""
            ) {
                out.push(n);
            }
        }
    }
    if out.is_empty() {
        return Err("没有发现可检测的代理节点，请检查订阅是否已加载".into());
    }
    out.sort();
    Ok(out)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PoolEntry {
    pub delays: Vec<i64>,
    pub ready: bool,
    pub ms: i64,
}

fn median_i64(vals: &[i64]) -> i64 {
    if vals.is_empty() {
        return 0;
    }
    let mut sorted = vals.to_vec();
    sorted.sort_unstable();
    let mid = sorted.len() / 2;
    if sorted.len() % 2 == 1 {
        sorted[mid]
    } else {
        ((sorted[mid - 1] + sorted[mid]) as f64 / 2.0).round() as i64
    }
}

pub fn read_pool(proxies: &HashMap<String, Value>, names: &AiNames, now: i64) -> HashMap<String, PoolEntry> {
    let mut result = HashMap::new();
    let Some(group) = proxies.get(&names.pool) else {
        return result;
    };
    let test_url = group.get("testUrl").and_then(|v| v.as_str()).unwrap_or("");
    let Some(all) = group.get("all").and_then(|v| v.as_array()) else {
        return result;
    };
    for item in all {
        let Some(name) = item.as_str() else { continue };
        if name == "DIRECT" || name == "REJECT" {
            continue;
        }
        let Some(info) = proxies.get(name) else {
            continue;
        };
        if info.get("all").is_some() {
            continue;
        }
        let history = info
            .get("extra")
            .and_then(|e| e.get(test_url))
            .and_then(|u| u.get("history"))
            .and_then(|h| h.as_array());
        let mut recent = Vec::new();
        let mut ready = false;
        if let Some(h) = history {
            let start = h.len().saturating_sub(5);
            for x in &h[start..] {
                let age = now - parse_stamp(x);
                if (-15..1050).contains(&age) {
                    recent.push(x.get("delay").and_then(|d| d.as_i64()).unwrap_or(0));
                }
            }
            if !recent.is_empty() {
                if let Some(last) = h.last() {
                    ready = now - parse_stamp(last) < 420;
                }
            }
        }
        let ms = if ready && *recent.last().unwrap_or(&0) > 0 {
            let positives: Vec<i64> = recent.iter().copied().filter(|&x| x > 0).collect();
            median_i64(&positives)
        } else {
            0
        };
        result.insert(
            name.to_string(),
            PoolEntry {
                delays: recent,
                ready,
                ms,
            },
        );
    }
    result
}

pub fn improvement_needed(current_ms: i64) -> i64 {
    SLACK.max((current_ms as f64 * SLACK_RATIO).round() as i64)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProbeRow {
    pub at: i64,
    pub ms: i64,
    pub checks: Vec<i64>,
    pub issues: Vec<Option<String>>,
}

pub fn sample_ms(row: &ProbeRow, api_fallback: bool) -> i64 {
    if row.ms > 0 {
        return row.ms;
    }
    if api_fallback && row.checks.len() > 1 && row.checks[1] > 0 {
        return row.checks[1];
    }
    0
}

pub fn score(history: &[ProbeRow], now: i64, api_fallback: bool) -> Option<i64> {
    let last = history.last()?;
    let latest = sample_ms(last, api_fallback);
    if latest == 0 || !(0..=FRESH).contains(&(now - last.at)) {
        return None;
    }
    let vals: Vec<i64> = history
        .iter()
        .filter(|h| (0..=FRESH).contains(&(now - h.at)))
        .map(|h| sample_ms(h, api_fallback))
        .filter(|&ms| ms > 0)
        .collect();
    if vals.is_empty() {
        None
    } else {
        Some(median_i64(&vals))
    }
}

pub fn has_grace(history: &[ProbeRow], pool_entry: Option<&PoolEntry>, now: i64, api_fallback: bool) -> bool {
    if history.is_empty() || !pool_entry.is_some_and(|p| p.ms > 0) {
        return false;
    }
    let mut streak = 0usize;
    for row in history.iter().rev() {
        if !(0..=FRESH).contains(&(now - row.at)) {
            return false;
        }
        if sample_ms(row, api_fallback) > 0 {
            return streak > 0 && streak < FAIL_STREAK;
        }
        streak += 1;
        if streak >= FAIL_STREAK {
            return false;
        }
    }
    false
}

pub fn leaf_of(live: &HashMap<String, Value>, name: &str) -> String {
    let mut cur = name.to_string();
    for _ in 0..5 {
        let Some(edge) = live
            .get(&cur)
            .and_then(|v| v.get("now"))
            .and_then(|v| v.as_str())
        else {
            break;
        };
        if edge.is_empty() {
            break;
        }
        cur = edge.to_string();
    }
    cur
}

pub fn choose(
    names: &AiNames,
    pool: &HashMap<String, PoolEntry>,
    samples: &HashMap<String, Vec<ProbeRow>>,
    current: &str,
    now: i64,
    compare: bool,
    api_fallback: bool,
) -> (String, String, HashMap<String, i64>) {
    let mut ranked: Vec<(i64, String)> = Vec::new();
    for (name, history) in samples {
        if let Some(val) = score(history, now, api_fallback) {
            if pool.get(name).is_some_and(|p| p.ms > 0) {
                ranked.push((val, name.clone()));
            }
        }
    }
    if ranked.is_empty() {
        return (
            names.parent.clone(),
            "没有最近通过全部检查的候选，跟随原生分组".into(),
            HashMap::new(),
        );
    }
    ranked.sort();
    let (best, target) = ranked[0].clone();
    let scores: HashMap<String, i64> = ranked.into_iter().map(|(ms, n)| (n, ms)).collect();
    if let Some(&cur_ms) = scores.get(current) {
        let diff = cur_ms - best;
        let need = improvement_needed(cur_ms);
        if !compare && diff > need {
            return (current.to_string(), "等待同轮复测后比较延迟".into(), scores);
        }
        if diff <= need {
            let reason = if diff == 0 {
                "当前最快".to_string()
            } else {
                format!("仅快 {diff} ms（未超阈值 {need} ms），保留当前出口")
            };
            return (current.to_string(), reason, scores);
        }
        return (target, format!("目标服务探测快 {diff} ms"), scores);
    }
    let reason = if current == names.parent {
        "首次选优".to_string()
    } else {
        "旧出口未通过复检或已下线".to_string()
    };
    (target, reason, scores)
}

#[derive(Debug)]
pub enum ProbeFailure {
    Timeout,
    Network,
    Missing,
    Controller(String),
}

impl ProbeFailure {
    pub fn code(&self) -> &'static str {
        match self {
            Self::Timeout => "timeout",
            Self::Network => "network",
            Self::Missing => "missing",
            Self::Controller(_) => "controller",
        }
    }
}

#[derive(Clone)]
pub struct Controller {
    pub base: String,
    pub key: String,
    pub client: Client,
    pub providers: Arc<Mutex<HashMap<String, String>>>,
    pub include_providers: Arc<Mutex<bool>>,
}

static PROBE_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^(original|sni|relaxed)-[a-f0-9]{24}$").unwrap());

impl Controller {
    pub fn new(base: String, key: String) -> Self {
        let client = Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(35))
            .build()
            .expect("controller http client");
        Self {
            base: base.trim_end_matches('/').to_string(),
            key,
            client,
            providers: Arc::new(Mutex::new(HashMap::new())),
            include_providers: Arc::new(Mutex::new(false)),
        }
    }

    pub fn set_include_providers(&self, val: bool) {
        if let Ok(mut g) = self.include_providers.lock() {
            *g = val;
        }
    }

    pub fn request(&self, path: &str, body: Option<Value>) -> Result<Value, (u16, String)> {
        let url = format!("{}{path}", self.base);
        let timeout = if path.starts_with("/configs?") {
            Duration::from_secs(35)
        } else {
            Duration::from_secs(6)
        };
        let req = match body {
            Some(b) => self
                .client
                .put(&url)
                .timeout(timeout)
                .header("Authorization", format!("Bearer {}", self.key))
                .header("Content-Type", "application/json")
                .json(&b),
            None => self
                .client
                .get(&url)
                .timeout(timeout)
                .header("Authorization", format!("Bearer {}", self.key))
                .header("Content-Type", "application/json"),
        };
        let resp = req.send().map_err(|e| (0, e.to_string()))?;
        let status = resp.status().as_u16();
        let text = resp.text().unwrap_or_default();
        if !(200..300).contains(&status) {
            return Err((status, text));
        }
        if text.trim().is_empty() {
            return Ok(json!({}));
        }
        serde_json::from_str(&text).map_err(|e| (status, e.to_string()))
    }

    pub fn snapshot(&self) -> Result<HashMap<String, Value>, String> {
        let resp = self
            .request("/proxies", None)
            .map_err(|(c, e)| format!("Mihomo HTTP {c}: {e}"))?;
        let mut live: HashMap<String, Value> = resp
            .get("proxies")
            .and_then(|v| v.as_object())
            .map(|m| m.iter().map(|(k, v)| (k.clone(), v.clone())).collect())
            .unwrap_or_default();

        let inc = self.include_providers.lock().map(|g| *g).unwrap_or(false);
        let missing_member = live.values().any(|x| {
            x.get("all")
                .and_then(|a| a.as_array())
                .is_some_and(|arr| {
                    arr.iter()
                        .filter_map(|v| v.as_str())
                        .any(|n| !live.contains_key(n))
                })
        });

        let mut paths = HashMap::new();
        if inc || missing_member {
            if let Ok(pr) = self.request("/providers/proxies", None) {
                if let Some(providers) = pr.get("providers").and_then(|v| v.as_object()) {
                    for (provider, data) in providers {
                        let vt = data.get("vehicleType").and_then(|v| v.as_str()).unwrap_or("");
                        if vt == "Compatible" {
                            continue;
                        }
                        if provider == COMPAT_PROVIDER
                            && vt == "Inline"
                            && data
                                .get("proxies")
                                .and_then(|v| v.as_array())
                                .is_some_and(|arr| {
                                    arr.iter().all(|x| {
                                        x.get("name")
                                            .and_then(|n| n.as_str())
                                            .is_some_and(|s| PROBE_RE.is_match(s))
                                    })
                                })
                        {
                            continue;
                        }
                        if let Some(items) = data.get("proxies").and_then(|v| v.as_array()) {
                            for item in items {
                                let Some(name) = item.get("name").and_then(|v| v.as_str()) else {
                                    continue;
                                };
                                if live.contains_key(name) {
                                    return Err("不同来源的节点重名，请在提供者配置添加名称前缀".into());
                                }
                                paths.insert(
                                    name.to_string(),
                                    format!(
                                        "/providers/proxies/{}/",
                                        urlencoding::encode(provider)
                                    ),
                                );
                                live.insert(name.to_string(), item.clone());
                            }
                        }
                    }
                }
            }
        }
        if let Ok(mut g) = self.providers.lock() {
            *g = paths;
        }
        Ok(live)
    }

    pub fn compat_probe(&self, name: &str, url: &str) -> Result<i64, ProbeFailure> {
        let prov = format!("/providers/proxies/{COMPAT_PROVIDER}/");
        self.probe_inner(name, url, "204", Some(&prov))
    }

    pub fn probe(&self, name: &str, url: &str, expected: &str) -> Result<i64, ProbeFailure> {
        let prov = self.providers.lock().ok().and_then(|m| m.get(name).cloned());
        self.probe_inner(name, url, expected, prov.as_deref())
    }

    fn probe_inner(
        &self,
        name: &str,
        url: &str,
        expected: &str,
        provider: Option<&str>,
    ) -> Result<i64, ProbeFailure> {
        let prefix = provider.unwrap_or("/proxies/");
        let path = format!("{prefix}{}", urlencoding::encode(name));
        let query = format!(
            "url={}&expected={}&timeout=3000",
            urlencoding::encode(url),
            urlencoding::encode(expected)
        );
        let endpoint = if provider.is_some() {
            format!("{path}/healthcheck?{query}")
        } else {
            format!("{path}/delay?{query}")
        };
        let start = now_secs();
        if let Err((code, msg)) = self.request(&endpoint, None) {
            return match code {
                504 => Err(ProbeFailure::Timeout),
                503 => Err(ProbeFailure::Network),
                _ => Err(ProbeFailure::Controller(msg)),
            };
        }
        let state = self
            .request(&path, None)
            .map_err(|(_, m)| ProbeFailure::Controller(m))?;
        let extra = state.get("extra").and_then(|e| e.get(url));
        let history = extra
            .and_then(|u| u.get("history"))
            .and_then(|h| h.as_array());
        let Some(last) = history.and_then(|h| h.last()) else {
            return Err(ProbeFailure::Missing);
        };
        if parse_stamp(last) < start - 5 {
            return Err(ProbeFailure::Missing);
        }
        if !extra
            .and_then(|u| u.get("alive"))
            .and_then(|v| v.as_bool())
            .unwrap_or(false)
        {
            return Ok(0);
        }
        Ok(last.get("delay").and_then(|d| d.as_i64()).unwrap_or(0))
    }

    pub fn write_proxy(&self, name: &str, target: &str) -> Result<(), String> {
        let path = format!("/proxies/{}", urlencoding::encode(name));
        self.request(&path, Some(json!({ "name": target })))
            .map_err(|(c, m)| format!("HTTP {c}: {m}"))?;
        let check = self
            .request(&path, None)
            .map_err(|(c, m)| format!("HTTP {c}: {m}"))?;
        if check.get("now").and_then(|v| v.as_str()) != Some(target) {
            return Err("verification failed".into());
        }
        Ok(())
    }

    pub fn set_preference(
        &self,
        names: &AiNames,
        service: &str,
        expected: &str,
        target: &str,
    ) -> Result<(), String> {
        if service != "all" && !CHECKS.iter().any(|(s, _)| *s == service) {
            return Err("unknown service".into());
        }
        let group_name = if service == "all" {
            names.parent.clone()
        } else {
            format!("{}{service}", names.preference)
        };
        let live = self.snapshot()?;
        validate_groups(&live, names)?;
        let group = live.get(&group_name).ok_or("missing group")?;
        let group_all: Vec<&str> = group
            .get("all")
            .and_then(|v| v.as_array())
            .map(|a| a.iter().filter_map(|v| v.as_str()).collect())
            .unwrap_or_default();
        let pool_all: Vec<&str> = live
            .get(&names.pool)
            .and_then(|g| g.get("all"))
            .and_then(|v| v.as_array())
            .map(|a| a.iter().filter_map(|v| v.as_str()).collect())
            .unwrap_or_default();
        let group_now = group.get("now").and_then(|v| v.as_str()).unwrap_or("");

        if service == "all"
            && pool_all.contains(&target)
            && !group_all.contains(&target)
            && group_now == expected
        {
            let rm = region_members(&live, names);
            let matches: Vec<String> = rm
                .into_iter()
                .filter(|(_, members)| members.iter().any(|m| m == target))
                .map(|(g, _)| g)
                .collect();
            if matches.len() != 1 {
                return Err("missing or ambiguous region".into());
            }
            let region = &matches[0];
            let previous = live
                .get(region)
                .and_then(|v| v.get("now"))
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            if previous != target {
                self.write_proxy(region, target)?;
            }
            if expected != region {
                let res = (|| -> Result<(), String> {
                    let cur = self.snapshot()?;
                    if cur
                        .get(&names.parent)
                        .and_then(|v| v.get("now"))
                        .and_then(|v| v.as_str())
                        != Some(expected)
                    {
                        return Err("global selection changed".into());
                    }
                    self.write_proxy(&names.parent, region)
                })();
                if res.is_err() {
                    if let Ok(cur) = self.snapshot() {
                        if previous != target
                            && cur
                                .get(region)
                                .and_then(|v| v.get("now"))
                                .and_then(|v| v.as_str())
                                == Some(target)
                            && cur
                                .get(&names.parent)
                                .and_then(|v| v.get("now"))
                                .and_then(|v| v.as_str())
                                != Some(region.as_str())
                        {
                            let _ = self.write_proxy(region, &previous);
                        }
                    }
                    return res;
                }
            }
            return Ok(());
        }

        if group.get("type").and_then(|v| v.as_str()) != Some("Selector")
            || group_now != expected
            || !group_all.contains(&target)
            || (target != names.pool && !pool_all.contains(&target))
        {
            return Err("stale or invalid option".into());
        }
        if service != "all"
            && live
                .get(&names.parent)
                .and_then(|v| v.get("now"))
                .and_then(|v| v.as_str())
                != Some(names.pool.as_str())
        {
            return Err("global override".into());
        }
        self.write_proxy(&group_name, target)
    }

    pub fn select(
        &self,
        names: &AiNames,
        service: &str,
        old: &str,
        target: &str,
        manual: bool,
        preference: &str,
    ) -> Result<(), String> {
        if !CHECKS.iter().any(|(s, _)| *s == service) {
            return Err("unmanaged group".into());
        }
        let group_name = format!("{}{service}", names.prefix);
        let live = self.snapshot()?;
        validate_groups(&live, names)?;
        let group = live.get(&group_name).ok_or("missing group")?;
        let pref_now = live
            .get(&format!("{}{service}", names.preference))
            .and_then(|v| v.get("now"))
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let parent_now = live
            .get(&names.parent)
            .and_then(|v| v.get("now"))
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let group_all: Vec<&str> = group
            .get("all")
            .and_then(|v| v.as_array())
            .map(|a| a.iter().filter_map(|v| v.as_str()).collect())
            .unwrap_or_default();
        let pool_all: Vec<&str> = live
            .get(&names.pool)
            .and_then(|v| v.get("all"))
            .and_then(|v| v.as_array())
            .map(|a| a.iter().filter_map(|v| v.as_str()).collect())
            .unwrap_or_default();

        if pref_now != preference
            || (!manual
                && preference != names.pool
                && target != preference
                && !(target == names.parent
                    && !region_members(&live, names).is_empty()
                    && failed_baseline(&live, names, preference)))
            || group.get("type").and_then(|v| v.as_str()) != Some("Selector")
            || group.get("now").and_then(|v| v.as_str()) != Some(old)
            || (parent_now != names.pool) != manual
            || !group_all.contains(&target)
            || (target != names.parent && (manual || !pool_all.contains(&target)))
        {
            return Err("selection changed".into());
        }
        self.write_proxy(&group_name, target)
    }
}

pub trait RouterIntegration: Send {
    fn can_restore(&self) -> bool;
    fn enabled(&self) -> bool;
    fn unverified(&self) -> bool;
    fn status(&self) -> String;
    fn ensure(&mut self, live: &mut HashMap<String, Value>) -> Result<(), String>;
    fn toggle(&mut self, enabled: bool) -> Result<(), String>;
    fn change_anytls(&mut self, _mode: &str) -> Result<(), String> {
        Err("Unavailable".into())
    }
    fn anytls_view(&self) -> Option<Value> {
        None
    }
}

pub struct RemotePause {
    api: Controller,
    names: AiNames,
    path: PathBuf,
    enabled: bool,
    unverified: bool,
}

impl RemotePause {
    pub fn new(api: Controller, names: AiNames, directory: &Path) -> Self {
        let path = directory.join("ai-paused.json");
        let state: Value = fs::read_to_string(&path)
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_else(|| json!({}));
        let enabled = !state.get("paused").and_then(|v| v.as_bool()).unwrap_or(false);
        let unverified = state
            .get("unverified")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        Self {
            api,
            names,
            path,
            enabled,
            unverified,
        }
    }

    fn persist(&mut self, enabled: bool, unverified: bool) {
        let payload = json!({ "paused": !enabled, "unverified": unverified });
        if let Ok(bytes) = serde_json::to_vec(&payload) {
            let _ = atomic_write(&self.path, &bytes, None);
        }
        self.enabled = enabled;
        self.unverified = unverified;
    }
}

impl RouterIntegration for RemotePause {
    fn can_restore(&self) -> bool {
        false
    }
    fn enabled(&self) -> bool {
        self.enabled
    }
    fn unverified(&self) -> bool {
        self.unverified
    }
    fn status(&self) -> String {
        if self.enabled {
            "仅管理 AI 出口，路由器保留原有覆写".into()
        } else if !self.unverified {
            "自动出口交还路由器，保留手动固定和已有覆写".into()
        } else {
            "暂停后回退结果待核对".into()
        }
    }
    fn ensure(&mut self, live: &mut HashMap<String, Value>) -> Result<(), String> {
        if !self.enabled {
            return Err("选优已暂停".into());
        }
        validate_groups(live, &self.names)
    }
    fn toggle(&mut self, enabled: bool) -> Result<(), String> {
        self.persist(enabled, !enabled);
        if enabled {
            return Ok(());
        }
        let live = self.api.snapshot()?;
        validate_groups(&live, &self.names)?;
        let manual = live
            .get(&self.names.parent)
            .and_then(|v| v.get("now"))
            .and_then(|v| v.as_str())
            != Some(self.names.pool.as_str());
        for (service, _) in CHECKS {
            let old = live
                .get(&format!("{}{service}", self.names.prefix))
                .and_then(|v| v.get("now"))
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let preference = live
                .get(&format!("{}{service}", self.names.preference))
                .and_then(|v| v.get("now"))
                .and_then(|v| v.as_str())
                .unwrap_or("");
            if old != self.names.parent && (manual || preference == self.names.pool) {
                self.api
                    .select(&self.names, service, old, &self.names.parent, manual, preference)?;
            }
        }
        self.persist(false, false);
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SavedState {
    #[serde(default)]
    samples: HashMap<String, HashMap<String, Vec<ProbeRow>>>,
    #[serde(default)]
    basic: i64,
    #[serde(default)]
    baseline: HashMap<String, Vec<ProbeRow>>,
    #[serde(default)]
    events: Vec<Value>,
    #[serde(default)]
    at: i64,
    #[serde(default)]
    full: i64,
    #[serde(default)]
    completed: i64,
    #[serde(default)]
    members: Vec<String>,
    #[serde(default)]
    latest: HashMap<String, i64>,
    #[serde(default)]
    batch: i64,
    #[serde(default)]
    last_switch: HashMap<String, i64>,
}

struct OptState {
    router: Option<Box<dyn RouterIntegration>>,
    basic: i64,
    baseline: HashMap<String, Vec<ProbeRow>>,
    view: Value,
    events: Vec<Value>,
    samples: HashMap<String, HashMap<String, Vec<ProbeRow>>>,
    batch: i64,
    full: i64,
    completed: i64,
    last_saved: i64,
    scan: Option<Value>,
    generation: u64,
    members: HashSet<String>,
    latest: HashMap<String, i64>,
    last_switch: HashMap<String, i64>,
}

pub struct Optimizer {
    pub mode: String,
    pub names: AiNames,
    api: Controller,
    source: String,
    path: PathBuf,
    has_router: bool,
    state: Mutex<OptState>,
}

impl Optimizer {
    pub fn new(
        api: Controller,
        names: AiNames,
        directory: &Path,
        mode: String,
        router: Option<Box<dyn RouterIntegration>>,
    ) -> Arc<Self> {
        let include = mode == "observe" || router.as_ref().is_some_and(|r| r.can_restore());
        api.set_include_providers(include);
        let has_router = router.is_some();
        let path = directory.join("ai-routes.json");
        let mut samples: HashMap<String, HashMap<String, Vec<ProbeRow>>> = CHECKS
            .iter()
            .map(|(s, _)| ((*s).to_string(), HashMap::new()))
            .collect();
        let mut events = Vec::new();
        let mut basic = 0;
        let mut baseline = HashMap::new();
        let mut latest = HashMap::new();
        let mut members = HashSet::new();
        let mut batch = 0;
        let mut full = 0;
        let mut completed = 0;
        let mut last_switch = HashMap::new();

        if let Ok(raw) = fs::read_to_string(&path) {
            if let Ok(saved) = serde_json::from_str::<SavedState>(&raw) {
                events = saved.events.into_iter().take(40).collect();
                let age = now_secs() - saved.at;
                if (0..FRESH).contains(&age) {
                    for (s, _) in CHECKS {
                        if let Some(m) = saved.samples.get(*s) {
                            samples.insert((*s).to_string(), m.clone());
                        }
                    }
                    basic = saved.basic;
                    baseline = saved.baseline;
                    latest = saved.latest;
                    members = saved.members.into_iter().collect();
                    batch = saved.batch;
                    full = saved.full;
                    completed = saved.completed;
                    last_switch = saved
                        .last_switch
                        .into_iter()
                        .filter(|(k, _)| CHECKS.iter().any(|(s, _)| *s == k.as_str()))
                        .collect();
                }
            }
        }

        let view = json!({
            "mode": mode,
            "services": [],
            "nodes": [],
            "events": [],
            "updated": 0
        });

        Arc::new(Self {
            mode,
            names,
            api,
            source: env::var("FLOW_AI_SOURCE").unwrap_or_default(),
            path,
            has_router,
            state: Mutex::new(OptState {
                router,
                basic,
                baseline,
                view,
                events,
                samples,
                batch,
                full,
                completed,
                last_saved: 0,
                scan: None,
                generation: 0,
                members,
                latest,
                last_switch,
            }),
        })
    }

    pub fn has_router(&self) -> bool {
        self.has_router
    }

    pub fn healthy(&self) -> bool {
        let Ok(st) = self.state.lock() else {
            return false;
        };
        let router_ok = st.router.as_ref().is_none_or(|r| r.enabled());
        let has_err = st.view.get("error").is_some_and(|v| !v.is_null());
        let updated = st.view.get("updated").and_then(|v| v.as_i64()).unwrap_or(0);
        let age = now_secs() - updated;
        self.mode == "auto" && router_ok && !has_err && (0..HEARTBEAT).contains(&age)
    }

    pub fn public_view(&self) -> Value {
        let Ok(st) = self.state.lock() else {
            return json!({ "mode": self.mode });
        };
        self.public_view_locked(&st)
    }

    fn public_view_locked(&self, st: &OptState) -> Value {
        let mut view = st.view.clone();
        if let (Some(obj), Some(router)) = (view.as_object_mut(), st.router.as_ref()) {
            obj.insert("control".into(), json!(router.enabled()));
            obj.insert("can_restore".into(), json!(router.can_restore()));
            obj.insert("integration".into(), json!(router.status()));
            if let Some(av) = router.anytls_view() {
                obj.insert("anytls".into(), av);
            }
            if router.unverified() {
                obj.insert(
                    "error".into(),
                    json!("恢复结果未确认，请重试或核对 OpenClash 当前状态"),
                );
            }
            if !router.enabled() {
                obj.insert("mode".into(), json!("disabled"));
                obj.insert("nodes".into(), json!([]));
                obj.insert("services".into(), json!([]));
                obj.insert("events".into(), json!([]));
                obj.insert("scan".into(), Value::Null);
                obj.insert("manual".into(), json!(false));
                obj.insert("master".into(), Value::Null);
            }
        }
        view
    }

    pub fn toggle(&self, enabled: bool) -> Result<Value, String> {
        let mut st = self.state.lock().map_err(|_| "lock poisoned".to_string())?;
        if self.mode != "auto" {
            return Err("not local".into());
        }
        {
            let Some(router) = st.router.as_ref() else {
                return Err("not local".into());
            };
            if enabled && router.enabled() {
                return Err("already managed".into());
            }
        }
        st.generation += 1;
        st.scan = None;
        st.last_switch.clear();
        st.view = json!({"mode": self.mode, "updated": 0, "services": [], "nodes": [], "events": []});
        st.full = 0;
        st.batch = 0;
        st.completed = 0;
        st.members.clear();
        let res = st.router.as_mut().unwrap().toggle(enabled);
        if let Err(e) = res {
            if let Some(obj) = st.view.as_object_mut() {
                obj.insert("error".into(), json!("操作结果未确认，请检查存储权限和控制器状态"));
            }
            return Err(e);
        }
        Ok(self.public_view_locked(&st))
    }

    pub fn change_anytls(&self, mode: &str) -> Result<Value, String> {
        let mut st = self.state.lock().map_err(|_| "lock poisoned".to_string())?;
        let healthy = {
            let router_ok = st.router.as_ref().is_none_or(|r| r.enabled());
            let has_err = st.view.get("error").is_some_and(|v| !v.is_null());
            let updated = st.view.get("updated").and_then(|v| v.as_i64()).unwrap_or(0);
            self.mode == "auto" && router_ok && !has_err && (0..HEARTBEAT).contains(&(now_secs() - updated))
        };
        if !healthy {
            return Err("Unavailable".into());
        }
        let Some(router) = st.router.as_mut() else {
            return Err("Unavailable".into());
        };
        router.change_anytls(mode)?;
        st.generation += 1;
        st.scan = None;
        st.last_switch.clear();
        st.members.clear();
        st.full = 0;
        st.completed = 0;
        st.batch = 0;
        let events = st.events.clone();
        st.view = json!({"mode": self.mode, "updated": 0, "services": [], "nodes": [], "events": events});
        Ok(self.public_view_locked(&st))
    }

    pub fn change(
        &self,
        service: &str,
        expected: Option<&str>,
        target: Option<&str>,
    ) -> Result<Value, String> {
        if self.mode != "auto" {
            return Err("read only".into());
        }
        let mut st = self.state.lock().map_err(|_| "busy".to_string())?;
        let updated = st.view.get("updated").and_then(|v| v.as_i64()).unwrap_or(0);
        let has_err = st.view.get("error").is_some_and(|v| !v.is_null());
        if let Some(router) = st.router.as_mut() {
            if !router.enabled() || has_err || !(0..HEARTBEAT).contains(&(now_secs() - updated)) {
                return Err("paused".into());
            }
            let mut live = self.api.snapshot()?;
            router.ensure(&mut live)?;
        }
        self.api.set_preference(
            &self.names,
            service,
            expected.unwrap_or(&self.names.pool),
            target.unwrap_or(&self.names.pool),
        )?;
        self.apply_update(&mut st, true, None, false, &HashSet::new(), false, false)?;
        Ok(self.public_view_locked(&st))
    }

    fn test_pair(&self, service: &str, name: &str, retry: bool) -> (String, String, ProbeRow) {
        let checks = CHECKS
            .iter()
            .find(|(s, _)| *s == service)
            .map(|(_, c)| *c)
            .unwrap_or(&[(BASE_URL, "204")]);
        let mut results = Vec::new();
        let mut issues = Vec::new();
        for &(url, code) in checks {
            match self.api.probe(name, url, code) {
                Ok(delay) => {
                    results.push(delay);
                    issues.push(if delay > 0 { None } else { Some("status".into()) });
                }
                Err(e) => {
                    results.push(0);
                    issues.push(Some(e.code().to_string()));
                }
            }
        }
        let all_ok = !results.is_empty() && results.iter().all(|&r| r > 0);
        let has_ctrl_err = issues.iter().any(|i| i.as_deref() == Some("controller"));
        if retry && !all_ok && !has_ctrl_err {
            return self.test_pair(service, name, false);
        }
        let ms = if all_ok {
            *results.iter().max().unwrap_or(&0)
        } else {
            0
        };
        (
            service.to_string(),
            name.to_string(),
            ProbeRow {
                at: now_secs(),
                ms,
                checks: results,
                issues,
            },
        )
    }

    fn plan(
        &self,
        st: &OptState,
        pool: &HashMap<String, PoolEntry>,
        active: &HashMap<String, Option<String>>,
        now: i64,
    ) -> (&'static str, Vec<(String, String)>) {
        let mut order: Vec<String> = pool.keys().cloned().collect();
        order.sort_by(|a, b| {
            let ma = pool[a].ms;
            let mb = pool[b].ms;
            let ka = if ma > 0 { ma } else { i64::MAX };
            let kb = if mb > 0 { mb } else { i64::MAX };
            (ka, a).cmp(&(kb, b))
        });
        let mut kind = if st.full == 0 || now - st.full >= FULL {
            "full"
        } else if now - st.batch >= BATCH {
            "top"
        } else {
            "active"
        };
        let mut jobs: Vec<(String, Vec<String>)> = Vec::new();
        if self.mode == "observe" && now - st.basic >= 180 {
            jobs.push(("Base".to_string(), order.clone()));
            if kind == "active" {
                kind = "base";
            }
        }
        for &(service, _) in CHECKS {
            let history = st.samples.get(service);
            let current = active.get(service).and_then(|o| o.as_deref());
            let mut picks: Vec<String> = if kind == "full" {
                order.clone()
            } else if kind == "top" {
                let mut ranked: Vec<String> =
                    order.iter().filter(|n| pool[*n].ms > 0).cloned().collect();
                let use_fb = service == "Claude"
                    && !ranked.iter().any(|n| {
                        history
                            .and_then(|h| h.get(n))
                            .and_then(|v| score(v, now, false))
                            .is_some()
                    });
                ranked.sort_by_key(|n| {
                    history
                        .and_then(|h| h.get(n))
                        .and_then(|v| score(v, now, use_fb))
                        .unwrap_or(i64::MAX)
                });
                ranked.truncate(TOP);
                ranked
            } else {
                Vec::new()
            };
            if let Some(cur) = current {
                if pool.contains_key(cur) {
                    let last_at = history
                        .and_then(|h| h.get(cur))
                        .and_then(|v| v.last())
                        .map(|r| r.at)
                        .unwrap_or(0);
                    if kind != "active" || now - last_at >= ACTIVE {
                        picks.retain(|x| x != cur);
                        picks.insert(0, cur.to_string());
                    }
                }
            }
            jobs.push((service.to_string(), picks));
        }

        let max_len = jobs.iter().map(|(_, v)| v.len()).max().unwrap_or(0);
        let mut pairs = Vec::new();
        for i in 0..max_len {
            for (s, names) in &jobs {
                if i < names.len() {
                    pairs.push((s.clone(), names[i].clone()));
                }
            }
        }
        (kind, pairs)
    }

    fn fetch_context(
        &self,
        st: &mut OptState,
    ) -> Result<(HashMap<String, Value>, HashMap<String, PoolEntry>, HashMap<String, Option<String>>), String> {
        let mut live = self.api.snapshot()?;
        let now = now_secs();
        let observing = self.mode == "observe";
        let (pool, stamps) = if observing {
            let mut pool = HashMap::new();
            let mut stamps = HashMap::new();
            for n in candidates(&live, &self.source)? {
                let hist: Vec<ProbeRow> = st
                    .baseline
                    .get(&n)
                    .map(|v| {
                        v.iter()
                            .filter(|x| (0..1050).contains(&(now - x.at)))
                            .cloned()
                            .collect()
                    })
                    .unwrap_or_default();
                let delays: Vec<i64> = hist.iter().map(|x| x.ms).collect();
                let fresh = hist.last().is_some_and(|x| now - x.at < 420);
                let ms = if fresh && *delays.last().unwrap_or(&0) > 0 {
                    let pos: Vec<i64> = delays.iter().copied().filter(|&x| x > 0).collect();
                    median_i64(&pos)
                } else {
                    0
                };
                pool.insert(n.clone(), PoolEntry { delays, ready: fresh, ms });
                stamps.insert(n, vec![1i64]);
            }
            (pool, stamps)
        } else {
            if let Some(router) = st.router.as_mut() {
                router.ensure(&mut live)?;
            }
            validate_groups(&live, &self.names)?;
            let pool = read_pool(&live, &self.names, now);
            let pool_all: HashSet<String> = live
                .get(&self.names.pool)
                .and_then(|g| g.get("all"))
                .and_then(|v| v.as_array())
                .map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect())
                .unwrap_or_default();
            let pool_keys: HashSet<String> = pool.keys().cloned().collect();
            if pool_all != pool_keys {
                return Err("自动分组需要可单独测速的节点，已暂停选优".into());
            }
            let test_url = live
                .get(&self.names.pool)
                .and_then(|g| g.get("testUrl"))
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let mut stamps = HashMap::new();
            for n in pool.keys() {
                let h = live
                    .get(n)
                    .and_then(|v| v.get("extra"))
                    .and_then(|e| e.get(test_url))
                    .and_then(|u| u.get("history"))
                    .and_then(|a| a.as_array())
                    .map(|a| a.iter().map(parse_stamp).collect::<Vec<i64>>())
                    .unwrap_or_default();
                stamps.insert(n.clone(), h);
            }
            (pool, stamps)
        };

        let pool_keys: HashSet<String> = pool.keys().cloned().collect();
        let reset = st.members != pool_keys
            || (!st.latest.is_empty()
                && !st
                    .latest
                    .iter()
                    .any(|(n, prev)| stamps.get(n).is_some_and(|v| v.contains(prev))));
        if reset {
            st.samples = CHECKS
                .iter()
                .map(|(s, _)| ((*s).to_string(), HashMap::new()))
                .collect();
            st.batch = 0;
            st.full = 0;
            st.completed = 0;
            st.basic = 0;
            st.baseline.clear();
            st.generation += 1;
            st.scan = None;
            st.last_switch.clear();
        }
        st.latest = stamps
            .into_iter()
            .filter_map(|(n, h)| h.last().copied().map(|ts| (n, ts)))
            .collect();
        st.members = pool_keys;

        let active: HashMap<String, Option<String>> = CHECKS
            .iter()
            .map(|(s, _)| {
                let leaf = if observing {
                    None
                } else {
                    Some(leaf_of(&live, &format!("{}{s}", self.names.prefix)))
                };
                ((*s).to_string(), leaf)
            })
            .collect();
        Ok((live, pool, active))
    }

    fn record_rows(st: &mut OptState, rows: Vec<(String, String, ProbeRow)>) {
        for (s, n, row) in rows {
            let store = if s == "Base" {
                &mut st.baseline
            } else {
                st.samples.entry(s).or_default()
            };
            let hist = store.entry(n).or_default();
            hist.push(row);
            if hist.len() > 5 {
                let drop_n = hist.len() - 5;
                hist.drain(0..drop_n);
            }
        }
    }

    pub fn update(self: &Arc<Self>) -> Result<(), String> {
        let (kind, pairs, generation, live_snap) = {
            let mut st = self.state.lock().map_err(|_| "lock poisoned".to_string())?;
            if st.router.as_ref().is_some_and(|r| !r.enabled()) {
                return Ok(());
            }
            let ctx = self.fetch_context(&mut st)?;
            let start = now_secs();
            let (kind, pairs) = self.plan(&st, &ctx.1, &ctx.2, start);
            let generation = st.generation;
            if pairs.is_empty() {
                self.apply_update(&mut st, false, Some(ctx), false, &HashSet::new(), false, false)?;
                return Ok(());
            }
            st.scan = Some(json!({
                "kind": kind,
                "started": start,
                "total": pairs.len(),
                "done": 0
            }));
            let live_clone = ctx.0.clone();
            self.apply_update(&mut st, false, Some(ctx), true, &HashSet::new(), false, false)?;
            (kind, pairs, generation, live_clone)
        };

        let start = now_secs();
        let queue = Arc::new(Mutex::new({
            let mut q = pairs;
            q.reverse();
            q
        }));
        let finished = Arc::new(Mutex::new(Vec::<(String, String, ProbeRow)>::new()));
        let tested = Arc::new(Mutex::new(HashSet::<(String, String)>::new()));
        let done_flag = Arc::new(AtomicBool::new(false));
        let mut handles = Vec::new();
        for _ in 0..WORKERS {
            let me = Arc::clone(self);
            let queue = Arc::clone(&queue);
            let finished = Arc::clone(&finished);
            let tested = Arc::clone(&tested);
            let live_snap = live_snap.clone();
            handles.push(std::thread::spawn(move || loop {
                if me.state.lock().map(|s| s.generation != generation).unwrap_or(true) {
                    break;
                }
                let pair = queue.lock().ok().and_then(|mut q| q.pop());
                let Some((s, n)) = pair else { break };
                let retry = me.mode == "auto"
                    && live_snap
                        .get(&format!("{}{s}", me.names.prefix))
                        .and_then(|v| v.get("now"))
                        .and_then(|v| v.as_str())
                        == Some(n.as_str())
                    && live_snap
                        .get(&format!("{}{s}", me.names.preference))
                        .and_then(|v| v.get("now"))
                        .and_then(|v| v.as_str())
                        == Some(me.names.pool.as_str());
                let res = me.test_pair(&s, &n, retry);
                if let Ok(mut t) = tested.lock() {
                    t.insert((s, n));
                }
                if let Ok(mut f) = finished.lock() {
                    f.push(res);
                }
            }));
        }

        let mut published = Instant::now();
        while !done_flag.load(Ordering::Relaxed) {
            let all_done = handles.iter().all(|h| h.is_finished());
            if !all_done && published.elapsed() < Duration::from_secs(4) {
                std::thread::sleep(Duration::from_millis(250));
                continue;
            }
            let batch_rows: Vec<(String, String, ProbeRow)> = finished
                .lock()
                .map(|mut f| std::mem::take(&mut *f))
                .unwrap_or_default();
            let tested_snap: HashSet<(String, String)> = tested
                .lock()
                .map(|t| t.clone())
                .unwrap_or_default();

            let mut st = self.state.lock().map_err(|_| "lock poisoned".to_string())?;
            if st.generation != generation {
                return Ok(());
            }
            let mut ctx = self.fetch_context(&mut st)?;
            if st.generation != generation {
                return Ok(());
            }
            Self::record_rows(&mut st, batch_rows);
            if let Some(scan) = st.scan.as_mut().and_then(|v| v.as_object_mut()) {
                scan.insert("done".into(), json!(tested_snap.len()));
            }
            if all_done {
                st.scan = None;
                if tested_snap.iter().any(|(s, _)| s == "Base") {
                    st.basic = start;
                    ctx = self.fetch_context(&mut st)?;
                }
                if kind == "full" {
                    st.full = start;
                    st.completed = now_secs();
                }
                if kind == "full" || kind == "top" {
                    st.batch = start;
                }
                done_flag.store(true, Ordering::Relaxed);
            }
            let compare = all_done && (kind == "full" || kind == "top");
            self.apply_update(&mut st, false, Some(ctx), !all_done, &tested_snap, compare, all_done)?;
            published = Instant::now();
        }

        for h in handles {
            let _ = h.join();
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn apply_update(
        &self,
        st: &mut OptState,
        control: bool,
        context: Option<(HashMap<String, Value>, HashMap<String, PoolEntry>, HashMap<String, Option<String>>)>,
        progress: bool,
        tested: &HashSet<(String, String)>,
        compare: bool,
        save: bool,
    ) -> Result<(), String> {
        let (live, pool, _active) = match context {
            Some(c) => c,
            None => self.fetch_context(st)?,
        };
        let observing = self.mode == "observe";
        let master = if observing {
            self.names.pool.clone()
        } else {
            live.get(&self.names.parent)
                .and_then(|v| v.get("now"))
                .and_then(|v| v.as_str())
                .unwrap_or(&self.names.pool)
                .to_string()
        };
        let manual = master != self.names.pool;
        let ready = pool.values().filter(|x| x.ready).count();
        let waiting = ready < pool.len();
        let now = now_secs();

        let mut services = Vec::new();
        let mut node_rows: HashMap<String, Value> = pool
            .iter()
            .map(|(n, p)| {
                (
                    n.clone(),
                    json!({
                        "name": n,
                        "delays": p.delays,
                        "ready": p.ready,
                        "ms": p.ms,
                        "services": {}
                    }),
                )
            })
            .collect();

        for &(s, _) in CHECKS {
            let pin = if observing {
                self.names.pool.clone()
            } else {
                live.get(&format!("{}{s}", self.names.preference))
                    .and_then(|v| v.get("now"))
                    .and_then(|v| v.as_str())
                    .unwrap_or(&self.names.pool)
                    .to_string()
            };
            let mut old = if observing {
                self.names.parent.clone()
            } else {
                live.get(&format!("{}{s}", self.names.prefix))
                    .and_then(|v| v.get("now"))
                    .and_then(|v| v.as_str())
                    .unwrap_or(&self.names.parent)
                    .to_string()
            };

            let valid: HashMap<String, Vec<ProbeRow>> = st
                .samples
                .get(s)
                .map(|m| {
                    m.iter()
                        .filter(|(n, _)| pool.contains_key(*n))
                        .map(|(k, v)| (k.clone(), v.clone()))
                        .collect()
                })
                .unwrap_or_default();
            let peers: HashMap<String, Vec<ProbeRow>> = if compare {
                valid
                    .iter()
                    .filter(|(n, _)| tested.contains(&(s.to_string(), (*n).clone())))
                    .map(|(k, v)| (k.clone(), v.clone()))
                    .collect()
            } else {
                valid.clone()
            };

            let (mut target, mut why, mut scores) =
                choose(&self.names, &pool, &peers, &old, now, compare, false);
            let mut api_fallback = false;
            if s == "Claude"
                && scores.is_empty()
                && !valid
                    .iter()
                    .any(|(n, h)| pool.get(n).is_some_and(|p| p.ms > 0) && score(h, now, false).is_some())
            {
                let (fb_t, fb_w, fb_s) =
                    choose(&self.names, &pool, &peers, &old, now, compare, true);
                if !fb_s.is_empty() {
                    api_fallback = true;
                    target = fb_t;
                    why = fb_w;
                    scores = fb_s;
                }
            }

            if scores.contains_key(&old) && target != old {
                let old_last = valid
                    .get(&old)
                    .and_then(|h| h.last())
                    .map(|r| sample_ms(r, api_fallback))
                    .unwrap_or(0);
                let target_last = valid
                    .get(&target)
                    .and_then(|h| h.last())
                    .map(|r| sample_ms(r, api_fallback))
                    .unwrap_or(0);
                let need = if old_last > 0 {
                    improvement_needed(old_last)
                } else {
                    SLACK
                };
                if !tested.contains(&(s.to_string(), target.clone()))
                    || !tested.contains(&(s.to_string(), old.clone()))
                    || old_last == 0
                    || target_last == 0
                    || target_last + need >= old_last
                {
                    target = old.clone();
                    why = format!("本轮提升未超过 {need} ms，保留当前出口");
                } else if !observing && !control {
                    let last_sw = st.last_switch.get(s).copied().unwrap_or(0);
                    if (0..SWITCH_COOLDOWN).contains(&(now - last_sw)) {
                        let remain = ((SWITCH_COOLDOWN - (now - last_sw) + 59) / 60).max(1);
                        target = old.clone();
                        why = format!("切换冷却中（剩余约 {remain} 分钟），保留当前出口");
                    }
                }
            }

            if old != self.names.parent && !scores.contains_key(&old) {
                if let Some(h) = valid.get(&old) {
                    if has_grace(h, pool.get(&old), now, api_fallback) {
                        target = old.clone();
                        why = "当前出口单次复检异常，等待下轮确认".into();
                    }
                }
            }

            if !observing
                && !control
                && !progress
                && !waiting
                && !manual
                && pin == self.names.pool
                && !scores.contains_key(&old)
                && target != self.names.parent
                && target != old
                && !tested.contains(&(s.to_string(), target.clone()))
            {
                let mut cands: Vec<(i64, String)> =
                    scores.iter().map(|(n, &ms)| (ms, n.clone())).collect();
                cands.sort();
                let mut found = false;
                for (_, cand) in cands.into_iter().take(3) {
                    let (_, _, row) = self.test_pair(s, &cand, false);
                    let cand_ms = sample_ms(&row, api_fallback);
                    let hist = st.samples.entry(s.to_string()).or_default().entry(cand.clone()).or_default();
                    hist.push(row);
                    if hist.len() > 5 {
                        let d = hist.len() - 5;
                        hist.drain(0..d);
                    }
                    if cand_ms > 0 {
                        scores.insert(cand.clone(), cand_ms);
                        target = cand;
                        found = true;
                        break;
                    }
                    scores.remove(&cand);
                }
                if !found {
                    target = self.names.parent.clone();
                    why = "备用节点未通过复检，跟随原生分组".into();
                }
            }

            if progress
                && (old == self.names.parent
                    || !tested.contains(&(s.to_string(), old.clone()))
                    || scores.contains_key(&old))
            {
                target = old.clone();
                why = "探测中，完成后比较延迟".into();
            }
            if waiting && !observing {
                target = old.clone();
                why = "等待基础探测完成".into();
            }
            if manual {
                target = self.names.parent.clone();
                why = "跟随 AI 网站的统一选择".into();
            } else if pin != self.names.pool {
                target = pin.clone();
                let checked = valid.get(&pin);
                if !region_members(&live, &self.names).is_empty()
                    && failed_baseline(&live, &self.names, &pin)
                {
                    target = self.names.parent.clone();
                    why = "固定节点连续两次测速失败，暂用自动选择".into();
                } else if checked.and_then(|h| h.last()).is_some_and(|r| r.ms == 0)
                    || pool.get(&pin).is_some_and(|p| p.ready && p.ms == 0)
                {
                    why = "探测未通过，仍保留手动选择".into();
                } else if scores.contains_key(&pin) {
                    why = "已手动固定".into();
                } else {
                    why = "手动固定，等待复检".into();
                }
            } else if control && old != target {
                why = "恢复自动选优".into();
            }

            if api_fallback
                && !manual
                && pin == self.names.pool
                && target != self.names.parent
                && !progress
                && !waiting
            {
                if why == "首次选优" {
                    why = "登录页未确认，按接口延迟选优".into();
                } else if why == "当前最快" {
                    why = "登录页未确认，按接口延迟保留当前出口".into();
                } else if !why.contains("登录页未确认") {
                    why = format!("登录页未确认（按接口延迟）· {why}");
                }
            }

            if old != target && self.mode == "auto" {
                self.api
                    .select(&self.names, s, &old, &target, manual, &pin)?;
                if !manual && pin == self.names.pool && target != self.names.parent {
                    st.last_switch.insert(s.to_string(), now);
                }
                st.events.insert(
                    0,
                    json!({
                        "at": now,
                        "service": s,
                        "before": old,
                        "after": target,
                        "reason": why,
                    }),
                );
                st.events.truncate(40);
                old = target.clone();
            }

            let mut passed = 0usize;
            let mut partial = 0usize;
            let mut checked_n = 0usize;
            let mut stale = 0usize;
            let mut api_only = 0usize;

            for (n, history) in &valid {
                if let Some(sample) = history.last() {
                    let fresh = (0..=FRESH).contains(&(now - sample.at));
                    let sc = score(history, now, false);
                    let hist_ms: Vec<i64> = history.iter().map(|h| h.ms).collect();
                    if let Some(nr) = node_rows.get_mut(n).and_then(|v| v.as_object_mut()) {
                        if let Some(svcs) = nr.get_mut("services").and_then(|v| v.as_object_mut()) {
                            svcs.insert(
                                s.to_string(),
                                json!({
                                    "at": sample.at,
                                    "ms": sample.ms,
                                    "checks": sample.checks,
                                    "issues": sample.issues,
                                    "score": sc,
                                    "fresh": fresh,
                                    "history": hist_ms,
                                }),
                            );
                        }
                    }
                    if fresh {
                        checked_n += 1;
                        if sample.ms > 0 {
                            passed += 1;
                        } else if sample.checks.iter().any(|&c| c > 0) {
                            partial += 1;
                        }
                        if sample.checks.len() > 1 && sample.checks[0] == 0 && sample.checks[1] > 0 {
                            api_only += 1;
                        }
                    } else {
                        stale += 1;
                    }
                }
            }

            let leaf = if observing {
                if target != self.names.parent {
                    target.clone()
                } else {
                    "暂无推荐".into()
                }
            } else {
                leaf_of(&live, &old)
            };
            if s == "Claude" && target == self.names.parent && !manual && !progress && partial > 0 {
                why = "登录页未确认，跟随原生分组".into();
            }
            let leaf_ms = valid
                .get(&leaf)
                .and_then(|h| {
                    score(h, now, false)
                        .or_else(|| if api_fallback { score(h, now, true) } else { None })
                });

            services.push(json!({
                "name": s,
                "selected": old,
                "fallback": old == self.names.parent,
                "pin": if pin == self.names.pool { Value::Null } else { json!(pin) },
                "leaf": leaf,
                "target": target,
                "reason": why,
                "ms": leaf_ms,
                "passed": passed,
                "partial": partial,
                "checked": checked_n,
                "stale": stale,
                "api_only": api_only,
            }));
        }

        let prev_events = st.view.get("events").cloned().unwrap_or_else(|| json!([]));
        if save
            || json!(st.events) != prev_events
            || (progress && now - st.last_saved >= 45)
        {
            let mut members_sorted: Vec<String> = st.members.iter().cloned().collect();
            members_sorted.sort();
            let saved = json!({
                "samples": st.samples,
                "basic": st.basic,
                "baseline": st.baseline,
                "events": st.events,
                "at": now,
                "full": st.full,
                "completed": st.completed,
                "members": members_sorted,
                "latest": st.latest,
                "batch": st.batch,
                "last_switch": st.last_switch,
            });
            if let Ok(bytes) = serde_json::to_vec(&saved) {
                let _ = atomic_write(&self.path, &bytes, None);
                st.last_saved = now;
            }
        }

        let nodes_list: Vec<Value> = node_rows.into_values().collect();
        st.view = json!({
            "mode": self.mode,
            "group": self.names.parent,
            "source": if observing { self.source.clone() } else { self.names.pool.clone() },
            "integration": st.router.as_ref().map(|r| r.status()).unwrap_or_default(),
            "updated": now,
            "batch": st.batch,
            "manual": manual,
            "ready": ready,
            "full": st.full,
            "completed": st.completed,
            "scan": st.scan,
            "master": if manual { json!(master) } else { Value::Null },
            "services": services,
            "nodes": nodes_list,
            "events": st.events,
        });
        Ok(())
    }

    pub fn run(self: Arc<Self>) {
        loop {
            if let Err(err) = self.update() {
                if let Ok(mut st) = self.state.lock() {
                    if let Some(obj) = st.view.as_object_mut() {
                        obj.insert("error".into(), json!(err));
                        obj.insert("scan".into(), Value::Null);
                    }
                }
            }
            std::thread::sleep(Duration::from_secs(5));
        }
    }
}
