use crate::ai_routes::{Controller, ProbeFailure, BASE_URL, COMPAT_PROVIDER};
use crate::util::{atomic_write, now_secs};
use hmac::{Hmac, Mac};
use regex::Regex;
use serde_json::{json, Value};
use serde_yaml::Mapping;
use sha2::Sha256;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;

const URLS: &[&str] = &[BASE_URL, "https://cp.cloudflare.com/generate_204", BASE_URL];
pub const MODES: &[&str] = &["off", "observe", "auto"];
const VARIANTS: &[&str] = &["original", "sni", "relaxed"];
const HOURLY: i64 = 3600;
const DAILY: i64 = 86400;

type HmacSha256 = Hmac<Sha256>;

fn read_json_map(path: &Path) -> HashMap<String, Value> {
    fs::read(path)
        .ok()
        .and_then(|b| serde_json::from_slice::<HashMap<String, Value>>(&b).ok())
        .unwrap_or_default()
}

fn write_json_map(path: &Path, map: &HashMap<String, Value>) {
    if let Ok(bytes) = serde_json::to_vec(map) {
        let _ = atomic_write(path, &bytes, None);
    }
}

pub struct CompatBatch {
    stop: Arc<AtomicBool>,
    results: Arc<Mutex<HashMap<String, Option<Value>>>>,
    total: usize,
    handles: Vec<JoinHandle<()>>,
}

pub struct Compatibility {
    api: Controller,
    choice: PathBuf,
    state: PathBuf,
    pub mode: String,
    pub sni: String,
    pub rows: HashMap<String, Value>,
    pub nodes: HashMap<String, Vec<String>>,
    pub applied: HashMap<String, String>,
    pub total: usize,
    pub revision: u64,
    pub warning: String,
    pub unsupported: bool,
    pub batch: Option<CompatBatch>,
    pub retry: i64,
}

pub struct CompatPlan {
    pub total: usize,
    pub nodes: HashMap<String, Vec<String>>,
    pub applied: HashMap<String, String>,
    pub warning: String,
}

impl Compatibility {
    pub fn new(directory: &Path, api: Controller) -> Self {
        let choice = directory.join("anytls-mode.json");
        let state = directory.join("anytls-state.json");
        let choice_map = read_json_map(&choice);
        let default_mode = env::var("FLOW_ANYTLS_MODE").unwrap_or_else(|_| "observe".into());
        let mut mode = choice_map
            .get("mode")
            .and_then(|v| v.as_str())
            .unwrap_or(&default_mode)
            .to_string();
        if !MODES.contains(&mode.as_str()) {
            mode = "off".to_string();
        }
        let sni = env::var("FLOW_ANYTLS_SNI").unwrap_or_else(|_| "www.microsoft.com".into());
        let rows = read_json_map(&state);
        Self {
            api,
            choice,
            state,
            mode,
            sni,
            rows,
            nodes: HashMap::new(),
            applied: HashMap::new(),
            total: 0,
            revision: 0,
            warning: String::new(),
            unsupported: false,
            batch: None,
            retry: 0,
        }
    }

    pub fn identity(&self, node: &Mapping) -> String {
        let mut sorted: BTreeMap<String, Value> = BTreeMap::new();
        for (k, v) in node {
            if let Some(ks) = k.as_str() {
                if ks != "name" {
                    let jv = serde_json::to_value(v).unwrap_or(Value::Null);
                    sorted.insert(ks.to_string(), jv);
                }
            }
        }
        let raw = serde_json::to_vec(&json!([self.sni, sorted])).unwrap_or_default();
        let mut mac = HmacSha256::new_from_slice(self.api.key.as_bytes()).expect("hmac");
        mac.update(&raw);
        hex::encode(mac.finalize().into_bytes())
    }

    pub fn cancel(&mut self) {
        if let Some(batch) = self.batch.take() {
            batch.stop.store(true, Ordering::Relaxed);
        }
    }

    pub fn save(&mut self, mode: &str) -> Result<(), String> {
        if !MODES.contains(&mode) {
            return Err("Invalid mode".into());
        }
        let mut map = HashMap::new();
        map.insert("mode".to_string(), Value::String(mode.to_string()));
        write_json_map(&self.choice, &map);
        self.cancel();
        self.mode = mode.to_string();
        self.unsupported = false;
        self.retry = 0;
        Ok(())
    }

    pub fn decision(&self, key: &str) -> &'static str {
        if self.mode != "auto" {
            return "original";
        }
        let Some(row) = self.rows.get(key).and_then(|v| v.as_object()) else {
            return "original";
        };
        let res = row.get("result").and_then(|v| v.as_str()).unwrap_or("");
        let row_mode = row.get("mode").and_then(|v| v.as_str()).unwrap_or("");
        let at = row.get("at").and_then(|v| v.as_i64());
        if let Some(at) = at {
            let age = now_secs() - at;
            if matches!(res, "sni" | "relaxed") && row_mode == "auto" && (0..2 * DAILY).contains(&age)
            {
                return if res == "sni" { "sni" } else { "relaxed" };
            }
        }
        "original"
    }

    pub fn plan(&self, doc: &mut Mapping) -> CompatPlan {
        let mut total = 0usize;
        let has_compat_provider = doc
            .get(serde_yaml::Value::String("proxy-providers".into()))
            .and_then(|v| v.as_mapping())
            .is_some_and(|m| m.contains_key(serde_yaml::Value::String(COMPAT_PROVIDER.into())));

        let has_include_all = doc
            .get(serde_yaml::Value::String("proxy-groups".into()))
            .and_then(|v| v.as_sequence())
            .is_some_and(|seq| {
                seq.iter().any(|g| {
                    g.as_mapping().is_some_and(|m| {
                        m.get(serde_yaml::Value::String("include-all".into()))
                            .and_then(|v| v.as_bool())
                            .unwrap_or(false)
                            || m.get(serde_yaml::Value::String("include-all-providers".into()))
                                .and_then(|v| v.as_bool())
                                .unwrap_or(false)
                    })
                })
            });

        // Count anytls proxies
        if let Some(proxies) = doc
            .get(serde_yaml::Value::String("proxies".into()))
            .and_then(|v| v.as_sequence())
        {
            for p in proxies {
                if p.as_mapping()
                    .and_then(|m| m.get(serde_yaml::Value::String("type".into())))
                    .and_then(|v| v.as_str())
                    .is_some_and(|t| t.eq_ignore_ascii_case("anytls"))
                {
                    total += 1;
                }
            }
        }

        if self.mode == "off" || total == 0 {
            return CompatPlan {
                total,
                nodes: HashMap::new(),
                applied: HashMap::new(),
                warning: String::new(),
            };
        }

        let sni_re = Regex::new(r"^[a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)+$").unwrap();
        let warning = if self.unsupported {
            "内核不支持独立探测，已暂停兼容检测".to_string()
        } else if has_compat_provider || has_include_all {
            "提供者名称冲突或分组自动收录所有提供者，已暂停兼容检测".to_string()
        } else if self.sni.len() > 253 || !sni_re.is_match(&self.sni) {
            "请检查 FLOW_ANYTLS_SNI".to_string()
        } else {
            String::new()
        };

        if !warning.is_empty() {
            return CompatPlan {
                total,
                nodes: HashMap::new(),
                applied: HashMap::new(),
                warning,
            };
        }

        let mut nodes: HashMap<String, Vec<String>> = HashMap::new();
        let mut applied: HashMap<String, String> = HashMap::new();
        let mut copies: Vec<serde_yaml::Value> = Vec::new();

        if let Some(proxies) = doc
            .get_mut(serde_yaml::Value::String("proxies".into()))
            .and_then(|v| v.as_sequence_mut())
        {
            for p in proxies.iter_mut() {
                let Some(m) = p.as_mapping_mut() else {
                    continue;
                };
                if !m
                    .get(serde_yaml::Value::String("type".into()))
                    .and_then(|v| v.as_str())
                    .is_some_and(|t| t.eq_ignore_ascii_case("anytls"))
                {
                    continue;
                }
                let skip_verify = m
                    .get(serde_yaml::Value::String("skip-cert-verify".into()))
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                if skip_verify {
                    continue;
                }
                let has_req = ["server", "port", "password", "name"]
                    .iter()
                    .all(|k| m.contains_key(serde_yaml::Value::String((*k).into())));
                let has_forbidden = ["fingerprint", "certificate", "private-key", "dialer-proxy"]
                    .iter()
                    .any(|k| {
                        m.get(serde_yaml::Value::String((*k).into()))
                            .is_some_and(|v| !v.is_null())
                    });
                if !has_req || has_forbidden {
                    continue;
                }
                let Some(name) = m
                    .get(serde_yaml::Value::String("name".into()))
                    .and_then(|v| v.as_str())
                    .map(String::from)
                else {
                    continue;
                };
                let key = self.identity(m);
                if !nodes.contains_key(&key) {
                    nodes.insert(key.clone(), Vec::new());
                    for &variant in VARIANTS {
                        if variant == "relaxed" && self.mode != "auto" {
                            continue;
                        }
                        let mut copy = m.clone();
                        copy.insert(
                            serde_yaml::Value::String("name".into()),
                            serde_yaml::Value::String(format!("{variant}-{}", &key[..24])),
                        );
                        if variant != "original" {
                            copy.insert(
                                serde_yaml::Value::String("sni".into()),
                                serde_yaml::Value::String(self.sni.clone()),
                            );
                        }
                        if variant == "relaxed" {
                            copy.insert(
                                serde_yaml::Value::String("skip-cert-verify".into()),
                                serde_yaml::Value::Bool(true),
                            );
                        }
                        copies.push(serde_yaml::Value::Mapping(copy));
                    }
                }
                nodes.entry(key.clone()).or_default().push(name);
                let action = self.decision(&key);
                if action != "original" {
                    m.insert(
                        serde_yaml::Value::String("sni".into()),
                        serde_yaml::Value::String(self.sni.clone()),
                    );
                    if action == "relaxed" {
                        m.insert(
                            serde_yaml::Value::String("skip-cert-verify".into()),
                            serde_yaml::Value::Bool(true),
                        );
                    }
                    applied.insert(key, action.to_string());
                }
            }
        }

        if !copies.is_empty() {
            let pp_key = serde_yaml::Value::String("proxy-providers".into());
            if !doc.contains_key(&pp_key) {
                doc.insert(pp_key.clone(), serde_yaml::Value::Mapping(Mapping::new()));
            }
            if let Some(providers) = doc.get_mut(&pp_key).and_then(|v| v.as_mapping_mut()) {
                let mut hc = Mapping::new();
                hc.insert(
                    serde_yaml::Value::String("enable".into()),
                    serde_yaml::Value::Bool(false),
                );
                let mut entry = Mapping::new();
                entry.insert(
                    serde_yaml::Value::String("type".into()),
                    serde_yaml::Value::String("inline".into()),
                );
                entry.insert(
                    serde_yaml::Value::String("payload".into()),
                    serde_yaml::Value::Sequence(copies),
                );
                entry.insert(
                    serde_yaml::Value::String("health-check".into()),
                    serde_yaml::Value::Mapping(hc),
                );
                providers.insert(
                    serde_yaml::Value::String(COMPAT_PROVIDER.into()),
                    serde_yaml::Value::Mapping(entry),
                );
            }
        }

        CompatPlan {
            total,
            nodes,
            applied,
            warning,
        }
    }

    pub fn activate(&mut self, plan: CompatPlan) {
        self.cancel();
        self.total = plan.total;
        self.nodes = plan.nodes;
        self.applied = plan.applied;
        self.warning = plan.warning;
        if self.mode != "off" && self.warning.is_empty() {
            let valid: HashSet<&String> = self.nodes.keys().collect();
            let before_len = self.rows.len();
            self.rows.retain(|k, _| valid.contains(k));
            if self.rows.len() != before_len {
                write_json_map(&self.state, &self.rows);
            }
        }
    }

    fn due(&self, key: &str, now: i64, live: &HashMap<String, Value>, pool_name: &str) -> bool {
        let Some(row) = self.rows.get(key).and_then(|v| v.as_object()) else {
            return true;
        };
        if row.get("mode").and_then(|v| v.as_str()) != Some(self.mode.as_str())
            || row.get("seed").and_then(|v| v.as_bool()).unwrap_or(false)
        {
            return true;
        }
        let Some(at) = row.get("at").and_then(|v| v.as_i64()) else {
            return true;
        };
        let age = now - at;
        if !(0..DAILY).contains(&age) {
            return true;
        }
        if age < HOURLY {
            return false;
        }
        let res = row.get("result").and_then(|v| v.as_str()).unwrap_or("");
        if !VARIANTS.contains(&res) {
            return true;
        }
        let test_url = live
            .get(pool_name)
            .and_then(|g| g.get("testUrl"))
            .and_then(|v| v.as_str())
            .unwrap_or("");
        if let Some(names) = self.nodes.get(key) {
            for name in names {
                let hist = live
                    .get(name)
                    .and_then(|v| v.get("extra"))
                    .and_then(|e| e.get(test_url))
                    .and_then(|u| u.get("history"))
                    .and_then(|h| h.as_array());
                if let Some(h) = hist {
                    let recent: Vec<&Value> = h.iter().rev().take(2).collect();
                    if recent.len() == 2
                        && recent
                            .iter()
                            .all(|x| x.get("delay").and_then(|d| d.as_i64()).unwrap_or(0) == 0)
                    {
                        return true;
                    }
                }
            }
        }
        false
    }

    fn compare_one(api: &Controller, key: &str, mode: &str, stop: &AtomicBool) -> Option<Value> {
        let mut counts = serde_json::Map::new();
        for &variant in VARIANTS {
            if variant == "relaxed" && mode != "auto" {
                break;
            }
            let mut hits = 0i64;
            for &url in URLS {
                if stop.load(Ordering::Relaxed) {
                    return None;
                }
                match api.compat_probe(&format!("{variant}-{}", &key[..24]), url) {
                    Ok(ms) if ms > 0 => hits += 1,
                    Ok(_) => {}
                    Err(ProbeFailure::Timeout | ProbeFailure::Network) => {}
                    Err(_) => return None,
                }
            }
            counts.insert(variant.to_string(), json!(hits));
            if hits >= 2 {
                return Some(json!({
                    "at": now_secs(),
                    "mode": mode,
                    "result": variant,
                    "counts": counts,
                }));
            }
            if hits > 0 {
                return Some(json!({
                    "at": now_secs(),
                    "mode": mode,
                    "result": "unstable",
                    "counts": counts,
                }));
            }
        }
        Some(json!({
            "at": now_secs(),
            "mode": mode,
            "result": "failed",
            "counts": counts,
        }))
    }

    pub fn tick(&mut self, live: &HashMap<String, Value>, pool_name: &str) {
        let now = now_secs();
        if let Some(batch) = &self.batch {
            let done_count = batch.results.lock().map(|m| m.len()).unwrap_or(0);
            if done_count < batch.total {
                return;
            }
            let batch = self.batch.take().unwrap();
            for h in batch.handles {
                let _ = h.join();
            }
            let results = batch.results.lock().map(|m| m.clone()).unwrap_or_default();
            let mut rows = self.rows.clone();
            self.warning.clear();
            for (key, res) in results {
                if let Some(val) = res {
                    rows.insert(key, val);
                } else {
                    self.warning = "部分检测未完成，保留上次结果，稍后重试".into();
                    self.retry = now + 300;
                }
            }
            write_json_map(&self.state, &rows);
            self.rows = rows;
            if self
                .nodes
                .keys()
                .any(|k| self.decision(k) != self.applied.get(k).map(|s| s.as_str()).unwrap_or("original"))
            {
                self.revision += 1;
            }
            return;
        }
        if self.nodes.is_empty() || now < self.retry {
            return;
        }
        let due_keys: Vec<String> = self
            .nodes
            .keys()
            .filter(|k| self.due(k, now, live, pool_name))
            .cloned()
            .collect();
        if due_keys.is_empty() {
            return;
        }
        let stop = Arc::new(AtomicBool::new(false));
        let results = Arc::new(Mutex::new(HashMap::new()));
        let total = due_keys.len();
        let queue = Arc::new(Mutex::new(due_keys));
        let mut handles = Vec::new();
        for _ in 0..4.min(total) {
            let api = self.api.clone();
            let mode = self.mode.clone();
            let stop = stop.clone();
            let results = results.clone();
            let queue = queue.clone();
            handles.push(std::thread::spawn(move || loop {
                let key = queue.lock().ok().and_then(|mut q| q.pop());
                let Some(k) = key else { break };
                let res = Self::compare_one(&api, &k, &mode, &stop);
                if let Ok(mut map) = results.lock() {
                    map.insert(k, res);
                }
            }));
        }
        self.batch = Some(CompatBatch {
            stop,
            results,
            total,
            handles,
        });
    }

    pub fn view(&self) -> Value {
        let mut groups: HashMap<&str, Vec<String>> = HashMap::new();
        for k in ["original", "sni", "relaxed", "failed", "unstable", "pending"] {
            groups.insert(k, Vec::new());
        }
        let mut last = 0i64;
        for (key, names) in &self.nodes {
            let mut status = "pending";
            if let Some(row) = self.rows.get(key).and_then(|v| v.as_object()) {
                if row.get("mode").and_then(|v| v.as_str()) == Some(self.mode.as_str()) {
                    if let Some(res) = row.get("result").and_then(|v| v.as_str()) {
                        if groups.contains_key(res) {
                            status = match res {
                                "original" => "original",
                                "sni" => "sni",
                                "relaxed" => "relaxed",
                                "failed" => "failed",
                                "unstable" => "unstable",
                                _ => "pending",
                            };
                            if let Some(at) = row.get("at").and_then(|v| v.as_i64()) {
                                last = last.max(at);
                            }
                        }
                    }
                }
            }
            groups.get_mut(status).unwrap().extend(names.iter().cloned());
        }
        let (running, done) = match &self.batch {
            Some(b) => (b.total, b.results.lock().map(|m| m.len()).unwrap_or(0)),
            None => (0, 0),
        };
        let queued = self
            .nodes
            .keys()
            .any(|k| self.decision(k) != self.applied.get(k).map(|s| s.as_str()).unwrap_or("original"));
        let eligible: usize = self.nodes.values().map(|v| v.len()).sum();
        let applied_count: usize = self
            .applied
            .keys()
            .filter_map(|k| self.nodes.get(k))
            .map(|v| v.len())
            .sum();
        let relaxed_count: usize = self
            .applied
            .iter()
            .filter(|(_, v)| v.as_str() == "relaxed")
            .filter_map(|(k, _)| self.nodes.get(k))
            .map(|v| v.len())
            .sum();

        json!({
            "mode": self.mode,
            "total": self.total,
            "groups": groups,
            "warning": self.warning,
            "queued": queued,
            "eligible": eligible,
            "last": last,
            "running": running,
            "done": done,
            "applied": applied_count,
            "relaxed": relaxed_count,
        })
    }
}
