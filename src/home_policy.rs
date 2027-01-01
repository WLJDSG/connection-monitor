use crate::ai_routes::{validate_groups, AiNames, Controller, RouterIntegration, BASE_URL, CHECKS};
use crate::anytls::MODES;
use crate::router_flow::{
    guard_regions_generic, unique_strings, y_str_vec, yk, Integration, COLLISION, CONFIG_DIR,
    MISMATCH,
};
use crate::util::{atomic_write, now_f64};
use regex::Regex;
use reqwest::blocking::Client;
use serde_json::{json, Value};
use serde_yaml::{Mapping, Value as YVal};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, UNIX_EPOCH};
use url::Url;

const MUSIC_UA: &str = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";

pub fn probe_ytmusic_html(html: &str) -> (bool, String) {
    let lower = html.to_ascii_lowercase();
    if lower.contains("not available in your area") {
        return (false, String::new());
    }
    let title_re = Regex::new(r"(?i)<title[^>]*>\s*YouTube Music\s*</title>").unwrap();
    let gl1 = Regex::new(r#""INNERTUBE_CONTEXT_GL"\s*:\s*"([A-Z]{2})""#).unwrap();
    let gl2 = Regex::new(r#""GL"\s*:\s*"([A-Z]{2})""#).unwrap();
    let has_title = title_re.is_match(html);
    let gl = gl1
        .captures(html)
        .or_else(|| gl2.captures(html))
        .and_then(|c| c.get(1))
        .map(|m| m.as_str().to_string())
        .unwrap_or_default();
    if has_title || !gl.is_empty() {
        (true, gl)
    } else {
        (false, String::new())
    }
}

pub fn probe_ytmusic_node(proxy_url: &str, timeout_secs: u64) -> (bool, String, i64) {
    let Ok(proxy) = reqwest::Proxy::all(proxy_url) else {
        return (false, String::new(), 0);
    };
    let Ok(client) = Client::builder()
        .proxy(proxy)
        .timeout(Duration::from_secs(timeout_secs))
        .build()
    else {
        return (false, String::new(), 0);
    };
    let start = Instant::now();
    let Ok(resp) = client
        .get("https://music.youtube.com/")
        .header("User-Agent", MUSIC_UA)
        .header("Accept-Language", "en-US,en;q=0.9")
        .send()
    else {
        return (false, String::new(), 0);
    };
    let Ok(bytes) = resp.bytes() else {
        return (false, String::new(), 0);
    };
    let slice = &bytes[..bytes.len().min(131072)];
    let html = String::from_utf8_lossy(slice);
    let ms = start.elapsed().as_millis() as i64;
    let (unlocked, gl) = probe_ytmusic_html(&html);
    (unlocked, gl, ms)
}

fn json_str(v: &Value, key: &str) -> Result<String, String> {
    v.get(key)
        .and_then(|x| x.as_str())
        .map(String::from)
        .ok_or_else(|| format!("家庭配置缺少字段 {key}"))
}

fn json_str_vec(v: &Value, key: &str) -> Vec<String> {
    v.get(key)
        .and_then(|x| x.as_array())
        .map(|a| a.iter().filter_map(|i| i.as_str().map(String::from)).collect())
        .unwrap_or_default()
}

fn make_test_group(
    name: &str,
    entries: &[String],
    url: &str,
    interval: i64,
    tolerance: i64,
    timeout: i64,
) -> YVal {
    let mut m = Mapping::new();
    m.insert(yk("name"), yk(name));
    m.insert(yk("type"), yk("url-test"));
    m.insert(yk("url"), yk(url));
    m.insert(yk("interval"), YVal::Number(interval.into()));
    m.insert(yk("tolerance"), YVal::Number(tolerance.into()));
    m.insert(yk("lazy"), YVal::Bool(false));
    m.insert(yk("timeout"), YVal::Number(timeout.into()));
    m.insert(yk("proxies"), y_str_vec(entries));
    m.insert(yk("expected-status"), yk("204"));
    YVal::Mapping(m)
}

fn make_select_group(name: &str, entries: &[String], hidden: bool) -> YVal {
    let mut m = Mapping::new();
    m.insert(yk("name"), yk(name));
    m.insert(yk("type"), yk("select"));
    if hidden {
        m.insert(yk("hidden"), YVal::Bool(true));
    }
    m.insert(yk("proxies"), y_str_vec(entries));
    YVal::Mapping(m)
}

pub fn render(
    mut doc: Mapping,
    p: &Value,
    names: &AiNames,
    music_nodes: Option<&[String]>,
) -> Result<(Mapping, HashSet<String>, Vec<String>), String> {
    let main = json_str(p, "select_main")?;
    let auto = json_str(p, "auto_name")?;
    let master = json_str(p, "ai_name")?;
    let pool = json_str(p, "ai_auto_name")?;
    let services = p
        .get("flow_domains")
        .and_then(|v| v.as_object())
        .ok_or("家庭配置和分组映射不匹配，暂停覆写")?;
    let expected_svcs: HashSet<String> = CHECKS
        .iter()
        .map(|(s, _)| format!("{}{s}", names.prefix))
        .collect();
    let actual_svcs: HashSet<String> = services.keys().cloned().collect();
    let has_providers = doc
        .get(yk("proxy-providers"))
        .and_then(|v| v.as_mapping())
        .is_some_and(|m| !m.is_empty());
    if master != names.parent || pool != names.pool || actual_svcs != expected_svcs || has_providers
    {
        return Err("家庭配置和分组映射不匹配，暂停覆写".into());
    }

    let orig_proxies = doc
        .get(yk("proxies"))
        .and_then(|v| v.as_sequence())
        .cloned()
        .ok_or("订阅缺少节点或存在重名")?;
    let orig_names: Vec<String> = orig_proxies
        .iter()
        .filter_map(|n| n.as_mapping()?.get(yk("name"))?.as_str().map(String::from))
        .collect();
    let orig_name_set: HashSet<String> = orig_names.iter().cloned().collect();
    if orig_names.is_empty() || orig_names.len() != orig_name_set.len() {
        return Err("订阅缺少节点或存在重名".into());
    }

    let excluded: HashSet<String> = json_str_vec(p, "excluded_nodes").into_iter().collect();
    let sub_names: Vec<String> = orig_names
        .iter()
        .filter(|n| !excluded.contains(*n))
        .cloned()
        .collect();

    let mut proxies_seq = orig_proxies;
    let mut extra_names = Vec::new();
    let mut seen_all: HashSet<String> = sub_names.iter().cloned().collect();
    if let Some(ep) = p.get("extra_proxies") {
        let Some(arr) = ep.as_array() else {
            return Err("extra_proxies 格式不正确".into());
        };
        for item in arr {
            let Some(ename) = item.get("name").and_then(|v| v.as_str()) else {
                return Err("extra_proxies 节点缺少名称".into());
            };
            if ename.is_empty() || !seen_all.insert(ename.to_string()) {
                return Err("extra_proxies 存在重名节点".into());
            }
            extra_names.push(ename.to_string());
            let yitem: YVal = serde_json::from_value(item.clone())
                .map_err(|_| "extra_proxies 转换失败".to_string())?;
            proxies_seq.push(yitem);
        }
    }
    doc.insert(yk("proxies"), YVal::Sequence(proxies_seq));

    let failover_cfg = p.get("ai_failover").and_then(|v| v.as_object());
    let mut exclude_from_pool: HashSet<String> = HashSet::new();
    if let Some(fc) = failover_cfg {
        if fc
            .get("exclude_primary_from_pool")
            .and_then(|v| v.as_bool())
            .unwrap_or(false)
        {
            let prim = fc
                .get("primary")
                .and_then(|v| v.as_array())
                .map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect())
                .unwrap_or_else(|| extra_names.clone());
            exclude_from_pool.extend(prim);
        }
    }

    let now = now_f64();
    let mut banned: HashSet<String> = HashSet::new();
    if let Some(bl) = p.get("blacklist").and_then(|v| v.as_object()) {
        for (k, v) in bl {
            let ts = v.as_f64().unwrap_or(0.0);
            if ts == 0.0 || now - ts <= 604800.0 {
                banned.insert(k.clone());
            }
        }
    }

    let ai_kw = json_str_vec(p, "ai_region_keywords");
    let sub_candidates: Vec<String> = sub_names
        .iter()
        .filter(|n| !banned.contains(*n) && ai_kw.iter().any(|w| n.contains(w.as_str())))
        .cloned()
        .collect();
    let mut candidates: Vec<String> = extra_names
        .iter()
        .chain(sub_candidates.iter())
        .filter(|n| !exclude_from_pool.contains(*n))
        .cloned()
        .collect();
    let eligible: HashSet<String> = candidates.iter().cloned().collect();
    let ai_max = p.get("ai_max_proxies").and_then(|v| v.as_u64()).unwrap_or(0) as usize;
    if ai_max > 0 {
        candidates.truncate(ai_max);
    }
    if candidates.is_empty() {
        return Err("没有符合原地区限制的节点，保留 OpenClash 配置".into());
    }
    let cand_set: HashSet<String> = candidates.iter().cloned().collect();

    let mut remaining = extra_names.clone();
    let mut sorted_sub = sub_names.clone();
    sorted_sub.sort_by_key(|n| !eligible.contains(n));
    remaining.extend(sorted_sub);

    let country_order = json_str_vec(p, "country_order");
    let force_list = json_str_vec(p, "force");
    let region_other = json_str(p, "region_other")?;
    let mut regions: Vec<(String, YVal)> = Vec::new();
    let mut selected: Vec<String> = Vec::new();

    for country in country_order
        .iter()
        .map(|s| Some(s.as_str()))
        .chain(std::iter::once(None))
    {
        let members: Vec<String> = remaining
            .iter()
            .filter(|n| country.is_none_or(|c| n.contains(c)))
            .cloned()
            .collect();
        if members.is_empty() {
            continue;
        }
        let label = match country {
            Some(c) => format!("📍 {c}"),
            None => region_other.clone(),
        };
        let has_cand = members.iter().any(|m| cand_set.contains(m));
        let forced = force_list.iter().any(|ct| label.contains(ct.as_str()));
        if has_cand || forced {
            selected.push(label.clone());
        }
        let member_set: HashSet<String> = members.iter().cloned().collect();
        remaining.retain(|n| !member_set.contains(n));
        regions.push((label.clone(), make_select_group(&label, &members, false)));
    }

    let mut failover_group: Option<(String, YVal)> = None;
    if let Some(fc) = failover_cfg {
        let f_name = fc
            .get("group")
            .and_then(|v| v.as_str())
            .filter(|s| !s.trim().is_empty())
            .ok_or("ai_failover 缺少分组名称")?;
        let f_primary_raw: Vec<String> = fc
            .get("primary")
            .and_then(|v| v.as_array())
            .map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect())
            .unwrap_or_else(|| extra_names.clone());
        let f_primary: Vec<String> = f_primary_raw
            .into_iter()
            .filter(|n| seen_all.contains(n))
            .collect();
        if f_primary.is_empty() {
            return Err("ai_failover 缺少可用的主落地节点".into());
        }
        let f_fallback = fc
            .get("fallback")
            .and_then(|v| v.as_str())
            .unwrap_or(&pool);
        if f_fallback != pool && !seen_all.contains(f_fallback) {
            return Err("ai_failover 备选目标无效".into());
        }
        let f_url = fc.get("url").and_then(|v| v.as_str()).unwrap_or(BASE_URL);
        let f_interval = fc.get("interval").and_then(|v| v.as_i64()).unwrap_or(60);
        let f_timeout = fc.get("timeout").and_then(|v| v.as_i64()).unwrap_or(5000);
        if f_interval < 15 || f_timeout < 1000 {
            return Err("ai_failover 探测参数无效".into());
        }
        let mut f_proxies = f_primary;
        f_proxies.push(f_fallback.to_string());
        let mut fm = Mapping::new();
        fm.insert(yk("name"), yk(f_name));
        fm.insert(yk("type"), yk("fallback"));
        fm.insert(yk("url"), yk(f_url));
        fm.insert(yk("interval"), YVal::Number(f_interval.into()));
        fm.insert(yk("lazy"), YVal::Bool(false));
        fm.insert(yk("timeout"), YVal::Number(f_timeout.into()));
        fm.insert(yk("proxies"), y_str_vec(&unique_strings(f_proxies)));
        fm.insert(yk("expected-status"), yk("204"));
        failover_group = Some((f_name.to_string(), YVal::Mapping(fm)));
    }

    let auto_kw = json_str_vec(p, "auto_region_keywords");
    let mut auto_nodes: Vec<String> = if auto_kw.is_empty() {
        sub_names.clone()
    } else {
        sub_names
            .iter()
            .filter(|n| auto_kw.iter().any(|w| n.contains(w.as_str())))
            .cloned()
            .collect()
    };
    if auto_nodes.is_empty() {
        auto_nodes = sub_names.clone();
    }
    let auto_tol = p.get("auto_tolerance").and_then(|v| v.as_i64()).unwrap_or(10);

    let mut main_proxies = vec![auto.clone()];
    main_proxies.extend(regions.iter().map(|(n, _)| n.clone()));
    let mut master_entries = vec![pool.clone()];
    if let Some((fnm, _)) = &failover_group {
        master_entries.push(fnm.clone());
    }
    master_entries.extend(selected);

    let mut groups: Vec<YVal> = vec![
        make_select_group(&main, &main_proxies, false),
        make_test_group(
            &auto,
            &auto_nodes,
            "https://cp.cloudflare.com/generate_204",
            300,
            auto_tol,
            5000,
        ),
        make_select_group(&master, &master_entries, false),
        make_test_group(&pool, &candidates, BASE_URL, 180, 20, 3000),
    ];
    if let Some((_, fg)) = &failover_group {
        groups.push(fg.clone());
    }
    for (_, rg) in regions {
        groups.push(rg);
    }

    if let Some(rc) = p.get("relay_group").and_then(|v| v.as_object()) {
        let r_group = rc.get("group").and_then(|v| v.as_str()).unwrap_or("");
        let r_auto = rc.get("auto_group").and_then(|v| v.as_str()).unwrap_or("");
        let r_kw: Vec<String> = rc
            .get("keywords")
            .and_then(|v| v.as_array())
            .map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect())
            .unwrap_or_default();
        let r_interval = rc.get("interval").and_then(|v| v.as_i64()).unwrap_or(300);
        let r_tol = rc.get("tolerance").and_then(|v| v.as_i64()).unwrap_or(50);
        let r_url = rc
            .get("url")
            .and_then(|v| v.as_str())
            .unwrap_or("https://cp.cloudflare.com/generate_204");
        let mut relay_cands: Vec<String> = sub_names
            .iter()
            .filter(|n| !banned.contains(*n) && (r_kw.is_empty() || r_kw.iter().any(|k| n.contains(k.as_str()))))
            .cloned()
            .collect();
        if relay_cands.is_empty() {
            relay_cands = sub_names
                .iter()
                .filter(|n| !banned.contains(*n))
                .cloned()
                .collect();
            if relay_cands.is_empty() {
                relay_cands = sub_names.clone();
            }
        }
        let mut rp = vec![r_auto.to_string()];
        rp.extend(relay_cands.iter().cloned());
        groups.push(make_select_group(r_group, &rp, false));
        groups.push(make_test_group(r_auto, &relay_cands, r_url, r_interval, r_tol, 5000));
    }

    for (prefix, first) in [
        (names.preference.as_str(), pool.as_str()),
        (names.prefix.as_str(), master.as_str()),
    ] {
        for name in services.keys() {
            let suffix = name.strip_prefix(&names.prefix).unwrap_or(name);
            let mut entries = vec![first.to_string()];
            entries.extend(candidates.iter().cloned());
            groups.push(make_select_group(&format!("{prefix}{suffix}"), &entries, true));
        }
    }

    let mut music_rules: Vec<String> = Vec::new();
    let mut music_override_hosts: HashSet<String> = HashSet::new();
    if let Some(mc) = p.get("youtube_music").and_then(|v| v.as_object()) {
        let m_group = mc.get("group").and_then(|v| v.as_str()).unwrap_or("");
        let m_auto = mc.get("auto_group").and_then(|v| v.as_str()).unwrap_or("");
        let m_probe = mc.get("probe_group").and_then(|v| v.as_str()).unwrap_or("");
        let m_port = mc.get("probe_port").and_then(|v| v.as_i64()).unwrap_or(7899);
        let m_kw: Vec<String> = mc
            .get("region_keywords")
            .and_then(|v| v.as_array())
            .map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect())
            .unwrap_or_default();
        let m_max = mc.get("max_nodes").and_then(|v| v.as_u64()).unwrap_or(0) as usize;
        let mut m_pool_base: Vec<String> = if m_kw.is_empty() {
            sub_names.clone()
        } else {
            sub_names
                .iter()
                .filter(|n| m_kw.iter().any(|w| n.contains(w.as_str())))
                .cloned()
                .collect()
        };
        if m_pool_base.is_empty() {
            m_pool_base = sub_names.clone();
        }
        let m_pool_set: HashSet<String> = m_pool_base.iter().cloned().collect();
        let src_nodes: Vec<String> = match music_nodes {
            Some(mn) => mn.to_vec(),
            None => mc
                .get("nodes")
                .and_then(|v| v.as_array())
                .map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect())
                .unwrap_or_default(),
        };
        let m_cands: Vec<String> = src_nodes
            .into_iter()
            .filter(|n| m_pool_set.contains(n))
            .collect();
        let mut m_members = if m_cands.is_empty() {
            m_pool_base.clone()
        } else {
            unique_strings(m_cands)
        };
        if m_max > 0 {
            m_members.truncate(m_max);
        }
        let mut mg = vec![m_auto.to_string()];
        mg.extend(m_members.iter().cloned());
        groups.push(make_select_group(m_group, &mg, false));
        groups.push(make_test_group(
            m_auto,
            &m_members,
            "https://www.youtube.com/generate_204",
            300,
            20,
            5000,
        ));
        groups.push(make_select_group(m_probe, &m_pool_base, true));

        let mut listeners: Vec<YVal> = doc
            .get(yk("listeners"))
            .and_then(|v| v.as_sequence())
            .cloned()
            .unwrap_or_default()
            .into_iter()
            .filter(|x| {
                x.as_mapping()
                    .and_then(|m| m.get(yk("name")))
                    .and_then(|v| v.as_str())
                    != Some("flow-music-probe")
            })
            .collect();
        let mut lm = Mapping::new();
        lm.insert(yk("name"), yk("flow-music-probe"));
        lm.insert(yk("type"), yk("http"));
        lm.insert(yk("port"), YVal::Number(m_port.into()));
        lm.insert(yk("listen"), yk("0.0.0.0"));
        lm.insert(yk("proxy"), yk(m_probe));
        listeners.push(YVal::Mapping(lm));
        doc.insert(yk("listeners"), YVal::Sequence(listeners));

        for host in mc
            .get("domains")
            .and_then(|v| v.as_array())
            .into_iter()
            .flatten()
            .filter_map(|v| v.as_str())
        {
            music_rules.push(format!("DOMAIN,{host},{m_group}"));
            music_override_hosts.insert(host.to_ascii_lowercase());
        }
        for suffix in mc
            .get("domain_suffixes")
            .and_then(|v| v.as_array())
            .into_iter()
            .flatten()
            .filter_map(|v| v.as_str())
        {
            music_rules.push(format!("DOMAIN-SUFFIX,{suffix},{m_group}"));
            music_override_hosts.insert(suffix.to_ascii_lowercase());
        }
    }

    let reserved: HashSet<String> = groups
        .iter()
        .filter_map(|g| g.as_mapping()?.get(yk("name"))?.as_str().map(String::from))
        .collect();
    if reserved.len() != groups.len() || !reserved.is_disjoint(&seen_all) {
        return Err("生成分组时遇到重名节点".into());
    }

    let rename_map: HashMap<String, String> = p
        .get("rename_map")
        .and_then(|v| v.as_object())
        .map(|m| {
            m.iter()
                .filter_map(|(k, v)| Some((k.clone(), v.as_str()?.to_string())))
                .collect()
        })
        .unwrap_or_default();
    let drop_groups: HashSet<String> = json_str_vec(p, "drop_groups").into_iter().collect();
    let block_re = Regex::new(r"(?i)Block|拦截|广告|AdBlock").unwrap();
    let direct_re = Regex::new(r"(?i)Direct|直连|Apple|苹果|Bili|哔哩|Microsoft").unwrap();

    let mut targets: HashMap<String, String> = HashMap::new();
    if let Some(old_groups) = doc.get(yk("proxy-groups")).and_then(|v| v.as_sequence()) {
        for g in old_groups {
            let Some(old) = g.as_mapping().and_then(|m| m.get(yk("name"))).and_then(|v| v.as_str())
            else {
                continue;
            };
            let mut new_name = rename_map.get(old).cloned().unwrap_or_else(|| old.to_string());
            if drop_groups.contains(&new_name) {
                new_name = master.clone();
            } else if !reserved.contains(&new_name) {
                if block_re.is_match(&new_name) {
                    new_name = "REJECT".to_string();
                } else if direct_re.is_match(&new_name) {
                    new_name = "DIRECT".to_string();
                } else {
                    new_name = main.clone();
                }
            }
            targets.insert(old.to_string(), new_name);
        }
    }

    let unblock: HashSet<String> = json_str_vec(p, "unblock_domains")
        .into_iter()
        .map(|d| d.to_ascii_lowercase())
        .collect();
    let direct_rules = if p.get("direct_rules").is_some() {
        json_str_vec(p, "direct_rules")
    } else {
        json_str_vec(p, "tailscale_rules")
    };
    let direct_filter = if p.get("direct_filter").is_some() {
        json_str_vec(p, "direct_filter")
    } else {
        json_str_vec(p, "tailscale_filter")
    };

    let mut carried = Vec::new();
    let mut rules = Vec::new();
    if let Some(orig_rules) = doc.get(yk("rules")).and_then(|v| v.as_sequence()) {
        for row_v in orig_rules {
            let Some(row) = row_v.as_str() else { continue };
            let mut parts: Vec<String> = row.split(',').map(String::from).collect();
            if parts.is_empty() {
                continue;
            }
            let pos = if parts.last().map(|s| s.as_str()) == Some("no-resolve") && parts.len() >= 2
            {
                parts.len() - 2
            } else {
                parts.len() - 1
            };
            let old = parts[pos].clone();
            let mut target = targets.get(&old).cloned().unwrap_or_else(|| old.clone());
            if target == "REJECT"
                && !unblock.is_empty()
                && parts.len() >= 3
                && matches!(parts[0].as_str(), "DOMAIN" | "DOMAIN-SUFFIX")
                && unblock.contains(&parts[1].to_ascii_lowercase())
            {
                target = main.clone();
            }
            if !reserved.contains(&target)
                && !orig_name_set.contains(&target)
                && !matches!(
                    target.as_str(),
                    "REJECT" | "DIRECT" | "REJECT-DROP" | "PASS" | "COMPATIBLE"
                )
            {
                return Err("发现未识别的分流目标，暂停覆写".into());
            }
            parts[pos] = target;
            let joined = parts.join(",");
            if drop_groups.contains(&old) {
                carried.push(joined);
            } else {
                rules.push(joined);
            }
        }
    }

    let mut mapped = Vec::new();
    let mut domains = Vec::new();
    for (label, hosts_v) in services {
        if let Some(arr) = hosts_v.as_array() {
            for h in arr.iter().filter_map(|x| x.as_str()) {
                mapped.push(format!("DOMAIN-SUFFIX,{h},{label}"));
                domains.push(h.to_string());
            }
        }
    }
    let defaults: Vec<String> = json_str_vec(p, "all_ai_domains")
        .into_iter()
        .map(|h| format!("DOMAIN-SUFFIX,{h},{master}"))
        .collect();
    let account_rules = json_str_vec(p, "account_rules");
    let account_set: HashSet<String> = account_rules.iter().cloned().collect();
    let acct_rules: Vec<String> = account_rules
        .into_iter()
        .filter(|row| {
            let parts: Vec<&str> = row.split(',').collect();
            !(parts.len() >= 3
                && matches!(parts[0], "DOMAIN" | "DOMAIN-SUFFIX")
                && music_override_hosts.contains(&parts[1].to_ascii_lowercase()))
        })
        .collect();

    let mut output = Vec::new();
    output.extend(music_rules);
    output.extend(acct_rules);
    output.extend(mapped);

    let mut combined = Vec::new();
    combined.extend(defaults);
    combined.extend(direct_rules);
    combined.extend(carried);
    combined.extend(rules);

    for row in unique_strings(combined) {
        let parts: Vec<&str> = row.split(',').collect();
        let dup_ai = parts.first().copied() == Some("DOMAIN-SUFFIX")
            && parts.last().copied() == Some(master.as_str())
            && parts.get(1).is_some_and(|h| {
                domains
                    .iter()
                    .any(|d| *h == d.as_str() || h.ends_with(&format!(".{d}")))
            });
        if account_set.contains(&row) || dup_ai {
            continue;
        }
        if !music_override_hosts.is_empty()
            && parts.len() >= 3
            && matches!(parts[0], "DOMAIN" | "DOMAIN-SUFFIX")
            && music_override_hosts.contains(&parts[1].to_ascii_lowercase())
        {
            continue;
        }
        output.push(row);
    }

    doc.insert(yk("rules"), y_str_vec(&output));
    doc.insert(yk("proxy-groups"), YVal::Sequence(groups));

    let extra: Vec<String> = json_str_vec(p, "wechat_filter")
        .into_iter()
        .chain(json_str_vec(p, "apple_filter"))
        .chain(direct_filter)
        .collect();
    let apple_filter = json_str_vec(p, "apple_filter");
    let apple_isp_dns = json_str(p, "apple_isp_dns")?;
    let pub_dns_re = Regex::new(r"8\.8\.|1\.1\.1\.1|dns\.google|cloudflare").unwrap();

    if let Some(dns) = doc.get_mut(yk("dns")).and_then(|v| v.as_mapping_mut()) {
        let has_ns = dns
            .get(yk("nameserver"))
            .and_then(|v| v.as_sequence())
            .is_some_and(|s| !s.is_empty());
        if !has_ns {
            return Err("家庭配置缺少主 DNS".into());
        }
        dns.remove(yk("fallback"));
        dns.remove(yk("fallback-filter"));
        dns.insert(yk("ipv6"), YVal::Bool(false));

        let mut fip: Vec<String> = dns
            .get(yk("fake-ip-filter"))
            .and_then(|v| v.as_sequence())
            .map(|s| s.iter().filter_map(|x| x.as_str().map(String::from)).collect())
            .unwrap_or_default();
        fip.extend(extra.iter().cloned());
        dns.insert(yk("fake-ip-filter"), y_str_vec(&unique_strings(fip)));

        let np_key = yk("nameserver-policy");
        if !dns.contains_key(&np_key) {
            dns.insert(np_key.clone(), YVal::Mapping(Mapping::new()));
        }
        if let Some(np) = dns.get_mut(&np_key).and_then(|v| v.as_mapping_mut()) {
            for host in &apple_filter {
                np.insert(yk(host), y_str_vec(&[apple_isp_dns.clone()]));
            }
        }

        if let Some(psn) = dns
            .get(yk("proxy-server-nameserver"))
            .and_then(|v| v.as_sequence())
        {
            let resolvers: Vec<String> = psn
                .iter()
                .filter_map(|x| x.as_str())
                .filter(|s| !pub_dns_re.is_match(s))
                .map(String::from)
                .collect();
            if !resolvers.is_empty() {
                dns.insert(yk("proxy-server-nameserver"), y_str_vec(&resolvers));
            }
        }
    } else {
        return Err("家庭配置缺少主 DNS".into());
    }

    if let Some(sniffer) = doc.get_mut(yk("sniffer")).and_then(|v| v.as_mapping_mut()) {
        let mut sd: Vec<String> = sniffer
            .get(yk("skip-domain"))
            .and_then(|v| v.as_sequence())
            .map(|s| s.iter().filter_map(|x| x.as_str().map(String::from)).collect())
            .unwrap_or_default();
        sd.extend(extra);
        sniffer.insert(yk("skip-domain"), y_str_vec(&unique_strings(sd)));
    }

    let pk = yk("profile");
    if !doc.contains_key(&pk) {
        doc.insert(pk.clone(), YVal::Mapping(Mapping::new()));
    }
    if let Some(prof) = doc.get_mut(&pk).and_then(|v| v.as_mapping_mut()) {
        prof.insert(yk("store-fake-ip"), YVal::Bool(true));
        prof.insert(yk("store-selected"), YVal::Bool(true));
    }

    let mut modules: Vec<String> = ["家庭分流", "地区组", "AI 选优", "DNS", "直连", "普通代理"]
        .iter()
        .map(|s| (*s).to_string())
        .collect();
    if failover_group.is_some() {
        modules.push("落地故障转移".to_string());
    }
    Ok((doc, reserved, modules))
}

pub fn verify_live(
    api: &Controller,
    doc: &Mapping,
    live: &HashMap<String, Value>,
) -> Result<(), String> {
    let expected: HashMap<String, Vec<String>> = doc
        .get(yk("proxy-groups"))
        .and_then(|v| v.as_sequence())
        .map(|seq| {
            seq.iter()
                .filter_map(|g| {
                    let m = g.as_mapping()?;
                    let name = m.get(yk("name"))?.as_str()?.to_string();
                    let proxies = m
                        .get(yk("proxies"))
                        .and_then(|v| v.as_sequence())
                        .map(|s| s.iter().filter_map(|x| x.as_str().map(String::from)).collect())
                        .unwrap_or_default();
                    Some((name, proxies))
                })
                .collect()
        })
        .unwrap_or_default();

    let actual_names: HashSet<String> = live
        .iter()
        .filter(|(n, x)| x.get("all").is_some() && n.as_str() != "GLOBAL")
        .map(|(n, _)| n.clone())
        .collect();
    let expected_names: HashSet<String> = expected.keys().cloned().collect();
    if expected_names != actual_names {
        return Err("运行分组和配置副本不一致".into());
    }
    for (name, proxies) in &expected {
        let live_all: Vec<String> = live
            .get(name)
            .and_then(|v| v.get("all"))
            .and_then(|v| v.as_array())
            .map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect())
            .unwrap_or_default();
        if &live_all != proxies {
            return Err("运行分组成员与预期不符".into());
        }
    }

    let entries = api
        .request("/rules", None)
        .map_err(|_| "无法读取分流规则".to_string())?
        .get("rules")
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default();
    let doc_rules: Vec<&str> = doc
        .get(yk("rules"))
        .and_then(|v| v.as_sequence())
        .map(|s| s.iter().filter_map(|x| x.as_str()).collect())
        .unwrap_or_default();
    if entries.len() != doc_rules.len() {
        return Err("分流规则数量核对失败".into());
    }
    for (rule, entry) in doc_rules.iter().zip(entries.iter()) {
        let mut parts: Vec<&str> = rule.split(',').collect();
        if parts.last().copied() == Some("no-resolve") {
            parts.pop();
        }
        let mut kind = parts[0].replace('-', "").to_ascii_lowercase();
        if kind == "ipcidr6" {
            kind = "ipcidr".to_string();
        }
        let e_type = entry
            .get("type")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        let e_proxy = entry.get("proxy").and_then(|v| v.as_str()).unwrap_or("");
        let e_payload = entry
            .get("payload")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        if kind != e_type
            || parts.last().copied() != Some(e_proxy)
            || (parts.len() > 2 && parts[1].to_ascii_lowercase() != e_payload)
        {
            return Err("分流规则顺序、内容或目标不一致".into());
        }
    }
    Ok(())
}

pub struct HomeIntegration {
    base: Integration,
    checkpoint: PathBuf,
    music_state: PathBuf,
    music_running: Arc<AtomicBool>,
    music_next_scan: f64,
    music_mtime: i64,
}

impl HomeIntegration {
    pub fn new(api: Controller, names: AiNames, directory: &Path) -> Self {
        let mut base = Integration::new(api, names, directory, true);
        base.policy = PathBuf::from("/run/secrets/home-policy.json");
        let checkpoint = Path::new(CONFIG_DIR).join("checked");
        let music_state = directory.join("ytmusic-nodes.json");
        let music_mtime = fs::metadata(&music_state)
            .map(|m| m.mtime_nsec())
            .unwrap_or(0);
        Self {
            base,
            checkpoint,
            music_state,
            music_running: Arc::new(AtomicBool::new(false)),
            music_next_scan: 0.0,
            music_mtime,
        }
    }

    fn load_music_nodes(&self) -> Option<Vec<String>> {
        let raw = fs::read_to_string(&self.music_state).ok()?;
        let val: Value = serde_json::from_str(&raw).ok()?;
        val.get("nodes")?
            .as_array()?
            .iter()
            .map(|v| v.as_str().map(String::from))
            .collect()
    }

    fn read_checked(&self) -> Result<(String, String), String> {
        let md = fs::metadata(&self.checkpoint)
            .map_err(|_| "运行配置同步已中断，暂停覆写。请检查只读同步服务".to_string())?;
        let mtime = md
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_secs_f64())
            .unwrap_or(0.0);
        let age = now_f64() - mtime;
        if !(-10.0..=150.0).contains(&age) {
            return Err("运行配置同步已中断，暂停覆写。请检查只读同步服务".into());
        }
        let (raw, digest) = self.base.read_raw()?;
        let expected = fs::read_to_string(&self.checkpoint)
            .unwrap_or_default()
            .trim()
            .to_string();
        if expected != digest {
            return Err("配置同步尚未完成".into());
        }
        Ok((raw, digest))
    }

    fn music_proxy_url(&self, port: i64) -> String {
        let host = Url::parse(&self.base.api.base)
            .ok()
            .and_then(|u| u.host_str().map(String::from))
            .unwrap_or_else(|| "127.0.0.1".into());
        let mut auth = String::new();
        if let Ok((raw, _)) = self.read_checked() {
            if let Ok(YVal::Mapping(doc)) = serde_yaml::from_str::<YVal>(&raw) {
                if let Some(first) = doc
                    .get(yk("authentication"))
                    .and_then(|v| v.as_sequence())
                    .and_then(|s| s.first())
                    .and_then(|v| v.as_str())
                {
                    if let Some((u, p)) = first.split_once(':') {
                        auth = format!(
                            "{}:{}@",
                            urlencoding::encode(u),
                            urlencoding::encode(p)
                        );
                    }
                }
            }
        }
        format!("http://{auth}{host}:{port}")
    }

    fn tick_music_probe(&mut self, live: &HashMap<String, Value>, prefs: &Value) {
        let Some(mc) = prefs.get("youtube_music").and_then(|v| v.as_object()) else {
            return;
        };
        if self.music_running.load(Ordering::Relaxed) {
            return;
        }
        let now = now_f64();
        let interval = mc
            .get("interval_hours")
            .and_then(|v| v.as_i64())
            .unwrap_or(24)
            .max(1) as f64
            * 3600.0;
        if now < self.music_next_scan {
            return;
        }
        if let Ok(raw) = fs::read_to_string(&self.music_state) {
            if let Ok(v) = serde_json::from_str::<Value>(&raw) {
                let last_ts = v.get("scanned_at").and_then(|x| x.as_f64()).unwrap_or(0.0);
                if (0.0..interval).contains(&(now - last_ts)) {
                    self.music_next_scan = last_ts + interval;
                    return;
                }
            }
        }
        let Some(probe_group) = mc.get("probe_group").and_then(|v| v.as_str()).map(String::from)
        else {
            return;
        };
        let nodes: Vec<String> = live
            .get(&probe_group)
            .and_then(|v| v.get("all"))
            .and_then(|v| v.as_array())
            .map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect())
            .unwrap_or_default();
        if nodes.is_empty() {
            return;
        }
        let port = mc.get("probe_port").and_then(|v| v.as_i64()).unwrap_or(7899);
        let avoid: HashSet<String> = mc
            .get("avoid_regions")
            .and_then(|v| v.as_array())
            .map(|a| {
                a.iter()
                    .filter_map(|x| x.as_str().map(|s| s.to_ascii_uppercase()))
                    .collect()
            })
            .unwrap_or_else(|| ["KR".to_string()].into_iter().collect());
        let proxy_url = self.music_proxy_url(port);
        self.music_next_scan = now + 300.0;
        self.music_running.store(true, Ordering::Relaxed);

        let api = self.base.api.clone();
        let running = Arc::clone(&self.music_running);
        let state_path = self.music_state.clone();
        std::thread::spawn(move || {
            let mut preferred = Vec::new();
            let mut fallback = Vec::new();
            let mut results = serde_json::Map::new();
            for node in &nodes {
                if api.write_proxy(&probe_group, node).is_err() {
                    results.insert(node.clone(), json!({"ok": false, "gl": "", "ms": 0}));
                    continue;
                }
                let (ok, gl, ms) = probe_ytmusic_node(&proxy_url, 6);
                results.insert(node.clone(), json!({"ok": ok, "gl": gl, "ms": ms}));
                if ok {
                    if avoid.contains(&gl.to_ascii_uppercase()) {
                        fallback.push((ms, node.clone()));
                    } else {
                        preferred.push((ms, node.clone()));
                    }
                }
            }
            preferred.sort();
            fallback.sort();
            let chosen = if !preferred.is_empty() {
                preferred
            } else {
                fallback
            };
            let ranked: Vec<String> = chosen.into_iter().map(|(_, n)| n).collect();
            let payload = json!({
                "scanned_at": now_f64(),
                "nodes": ranked,
                "total": nodes.len(),
                "unlocked": ranked.len(),
                "results": results,
            });
            if let Ok(bytes) = serde_json::to_vec(&payload) {
                let _ = atomic_write(&state_path, &bytes, None);
            }
            running.store(false, Ordering::Relaxed);
        });
    }
}

impl RouterIntegration for HomeIntegration {
    fn can_restore(&self) -> bool {
        true
    }
    fn enabled(&self) -> bool {
        self.base.enabled
    }
    fn unverified(&self) -> bool {
        self.base.unverified
    }
    fn status(&self) -> String {
        self.base.status.clone()
    }
    fn anytls_view(&self) -> Option<Value> {
        Some(self.base.anytls.view())
    }

    fn toggle(&mut self, enabled: bool) -> Result<(), String> {
        self.base.toggle(enabled)
    }

    fn change_anytls(&mut self, mode: &str) -> Result<(), String> {
        if !self.base.enabled || !MODES.contains(&mode) || self.base.anytls.mode == mode {
            return Err("Unavailable or changed".into());
        }
        let mut live = self.base.api.snapshot()?;
        self.ensure(&mut live)?;
        let before = self.base.anytls.mode.clone();
        self.base.anytls.save(mode)?;
        self.base.last = None;
        self.base.next_put = None;
        self.base.attempts.clear();
        if let Err(e) = self.ensure(&mut live) {
            let _ = self.base.anytls.save(&before);
            self.base.last = None;
            return Err(e);
        }
        Ok(())
    }

    fn ensure(&mut self, live: &mut HashMap<String, Value>) -> Result<(), String> {
        if !self.base.enabled {
            return Err("接管已关闭".into());
        }
        let cur_mtime = fs::metadata(&self.music_state)
            .map(|m| m.mtime_nsec())
            .unwrap_or(0);
        if cur_mtime != self.music_mtime {
            self.music_mtime = cur_mtime;
            self.base.last = None;
            self.base.pending = None;
        }
        let (raw, digest) = self.read_checked()?;
        let orig: Mapping = serde_yaml::from_str::<YVal>(&raw)
            .ok()
            .and_then(|v| v.as_mapping().cloned())
            .ok_or(MISMATCH)?;
        let prefs: Value = serde_json::from_str(
            &fs::read_to_string(&self.base.policy).map_err(|_| "无法读取 home-policy.json".to_string())?,
        )
        .map_err(|_| "home-policy.json 解析失败".to_string())?;
        let managed = self.base.names.managed_set();
        if let Some(seq) = orig.get(yk("proxy-groups")).and_then(|v| v.as_sequence()) {
            if seq.iter().any(|g| {
                g.as_mapping()
                    .and_then(|m| m.get(yk("name")))
                    .and_then(|v| v.as_str())
                    .is_some_and(|n| managed.contains(n))
            }) {
                return Err("源文件仍有旧 AI 覆写，暂停接管".into());
            }
        }

        let installed = managed.iter().all(|m| live.contains_key(m));
        if self.base.applied.is_none() && installed {
            let (doc, _, _) = render(
                orig.clone(),
                &prefs,
                &self.base.names,
                self.load_music_nodes().as_deref(),
            )?;
            self.base.verify_base(&orig, live)?;
            validate_groups(live, &self.base.names)?;
            verify_live(&self.base.api, &doc, live)?;
            let payload = serde_yaml::to_string(&doc).map_err(|_| "YAML 序列化失败".to_string())?;
            if self.read_checked()?.1 != digest {
                return Err(MISMATCH.into());
            }
            self.base
                .persist(true, Some(hex::encode(Sha256::digest(payload.as_bytes()))), false);
        }

        let (_, _, path) = self.base.source()?;
        let sig = self.base.build_signature(&path);
        if installed && self.base.last.as_deref() == Some(sig.as_str()) {
            let main = prefs.get("select_main").and_then(|v| v.as_str()).unwrap_or("");
            let auto = prefs.get("auto_name").and_then(|v| v.as_str()).unwrap_or("");
            guard_regions_generic(
                &self.base.api,
                live,
                &[(&self.base.names.parent, &self.base.names.pool), (main, auto)],
                None,
                &self.base.names,
            );
            self.tick_music_probe(live, &prefs);
            self.base.anytls.tick(live, &self.base.names.pool);
            return Ok(());
        }
        if !installed && managed.iter().any(|m| live.contains_key(m)) {
            return Err(COLLISION.into());
        }
        if self.base.pending.as_deref() != Some(sig.as_str())
            || (!installed && self.base.last.is_some())
        {
            self.base.last = None;
            self.base.pending = Some(sig);
            return Err("已发现 OpenClash，等待运行配置稳定".into());
        }

        self.base.verify_base(&orig, live)?;
        if !installed {
            verify_live(&self.base.api, &orig, live)?;
        }

        let (mut doc, reserved, modules) = render(
            orig.clone(),
            &prefs,
            &self.base.names,
            self.load_music_nodes().as_deref(),
        )?;
        let mut plan = self.base.anytls.plan(&mut doc);
        let mut payload = serde_yaml::to_string(&doc).map_err(|_| "YAML 序列化失败".to_string())?;
        let mut marker = hex::encode(Sha256::digest(payload.as_bytes()));

        if !installed || self.base.applied.as_deref() != Some(marker.as_str()) {
            let now = Instant::now();
            if self.base.next_put.is_some_and(|t| now < t) {
                return Err("配置刚刚加载过，暂缓重复覆写".into());
            }
            if self.read_checked()?.1 != digest {
                return Err(MISMATCH.into());
            }
            let repair = installed && self.base.anytls.revision != self.base.applied_revision;
            self.base
                .attempts
                .retain(|(at, _)| now.duration_since(*at).as_secs() < 1800);
            if self.base.attempts.iter().filter(|(_, k)| *k == repair).count() >= 3 {
                return Err("检测到配置反复重载，暂缓接管。请检查是否有其他覆写任务".into());
            }
            self.base.attempts.push((now, repair));
            self.base.next_put = Some(now + Duration::from_secs(120));

            if let Err((code, msg)) = self.base.push(&payload) {
                if code != 400 || plan.nodes.is_empty() {
                    return Err(format!("推送配置失败: HTTP {code} {msg}"));
                }
                self.base.anytls.unsupported = true;
                let (mut doc2, _, _) = render(
                    orig.clone(),
                    &prefs,
                    &self.base.names,
                    self.load_music_nodes().as_deref(),
                )?;
                plan = self.base.anytls.plan(&mut doc2);
                payload = serde_yaml::to_string(&doc2).map_err(|_| "YAML 序列化失败".to_string())?;
                marker = hex::encode(Sha256::digest(payload.as_bytes()));
                self.base
                    .push(&payload)
                    .map_err(|(c, m)| format!("HTTP {c} {m}"))?;
            }

            match self.base.api.snapshot().and_then(|cur| {
                validate_groups(&cur, &self.base.names)?;
                if !reserved.iter().all(|r| cur.contains_key(r)) {
                    return Err(MISMATCH.into());
                }
                verify_live(&self.base.api, &doc, &cur)?;
                Ok(cur)
            }) {
                Ok(cur) => {
                    self.base.persist(true, Some(marker), false);
                    *live = cur;
                }
                Err(_) => {
                    self.base.persist(false, Some(marker), true);
                    let _ = self.base.push(&raw);
                    self.base.persist(false, None, false);
                    self.base.status = "接管校验失败，已回退到原配置".into();
                    return Err(self.base.status.clone());
                }
            }
        } else {
            verify_live(&self.base.api, &doc, live)?;
        }

        self.base.anytls.activate(plan);
        self.base.applied_revision = self.base.anytls.revision;
        self.base.last = Some(sig);
        self.base.status = format!("已接管 · {}", modules.join("、"));
        let main = prefs.get("select_main").and_then(|v| v.as_str()).unwrap_or("");
        let auto = prefs.get("auto_name").and_then(|v| v.as_str()).unwrap_or("");
        guard_regions_generic(
            &self.base.api,
            live,
            &[(&self.base.names.parent, &self.base.names.pool), (main, auto)],
            None,
            &self.base.names,
        );
        self.tick_music_probe(live, &prefs);
        self.base.anytls.tick(live, &self.base.names.pool);
        Ok(())
    }
}
