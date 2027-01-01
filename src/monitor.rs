use crate::ai_routes::{AiNames, Controller, Optimizer, RemotePause, RouterIntegration};
use crate::device_identity::{self, IdentityLookup};
use crate::dhcp_leases;
use crate::home_policy::HomeIntegration;
use crate::main_router;
use crate::router_flow;
use crate::services::identify;
use crate::util::{now_f64, now_secs, read_secret_file};
use axum::body::{Body, Bytes};
use axum::extract::{Query, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::Router;
use base64::Engine;
use chrono::{DateTime, Datelike, TimeZone, Utc};
use flate2::write::GzEncoder;
use flate2::Compression;
use rand::RngCore;
use reqwest::blocking::Client;
use rusqlite::functions::FunctionFlags;
use rusqlite::{params, Connection, ToSql};
use serde::Serialize;
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::env;
use std::fs;
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use subtle::ConstantTimeEq;
use url::Url;

const INTERNAL: &str = "@mihomo";
const UNKNOWN: &str = "未知";
const UNIDENTIFIED_APP: &str = "@unidentified";

#[derive(Debug, Clone, Default, Serialize)]
pub struct MonitorStatus {
    pub last_ok: Option<f64>,
    pub error: Option<String>,
}

#[derive(Clone)]
pub struct MonitorConfig {
    pub db_path: PathBuf,
    pub web_dir: PathBuf,
    pub gcp_egress_file: PathBuf,
    pub nas_link_dir: PathBuf,
    pub interval: f64,
    pub retention: i64,
    pub api_url: String,
    pub aliases: HashMap<String, String>,
    pub device_types: HashMap<String, String>,
    pub authorization: Vec<u8>,
}

type HourChunk = (
    Vec<(String, String, i64, i64)>,
    Vec<(String, i64, i64)>,
    Vec<(i64, i64, i64)>,
);

pub struct AppState {
    pub cfg: MonitorConfig,
    pub status: Mutex<MonitorStatus>,
    pub hour_cache: Mutex<HashMap<(i64, i64), HourChunk>>,
    pub optimizer: Option<Arc<Optimizer>>,
}

fn service_label(domain: &str, ip: &str, port: &str, process: &str, inbound: &str) -> String {
    identify(domain, ip, port, process, inbound).0
}

pub fn connect(db_path: &Path) -> rusqlite::Result<Connection> {
    let conn = Connection::open(db_path)?;
    conn.busy_timeout(Duration::from_secs(6))?;
    conn.execute_batch("PRAGMA cache_size=-512; PRAGMA temp_store=MEMORY;")?;
    conn.create_scalar_function(
        "service_label",
        5,
        FunctionFlags::SQLITE_UTF8 | FunctionFlags::SQLITE_DETERMINISTIC,
        |ctx| {
            let domain = ctx.get::<String>(0).unwrap_or_default();
            let ip = ctx.get::<String>(1).unwrap_or_default();
            let port = ctx.get::<String>(2).unwrap_or_default();
            let process = ctx.get::<String>(3).unwrap_or_default();
            let inbound = ctx.get::<String>(4).unwrap_or_default();
            Ok(service_label(&domain, &ip, &port, &process, &inbound))
        },
    )?;
    Ok(conn)
}

pub fn initialize(db_path: &Path, gcp_egress_file: &Path) -> Result<(), Box<dyn std::error::Error>> {
    if let Some(parent) = db_path.parent() {
        fs::create_dir_all(parent)?;
    }
    let mut db = connect(db_path)?;
    db.execute_batch(
        "PRAGMA journal_mode=WAL;
        CREATE TABLE IF NOT EXISTS connections (
            id TEXT PRIMARY KEY, started REAL NOT NULL, first_seen REAL NOT NULL,
            last_seen REAL NOT NULL, ended REAL, device TEXT NOT NULL,
            source_port TEXT NOT NULL, domain TEXT NOT NULL, ip TEXT NOT NULL,
            port TEXT NOT NULL, protocol TEXT NOT NULL, inbound TEXT NOT NULL,
            node TEXT NOT NULL, chain TEXT NOT NULL, providers TEXT NOT NULL,
            rule TEXT NOT NULL, process TEXT NOT NULL, upload INTEGER NOT NULL,
            download INTEGER NOT NULL
        );
        CREATE INDEX IF NOT EXISTS connections_seen ON connections(last_seen);
        CREATE INDEX IF NOT EXISTS connections_active ON connections(ended);
        CREATE INDEX IF NOT EXISTS long_closed_seen ON connections(last_seen)
            WHERE ended IS NOT NULL AND last_seen-started>=300;
        CREATE TABLE IF NOT EXISTS closed_hours (
            hour INTEGER NOT NULL, device TEXT NOT NULL, node TEXT NOT NULL, n INTEGER NOT NULL,
            PRIMARY KEY (hour, device, node)
        ) WITHOUT ROWID;
        CREATE TABLE IF NOT EXISTS traffic (
            minute INTEGER NOT NULL, device TEXT NOT NULL, node TEXT NOT NULL,
            upload INTEGER NOT NULL, download INTEGER NOT NULL,
            PRIMARY KEY (minute, device, node)
        ) WITHOUT ROWID;
        CREATE TABLE IF NOT EXISTS app_traffic (
            minute INTEGER NOT NULL, application TEXT NOT NULL,
            device TEXT NOT NULL, node TEXT NOT NULL,
            upload INTEGER NOT NULL, download INTEGER NOT NULL,
            PRIMARY KEY (minute, application, device, node)
        ) WITHOUT ROWID;
        CREATE TABLE IF NOT EXISTS egress_samples (
            server TEXT NOT NULL, stamp INTEGER NOT NULL, tx INTEGER NOT NULL,
            rx INTEGER NOT NULL, PRIMARY KEY(server,stamp)
        ) WITHOUT ROWID;
        CREATE TABLE IF NOT EXISTS collection_metadata (
            key TEXT PRIMARY KEY, value INTEGER NOT NULL
        ) WITHOUT ROWID;",
    )?;

    let seed = gcp_egress_file.with_file_name("history-seed.json");
    let has_egress: bool = db
        .query_row("SELECT 1 FROM egress_samples LIMIT 1", [], |_| Ok(true))
        .unwrap_or(false);
    if seed.is_file() && !has_egress {
        if let Ok(raw) = fs::read_to_string(&seed) {
            if let Ok(rows) = serde_json::from_str::<Vec<(String, i64, i64, i64)>>(&raw) {
                if let Ok(tx) = db.transaction() {
                    for (srv, st, txb, rxb) in rows {
                        let _ = tx.execute(
                            "INSERT OR IGNORE INTO egress_samples VALUES(?,?,?,?)",
                            params![srv, st, txb, rxb],
                        );
                    }
                    let _ = tx.commit();
                }
            }
        }
    }

    db.execute_batch(main_router::SCHEMA)?;
    db.execute_batch(device_identity::SCHEMA)?;

    for (action, rref, change) in [
        ("insert", "NEW", 1),
        ("delete", "OLD", -1),
        ("update", "OLD", -1),
        ("update", "NEW", 1),
    ] {
        db.execute(
            &format!(
                "CREATE TRIGGER IF NOT EXISTS hours_{action}_{rref} AFTER {action} ON connections
                WHEN {rref}.ended IS NOT NULL
                BEGIN
                    INSERT INTO closed_hours VALUES (
                        CAST({rref}.last_seen AS INTEGER)/3600*3600, {rref}.device, {rref}.node, {change}
                    ) ON CONFLICT(hour, device, node) DO UPDATE SET n=n+excluded.n;
                END"
            ),
            [],
        )?;
    }

    let hours_ready: bool = db
        .query_row(
            "SELECT 1 FROM collection_metadata WHERE key='hours_ready'",
            [],
            |_| Ok(true),
        )
        .unwrap_or(false);
    if !hours_ready {
        let tx = db.transaction()?;
        tx.execute("DELETE FROM closed_hours", [])?;
        tx.execute(
            "INSERT INTO closed_hours SELECT CAST(last_seen AS INTEGER)/3600*3600, device, node, count(*)
             FROM connections WHERE ended IS NOT NULL GROUP BY 1,2,3",
            [],
        )?;
        tx.execute("INSERT INTO collection_metadata VALUES ('hours_ready',1)", [])?;
        tx.commit()?;
    }

    let inner_migrated: bool = db
        .query_row(
            "SELECT 1 FROM collection_metadata WHERE key='inner_migrated'",
            [],
            |_| Ok(true),
        )
        .unwrap_or(false);
    if !inner_migrated {
        let tx = db.transaction()?;
        let (total, internal): (i64, i64) = tx.query_row(
            "SELECT count(*), count(CASE WHEN lower(inbound) = 'inner' THEN 1 END)
             FROM connections WHERE device = ?",
            params![UNKNOWN],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        if total > 0 && total == internal {
            tx.execute(
                "INSERT INTO traffic (minute, device, node, upload, download)
                 SELECT minute, ?, node, upload, download FROM traffic WHERE device = ?
                 ON CONFLICT(minute, device, node) DO UPDATE
                 SET upload=upload+excluded.upload, download=download+excluded.download",
                params![INTERNAL, UNKNOWN],
            )?;
            tx.execute("DELETE FROM traffic WHERE device = ?", params![UNKNOWN])?;
        }
        tx.execute(
            "UPDATE connections SET device = ? WHERE device = ? AND lower(inbound) = 'inner'",
            params![INTERNAL, UNKNOWN],
        )?;
        tx.execute("INSERT INTO collection_metadata VALUES ('inner_migrated', 1)", [])?;
        tx.commit()?;
    }

    Ok(())
}

pub fn read_gcp_egress(path: &Path) -> Option<Value> {
    if !path.is_file() {
        return None;
    }
    let raw = fs::read_to_string(path).ok()?;
    let data: Value = serde_json::from_str(&raw).ok()?;
    if data
        .get("servers")
        .and_then(|v| v.as_array())
        .is_some_and(|a| !a.is_empty())
    {
        Some(data)
    } else {
        None
    }
}

pub fn save_egress(db: &mut Connection, payload: Option<&Value>, now: i64, retention: i64) {
    let cutoff = now - retention * 86400 - 3600;
    let Ok(tx) = db.transaction() else { return };
    if let Some(servers) = payload.and_then(|p| p.get("servers")).and_then(|v| v.as_array()) {
        for srv in servers {
            let online = srv.get("online").and_then(|v| v.as_bool()).unwrap_or(false);
            let stamp = srv.get("vnstat_updated").and_then(|v| v.as_i64()).unwrap_or(0);
            let sid = srv.get("id").and_then(|v| v.as_str()).unwrap_or("");
            if !online || stamp == 0 || sid.is_empty() || stamp < cutoff || stamp > now + 60 {
                continue;
            }
            let expected_month = Utc
                .timestamp_opt(stamp, 0)
                .single()
                .map(|dt| dt.format("%Y-%m").to_string())
                .unwrap_or_default();
            if srv.get("month").and_then(|v| v.as_str()) != Some(expected_month.as_str()) {
                continue;
            }
            let txb = srv.get("tx_bytes").and_then(|v| v.as_i64()).unwrap_or(0);
            let rxb = srv.get("rx_bytes").and_then(|v| v.as_i64()).unwrap_or(0);
            let _ = tx.execute(
                "INSERT OR IGNORE INTO egress_samples VALUES(?,?,?,?)",
                params![sid, stamp, txb, rxb],
            );
        }
    }
    let _ = tx.execute("DELETE FROM egress_samples WHERE stamp < ?", params![cutoff]);
    let _ = tx.commit();
}

fn egress_range(
    db: &Connection,
    gcp_file: &Path,
    start: i64,
    end: i64,
    rolling: bool,
) -> Option<Value> {
    let mut payload = read_gcp_egress(gcp_file)?;
    let lower = if rolling { start / 300 * 300 } else { start };
    if let Some(servers) = payload.get_mut("servers").and_then(|v| v.as_array_mut()) {
        for srv in servers {
            let sid = srv
                .get("id")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let mut stmt = match db.prepare(
                "SELECT stamp, tx, rx FROM egress_samples WHERE server=? AND stamp BETWEEN ? AND ? ORDER BY stamp",
            ) {
                Ok(s) => s,
                Err(_) => continue,
            };
            let rows: Vec<(i64, i64, i64)> = stmt
                .query_map(params![sid, lower, end], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
                .ok()
                .map(|it| it.flatten().collect())
                .unwrap_or_default();

            let mut tx_sum = 0i64;
            let mut rx_sum = 0i64;
            let mut duration = 0i64;
            let mut first = 0i64;
            let mut last = 0i64;
            let mut resolution = 0i64;
            for w in rows.windows(2) {
                let (a, x, y) = w[0];
                let (b, u, v) = w[1];
                let dt_a = Utc.timestamp_opt(a, 0).single();
                let dt_b = Utc.timestamp_opt(b, 0).single();
                let same_month = match (dt_a, dt_b) {
                    (Some(da), Some(db)) => da.year() == db.year() && da.month() == db.month(),
                    _ => false,
                };
                if !same_month || u < x || v < y {
                    continue;
                }
                if first == 0 {
                    first = a;
                }
                last = b;
                tx_sum += u - x;
                rx_sum += v - y;
                duration += b - a;
                resolution = resolution.max(b - a);
            }
            let partial = duration < (end / 300 * 300 - lower) || duration == 0;
            if let Some(obj) = srv.as_object_mut() {
                obj.insert(
                    "period".into(),
                    json!({
                        "tx": tx_sum,
                        "rx": rx_sum,
                        "first": first,
                        "last": last,
                        "seconds": duration,
                        "partial": partial,
                        "resolution": resolution,
                    }),
                );
            }
        }
    }
    Some(payload)
}

#[derive(Clone, PartialEq)]
struct ActiveSig {
    up: i64,
    down: i64,
    host: String,
    ip: String,
    process: String,
    route_sig: String,
}

#[derive(Default)]
pub struct SnapshotCache {
    active: Option<HashMap<String, ActiveSig>>,
    observed: Option<f64>,
}

const UPSERT_CONN: &str = "
    INSERT INTO connections (id, started, first_seen, last_seen, device, source_port,
        domain, ip, port, protocol, inbound, node, chain, providers, rule, process, upload, download)
    VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18)
    ON CONFLICT(id) DO UPDATE SET last_seen=excluded.last_seen, ended=NULL,
        domain=coalesce(nullif(excluded.domain, ''), connections.domain),
        ip=coalesce(nullif(excluded.ip, ''), connections.ip), node=excluded.node, chain=excluded.chain,
        providers=excluded.providers, rule=excluded.rule,
        process=coalesce(nullif(excluded.process, ''), connections.process),
        upload=excluded.upload, download=excluded.download
";

pub fn record_snapshot(
    db: &mut Connection,
    items: &[Value],
    now: f64,
    previous_ok: Option<f64>,
    cache: &mut SnapshotCache,
) -> rusqlite::Result<()> {
    let (before, observed) = match &cache.active {
        Some(m) => (m.clone(), cache.observed),
        None => {
            let mut map = HashMap::new();
            {
                let mut stmt = db.prepare(
                    "SELECT id, upload, download, domain, ip, process FROM connections WHERE ended IS NULL",
                )?;
                let rows = stmt.query_map([], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        ActiveSig {
                            up: r.get(1)?,
                            down: r.get(2)?,
                            host: r.get(3)?,
                            ip: r.get(4)?,
                            process: r.get(5)?,
                            route_sig: String::new(),
                        },
                    ))
                })?;
                for (id, sig) in rows.flatten() {
                    map.insert(id, sig);
                }
            }
            let obs: Option<f64> = db
                .query_row(
                    "SELECT value FROM collection_metadata WHERE key='observed'",
                    [],
                    |r| r.get(0),
                )
                .ok();
            (map, obs)
        }
    };

    let mut active: HashMap<String, ActiveSig> = HashMap::new();
    let mut changed: Vec<(
        String, f64, f64, f64, String, String, String, String, String, String, String, String,
        String, String, String, String, i64, i64,
    )> = Vec::new();
    let mut increments: HashMap<(String, String), (i64, i64)> = HashMap::new();
    let mut app_increments: HashMap<(String, String, String), (i64, i64)> = HashMap::new();

    for item in items {
        let Some(cid) = item.get("id").and_then(|v| v.as_str()) else {
            continue;
        };
        if cid.is_empty() || active.contains_key(cid) {
            continue;
        }
        let old = before.get(cid);
        let meta = item.get("metadata");
        let up = item.get("upload").and_then(|v| v.as_i64()).unwrap_or(0).max(0);
        let down = item.get("download").and_then(|v| v.as_i64()).unwrap_or(0).max(0);

        let host = meta
            .and_then(|m| m.get("sniffHost"))
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .or_else(|| {
                meta.and_then(|m| m.get("host"))
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.is_empty())
            })
            .map(String::from)
            .unwrap_or_else(|| old.map(|o| o.host.clone()).unwrap_or_default());
        let ip = meta
            .and_then(|m| m.get("destinationIP"))
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .map(String::from)
            .unwrap_or_else(|| old.map(|o| o.ip.clone()).unwrap_or_default());
        let process = meta
            .and_then(|m| m.get("process"))
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .map(String::from)
            .unwrap_or_else(|| old.map(|o| o.process.clone()).unwrap_or_default());

        let chains = item.get("chains").cloned().unwrap_or_else(|| json!([]));
        let providers = item.get("providerChains").cloned().unwrap_or_else(|| json!([]));
        let rule_name = item.get("rule").and_then(|v| v.as_str()).unwrap_or("");
        let rule_payload = item.get("rulePayload").and_then(|v| v.as_str()).unwrap_or("");
        let route_sig = format!("{chains}|{providers}|{rule_name}|{rule_payload}");

        let sig = ActiveSig {
            up,
            down,
            host: host.clone(),
            ip: ip.clone(),
            process: process.clone(),
            route_sig,
        };
        if old.is_some_and(|o| o == &sig) {
            active.insert(cid.to_string(), sig);
            continue;
        }
        active.insert(cid.to_string(), sig);

        let raw_start = item.get("start").and_then(|v| v.as_str()).unwrap_or("");
        let started = DateTime::parse_from_rfc3339(raw_start)
            .map(|dt| (dt.timestamp_millis() as f64 / 1000.0).min(now))
            .unwrap_or(now);
        let inbound = meta
            .and_then(|m| m.get("type"))
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let device = meta
            .and_then(|m| m.get("sourceIP"))
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .map(String::from)
            .unwrap_or_else(|| {
                if inbound.eq_ignore_ascii_case("inner") {
                    INTERNAL.to_string()
                } else {
                    UNKNOWN.to_string()
                }
            });
        let source_port = meta
            .and_then(|m| m.get("sourcePort"))
            .map(|v| match v {
                Value::String(s) => s.clone(),
                Value::Null => String::new(),
                other => other.to_string(),
            })
            .unwrap_or_default();
        let port = meta
            .and_then(|m| m.get("destinationPort"))
            .map(|v| match v {
                Value::String(s) => s.clone(),
                Value::Null => String::new(),
                other => other.to_string(),
            })
            .unwrap_or_default();
        let protocol = meta
            .and_then(|m| m.get("network"))
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let node = chains
            .as_array()
            .and_then(|a| a.first())
            .and_then(|v| v.as_str())
            .unwrap_or(UNKNOWN)
            .to_string();
        let rule = match (rule_name.is_empty(), rule_payload.is_empty()) {
            (false, false) => format!("{rule_name} · {rule_payload}"),
            (false, true) => rule_name.to_string(),
            (true, false) => rule_payload.to_string(),
            (true, true) => String::new(),
        };

        changed.push((
            cid.to_string(),
            started,
            now,
            now,
            device.clone(),
            source_port,
            host.clone(),
            ip.clone(),
            port.clone(),
            protocol,
            inbound.clone(),
            node.clone(),
            chains.to_string(),
            providers.to_string(),
            rule,
            process.clone(),
            up,
            down,
        ));

        if old.is_none() && (previous_ok.is_none() || previous_ok.is_some_and(|p| started < p)) {
            continue;
        }
        let (du, dd) = match old {
            Some(o) => ((up - o.up).max(0), (down - o.down).max(0)),
            None => (up, down),
        };
        if du == 0 && dd == 0 {
            continue;
        }
        let mut application = service_label(&host, &ip, &port, &process, &inbound);
        if application.is_empty() {
            application = UNIDENTIFIED_APP.to_string();
        }
        let e = increments.entry((device.clone(), node.clone())).or_default();
        e.0 += du;
        e.1 += dd;
        let ae = app_increments
            .entry((application, device, node))
            .or_default();
        ae.0 += du;
        ae.1 += dd;
    }

    let tx = db.transaction()?;
    if !changed.is_empty() {
        let mut stmt = tx.prepare_cached(UPSERT_CONN)?;
        for r in &changed {
            stmt.execute(params![
                r.0, r.1, r.2, r.3, r.4, r.5, r.6, r.7, r.8, r.9, r.10, r.11, r.12, r.13, r.14,
                r.15, r.16, r.17
            ])?;
        }
    }
    let closed: Vec<&String> = before.keys().filter(|k| !active.contains_key(*k)).collect();
    if !closed.is_empty() {
        let mut stmt = tx.prepare_cached(
            "UPDATE connections SET ended=coalesce(?1,last_seen), last_seen=coalesce(?1,last_seen) WHERE id=?2",
        )?;
        for cid in closed {
            stmt.execute(params![observed, cid])?;
        }
    }
    tx.execute(
        "INSERT OR REPLACE INTO collection_metadata VALUES ('observed', ?)",
        params![now],
    )?;
    let minute = (now as i64) / 60 * 60;
    if !increments.is_empty() {
        let mut stmt = tx.prepare_cached(
            "INSERT INTO traffic VALUES (?, ?, ?, ?, ?)
             ON CONFLICT(minute, device, node) DO UPDATE
             SET upload=upload+excluded.upload, download=download+excluded.download",
        )?;
        for ((dev, node), (u, d)) in increments {
            if u > 0 || d > 0 {
                stmt.execute(params![minute, dev, node, u, d])?;
            }
        }
    }
    if previous_ok.is_none() {
        tx.execute(
            "INSERT OR IGNORE INTO collection_metadata VALUES ('app_tracking_since', ?)",
            params![now as i64],
        )?;
    }
    if !app_increments.is_empty() {
        let mut stmt = tx.prepare_cached(
            "INSERT INTO app_traffic VALUES (?, ?, ?, ?, ?, ?)
             ON CONFLICT(minute, application, device, node) DO UPDATE
             SET upload=upload+excluded.upload, download=download+excluded.download",
        )?;
        for ((app, dev, node), (u, d)) in app_increments {
            stmt.execute(params![minute, app, dev, node, u, d])?;
        }
    }
    tx.commit()?;

    cache.active = Some(active);
    cache.observed = Some(now);
    Ok(())
}

fn collect_loop(state: Arc<AppState>, key: String) {
    let client = Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(3))
        .build()
        .expect("mihomo collector client");
    let url = format!("{}/connections", state.cfg.api_url);
    let auth_header = format!("Bearer {key}");
    let Ok(mut db) = connect(&state.cfg.db_path) else {
        return;
    };
    let mut previous_ok: Option<f64> = None;
    let mut prune_at = 0.0f64;
    let mut cache = SnapshotCache::default();

    loop {
        let began = Instant::now();
        let res = (|| -> Result<(), String> {
            let resp = client
                .get(&url)
                .header("Authorization", &auth_header)
                .send()
                .map_err(|_| "Mihomo 无法连接或超时".to_string())?;
            let status = resp.status().as_u16();
            if status != 200 {
                return Err(format!("Mihomo HTTP {status}"));
            }
            let bytes = resp
                .bytes()
                .map_err(|_| "Mihomo 无法连接或超时".to_string())?;
            if bytes.len() > 24 * 1024 * 1024 {
                return Err("Mihomo snapshot exceeds 24 MiB".into());
            }
            let payload: Value =
                serde_json::from_slice(&bytes).map_err(|_| "Invalid Mihomo snapshot".to_string())?;
            let rows = match payload.get("connections") {
                Some(Value::Array(arr)) => arr.as_slice(),
                Some(Value::Null) => &[],
                _ => return Err("Invalid Mihomo snapshot".into()),
            };
            let now = now_f64();
            record_snapshot(&mut db, rows, now, previous_ok, &mut cache)
                .map_err(|e| format!("采集失败（{e}）"))?;
            previous_ok = Some(now);
            if now >= prune_at {
                let cutoff = now - (state.cfg.retention * 86400) as f64;
                if let Ok(tx) = db.transaction() {
                    let _ = tx.execute("DELETE FROM connections WHERE ended < ?", params![cutoff]);
                    let _ = tx.execute("DELETE FROM closed_hours WHERE n<=0", []);
                    let _ = tx.execute("DELETE FROM traffic WHERE minute < ?", params![cutoff as i64]);
                    let _ = tx.execute(
                        "DELETE FROM app_traffic WHERE minute < ?",
                        params![cutoff as i64],
                    );
                    let _ = tx.commit();
                }
                prune_at = now + 3600.0;
            }
            if let Ok(mut st) = state.status.lock() {
                st.last_ok = Some(now);
                st.error = None;
            }
            Ok(())
        })();

        if let Err(msg) = res {
            if let Ok(mut st) = state.status.lock() {
                if st.error.as_deref() != Some(msg.as_str()) {
                    tracing::warn!("{msg}");
                }
                st.error = Some(msg);
            }
        }
        let elapsed = began.elapsed().as_secs_f64();
        let wait = (state.cfg.interval - elapsed).max(0.0);
        if wait > 0.0 {
            std::thread::sleep(Duration::from_secs_f64(wait));
        }
    }
}

fn traffic_summary(
    state: &AppState,
    db: &Connection,
    start: i64,
    end: i64,
    step: i64,
    now: i64,
    device: &str,
) -> rusqlite::Result<(
    HashMap<(String, String), (i64, i64)>,
    HashMap<String, (i64, i64)>,
    Vec<Value>,
)> {
    let mut by_route: HashMap<(String, String), (i64, i64)> = HashMap::new();
    let mut by_app: HashMap<String, (i64, i64)> = HashMap::new();
    let mut timeline: BTreeMap<i64, (i64, i64)> = BTreeMap::new();
    let sub_step = step.min(300);

    let read_chunk = |a: i64, b: i64| -> rusqlite::Result<HourChunk> {
        let mut r_stmt = db.prepare_cached(
            "SELECT minute_device(device, minute), node, sum(upload), sum(download)
             FROM traffic WHERE minute>=? AND minute<? GROUP BY 1,2",
        )?;
        let routes: Vec<(String, String, i64, i64)> = r_stmt
            .query_map(params![a, b], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?
            .flatten()
            .collect();

        let apps: Vec<(String, i64, i64)> = if device.is_empty() {
            let mut a_stmt = db.prepare_cached(
                "SELECT application, sum(upload), sum(download) FROM app_traffic
                 WHERE minute>=? AND minute<? GROUP BY application",
            )?;
            let rows = a_stmt
                .query_map(params![a, b], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
                .flatten()
                .collect();
            rows
        } else {
            Vec::new()
        };

        let mut s_stmt = db.prepare_cached(
            "SELECT minute / ? * ?, sum(upload), sum(download) FROM traffic
             WHERE minute>=? AND minute<? GROUP BY 1",
        )?;
        let series: Vec<(i64, i64, i64)> = s_stmt
            .query_map(params![sub_step, sub_step, a, b], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?))
            })?
            .flatten()
            .collect();
        Ok((routes, apps, series))
    };

    let mut a = start;
    while a < end {
        let b = end.min((a / 3600 + 1) * 3600);
        let cacheable = (b - a) == 3600 && b < now - 120 && device.is_empty();
        let key = (a, sub_step);
        let cached = if cacheable {
            state.hour_cache.lock().ok().and_then(|c| c.get(&key).cloned())
        } else {
            None
        };
        let chunk = match cached {
            Some(c) => c,
            None => {
                let c = read_chunk(a, b)?;
                if cacheable {
                    if let Ok(mut cache) = state.hour_cache.lock() {
                        if cache.len() >= 480 {
                            if let Some(first_k) = cache.keys().next().copied() {
                                cache.remove(&first_k);
                            }
                        }
                        cache.insert(key, c.clone());
                    }
                }
                c
            }
        };
        for (owner, node, up, down) in chunk.0 {
            let e = by_route.entry((owner, node)).or_default();
            e.0 += up;
            e.1 += down;
        }
        for (label, up, down) in chunk.1 {
            let e = by_app.entry(label).or_default();
            e.0 += up;
            e.1 += down;
        }
        for (bucket, up, down) in chunk.2 {
            let k = bucket / step * step;
            let e = timeline.entry(k).or_default();
            e.0 += up;
            e.1 += down;
        }
        a = b;
    }

    if !device.is_empty() {
        let mut stmt = db.prepare(
            "SELECT application, sum(upload), sum(download) FROM app_traffic
             WHERE minute>=? AND minute<? AND minute_device(device, minute)=? GROUP BY application",
        )?;
        for (label, up, down) in stmt
            .query_map(params![start, end, device], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?, r.get::<_, i64>(2)?))
            })?
            .flatten()
        {
            by_app.insert(label, (up, down));
        }
    }

    let series = timeline
        .into_iter()
        .map(|(k, (u, d))| json!({ "bucket": k, "upload": u, "download": d }))
        .collect();
    Ok((by_route, by_app, series))
}

fn parse_int(val: Option<&String>, default: i64, low: i64, high: i64) -> i64 {
    val.and_then(|s| s.parse::<i64>().ok())
        .map(|v| v.clamp(low, high))
        .unwrap_or(default)
}

pub fn dashboard(state: &AppState, query: &HashMap<String, String>) -> Value {
    let retention = state.cfg.retention;
    let hours = parse_int(query.get("hours"), 24, 1, retention * 24);
    let mut page = parse_int(query.get("page"), 1, 1, 10000);
    let now = now_secs();
    let oldest = now - retention * 86400;
    let end = parse_int(query.get("to"), now, oldest + 60, now);
    let start = parse_int(
        query.get("from"),
        (end - hours * 3600).max(oldest),
        oldest,
        end - 60,
    );
    let start_bucket = start / 60 * 60;
    let end_bucket = (end + 59) / 60 * 60;
    let step = if end - start <= 3600 {
        60
    } else if end - start <= 86400 {
        300
    } else {
        3600
    };

    let Ok(db) = connect(&state.cfg.db_path) else {
        return json!({ "error": "database unavailable" });
    };
    let _ = db.execute_batch("BEGIN");

    if query.get("source").map(|s| s.as_str()) == Some("router") && main_router::enabled() {
        if let Some(router) = main_router::summary(&db, start_bucket, end_bucket, step) {
            return json!({
                "main_router": router,
                "from": start,
                "to": end,
                "step": step,
                "retention_days": retention,
                "aliases": state.cfg.aliases,
            });
        }
    }

    let device = query.get("device").map(|s| s.as_str()).unwrap_or("");
    let node_filter = query.get("node").map(|s| s.as_str()).unwrap_or("");
    let term: String = query
        .get("q")
        .map(|s| s.chars().take(200).collect())
        .unwrap_or_default();
    let application: String = query
        .get("application")
        .map(|s| s.chars().take(200).collect())
        .unwrap_or_default();
    let order_column = match query.get("sort").map(|s| s.as_str()) {
        Some("traffic") => "(upload+download)",
        Some("duration") => "(last_seen-started)",
        Some("download") => "download",
        Some("upload") => "upload",
        _ => "last_seen",
    };

    let lookup = Arc::new(
        IdentityLookup::load(&db, now).unwrap_or_else(|_| IdentityLookup {
            now,
            history: HashMap::new(),
            starts: HashMap::new(),
            addresses: HashMap::new(),
            names: HashMap::new(),
        }),
    );
    let aliases = lookup.aliases(&state.cfg.aliases);
    let allow_current = end == now;

    {
        let lk = Arc::clone(&lookup);
        let _ = db.create_scalar_function(
            "identity_device",
            3,
            FunctionFlags::SQLITE_UTF8 | FunctionFlags::SQLITE_DETERMINISTIC,
            move |ctx| {
                let source = ctx.get::<String>(0).unwrap_or_default();
                let started = ctx.get::<f64>(1).unwrap_or(0.0);
                let ended = ctx.get::<Option<f64>>(2).unwrap_or(None);
                let eff_ended = if allow_current { ended } else { Some(0.0) };
                Ok(lk.connection(&source, started, eff_ended).0)
            },
        );
    }
    {
        let lk = Arc::clone(&lookup);
        let _ = db.create_scalar_function(
            "minute_device",
            2,
            FunctionFlags::SQLITE_UTF8 | FunctionFlags::SQLITE_DETERMINISTIC,
            move |ctx| {
                let source = ctx.get::<String>(0).unwrap_or_default();
                let minute = ctx.get::<i64>(1).unwrap_or(0);
                Ok(lk.minute_device(&source, minute))
            },
        );
    }

    let mut condition = vec!["1".to_string()];
    let mut filter_params: Vec<rusqlite::types::Value> = Vec::new();
    if !application.is_empty() {
        condition.push("service_label(domain, ip, port, process, inbound) = ?".to_string());
        filter_params.push(rusqlite::types::Value::Text(
            if application == UNIDENTIFIED_APP {
                String::new()
            } else {
                application.clone()
            },
        ));
    }
    if !device.is_empty() {
        condition.push("identity_device(device, started, ended) = ?".to_string());
        filter_params.push(rusqlite::types::Value::Text(device.to_string()));
    }
    if !node_filter.is_empty() {
        condition.push("node = ?".to_string());
        filter_params.push(rusqlite::types::Value::Text(node_filter.to_string()));
    }
    if !term.is_empty() {
        let escaped = term
            .replace('!', "!!")
            .replace('%', "!%")
            .replace('_', "!_");
        let term_lower = term.to_lowercase();
        let matching_devices: Vec<String> = aliases
            .iter()
            .filter(|(addr, lbl)| {
                let dtype = state
                    .cfg
                    .device_types
                    .get(*addr)
                    .map(|s| s.as_str())
                    .unwrap_or("");
                format!("{lbl} {dtype}").to_lowercase().contains(&term_lower)
            })
            .map(|(addr, _)| addr.clone())
            .collect();
        let mut clause = "(domain || ' ' || ip || ' ' || device || ' ' || node || ' ' || rule || ' ' \
                          || process || ' ' || service_label(domain, ip, port, process, inbound)) LIKE ? ESCAPE '!'"
            .to_string();
        filter_params.push(rusqlite::types::Value::Text(format!("%{escaped}%")));
        if !matching_devices.is_empty() {
            let ph = vec!["?"; matching_devices.len()].join(",");
            clause.push_str(&format!(" OR identity_device(device, started, ended) IN ({ph})"));
            for d in matching_devices {
                filter_params.push(rusqlite::types::Value::Text(d));
            }
        }
        condition.push(format!("({clause})"));
    }

    let where_clause = condition.join(" AND ");
    let observed: Option<f64> = db
        .query_row(
            "SELECT value FROM collection_metadata WHERE key='observed'",
            [],
            |r| r.get(0),
        )
        .ok();
    let obs_val = match observed {
        Some(v) => rusqlite::types::Value::Real(v),
        None => rusqlite::types::Value::Null,
    };

    let history_w = "ended IS NOT NULL AND last_seen >= ? AND started <= ?";
    let live_w = "ended IS NULL AND coalesce(?,last_seen) >= ? AND started <= ?";
    let windows: Vec<(String, Vec<rusqlite::types::Value>, bool)> = if end < now {
        vec![
            (
                format!("{history_w} AND last_seen<?"),
                vec![
                    rusqlite::types::Value::Integer(start),
                    rusqlite::types::Value::Integer(end),
                    rusqlite::types::Value::Integer(end + 300),
                ],
                false,
            ),
            (
                "ended IS NOT NULL AND last_seen-started>=300 AND last_seen>=? AND started<=?"
                    .to_string(),
                vec![
                    rusqlite::types::Value::Integer(end + 300),
                    rusqlite::types::Value::Integer(end),
                ],
                false,
            ),
            (
                live_w.to_string(),
                vec![
                    obs_val.clone(),
                    rusqlite::types::Value::Integer(start),
                    rusqlite::types::Value::Integer(end),
                ],
                true,
            ),
        ]
    } else {
        vec![
            (
                history_w.to_string(),
                vec![
                    rusqlite::types::Value::Integer(start),
                    rusqlite::types::Value::Integer(end),
                ],
                false,
            ),
            (
                live_w.to_string(),
                vec![
                    obs_val.clone(),
                    rusqlite::types::Value::Integer(start),
                    rusqlite::types::Value::Integer(end),
                ],
                true,
            ),
        ]
    };

    let status_param = query.get("status").map(|s| s.as_str()).unwrap_or("");
    let selected_indices: HashSet<usize> = match status_param {
        "active" => [windows.len() - 1].into_iter().collect(),
        "ended" => (0..windows.len() - 1).collect(),
        _ => (0..windows.len()).collect(),
    };

    let mut opt_devices: HashSet<String> = HashSet::new();
    let mut opt_nodes: HashSet<String> = HashSet::new();
    let mut total: i64 = 0;
    let fast_count = term.is_empty() && application.is_empty() && device.is_empty();

    for (idx, (window, values, _is_live)) in windows.iter().enumerate() {
        let groups: Vec<(String, String, i64)> = if window == history_w
            && end == now
            && observed.is_none_or(|o| o <= (now + 1) as f64)
        {
            let boundary = (start + 3599) / 3600 * 3600;
            db.prepare(
                "SELECT device,node,n FROM closed_hours WHERE hour>=? AND n>0
                 UNION ALL
                 SELECT device,node,count(*) FROM connections
                 WHERE ended IS NOT NULL AND last_seen>=? AND last_seen<? GROUP BY device,node",
            )
            .and_then(|mut s| {
                Ok(s.query_map(params![boundary, start, boundary], |r| {
                    Ok((r.get(0)?, r.get(1)?, r.get(2)?))
                })?
                .flatten()
                .collect())
            })
            .unwrap_or_default()
        } else if end < now && idx == 0 && end - start >= 7200 {
            let left = (start + 3599) / 3600 * 3600;
            let right = end / 3600 * 3600;
            db.prepare(
                "SELECT device,node,n FROM closed_hours WHERE hour>=? AND hour<? AND n>0
                 UNION ALL
                 SELECT device,node,count(*) FROM connections
                 WHERE ended IS NOT NULL AND last_seen>=? AND last_seen<? GROUP BY device,node
                 UNION ALL
                 SELECT device,node,count(*) FROM connections
                 WHERE ended IS NOT NULL AND last_seen>=? AND last_seen<? AND started<=?
                 GROUP BY device,node",
            )
            .and_then(|mut s| {
                Ok(s.query_map(
                    params![left, right, start, left, right, end + 300, end],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )?
                .flatten()
                .collect())
            })
            .unwrap_or_default()
        } else {
            let refs: Vec<&dyn ToSql> = values.iter().map(|v| v as &dyn ToSql).collect();
            db.prepare(&format!(
                "SELECT device,node,count(*) FROM connections WHERE {window} GROUP BY device,node"
            ))
            .and_then(|mut s| {
                Ok(s.query_map(refs.as_slice(), |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
                    .flatten()
                    .collect())
            })
            .unwrap_or_default()
        };

        for (addr, route, count) in groups {
            opt_devices.insert(addr.clone());
            opt_nodes.insert(route.clone());
            if fast_count
                && selected_indices.contains(&idx)
                && (device.is_empty() || device == addr)
                && (node_filter.is_empty() || node_filter == route)
            {
                total += count;
            }
        }
        if !fast_count && selected_indices.contains(&idx) {
            let mut all_p = values.clone();
            all_p.extend(filter_params.iter().cloned());
            let refs: Vec<&dyn ToSql> = all_p.iter().map(|v| v as &dyn ToSql).collect();
            let c: i64 = db
                .query_row(
                    &format!("SELECT count(*) FROM connections WHERE {window} AND {where_clause}"),
                    refs.as_slice(),
                    |r| r.get(0),
                )
                .unwrap_or(0);
            total += c;
        }
    }

    for intervals in lookup.history.values() {
        for iv in intervals {
            if iv.first <= end
                && (iv.last >= start
                    || (iv.current && allow_current && now - iv.last <= device_identity::MAX_GAP))
            {
                opt_devices.insert(iv.device.clone());
            }
        }
    }

    let mut opt_devices_sorted: Vec<String> = opt_devices.into_iter().collect();
    opt_devices_sorted.sort_by(|a, b| {
        let la = aliases.get(a).map(|s| s.as_str()).unwrap_or(a.as_str());
        let lb = aliases.get(b).map(|s| s.as_str()).unwrap_or(b.as_str());
        la.cmp(lb)
    });
    let mut opt_nodes_sorted: Vec<String> = opt_nodes.into_iter().collect();
    opt_nodes_sorted.sort();

    let max_page = ((total + 49) / 50).max(1);
    page = page.min(max_page);

    let mut parts = Vec::new();
    let mut query_args: Vec<rusqlite::types::Value> = Vec::new();
    for (idx, (window, values, is_live)) in windows.iter().enumerate() {
        if !selected_indices.contains(&idx) {
            continue;
        }
        let col = if *is_live && order_column.contains("last_seen") {
            query_args.push(obs_val.clone());
            order_column.replace("last_seen", "coalesce(?,last_seen)")
        } else {
            order_column.to_string()
        };
        parts.push(format!(
            "SELECT rowid AS rid, {col} AS priority, id FROM connections WHERE {window} AND {where_clause}"
        ));
        query_args.extend(values.iter().cloned());
        query_args.extend(filter_params.iter().cloned());
    }
    query_args.push(rusqlite::types::Value::Integer((page - 1) * 50));

    let direction = if query.get("direction").map(|s| s.as_str()) == Some("asc") {
        "ASC"
    } else {
        "DESC"
    };
    let rows_sql = format!(
        "WITH hits AS ({} ORDER BY priority {direction}, id LIMIT 50 OFFSET ?)
         SELECT c.id, c.started, c.first_seen, c.last_seen, c.ended, c.device, c.source_port,
                c.domain, c.ip, c.port, c.protocol, c.inbound, c.node, c.chain, c.providers,
                c.rule, c.process, c.upload, c.download
         FROM hits JOIN connections c ON c.rowid=hits.rid ORDER BY hits.priority {direction}, hits.id",
        parts.join(" UNION ALL ")
    );
    let refs: Vec<&dyn ToSql> = query_args.iter().map(|v| v as &dyn ToSql).collect();
    let rows: Vec<Value> = db
        .prepare(&rows_sql)
        .and_then(|mut stmt| {
            Ok(stmt
                .query_map(refs.as_slice(), |r| {
                    let source_ip: String = r.get(5)?;
                    let started: f64 = r.get(1)?;
                    let ended: Option<f64> = r.get(4)?;
                    let mut last_seen: f64 = r.get(3)?;
                    if ended.is_none() {
                        if let Some(obs) = observed {
                            last_seen = obs;
                        }
                    }
                    let eff_ended = if allow_current { ended } else { Some(0.0) };
                    let (dev_id, dev_basis) = lookup.connection(&source_ip, started, eff_ended);
                    let domain: String = r.get(7)?;
                    let ip: String = r.get(8)?;
                    let port: String = r.get(9)?;
                    let inbound: String = r.get(11)?;
                    let process: String = r.get(16)?;
                    let (app_lbl, app_basis) = identify(&domain, &ip, &port, &process, &inbound);
                    let chain_raw: String = r.get(13)?;
                    let prov_raw: String = r.get(14)?;
                    Ok(json!({
                        "id": r.get::<_, String>(0)?,
                        "started": started,
                        "first_seen": r.get::<_, f64>(2)?,
                        "last_seen": last_seen,
                        "ended": ended,
                        "source_ip": source_ip,
                        "device": dev_id,
                        "device_basis": dev_basis,
                        "source_port": r.get::<_, String>(6)?,
                        "domain": domain,
                        "ip": ip,
                        "port": port,
                        "protocol": r.get::<_, String>(10)?,
                        "inbound": inbound,
                        "node": r.get::<_, String>(12)?,
                        "chain": serde_json::from_str::<Value>(&chain_raw).unwrap_or_else(|_| json!([])),
                        "providers": serde_json::from_str::<Value>(&prov_raw).unwrap_or_else(|_| json!([])),
                        "rule": r.get::<_, String>(15)?,
                        "process": process,
                        "upload": r.get::<_, i64>(17)?,
                        "download": r.get::<_, i64>(18)?,
                        "application": app_lbl,
                        "application_basis": app_basis,
                    }))
                })?
                .flatten()
                .collect())
        })
        .unwrap_or_default();

    let active: i64 = db
        .query_row(
            "SELECT count(*) FROM connections WHERE ended IS NULL",
            [],
            |r| r.get(0),
        )
        .unwrap_or(0);

    let (grouped, apps, timeline) =
        traffic_summary(state, &db, start_bucket, end_bucket, step, now, device)
            .unwrap_or_default();

    let mut devices_map: HashMap<String, (i64, i64, i64, i64, i64)> = HashMap::new();
    let mut nodes_map: HashMap<String, (i64, i64)> = HashMap::new();
    let mut route_proxy = 0i64;
    let mut route_direct = 0i64;
    let mut route_other = 0i64;

    for ((owner, node), (up, down)) in grouped {
        let d = devices_map.entry(owner).or_default();
        d.0 += up;
        d.1 += down;
        let n = nodes_map.entry(node.clone()).or_default();
        n.0 += up;
        n.1 += down;
        let sum = up + down;
        if node == "DIRECT" {
            d.3 += sum;
            route_direct += sum;
        } else if node.is_empty()
            || matches!(node.as_str(), UNKNOWN | "REJECT" | "REJECT-DROP" | "REJECT_DROP" | "PASS")
        {
            d.4 += sum;
            route_other += sum;
        } else {
            d.2 += sum;
            route_proxy += sum;
        }
    }

    let total_up: i64 = devices_map.values().map(|v| v.0).sum();
    let total_down: i64 = devices_map.values().map(|v| v.1).sum();

    let mut rank_nodes: Vec<(String, i64, i64)> = nodes_map
        .into_iter()
        .map(|(k, (u, d))| (k, u, d))
        .collect();
    rank_nodes.sort_by(|a, b| (b.1 + b.2).cmp(&(a.1 + a.2)).then(a.0.cmp(&b.0)));
    rank_nodes.truncate(6);
    let rank_nodes_json: Vec<Value> = rank_nodes
        .into_iter()
        .map(|(label, upload, download)| json!({ "label": label, "upload": upload, "download": download }))
        .collect();

    let mut rank_devices: Vec<(String, i64, i64, i64, i64, i64)> = devices_map
        .into_iter()
        .map(|(k, v)| (k, v.0, v.1, v.2, v.3, v.4))
        .collect();
    rank_devices.sort_by(|a, b| (b.1 + b.2).cmp(&(a.1 + a.2)).then(a.0.cmp(&b.0)));
    let rank_devices_json: Vec<Value> = rank_devices
        .into_iter()
        .map(|(label, upload, download, rp, rd, ro)| {
            let mut obj = json!({
                "label": label,
                "upload": upload,
                "download": download,
                "routes": { "proxy": rp, "direct": rd, "other": ro },
            });
            if lookup.addresses.contains_key(&label)
                && !lookup.names.contains_key(&label)
                && !state.cfg.aliases.contains_key(&label)
            {
                obj.as_object_mut()
                    .unwrap()
                    .insert("attribution".into(), json!("未命名设备"));
            } else if !aliases.contains_key(&label) && !device_identity::normalize_ip(&label).is_empty() {
                obj.as_object_mut()
                    .unwrap()
                    .insert("attribution".into(), json!("归属未确认"));
            }
            obj
        })
        .collect();

    let mut opt_apps: Vec<String> = apps.keys().cloned().collect();
    opt_apps.sort();
    let mut rank_apps: Vec<(String, i64, i64)> = apps
        .into_iter()
        .map(|(k, (u, d))| (k, u, d))
        .collect();
    rank_apps.sort_by(|a, b| (b.1 + b.2).cmp(&(a.1 + a.2)).then(a.0.cmp(&b.0)));
    rank_apps.truncate(8);
    let rank_apps_json: Vec<Value> = rank_apps
        .into_iter()
        .map(|(label, upload, download)| json!({ "label": label, "upload": upload, "download": download }))
        .collect();

    let since: Option<i64> = db
        .query_row(
            "SELECT value FROM collection_metadata WHERE key = 'app_tracking_since'",
            [],
            |r| r.get(0),
        )
        .ok();

    let app_detail = if !application.is_empty() {
        let mut sql = "SELECT node, sum(upload) AS upload, sum(download) AS download FROM app_traffic WHERE minute >= ? AND minute < ?".to_string();
        let mut p: Vec<rusqlite::types::Value> = vec![
            rusqlite::types::Value::Integer(start_bucket),
            rusqlite::types::Value::Integer(end_bucket),
        ];
        if !device.is_empty() {
            sql.push_str(" AND minute_device(device, minute) = ?");
            p.push(rusqlite::types::Value::Text(device.to_string()));
        }
        sql.push_str(" AND application = ? GROUP BY node ORDER BY sum(upload+download) DESC, node");
        p.push(rusqlite::types::Value::Text(application.clone()));
        let refs: Vec<&dyn ToSql> = p.iter().map(|v| v as &dyn ToSql).collect();
        let nodes_det: Vec<(String, i64, i64)> = db
            .prepare(&sql)
            .and_then(|mut s| {
                Ok(s.query_map(refs.as_slice(), |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
                    .flatten()
                    .collect())
            })
            .unwrap_or_default();
        let du: i64 = nodes_det.iter().map(|x| x.1).sum();
        let dd: i64 = nodes_det.iter().map(|x| x.2).sum();
        Some(json!({
            "application": application,
            "nodes": nodes_det.into_iter().map(|(n, u, d)| json!({"node": n, "upload": u, "download": d})).collect::<Vec<_>>(),
            "upload": du,
            "download": dd,
        }))
    } else {
        None
    };

    let rolling = !query.contains_key("from") && !query.contains_key("to");
    let gcp = egress_range(&db, &state.cfg.gcp_egress_file, start, end, rolling);

    let router_summary = if query.get("source").map(|s| s.as_str()) == Some("mihomo") {
        if main_router::enabled() {
            Some(json!({ "status": main_router::status_snapshot() }))
        } else {
            None
        }
    } else {
        main_router::summary(&db, start_bucket, end_bucket, step)
    };

    let status_snap = state.status.lock().map(|s| s.clone()).unwrap_or_default();

    json!({
        "rows": rows,
        "total": total,
        "page": page,
        "totals": { "upload": total_up, "download": total_down },
        "routes": { "proxy": route_proxy, "direct": route_direct, "other": route_other },
        "active": active,
        "rankings": {
            "node": rank_nodes_json,
            "device": rank_devices_json,
            "application": rank_apps_json,
        },
        "options": {
            "device": opt_devices_sorted,
            "node": opt_nodes_sorted,
            "application": opt_apps,
        },
        "timeline": timeline,
        "step": step,
        "from": start,
        "to": end,
        "aliases": aliases,
        "app_tracking_since": since,
        "application_detail": app_detail,
        "device_types": state.cfg.device_types,
        "status": status_snap,
        "main_router": router_summary,
        "gcp_egress": gcp,
        "retention_days": retention,
        "interval": state.cfg.interval,
    })
}

fn dashboard_response(state: &AppState, query: &HashMap<String, String>) -> Value {
    let mut result = dashboard(state, query);
    if query.get("presets").map(|s| s.as_str()) == Some("1")
        && query.get("source").map(|s| s.as_str()) == Some("mihomo")
    {
        let cur_hours = query.get("hours").map(|s| s.as_str()).unwrap_or("");
        let mut presets = serde_json::Map::new();
        for h in ["1", "24", "168"] {
            if h != cur_hours {
                let mut q = HashMap::new();
                q.insert("source".into(), "mihomo".into());
                q.insert("hours".into(), h.into());
                presets.insert(h.into(), dashboard(state, &q));
            }
        }
        if let Some(obj) = result.as_object_mut() {
            obj.insert("presets".into(), Value::Object(presets));
        }
    }
    result
}

fn make_nonce() -> String {
    let mut buf = [0u8; 24];
    rand::thread_rng().fill_bytes(&mut buf);
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(buf)
}

fn check_auth(headers: &HeaderMap, expected: &[u8]) -> bool {
    let provided = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .as_bytes();
    provided.len() == expected.len() && bool::from(provided.ct_eq(expected))
}

fn build_response(
    status: StatusCode,
    mut body: Vec<u8>,
    content_type: &str,
    req_headers: &HeaderMap,
    allow_gzip: bool,
    authenticate: bool,
    nonce: Option<&str>,
) -> Response {
    let mut resp_headers = HeaderMap::new();
    resp_headers.insert(header::CONTENT_TYPE, HeaderValue::from_str(content_type).unwrap());
    if allow_gzip && body.len() > 2048 {
        resp_headers.insert(header::VARY, HeaderValue::from_static("Accept-Encoding"));
        let accepts_gzip = req_headers
            .get(header::ACCEPT_ENCODING)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|s| s.split(',').any(|t| t.trim() == "gzip"));
        if accepts_gzip {
            let mut enc = GzEncoder::new(Vec::new(), Compression::fast());
            if enc.write_all(&body).is_ok() {
                if let Ok(compressed) = enc.finish() {
                    body = compressed;
                    resp_headers.insert(header::CONTENT_ENCODING, HeaderValue::from_static("gzip"));
                }
            }
        }
    }
    resp_headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp_headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    resp_headers.insert(header::REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
    let inline = nonce.map(|n| format!(" 'nonce-{n}'")).unwrap_or_default();
    let csp = format!(
        "default-src 'self'; script-src 'self'{inline}; style-src 'self'{inline}; frame-ancestors 'none'; base-uri 'none'"
    );
    resp_headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_str(&csp).unwrap(),
    );
    if authenticate {
        resp_headers.insert(
            header::WWW_AUTHENTICATE,
            HeaderValue::from_static(r#"Basic realm="Connection Monitor", charset="UTF-8""#),
        );
    }
    (status, resp_headers, Body::from(body)).into_response()
}

async fn handle_health(headers: HeaderMap) -> Response {
    build_response(StatusCode::OK, b"ok".to_vec(), "text/plain", &headers, false, false, None)
}

async fn handle_health_ai(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    let ok = state.optimizer.as_ref().is_some_and(|o| o.healthy());
    if ok {
        build_response(StatusCode::OK, b"ok".to_vec(), "text/plain", &headers, false, false, None)
    } else {
        build_response(
            StatusCode::SERVICE_UNAVAILABLE,
            b"waiting".to_vec(),
            "text/plain",
            &headers,
            false,
            false,
            None,
        )
    }
}

async fn handle_index(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if !check_auth(&headers, &state.cfg.authorization) {
        return build_response(
            StatusCode::UNAUTHORIZED,
            b"Authentication required".to_vec(),
            "text/plain",
            &headers,
            false,
            true,
            None,
        );
    }
    let nonce = make_nonce();
    let st = Arc::clone(&state);
    let n_clone = nonce.clone();
    let body = tokio::task::spawn_blocking(move || {
        let web = &st.cfg.web_dir;
        let html = fs::read_to_string(web.join("index.html")).unwrap_or_default();
        let css = fs::read_to_string(web.join("style.css")).unwrap_or_default();
        let js = fs::read_to_string(web.join("app.js")).unwrap_or_default();
        let mut q = HashMap::new();
        q.insert("source".into(), "mihomo".into());
        q.insert("hours".into(), "24".into());
        q.insert("presets".into(), "1".into());
        let data = dashboard_response(&st, &q);
        let snapshot = serde_json::to_string(&data)
            .unwrap_or_else(|_| "null".into())
            .replace('<', r"\u003c");
        let html = html
            .replace(
                r#"<link rel="stylesheet" href="/style.css">"#,
                &format!(r#"<style nonce="{n_clone}">{css}</style>"#),
            )
            .replace(r#"<script src="/app.js" defer></script>"#, "");
        let bundle = format!(
            r#"<script type="application/json" id="initial-data" nonce="{n_clone}">{snapshot}</script><script nonce="{n_clone}">{js}</script>"#
        );
        html.replace("</body>", &format!("{bundle}</body>")).into_bytes()
    })
    .await
    .unwrap_or_default();

    build_response(
        StatusCode::OK,
        body,
        "text/html; charset=utf-8",
        &headers,
        true,
        false,
        Some(&nonce),
    )
}

async fn handle_asset(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    file: &'static str,
    content_type: &'static str,
) -> Response {
    if !check_auth(&headers, &state.cfg.authorization) {
        return build_response(
            StatusCode::UNAUTHORIZED,
            b"Authentication required".to_vec(),
            "text/plain",
            &headers,
            false,
            true,
            None,
        );
    }
    match fs::read(state.cfg.web_dir.join(file)) {
        Ok(bytes) => build_response(StatusCode::OK, bytes, content_type, &headers, false, false, None),
        Err(_) => build_response(
            StatusCode::NOT_FOUND,
            b"Not found".to_vec(),
            "text/plain",
            &headers,
            false,
            false,
            None,
        ),
    }
}

async fn handle_dashboard(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    if !check_auth(&headers, &state.cfg.authorization) {
        return build_response(
            StatusCode::UNAUTHORIZED,
            b"Authentication required".to_vec(),
            "text/plain",
            &headers,
            false,
            true,
            None,
        );
    }
    let st = Arc::clone(&state);
    let body = tokio::task::spawn_blocking(move || {
        let res = dashboard_response(&st, &query);
        serde_json::to_vec(&res).unwrap_or_else(|_| b"{}".to_vec())
    })
    .await
    .unwrap_or_else(|_| b"{}".to_vec());

    build_response(
        StatusCode::OK,
        body,
        "application/json; charset=utf-8",
        &headers,
        true,
        false,
        None,
    )
}

async fn handle_ai_get(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if !check_auth(&headers, &state.cfg.authorization) {
        return build_response(
            StatusCode::UNAUTHORIZED,
            b"Authentication required".to_vec(),
            "text/plain",
            &headers,
            false,
            true,
            None,
        );
    }
    let mut view = match &state.optimizer {
        Some(opt) => {
            let mut v = opt.public_view();
            if let Some(obj) = v.as_object_mut() {
                obj.insert("router".into(), json!(main_router::enabled()));
            }
            v
        }
        None => json!({ "mode": "off" }),
    };
    if let Some(obj) = view.as_object_mut() {
        obj.insert(
            "gcp_egress".into(),
            read_gcp_egress(&state.cfg.gcp_egress_file).unwrap_or(Value::Null),
        );
    }
    let body = serde_json::to_vec(&view).unwrap_or_else(|_| b"{}".to_vec());
    build_response(
        StatusCode::OK,
        body,
        "application/json; charset=utf-8",
        &headers,
        false,
        false,
        None,
    )
}

async fn handle_nas_link(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if !check_auth(&headers, &state.cfg.authorization) {
        return build_response(
            StatusCode::UNAUTHORIZED,
            b"Authentication required".to_vec(),
            "text/plain",
            &headers,
            false,
            true,
            None,
        );
    }
    if !state.cfg.nas_link_dir.is_dir() {
        return build_response(
            StatusCode::NO_CONTENT,
            Vec::new(),
            "application/json",
            &headers,
            false,
            false,
            None,
        );
    }
    match fs::read(state.cfg.nas_link_dir.join("status.json")) {
        Ok(payload) => build_response(
            StatusCode::OK,
            payload,
            "application/json; charset=utf-8",
            &headers,
            false,
            false,
            None,
        ),
        Err(_) => build_response(
            StatusCode::SERVICE_UNAVAILABLE,
            b"{}".to_vec(),
            "application/json",
            &headers,
            false,
            false,
            None,
        ),
    }
}

async fn handle_ai_post(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    action: &'static str,
    body_bytes: Bytes,
) -> Response {
    if !check_auth(&headers, &state.cfg.authorization) {
        return build_response(
            StatusCode::UNAUTHORIZED,
            b"Authentication required".to_vec(),
            "text/plain",
            &headers,
            false,
            true,
            None,
        );
    }
    let hdr_action = headers
        .get("x-flow-action")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let content_type = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .split(';')
        .next()
        .unwrap_or("")
        .trim();
    let sec_fetch = headers
        .get("sec-fetch-site")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("same-origin");
    let host = headers
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let origin_ok = match headers.get(header::ORIGIN).and_then(|v| v.to_str().ok()) {
        None => true,
        Some(orig) => orig == format!("http://{host}") || orig == format!("https://{host}"),
    };
    if hdr_action != action || content_type != "application/json" || sec_fetch != "same-origin" || !origin_ok {
        return build_response(
            StatusCode::FORBIDDEN,
            b"Forbidden".to_vec(),
            "text/plain",
            &headers,
            false,
            false,
            None,
        );
    }

    let Some(opt) = state.optimizer.as_ref().filter(|o| o.mode == "auto").cloned() else {
        return build_response(
            StatusCode::FORBIDDEN,
            b"Read only".to_vec(),
            "text/plain",
            &headers,
            false,
            false,
            None,
        );
    };
    if body_bytes.is_empty() || body_bytes.len() > 4096 {
        return build_response(
            StatusCode::BAD_REQUEST,
            b"Invalid request".to_vec(),
            "text/plain",
            &headers,
            false,
            false,
            None,
        );
    }
    let Ok(data) = serde_json::from_slice::<Value>(&body_bytes) else {
        return build_response(
            StatusCode::BAD_REQUEST,
            b"Invalid request".to_vec(),
            "text/plain",
            &headers,
            false,
            false,
            None,
        );
    };
    let Some(obj) = data.as_object() else {
        return build_response(
            StatusCode::BAD_REQUEST,
            b"Invalid request".to_vec(),
            "text/plain",
            &headers,
            false,
            false,
            None,
        );
    };

    if matches!(action, "control" | "anytls") && !opt.has_router() {
        return build_response(
            StatusCode::FORBIDDEN,
            b"Unavailable".to_vec(),
            "text/plain",
            &headers,
            false,
            false,
            None,
        );
    }

    let res = match action {
        "anytls" => {
            let Some(mode) = obj
                .get("mode")
                .and_then(|v| v.as_str())
                .filter(|m| obj.len() == 1 && matches!(*m, "off" | "observe" | "auto"))
                .map(String::from)
            else {
                return build_response(
                    StatusCode::BAD_REQUEST,
                    b"Invalid request".to_vec(),
                    "text/plain",
                    &headers,
                    false,
                    false,
                    None,
                );
            };
            tokio::task::spawn_blocking(move || opt.change_anytls(&mode))
                .await
                .unwrap_or_else(|_| Err("internal".into()))
        }
        "control" => {
            let Some(enabled) = obj
                .get("enabled")
                .and_then(|v| v.as_bool())
                .filter(|_| obj.len() == 1)
            else {
                return build_response(
                    StatusCode::BAD_REQUEST,
                    b"Invalid request".to_vec(),
                    "text/plain",
                    &headers,
                    false,
                    false,
                    None,
                );
            };
            tokio::task::spawn_blocking(move || opt.toggle(enabled))
                .await
                .unwrap_or_else(|_| Err("internal".into()))
        }
        _ => {
            let valid_keys = obj.len() == 3
                && obj.contains_key("service")
                && obj.contains_key("expected")
                && obj.contains_key("target");
            let service = obj.get("service").and_then(|v| v.as_str()).filter(|s| !s.is_empty());
            let expected_ok = obj
                .get("expected")
                .is_some_and(|v| v.is_null() || v.as_str().is_some_and(|s| !s.is_empty()));
            let target_ok = obj
                .get("target")
                .is_some_and(|v| v.is_null() || v.as_str().is_some_and(|s| !s.is_empty()));
            if !valid_keys || service.is_none() || !expected_ok || !target_ok {
                return build_response(
                    StatusCode::BAD_REQUEST,
                    b"Invalid request".to_vec(),
                    "text/plain",
                    &headers,
                    false,
                    false,
                    None,
                );
            }
            let svc = service.unwrap().to_string();
            let exp = obj.get("expected").and_then(|v| v.as_str()).map(String::from);
            let tgt = obj.get("target").and_then(|v| v.as_str()).map(String::from);
            tokio::task::spawn_blocking(move || {
                opt.change(&svc, exp.as_deref(), tgt.as_deref())
            })
            .await
            .unwrap_or_else(|_| Err("internal".into()))
        }
    };

    match res {
        Ok(mut val) => {
            if let Some(m) = val.as_object_mut() {
                m.insert("router".into(), json!(main_router::enabled()));
            }
            let body = serde_json::to_vec(&val).unwrap_or_else(|_| b"{}".to_vec());
            build_response(
                StatusCode::OK,
                body,
                "application/json; charset=utf-8",
                &headers,
                false,
                false,
                None,
            )
        }
        Err(_) => build_response(
            StatusCode::CONFLICT,
            b"Invalid or changed selection".to_vec(),
            "text/plain",
            &headers,
            false,
            false,
            None,
        ),
    }
}

pub async fn run() -> Result<(), Box<dyn std::error::Error>> {
    let openclash_mode = env::var("FLOW_OPENCLASH").unwrap_or_default();
    let local = openclash_mode == "local";
    let remote = openclash_mode == "remote";

    let (api_url, mihomo_key) = if local {
        let (u, k, _) = router_flow::discover()?;
        (u, k)
    } else {
        let u = env::var("MIHOMO_URL")
            .unwrap_or_default()
            .trim_end_matches('/')
            .to_string();
        let k = read_secret_file("MIHOMO_SECRET_FILE")?;
        (u, k)
    };

    let parsed = Url::parse(&api_url).map_err(|_| "MIHOMO_URL must be a bare HTTP(S) endpoint")?;
    if !matches!(parsed.scheme(), "http" | "https")
        || parsed.host_str().is_none()
        || !parsed.username().is_empty()
        || parsed.query().is_some()
    {
        return Err("MIHOMO_URL must be a bare HTTP(S) endpoint".into());
    }

    let data_dir = PathBuf::from(env::var("DATA_DIR").unwrap_or_else(|_| "/data".into()));
    let db_path = data_dir.join("traffic.sqlite3");
    let web_dir = PathBuf::from(env::var("FLOW_WEB_DIR").unwrap_or_else(|_| "/app/web".into()));
    let gcp_egress_file =
        PathBuf::from(env::var("GCP_EGRESS_FILE").unwrap_or_else(|_| "/run/gcp-egress/status.json".into()));
    let nas_link_dir = PathBuf::from(env::var("NAS_LINK_DIR").unwrap_or_else(|_| "/run/nas-link".into()));

    let account = env::var("WEB_USER").unwrap_or_else(|_| "monitor".into());
    if (local || remote || openclash_mode == "api") && env::var("WEB_PASSWORD_FILE").is_err() {
        let pw_file = data_dir.join("web-password");
        if !pw_file.exists() {
            fs::create_dir_all(&data_dir)?;
            let mut f = fs::OpenOptions::new()
                .create_new(true)
                .write(true)
                .mode(0o600)
                .open(&pw_file)?;
            writeln!(f, "{}", make_nonce())?;
        }
        env::set_var("WEB_PASSWORD_FILE", &pw_file);
    }
    let password = read_secret_file("WEB_PASSWORD_FILE")?;
    let auth_b64 = base64::engine::general_purpose::STANDARD.encode(format!("{account}:{password}"));
    let authorization = format!("Basic {auth_b64}").into_bytes();

    let interval = env::var("POLL_SECONDS")
        .ok()
        .and_then(|s| s.parse::<f64>().ok())
        .unwrap_or(1.0)
        .max(0.5);
    let retention = env::var("RETENTION_DAYS")
        .ok()
        .and_then(|s| s.parse::<i64>().ok())
        .unwrap_or(14)
        .clamp(1, 90);

    let mut aliases: HashMap<String, String> = env::var("DEVICE_ALIASES")
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default();
    aliases.insert(INTERNAL.into(), "Mihomo 内核".into());
    aliases.insert(UNKNOWN.into(), "来源未记录".into());

    let mut device_types: HashMap<String, String> = env::var("DEVICE_TYPES")
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default();
    device_types.insert(INTERNAL.into(), "路由器内部流量".into());

    initialize(&db_path, &gcp_egress_file)?;

    let ai_mode = env::var("FLOW_AI_MODE").unwrap_or_else(|_| "off".into());
    let optimizer = if matches!(ai_mode.as_str(), "observe" | "auto") {
        let names = AiNames::from_env();
        let ctrl = Controller::new(api_url.clone(), mihomo_key.clone());
        let integration: Option<Box<dyn RouterIntegration>> =
            if remote && ai_mode == "auto" && env::var("FLOW_HOME_POLICY").as_deref() == Ok("1") {
                Some(Box::new(HomeIntegration::new(
                    ctrl.clone(),
                    names.clone(),
                    &data_dir,
                )))
            } else if (local || remote) && ai_mode == "auto" {
                Some(Box::new(router_flow::Integration::new(
                    ctrl.clone(),
                    names.clone(),
                    &data_dir,
                    remote,
                )))
            } else if !(local || remote)
                && ai_mode == "auto"
                && env::var("FLOW_AI_ALLOW_PAUSE").as_deref() == Ok("1")
            {
                Some(Box::new(RemotePause::new(
                    ctrl.clone(),
                    names.clone(),
                    &data_dir,
                )))
            } else {
                None
            };
        let opt = Optimizer::new(ctrl, names, &data_dir, ai_mode, integration);
        let opt_bg = Arc::clone(&opt);
        std::thread::spawn(move || opt_bg.run());
        Some(opt)
    } else {
        None
    };

    let state = Arc::new(AppState {
        cfg: MonitorConfig {
            db_path: db_path.clone(),
            web_dir,
            gcp_egress_file: gcp_egress_file.clone(),
            nas_link_dir,
            interval,
            retention,
            api_url,
            aliases,
            device_types,
            authorization,
        },
        status: Mutex::new(MonitorStatus::default()),
        hour_cache: Mutex::new(HashMap::new()),
        optimizer,
    });

    // Background collectors
    {
        let st = Arc::clone(&state);
        let key = mihomo_key.clone();
        std::thread::spawn(move || collect_loop(st, key));
    }
    if gcp_egress_file.parent().is_some_and(|p| p.is_dir()) {
        let dbp = db_path.clone();
        let gf = gcp_egress_file.clone();
        std::thread::spawn(move || loop {
            if let Ok(mut db) = connect(&dbp) {
                save_egress(&mut db, read_gcp_egress(&gf).as_ref(), now_secs(), retention);
            }
            std::thread::sleep(Duration::from_secs(30));
        });
    }
    if main_router::enabled() {
        let dbp = db_path.clone();
        std::thread::spawn(move || main_router::collect(|| connect(&dbp), retention));
    } else if dhcp_leases::enabled() {
        let dbp = db_path.clone();
        std::thread::spawn(move || dhcp_leases::collect(|| connect(&dbp), retention));
    }

    let app = Router::new()
        .route("/health", get(handle_health))
        .route("/health/ai", get(handle_health_ai))
        .route("/", get(handle_index))
        .route(
            "/style.css",
            get(|st, hdr| handle_asset(st, hdr, "style.css", "text/css; charset=utf-8")),
        )
        .route(
            "/app.js",
            get(|st, hdr| handle_asset(st, hdr, "app.js", "text/javascript; charset=utf-8")),
        )
        .route("/api/dashboard", get(handle_dashboard))
        .route("/api/ai", get(handle_ai_get))
        .route("/api/nas-link", get(handle_nas_link))
        .route(
            "/api/ai/selection",
            post(|st, hdr, body| handle_ai_post(st, hdr, "select", body)),
        )
        .route(
            "/api/ai/control",
            post(|st, hdr, body| handle_ai_post(st, hdr, "control", body)),
        )
        .route(
            "/api/ai/anytls",
            post(|st, hdr, body| handle_ai_post(st, hdr, "anytls", body)),
        )
        .with_state(state);

    let host = env::var("FLOW_LISTEN").unwrap_or_else(|_| {
        if local { "127.0.0.1" } else { "0.0.0.0" }.into()
    });
    let port = env::var("PORT").unwrap_or_else(|_| "8080".into());
    let addr = format!("{host}:{port}");
    let listener = tokio::net::TcpListener::bind(&addr).await?;
    tracing::info!("flow-monitor listening on {addr}");
    axum::serve(listener, app).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn initializes_records_snapshot_and_queries_dashboard() {
        let dir = tempdir().unwrap();
        let db_path = dir.path().join("traffic.sqlite3");
        let gcp_file = dir.path().join("status.json");
        initialize(&db_path, &gcp_file).unwrap();

        let mut db = connect(&db_path).unwrap();
        let mut cache = SnapshotCache::default();
        let t1 = now_f64() - 10.0;
        let items1 = vec![json!({
            "id": "conn-1",
            "start": Utc::now().to_rfc3339(),
            "upload": 1000,
            "download": 5000,
            "chains": ["香港01", "AI"],
            "rule": "DOMAIN-SUFFIX",
            "rulePayload": "openai.com",
            "metadata": {
                "sourceIP": "192.168.31.58",
                "sourcePort": "54321",
                "host": "api.openai.com",
                "destinationIP": "1.2.3.4",
                "destinationPort": "443",
                "network": "tcp",
                "type": "TProxy"
            }
        })];
        record_snapshot(&mut db, &items1, t1, None, &mut cache).unwrap();

        let t2 = t1 + 2.0;
        let items2 = vec![json!({
            "id": "conn-1",
            "start": Utc::now().to_rfc3339(),
            "upload": 1500,
            "download": 9000,
            "chains": ["香港01", "AI"],
            "rule": "DOMAIN-SUFFIX",
            "rulePayload": "openai.com",
            "metadata": {
                "sourceIP": "192.168.31.58",
                "sourcePort": "54321",
                "host": "api.openai.com",
                "destinationIP": "1.2.3.4",
                "destinationPort": "443",
                "network": "tcp",
                "type": "TProxy"
            }
        })];
        record_snapshot(&mut db, &items2, t2, Some(t1), &mut cache).unwrap();

        let state = AppState {
            cfg: MonitorConfig {
                db_path: db_path.clone(),
                web_dir: dir.path().to_path_buf(),
                gcp_egress_file: gcp_file,
                nas_link_dir: dir.path().to_path_buf(),
                interval: 1.0,
                retention: 14,
                api_url: "http://127.0.0.1:9090".into(),
                aliases: HashMap::new(),
                device_types: HashMap::new(),
                authorization: b"Basic dGVzdDp0ZXN0".to_vec(),
            },
            status: Mutex::new(MonitorStatus::default()),
            hour_cache: Mutex::new(HashMap::new()),
            optimizer: None,
        };

        let mut q = HashMap::new();
        q.insert("hours".into(), "1".into());
        let res = dashboard(&state, &q);
        assert_eq!(res["active"], 1);
        assert_eq!(res["totals"]["upload"], 500);
        assert_eq!(res["totals"]["download"], 4000);
        assert_eq!(res["rows"][0]["application"], "ChatGPT / OpenAI");
    }
}
