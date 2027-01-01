use crate::device_identity;
use crate::miwifi_auth::{fetch, login, MiwifiError};
use crate::util::now_secs;
use regex::Regex;
use reqwest::blocking::Client;
use rusqlite::{params, Connection};
use serde::Serialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::env;
use std::fs;
use std::path::Path;
use std::sync::{LazyLock, Mutex};
use std::time::{Duration, Instant};

const TOKEN_FILE: &str = "/run/secrets/miwifi/session";
const VERIFIER_FILE: &str = "/run/secrets/miwifi/verifier.json";
const INTERVAL: i64 = 20;
const DEFAULT_MAX_MBPS: i64 = 2000;

pub const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS main_router_baseline (
    device TEXT PRIMARY KEY, label TEXT NOT NULL, ip TEXT NOT NULL,
    upload INTEGER NOT NULL, download INTEGER NOT NULL, sampled INTEGER NOT NULL,
    uptime REAL NOT NULL
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS main_router_traffic (
    minute INTEGER NOT NULL, device TEXT NOT NULL,
    upload INTEGER NOT NULL, download INTEGER NOT NULL,
    PRIMARY KEY (minute, device)
) WITHOUT ROWID;
";

#[derive(Debug, Clone, Default, Serialize)]
pub struct RouterStatus {
    pub last_ok: Option<i64>,
    pub error: Option<String>,
}

pub static STATUS: LazyLock<Mutex<RouterStatus>> =
    LazyLock::new(|| Mutex::new(RouterStatus::default()));

static MAC_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^(?:[0-9a-f]{2}:){5}[0-9a-f]{2}$").unwrap());
static DIGITS_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[0-9]{1,18}$").unwrap());
static TOKEN_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[a-fA-F0-9]{32}$").unwrap());

pub fn max_bytes_per_sec() -> i64 {
    match env::var("MAIN_ROUTER_MAX_MBPS") {
        Ok(raw) if !raw.trim().is_empty() => raw
            .trim()
            .parse::<i64>()
            .map(|m| m.max(0) * 125_000)
            .unwrap_or(DEFAULT_MAX_MBPS * 125_000),
        _ => DEFAULT_MAX_MBPS * 125_000,
    }
}

pub fn enabled() -> bool {
    Path::new(TOKEN_FILE).is_file() || Path::new(VERIFIER_FILE).is_file()
}

pub fn status_snapshot() -> RouterStatus {
    STATUS.lock().map(|s| s.clone()).unwrap_or_default()
}

fn value_as_count_str(v: Option<&Value>) -> String {
    match v {
        Some(Value::String(s)) => s.clone(),
        Some(Value::Number(n)) => n.to_string(),
        _ => String::new(),
    }
}

pub fn parse_rows(
    payload: &Value,
    identities: Option<&HashMap<String, (String, String)>>,
) -> Result<Vec<(String, String, String, i64, i64)>, String> {
    if payload.get("code").and_then(|v| v.as_i64()) != Some(0) {
        return Err("未能读取主路由状态，请检查会话".into());
    }
    let Some(devs) = payload.get("dev").and_then(|v| v.as_array()) else {
        return Err("未能读取主路由状态，请检查会话".into());
    };
    let mut out = Vec::new();
    for dev in devs {
        let mac = dev
            .get("mac")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        if !MAC_RE.is_match(&mac) {
            continue;
        }
        let up_s = value_as_count_str(dev.get("upload"));
        let down_s = value_as_count_str(dev.get("download"));
        if !DIGITS_RE.is_match(&up_s) || !DIGITS_RE.is_match(&down_s) {
            continue;
        }
        let mut ip = match dev.get("ip") {
            Some(Value::String(s)) => s.clone(),
            Some(Value::Array(arr)) => arr
                .iter()
                .find_map(|item| match item {
                    Value::String(s) if !s.is_empty() => Some(s.clone()),
                    Value::Object(obj) => obj
                        .get("ip")
                        .and_then(|v| v.as_str())
                        .filter(|s| !s.is_empty())
                        .map(String::from),
                    _ => None,
                })
                .unwrap_or_default(),
            _ => String::new(),
        };
        let (known_label, known_ip) = identities
            .and_then(|m| m.get(&mac))
            .cloned()
            .unwrap_or_default();
        if ip.is_empty() {
            ip = known_ip;
        }
        let name = if !known_label.is_empty() {
            known_label
        } else {
            device_identity::device_name(dev.get("devname").and_then(|v| v.as_str()), &mac)
        };
        let final_label = if !name.is_empty() {
            name
        } else if !ip.is_empty() {
            ip.clone()
        } else {
            mac.clone()
        };
        let ip_trunc: String = ip.chars().take(128).collect();
        out.push((
            mac,
            final_label,
            ip_trunc,
            up_s.parse::<i64>().unwrap_or(0),
            down_s.parse::<i64>().unwrap_or(0),
        ));
    }
    Ok(out)
}

pub fn store(
    db: &mut Connection,
    payload: &Value,
    now: i64,
    retention: i64,
    identities: Option<&HashMap<String, (String, String)>>,
    claims: Option<&[(String, String, String)]>,
) -> Result<(), Box<dyn std::error::Error>> {
    let current = parse_rows(payload, identities)?;
    let has_devs = payload
        .get("dev")
        .and_then(|v| v.as_array())
        .is_some_and(|a| !a.is_empty());
    if has_devs && current.is_empty() {
        return Err("主路由没有返回可用的设备字节计数".into());
    }
    let uptime = match payload.get("upTime") {
        Some(Value::Number(n)) => n.as_f64().unwrap_or(0.0),
        Some(Value::String(s)) => s.parse::<f64>().unwrap_or(0.0),
        _ => 0.0,
    };
    let minute = now / 60 * 60;
    let tx = db.transaction()?;
    match claims {
        None => device_identity::interrupt(&tx)?,
        Some(c) => device_identity::save(&tx, c, now, retention)?,
    }
    for (device, label, ip, up, down) in current {
        let before: Option<(i64, i64, i64, f64)> = tx
            .query_row(
                "SELECT upload, download, sampled, uptime FROM main_router_baseline WHERE device=?",
                params![device],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .ok();
        if let Some((old_up, old_down, seen, old_uptime)) = before {
            let dt = now - seen;
            if dt > 0 && dt <= INTERVAL * 5 && uptime >= old_uptime && up >= old_up && down >= old_down
            {
                let cap = max_bytes_per_sec() * dt;
                let mut d_up = up - old_up;
                let mut d_down = down - old_down;
                if cap > 0 {
                    if d_up > cap {
                        d_up = 0;
                    }
                    if d_down > cap {
                        d_down = 0;
                    }
                }
                if d_up > 0 || d_down > 0 {
                    tx.execute(
                        "INSERT INTO main_router_traffic VALUES (?, ?, ?, ?)
                         ON CONFLICT(minute, device) DO UPDATE
                         SET upload=upload+excluded.upload, download=download+excluded.download",
                        params![minute, device, d_up, d_down],
                    )?;
                }
            }
        }
        tx.execute(
            "INSERT OR REPLACE INTO main_router_baseline VALUES (?, ?, ?, ?, ?, ?, ?)",
            params![device, label, ip, up, down, now, uptime],
        )?;
    }
    let cutoff = now - retention * 86400;
    tx.execute(
        "DELETE FROM main_router_traffic WHERE minute < ?",
        params![cutoff],
    )?;
    tx.execute(
        "DELETE FROM main_router_baseline WHERE sampled < ?",
        params![cutoff],
    )?;
    tx.commit()?;
    Ok(())
}

fn snapshot(client: &Client, token: &str) -> Result<Value, MiwifiError> {
    if !TOKEN_RE.is_match(token) {
        return Err(MiwifiError::HttpStatus(401));
    }
    let text = fetch(client, &format!("/;stok={token}/api/misystem/status"), None)?;
    let payload: Value =
        serde_json::from_str(&text).map_err(|e| MiwifiError::Invalid(e.to_string()))?;
    let code = payload.get("code").map(|v| v.to_string()).unwrap_or_default();
    if matches!(code.as_str(), "401" | "403" | "\"401\"" | "\"403\"") {
        return Err(MiwifiError::HttpStatus(401));
    }
    Ok(payload)
}

fn read_identities(
    client: &Client,
    token: &str,
) -> Result<(HashMap<String, (String, String)>, Vec<(String, String, String)>), MiwifiError> {
    let text = fetch(
        client,
        &format!("/;stok={token}/api/misystem/devicelist"),
        None,
    )?;
    let payload: Value =
        serde_json::from_str(&text).map_err(|e| MiwifiError::Invalid(e.to_string()))?;
    if payload.get("code").and_then(|v| v.as_i64()) != Some(0) {
        return Err(MiwifiError::Invalid("主路由没有返回有效的在线设备表".into()));
    }
    let Some(list) = payload.get("list").and_then(|v| v.as_array()) else {
        return Err(MiwifiError::Invalid("主路由没有返回有效的在线设备表".into()));
    };
    let mut identities = HashMap::new();
    let mut claims = Vec::new();
    for dev in list {
        let mac = dev
            .get("mac")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        if !MAC_RE.is_match(&mac) {
            continue;
        }
        let mut label = device_identity::device_name(dev.get("name").and_then(|v| v.as_str()), &mac);
        if label.is_empty() {
            label = device_identity::device_name(dev.get("oname").and_then(|v| v.as_str()), &mac);
        }
        let mut active = Vec::new();
        if let Some(arr) = dev.get("ip").and_then(|v| v.as_array()) {
            for entry in arr {
                let is_active = match entry.get("active") {
                    Some(Value::Number(n)) => n.as_i64() == Some(1),
                    Some(Value::String(s)) => s == "1",
                    _ => false,
                };
                if is_active {
                    if let Some(ip) = entry.get("ip").and_then(|v| v.as_str()) {
                        if !ip.is_empty() {
                            active.push(ip.to_string());
                        }
                    }
                }
            }
        }
        identities.insert(
            mac.clone(),
            (label.clone(), active.first().cloned().unwrap_or_default()),
        );
        let hash = hex::encode(Sha256::digest(mac.as_bytes()));
        let key = format!("@router:{}", &hash[..24]);
        for ip in active {
            claims.push((ip, key.clone(), label.clone()));
        }
    }
    Ok((identities, claims))
}

pub fn collect<F>(connect: F, retention: i64)
where
    F: Fn() -> rusqlite::Result<Connection>,
{
    let client = Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(6))
        .build()
        .expect("reqwest client");
    let Ok(mut db) = connect() else {
        return;
    };
    let _ = device_identity::interrupt(&db);

    let mut token = String::new();
    let mut rejected: Option<String> = None;
    let mut retry_after = Instant::now();
    let mut identities: HashMap<String, (String, String)> = HashMap::new();

    loop {
        let mut err_msg: Option<String> = None;
        if token.is_empty() && Path::new(TOKEN_FILE).is_file() {
            token = fs::read_to_string(TOKEN_FILE)
                .unwrap_or_default()
                .trim()
                .to_string();
        }
        let payload_res = match snapshot(&client, &token) {
            Ok(p) => Ok(p),
            Err(MiwifiError::HttpStatus(302 | 401 | 403)) => {
                token.clear();
                if !Path::new(VERIFIER_FILE).is_file() {
                    Err(MiwifiError::HttpStatus(401))
                } else {
                    let cred_raw = fs::read_to_string(VERIFIER_FILE).unwrap_or_default();
                    if rejected.as_deref() == Some(cred_raw.as_str()) {
                        Err(MiwifiError::LoginRejected(
                            "主路由拒绝自动登录，请更新采集凭据".into(),
                        ))
                    } else if Instant::now() < retry_after {
                        Err(MiwifiError::Invalid("等待主路由重新登录".into()))
                    } else {
                        retry_after = Instant::now() + Duration::from_secs(120);
                        match serde_json::from_str::<Value>(&cred_raw)
                            .map_err(|e| MiwifiError::Invalid(e.to_string()))
                            .and_then(|v| login(&client, &v))
                        {
                            Ok(new_tok) => {
                                token = new_tok;
                                snapshot(&client, &token)
                            }
                            Err(MiwifiError::LoginRejected(m)) => {
                                rejected = Some(cred_raw);
                                Err(MiwifiError::LoginRejected(m))
                            }
                            Err(e) => Err(e),
                        }
                    }
                }
            }
            Err(e) => Err(e),
        };

        match payload_res {
            Ok(payload) => {
                let claims = match read_identities(&client, &token) {
                    Ok((ids, cl)) => {
                        identities = ids;
                        Some(cl)
                    }
                    Err(_) => None,
                };
                let now = now_secs();
                if store(
                    &mut db,
                    &payload,
                    now,
                    retention,
                    Some(&identities),
                    claims.as_deref(),
                )
                .is_ok()
                {
                    if let Ok(mut s) = STATUS.lock() {
                        s.last_ok = Some(now);
                        s.error = None;
                    }
                } else {
                    err_msg = Some("主路由会话或数据不可用".into());
                }
            }
            Err(MiwifiError::HttpStatus(302 | 401 | 403)) => {
                err_msg = Some("主路由会话失效".into());
            }
            Err(MiwifiError::LoginRejected(m)) => err_msg = Some(m),
            Err(MiwifiError::HttpStatus(c)) => err_msg = Some(format!("主路由 HTTP {c}")),
            Err(MiwifiError::Network(_)) => err_msg = Some("无法连接主路由".into()),
            Err(MiwifiError::Invalid(_)) => err_msg = Some("主路由会话或数据不可用".into()),
        }

        if let Some(msg) = err_msg {
            if let Ok(mut s) = STATUS.lock() {
                s.error = Some(msg);
            }
            let _ = device_identity::interrupt(&db);
        }
        std::thread::sleep(Duration::from_secs(INTERVAL as u64));
    }
}

pub fn summary(db: &Connection, start: i64, end: i64, step: i64) -> Option<Value> {
    if !enabled() {
        return None;
    }
    let mut tl_stmt = db
        .prepare(
            "SELECT minute / ? * ? AS bucket, sum(upload) AS upload, sum(download) AS download
             FROM main_router_traffic WHERE minute>=? AND minute<? GROUP BY bucket ORDER BY bucket",
        )
        .ok()?;
    let timeline: Vec<Value> = tl_stmt
        .query_map(params![step, step, start, end], |r| {
            Ok(json!({
                "bucket": r.get::<_, i64>(0)?,
                "upload": r.get::<_, i64>(1)?,
                "download": r.get::<_, i64>(2)?,
            }))
        })
        .ok()?
        .filter_map(|r| r.ok())
        .collect();

    let mut dev_stmt = db
        .prepare(
            "WITH totals AS (
                SELECT device, sum(upload) AS upload, sum(download) AS download
                FROM main_router_traffic WHERE minute>=? AND minute<? GROUP BY device
            )
            SELECT b.label, b.ip, b.sampled, coalesce(t.upload,0) AS upload, coalesce(t.download,0) AS download
            FROM main_router_baseline AS b LEFT JOIN totals AS t ON b.device=t.device
            ORDER BY t.upload+t.download DESC, b.label",
        )
        .ok()?;

    let mut total_up: i64 = 0;
    let mut total_down: i64 = 0;
    let devices: Vec<Value> = dev_stmt
        .query_map(params![start, end], |r| {
            let up: i64 = r.get(3)?;
            let down: i64 = r.get(4)?;
            Ok((
                json!({
                    "label": r.get::<_, String>(0)?,
                    "ip": r.get::<_, String>(1)?,
                    "sampled": r.get::<_, i64>(2)?,
                    "upload": up,
                    "download": down,
                }),
                up,
                down,
            ))
        })
        .ok()?
        .filter_map(|r| r.ok())
        .map(|(v, u, d)| {
            total_up += u;
            total_down += d;
            v
        })
        .collect();

    Some(json!({
        "status": status_snapshot(),
        "devices": devices,
        "timeline": timeline,
        "upload": total_up,
        "download": total_down,
    }))
}
