use crate::device_identity;
use crate::util::now_secs;
use regex::Regex;
use rusqlite::Connection;
use sha2::{Digest, Sha256};
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{LazyLock, Mutex};
use std::time::Duration;

#[derive(Debug, Clone, Default, serde::Serialize)]
pub struct CollectorStatus {
    pub last_ok: Option<i64>,
    pub error: Option<String>,
}

pub static STATUS: LazyLock<Mutex<CollectorStatus>> =
    LazyLock::new(|| Mutex::new(CollectorStatus::default()));

static MAC_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^(?:[0-9a-f]{2}:){5}[0-9a-f]{2}$").unwrap());

pub fn leases_file() -> PathBuf {
    PathBuf::from(env::var("DHCP_LEASES_FILE").unwrap_or_else(|_| "/run/dhcp.leases".into()))
}

pub fn enabled() -> bool {
    leases_file().is_file()
}

pub fn parse_leases(text: &str, now: i64) -> Vec<(String, String, String)> {
    let mut claims = Vec::new();
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() {
            continue;
        }
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 4 {
            continue;
        }
        let Ok(expiry) = parts[0].parse::<i64>() else {
            continue;
        };
        if expiry > 0 && expiry < now {
            continue;
        }
        let mac = parts[1].to_ascii_lowercase();
        if !MAC_RE.is_match(&mac) {
            continue;
        }
        let ip = device_identity::normalize_ip(parts[2]);
        if ip.is_empty() {
            continue;
        }
        let label = device_identity::device_name(Some(parts[3]), &mac);
        let hash = hex::encode(Sha256::digest(mac.as_bytes()));
        let key = format!("@router:{}", &hash[..24]);
        claims.push((ip, key, label));
    }
    claims
}

pub fn sync_once(
    db: &mut Connection,
    now: i64,
    retention: i64,
    path: Option<&Path>,
) -> Result<Vec<(String, String, String)>, Box<dyn std::error::Error>> {
    let source = path.map(PathBuf::from).unwrap_or_else(leases_file);
    let content = String::from_utf8_lossy(&fs::read(&source)?).into_owned();
    let claims = parse_leases(&content, now);
    let tx = db.transaction()?;
    device_identity::save(&tx, &claims, now, retention)?;
    tx.commit()?;
    Ok(claims)
}

pub fn collect<F>(connect: F, retention: i64)
where
    F: Fn() -> rusqlite::Result<Connection>,
{
    let Ok(mut db) = connect() else {
        return;
    };
    let _ = device_identity::interrupt(&db);
    loop {
        let now = now_secs();
        match sync_once(&mut db, now, retention, None) {
            Ok(_) => {
                if let Ok(mut s) = STATUS.lock() {
                    s.last_ok = Some(now);
                    s.error = None;
                }
            }
            Err(_) => {
                if let Ok(mut s) = STATUS.lock() {
                    s.error = Some("DHCP 租约文件不可用".to_string());
                }
                let _ = device_identity::interrupt(&db);
            }
        }
        std::thread::sleep(Duration::from_secs(20));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_valid_and_skips_expired_leases() {
        let text = "1700001000 aa:bb:cc:dd:ee:ff 192.168.31.58 MacBook-Air 01:aa\n\
                    1600000000 11:22:33:44:55:66 192.168.31.99 Expired 01:11\n\
                    0 00:11:22:33:44:55 192.168.31.2 * *\n";
        let claims = parse_leases(text, 1700000000);
        assert_eq!(claims.len(), 2);
        assert_eq!(claims[0].0, "192.168.31.58");
        assert_eq!(claims[0].2, "MacBook-Air");
        assert_eq!(claims[1].0, "192.168.31.2");
        assert_eq!(claims[1].2, "");
    }
}
