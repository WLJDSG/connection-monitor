use rusqlite::{params, Connection};
use std::collections::HashMap;
use std::net::IpAddr;

pub const MAX_GAP: i64 = 45;

pub const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS device_identity_intervals (
    ip TEXT NOT NULL, first_seen INTEGER NOT NULL, last_seen INTEGER NOT NULL,
    device TEXT NOT NULL, label TEXT NOT NULL, current INTEGER NOT NULL,
    PRIMARY KEY (ip, first_seen)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS identity_current ON device_identity_intervals(ip) WHERE current = 1;
CREATE INDEX IF NOT EXISTS identity_expiry ON device_identity_intervals(last_seen);
";

pub fn normalize_ip(value: &str) -> String {
    match value.trim().parse::<IpAddr>() {
        Ok(IpAddr::V4(v4)) => v4.to_string(),
        Ok(IpAddr::V6(v6)) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                mapped.to_string()
            } else {
                v6.to_string()
            }
        }
        Err(_) => String::new(),
    }
}

pub fn device_name(value: Option<&str>, mac: &str) -> String {
    let name = value.unwrap_or("").trim();
    if name.is_empty()
        || name == "*"
        || name == "-"
        || (!mac.is_empty() && name.eq_ignore_ascii_case(mac))
        || !normalize_ip(name).is_empty()
    {
        return String::new();
    }
    name.chars().take(128).collect()
}

pub fn save(
    db: &Connection,
    claims: &[(String, String, String)],
    now: i64,
    retention: i64,
) -> rusqlite::Result<()> {
    let mut by_ip: HashMap<String, HashMap<String, String>> = HashMap::new();
    for (ip, device, label) in claims {
        let addr = normalize_ip(ip);
        if !addr.is_empty() {
            by_ip
                .entry(addr)
                .or_default()
                .insert(device.clone(), label.clone());
        }
    }
    let mut pending: HashMap<String, (String, String)> = by_ip
        .into_iter()
        .filter_map(|(ip, mut owners)| {
            if owners.len() == 1 {
                let (dev, lbl) = owners.drain().next().unwrap();
                Some((ip, (dev, lbl)))
            } else {
                None
            }
        })
        .collect();

    let current_rows: Vec<(String, i64, i64, String)> = {
        let mut stmt = db.prepare(
            "SELECT ip, first_seen, last_seen, device FROM device_identity_intervals WHERE current = 1",
        )?;
        let rows = stmt
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?
            .filter_map(|r| r.ok())
            .collect();
        rows
    };

    for (ip, first, last, device) in current_rows {
        let extend = pending
            .get(&ip)
            .is_some_and(|(dev, _)| dev == &device && (0..=MAX_GAP).contains(&(now - last)));
        if extend {
            let (_, label) = pending.remove(&ip).unwrap();
            db.execute(
                "UPDATE device_identity_intervals SET last_seen = ?, label = coalesce(nullif(?, ''), label)
                 WHERE ip = ? AND first_seen = ?",
                params![now, label, ip, first],
            )?;
        } else {
            db.execute(
                "UPDATE device_identity_intervals SET current = 0 WHERE ip = ? AND first_seen = ?",
                params![ip, first],
            )?;
        }
    }

    {
        let mut stmt = db.prepare(
            "INSERT OR IGNORE INTO device_identity_intervals VALUES (?, ?, ?, ?, ?, 1)",
        )?;
        for (ip, (device, label)) in pending {
            stmt.execute(params![ip, now, now, device, label])?;
        }
    }
    db.execute(
        "DELETE FROM device_identity_intervals WHERE last_seen < ?",
        params![now - retention * 86400],
    )?;
    Ok(())
}

pub fn interrupt(db: &Connection) -> rusqlite::Result<()> {
    db.execute(
        "UPDATE device_identity_intervals SET current = 0 WHERE current = 1",
        [],
    )?;
    Ok(())
}

#[derive(Debug, Clone)]
pub struct IdentityInterval {
    pub first: i64,
    pub last: i64,
    pub device: String,
    pub current: bool,
}

#[derive(Debug, Clone)]
pub struct IdentityLookup {
    pub now: i64,
    pub history: HashMap<String, Vec<IdentityInterval>>,
    pub starts: HashMap<String, Vec<i64>>,
    pub addresses: HashMap<String, String>,
    pub names: HashMap<String, String>,
}

impl IdentityLookup {
    pub fn load(db: &Connection, now: i64) -> rusqlite::Result<Self> {
        let mut history: HashMap<String, Vec<IdentityInterval>> = HashMap::new();
        let mut addresses: HashMap<String, String> = HashMap::new();
        let mut names: HashMap<String, String> = HashMap::new();
        let mut latest_labels: HashMap<String, i64> = HashMap::new();
        let mut latest_names: HashMap<String, i64> = HashMap::new();

        let mut stmt = db.prepare(
            "SELECT ip, first_seen, last_seen, device, label, current
             FROM device_identity_intervals ORDER BY ip, first_seen",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, i64>(1)?,
                r.get::<_, i64>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, String>(4)?,
                r.get::<_, i64>(5)?,
            ))
        })?;

        for row in rows.flatten() {
            let (ip, first, last, device, label, current) = row;
            history.entry(ip.clone()).or_default().push(IdentityInterval {
                first,
                last,
                device: device.clone(),
                current: current != 0,
            });
            if last >= *latest_labels.get(&device).unwrap_or(&-1) {
                addresses.insert(device.clone(), ip.clone());
                latest_labels.insert(device.clone(), last);
            }
            let cleaned = device_name(Some(&label), "");
            if !cleaned.is_empty() && last >= *latest_names.get(&device).unwrap_or(&-1) {
                names.insert(device.clone(), cleaned);
                latest_names.insert(device, last);
            }
        }

        let starts = history
            .iter()
            .map(|(ip, entries)| (ip.clone(), entries.iter().map(|e| e.first).collect()))
            .collect();

        Ok(Self {
            now,
            history,
            starts,
            addresses,
            names,
        })
    }

    pub fn interval_at(&self, source: &str, stamp: f64) -> Option<&IdentityInterval> {
        let ip = normalize_ip(source);
        let begins = self.starts.get(&ip)?;
        let idx = begins.partition_point(|&first| (first as f64) <= stamp);
        if idx > 0 {
            self.history.get(&ip)?.get(idx - 1)
        } else {
            None
        }
    }

    pub fn connection(&self, source: &str, started: f64, ended: Option<f64>) -> (String, &'static str) {
        if let Some(entry) = self.interval_at(source, started) {
            if (entry.first as f64) <= started && started <= (entry.last as f64) {
                return (entry.device.clone(), "路由器历史归属");
            }
            if ended.is_none() && entry.current && (0..=MAX_GAP).contains(&(self.now - entry.last)) {
                return (entry.device.clone(), "路由器当前归属");
            }
        }
        (source.to_string(), "")
    }

    pub fn minute_device(&self, source: &str, minute: i64) -> String {
        if let Some(entry) = self.interval_at(source, minute as f64) {
            if minute + 60 <= entry.last {
                return entry.device.clone();
            }
        }
        source.to_string()
    }

    pub fn aliases(&self, static_aliases: &HashMap<String, String>) -> HashMap<String, String> {
        let mut out = self.addresses.clone();
        for (k, v) in &self.names {
            out.insert(k.clone(), v.clone());
        }
        for (k, v) in static_aliases {
            if !self.history.contains_key(&normalize_ip(k)) {
                out.insert(k.clone(), v.clone());
            }
        }
        out
    }
}
