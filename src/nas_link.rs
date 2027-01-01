use crate::util::{atomic_write, now_secs};
use rusqlite::{params, Connection};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::net::{TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

pub const FIELDS: &[&str] = &[
    "rx_packets",
    "tx_packets",
    "rx_errors",
    "rx_crc_errors",
    "rx_missed_errors",
    "rx_frame_errors",
    "rx_dropped",
    "tx_errors",
    "collisions",
];

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Sample {
    pub ts: i64,
    pub nic: String,
    pub carrier: Option<i64>,
    pub speed: Option<i64>,
    pub changes: Option<i64>,
    pub uptime: i64,
    pub counts: BTreeMap<String, Option<i64>>,
    pub main: Option<f64>,
    pub vm: Option<f64>,
    #[serde(default)]
    pub delta: BTreeMap<String, Option<i64>>,
    #[serde(default)]
    pub alerts: Vec<String>,
    #[serde(default)]
    pub event: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Snapshot {
    pub latest: Sample,
    pub events: Vec<Sample>,
}

fn read_number(path: &Path) -> Option<i64> {
    fs::read_to_string(path).ok()?.trim().parse::<i64>().ok()
}

pub fn probe(address: &str) -> Option<f64> {
    let start = Instant::now();
    let addr = format!("{address}:80")
        .to_socket_addrs()
        .ok()?
        .next()?;
    TcpStream::connect_timeout(&addr, Duration::from_millis(1500)).ok()?;
    let ms = start.elapsed().as_secs_f64() * 1000.0;
    Some((ms * 100.0).round() / 100.0)
}

pub fn sample_sys(nic: &str, link_main: &str, link_vm: &str) -> Sample {
    let net = Path::new("/sys/class/net");
    let dev = net.join(nic);
    let mut counts = BTreeMap::new();
    for &k in FIELDS {
        counts.insert(k.to_string(), read_number(&dev.join("statistics").join(k)));
    }
    counts.insert(
        "bridge_rx".to_string(),
        read_number(&net.join("bridge0/statistics/rx_packets")),
    );
    let uptime = fs::read_to_string("/proc/uptime")
        .ok()
        .and_then(|s| s.split_whitespace().next()?.parse::<f64>().ok())
        .map(|f| f as i64)
        .unwrap_or(0);

    Sample {
        ts: now_secs(),
        nic: nic.to_string(),
        carrier: read_number(&dev.join("carrier")),
        speed: read_number(&dev.join("speed")),
        changes: read_number(&dev.join("carrier_changes")),
        uptime,
        counts,
        main: probe(link_main),
        vm: probe(link_vm),
        delta: BTreeMap::new(),
        alerts: Vec::new(),
        event: String::new(),
    }
}

pub fn analyze(now: &mut Sample, prev: Option<&Sample>) -> String {
    let fresh = match prev {
        None => true,
        Some(p) => p.nic != now.nic,
    };
    let reboot = !fresh && prev.is_some_and(|p| now.uptime < p.uptime);
    let gap = !fresh && prev.is_some_and(|p| now.ts - p.ts > 45);

    let mut delta = BTreeMap::new();
    for (k, value) in &now.counts {
        let old = if fresh || gap || reboot {
            None
        } else {
            prev.and_then(|p| p.counts.get(k).copied().flatten())
        };
        let d = match (old, *value) {
            (Some(o), Some(v)) if v >= o => Some(v - o),
            _ => None,
        };
        delta.insert(k.clone(), d);
    }
    now.delta = delta;

    let mut alerts = Vec::new();
    if now.carrier == Some(0) {
        alerts.push("物理链路断开".to_string());
    } else if now.carrier.is_none() || now.counts.get("rx_packets").copied().flatten().is_none() {
        alerts.push("无法读取网口".to_string());
    }
    if now.main.is_none() {
        alerts.push("主路由探测失败".to_string());
        if now.carrier.unwrap_or(0) != 0
            && now.delta.get("rx_packets").copied().flatten() == Some(0)
            && now.vm.is_some()
        {
            alerts.push("物理口零收包，旁路由可达".to_string());
        }
    }
    if now.vm.is_none() {
        alerts.push("旁路由探测失败".to_string());
    }
    let has_nic_err = FIELDS
        .iter()
        .filter(|&&k| !matches!(k, "rx_packets" | "tx_packets" | "rx_dropped"))
        .any(|&k| now.delta.get(k).copied().flatten().unwrap_or(0) > 0);
    if has_nic_err {
        alerts.push("网卡错误增加".to_string());
    }
    if !(fresh || reboot) && prev.is_some_and(|p| now.changes != p.changes) {
        alerts.push("链路状态发生切换".to_string());
    }
    now.alerts = alerts;

    if fresh {
        "开始采集".to_string()
    } else if reboot {
        "系统运行时间重置".to_string()
    } else if gap {
        let dt = prev.map(|p| now.ts - p.ts).unwrap_or(0);
        format!("采样间隔 {dt} 秒")
    } else if prev.is_some_and(|p| now.alerts != p.alerts) {
        if now.alerts.is_empty() {
            "恢复正常".to_string()
        } else {
            "异常变化".to_string()
        }
    } else {
        String::new()
    }
}

pub fn setup(db: &Connection) -> rusqlite::Result<()> {
    db.execute_batch(
        "CREATE TABLE IF NOT EXISTS samples(id INTEGER PRIMARY KEY, ts INTEGER, event TEXT, payload TEXT);
         CREATE INDEX IF NOT EXISTS by_time ON samples(ts);
         CREATE INDEX IF NOT EXISTS by_event ON samples(id) WHERE event != '';",
    )
}

pub fn record(db: &mut Connection, mut now: Sample) -> rusqlite::Result<Snapshot> {
    let prev: Option<Sample> = db
        .query_row(
            "SELECT payload FROM samples ORDER BY id DESC LIMIT 1",
            [],
            |row| row.get::<_, String>(0),
        )
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok());

    now.event = analyze(&mut now, prev.as_ref());
    let payload = serde_json::to_string(&now).unwrap_or_default();

    let tx = db.transaction()?;
    tx.execute(
        "INSERT INTO samples(ts,event,payload) VALUES(?,?,?)",
        params![now.ts, now.event, payload],
    )?;
    tx.execute(
        "DELETE FROM samples WHERE ts < ?",
        params![now.ts - 14 * 86400],
    )?;
    tx.commit()?;

    let mut stmt = db.prepare(
        "SELECT payload FROM samples WHERE event != '' ORDER BY id DESC LIMIT 30",
    )?;
    let events: Vec<Sample> = stmt
        .query_map([], |row| row.get::<_, String>(0))?
        .filter_map(|r| r.ok())
        .filter_map(|s| serde_json::from_str(&s).ok())
        .collect();

    Ok(Snapshot {
        latest: now,
        events,
    })
}

pub fn run() -> Result<(), Box<dyn std::error::Error>> {
    let root = PathBuf::from(env::var("NAS_LINK_ROOT").unwrap_or_else(|_| "/records".into()));
    let nic = env::var("LINK_NIC").unwrap_or_else(|_| "eth0".into());
    let link_main = env::var("LINK_MAIN").expect("LINK_MAIN is required");
    let link_vm = env::var("LINK_VM").expect("LINK_VM is required");

    fs::create_dir_all(&root)?;
    let mut conn = Connection::open(root.join("link.sqlite3"))?;
    setup(&conn)?;

    loop {
        let start = Instant::now();
        let sample = sample_sys(&nic, &link_main, &link_vm);
        let snapshot = record(&mut conn, sample)?;
        let bytes = serde_json::to_vec(&snapshot)?;
        atomic_write(&root.join("status.json"), &bytes, None)?;
        let elapsed = start.elapsed().as_secs_f64();
        let wait = (15.0 - elapsed).max(1.0);
        std::thread::sleep(Duration::from_secs_f64(wait));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_sample(ts: i64, rx: i64, main: Option<f64>, vm: Option<f64>) -> Sample {
        let mut counts = BTreeMap::new();
        for &k in FIELDS {
            counts.insert(k.to_string(), Some(0));
        }
        counts.insert("rx_packets".to_string(), Some(rx));
        counts.insert("bridge_rx".to_string(), Some(rx));
        Sample {
            ts,
            nic: "eth0".to_string(),
            carrier: Some(1),
            speed: Some(2500),
            changes: Some(1),
            uptime: 1000 + ts,
            counts,
            main,
            vm,
            delta: BTreeMap::new(),
            alerts: Vec::new(),
            event: String::new(),
        }
    }

    #[test]
    fn detects_zero_rx_and_recovery() {
        let mut db = Connection::open_in_memory().unwrap();
        setup(&db).unwrap();

        let s1 = record(&mut db, mk_sample(100, 50, Some(1.2), Some(0.4))).unwrap();
        assert_eq!(s1.latest.event, "开始采集");
        assert!(s1.latest.alerts.is_empty());

        let s2 = record(&mut db, mk_sample(115, 50, None, Some(0.5))).unwrap();
        assert_eq!(s2.latest.event, "异常变化");
        assert!(s2.latest.alerts.contains(&"主路由探测失败".to_string()));
        assert!(s2.latest.alerts.contains(&"物理口零收包，旁路由可达".to_string()));

        let s3 = record(&mut db, mk_sample(130, 80, Some(1.1), Some(0.4))).unwrap();
        assert_eq!(s3.latest.event, "恢复正常");
        assert!(s3.latest.alerts.is_empty());
        assert_eq!(s3.events.len(), 3);
    }
}
