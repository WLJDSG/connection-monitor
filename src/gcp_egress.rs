use crate::util::{atomic_write, env_or_dotenv, html_escape, load_dotenv, now_secs};
use chrono::{Local, Utc};
use reqwest::blocking::Client;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::net::{IpAddr, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

const GIB: f64 = 1073741824.0;

#[derive(Debug, Clone)]
pub struct ServerSpec {
    pub id: String,
    pub name: String,
    pub host: String,
    pub region: String,
    pub ip: String,
    pub connect_host: Option<String>,
    pub use_domain_directly: bool,
    pub port: u16,
    pub role: String,
    pub user: String,
    pub free_gib: f64,
    pub soft_gib: f64,
    pub hard_gib: f64,
}

pub fn default_servers() -> Vec<ServerSpec> {
    let us_port = std::env::var("GCP_US_SSH_PORT")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(22);
    let tw_port = std::env::var("GCP_TW_SSH_PORT")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(20022);
    vec![
        ServerSpec {
            id: "us".into(),
            name: "美国vps落地机".into(),
            host: "vpn-us-west1".into(),
            region: "us-west1".into(),
            ip: "35.212.197.36".into(),
            connect_host: Some("wlj-us-west1.duckdns.org".into()),
            use_domain_directly: true,
            port: us_port,
            role: "VPN / AI 独享出口".into(),
            user: "gcpuser".into(),
            free_gib: 200.0,
            soft_gib: 180.0,
            hard_gib: 190.0,
        },
        ServerSpec {
            id: "tw".into(),
            name: "台湾节点".into(),
            host: "gateway-tw".into(),
            region: "asia-east1".into(),
            ip: "35.206.206.221".into(),
            connect_host: Some("hhdks.top".into()),
            use_domain_directly: false,
            port: tw_port,
            role: "OneBoard 中继 / 远程入口".into(),
            user: "gcpuser".into(),
            free_gib: 200.0,
            soft_gib: 180.0,
            hard_gib: 190.0,
        },
    ]
}

fn current_utc_month() -> String {
    Utc::now().format("%Y-%m").to_string()
}

fn round_n(val: f64, digits: i32) -> f64 {
    let f = 10f64.powi(digits);
    (val * f).round() / f
}

pub fn compute_metrics(server: &ServerSpec, raw_data: &Value, now_ts: i64) -> Value {
    let tx_bytes = raw_data
        .get("tx_bytes")
        .and_then(|v| v.as_i64())
        .unwrap_or(0)
        .max(0);
    let rx_bytes = raw_data
        .get("rx_bytes")
        .and_then(|v| v.as_i64())
        .unwrap_or(0)
        .max(0);
    let tx_gib = round_n(tx_bytes as f64 / GIB, 3);
    let rx_gib = round_n(rx_bytes as f64 / GIB, 3);
    let tripped = raw_data
        .get("tripped")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let status = if tripped || tx_gib >= server.soft_gib {
        "tripped"
    } else if tx_gib >= server.free_gib * 0.80 {
        "warn"
    } else {
        "ok"
    };
    let host = raw_data
        .get("host")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .unwrap_or(&server.host);
    let iface = raw_data.get("iface").and_then(|v| v.as_str()).unwrap_or("");
    let month = raw_data
        .get("month")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .map(String::from)
        .unwrap_or_else(current_utc_month);
    let pct_soft = if server.soft_gib > 0.0 {
        round_n((tx_gib / server.soft_gib * 100.0).min(100.0), 2)
    } else {
        0.0
    };
    let pct_free = if server.free_gib > 0.0 {
        round_n((tx_gib / server.free_gib * 100.0).min(100.0), 2)
    } else {
        0.0
    };
    let services = raw_data
        .get("services")
        .filter(|v| v.is_object())
        .cloned()
        .unwrap_or_else(|| json!({}));

    json!({
        "id": server.id,
        "name": server.name,
        "host": host,
        "region": server.region,
        "ip": server.ip,
        "role": server.role,
        "iface": iface,
        "month": month,
        "tx_bytes": tx_bytes,
        "rx_bytes": rx_bytes,
        "tx_gib": tx_gib,
        "rx_gib": rx_gib,
        "free_gib": server.free_gib,
        "soft_gib": server.soft_gib,
        "hard_gib": server.hard_gib,
        "remaining_soft_gib": round_n((server.soft_gib - tx_gib).max(0.0), 3),
        "remaining_free_gib": round_n((server.free_gib - tx_gib).max(0.0), 3),
        "pct_soft": pct_soft,
        "pct_free": pct_free,
        "tripped": tripped,
        "vnstat_updated": raw_data.get("vnstat_updated").and_then(|v| v.as_i64()).unwrap_or(0),
        "services": services,
        "online": true,
        "status": status,
        "error": Value::Null,
        "checked_at": now_ts,
    })
}

pub fn make_offline_entry(
    server: &ServerSpec,
    prev: Option<&Value>,
    error_msg: &str,
    now_ts: i64,
) -> Value {
    let month = current_utc_month();
    let reuse = prev
        .and_then(|p| p.get("month").and_then(|m| m.as_str()))
        .is_some_and(|m| m == month);
    let tx_bytes = if reuse {
        prev.and_then(|p| p.get("tx_bytes").and_then(|v| v.as_i64()))
            .unwrap_or(0)
    } else {
        0
    };
    let rx_bytes = if reuse {
        prev.and_then(|p| p.get("rx_bytes").and_then(|v| v.as_i64()))
            .unwrap_or(0)
    } else {
        0
    };
    let tx_gib = round_n(tx_bytes as f64 / GIB, 3);
    let rx_gib = round_n(rx_bytes as f64 / GIB, 3);
    let prev_tripped = reuse
        && prev
            .and_then(|p| p.get("tripped").and_then(|v| v.as_bool()))
            .unwrap_or(false);
    let host = if reuse {
        prev.and_then(|p| p.get("host").and_then(|v| v.as_str()))
            .filter(|s| !s.is_empty())
            .unwrap_or(&server.host)
    } else {
        &server.host
    };
    let iface = if reuse {
        prev.and_then(|p| p.get("iface").and_then(|v| v.as_str()))
            .unwrap_or("")
    } else {
        ""
    };
    let services = if reuse {
        prev.and_then(|p| p.get("services"))
            .filter(|v| v.is_object())
            .cloned()
            .unwrap_or_else(|| json!({}))
    } else {
        json!({})
    };
    let vnstat_updated = if reuse {
        prev.and_then(|p| p.get("vnstat_updated").and_then(|v| v.as_i64()))
            .unwrap_or(0)
    } else {
        0
    };
    let pct_soft = if server.soft_gib > 0.0 {
        round_n((tx_gib / server.soft_gib * 100.0).min(100.0), 2)
    } else {
        0.0
    };
    let pct_free = if server.free_gib > 0.0 {
        round_n((tx_gib / server.free_gib * 100.0).min(100.0), 2)
    } else {
        0.0
    };
    let err: String = if error_msg.is_empty() {
        "SSH 连接失败".into()
    } else {
        error_msg.chars().take(160).collect()
    };

    json!({
        "id": server.id,
        "name": server.name,
        "host": host,
        "region": server.region,
        "ip": server.ip,
        "role": server.role,
        "iface": iface,
        "month": month,
        "tx_bytes": tx_bytes,
        "rx_bytes": rx_bytes,
        "tx_gib": tx_gib,
        "rx_gib": rx_gib,
        "free_gib": server.free_gib,
        "soft_gib": server.soft_gib,
        "hard_gib": server.hard_gib,
        "remaining_soft_gib": round_n((server.soft_gib - tx_gib).max(0.0), 3),
        "remaining_free_gib": round_n((server.free_gib - tx_gib).max(0.0), 3),
        "pct_soft": pct_soft,
        "pct_free": pct_free,
        "tripped": prev_tripped,
        "vnstat_updated": vnstat_updated,
        "services": services,
        "online": false,
        "status": if prev_tripped { "tripped" } else { "offline" },
        "error": err,
        "checked_at": now_ts,
    })
}

fn resolve_via_doh(hostname: &str) -> Option<String> {
    let client = Client::builder().timeout(Duration::from_secs(5)).build().ok()?;
    let url = format!("https://223.5.5.5/resolve?name={hostname}&type=A");
    let val: Value = client.get(&url).send().ok()?.json().ok()?;
    for ans in val.get("Answer")?.as_array()? {
        let cand = ans.get("data")?.as_str()?.trim();
        if let Ok(IpAddr::V4(v4)) = cand.parse::<IpAddr>() {
            let octs = v4.octets();
            let is_private_or_fake = v4.is_private()
                || v4.is_loopback()
                || (octs[0] == 198 && (octs[1] == 18 || octs[1] == 19));
            if !is_private_or_fake {
                return Some(v4.to_string());
            }
        }
    }
    None
}

fn resolve_target(server: &ServerSpec) -> (String, String) {
    let mut resolved_ip = server.ip.clone();
    if let Some(ch) = &server.connect_host {
        if let Some(doh_ip) = resolve_via_doh(ch) {
            resolved_ip = doh_ip;
        } else if let Ok(mut addrs) = format!("{ch}:22").to_socket_addrs() {
            if let Some(sock) = addrs.next() {
                if let IpAddr::V4(v4) = sock.ip() {
                    let octs = v4.octets();
                    let is_fake_or_private = v4.is_private()
                        || v4.is_loopback()
                        || (octs[0] == 198 && (octs[1] == 18 || octs[1] == 19));
                    if !is_fake_or_private {
                        resolved_ip = v4.to_string();
                    }
                }
            }
        }
    }
    let target = if server.use_domain_directly {
        server
            .connect_host
            .clone()
            .unwrap_or_else(|| resolved_ip.clone())
    } else {
        resolved_ip.clone()
    };
    (target, resolved_ip)
}

fn query_server(
    server: &ServerSpec,
    key_path: &str,
    prev: Option<&Value>,
    now_ts: i64,
) -> Value {
    let (target, resolved_ip) = resolve_target(server);
    let mut view = server.clone();
    view.ip = resolved_ip;

    let port_str = view.port.to_string();
    let mut last_error = String::new();
    for attempt in 0..2 {
        let out = Command::new("ssh")
            .args([
                "-i",
                key_path,
                "-p",
                &port_str,
                "-o",
                "BatchMode=yes",
                "-o",
                "ConnectTimeout=8",
                "-o",
                "ServerAliveInterval=5",
                "-o",
                "ServerAliveCountMax=2",
                "-o",
                "StrictHostKeyChecking=accept-new",
                "-o",
                "UserKnownHostsFile=/tmp/gcp_known_hosts",
                &format!("{}@{target}", view.user),
            ])
            .output();
        match out {
            Err(e) => {
                last_error = format!("SSH 调用失败: {e}");
            }
            Ok(res) => {
                if !res.status.success() {
                    let stderr = String::from_utf8_lossy(&res.stderr);
                    last_error = stderr
                        .lines()
                        .rev()
                        .find(|l| !l.trim().is_empty())
                        .map(|s| s.trim().to_string())
                        .unwrap_or_else(|| format!("SSH 退出码 {:?}", res.status.code()));
                } else {
                    let stdout = String::from_utf8_lossy(&res.stdout);
                    match stdout.lines().rev().find(|l| !l.trim().is_empty()) {
                        None => last_error = "返回内容为空".into(),
                        Some(line) => match serde_json::from_str::<Value>(line) {
                            Ok(data) if data.is_object() => {
                                return compute_metrics(&view, &data, now_ts);
                            }
                            _ => last_error = "状态 JSON 解析失败".into(),
                        },
                    }
                }
            }
        }
        if attempt == 0 {
            std::thread::sleep(Duration::from_secs(3));
        }
    }
    make_offline_entry(&view, prev, &last_error, now_ts)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AlertStateEntry {
    pub month: String,
    pub sent: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct AlertItem {
    pub server_id: String,
    pub key: &'static str,
    pub level: &'static str,
    pub server: Value,
}

pub fn evaluate_alerts(
    servers: &[Value],
    state: &HashMap<String, AlertStateEntry>,
) -> (Vec<AlertItem>, HashMap<String, AlertStateEntry>) {
    let mut new_state = state.clone();
    let mut alerts = Vec::new();
    for srv in servers {
        if !srv.get("online").and_then(|v| v.as_bool()).unwrap_or(false) {
            continue;
        }
        let sid = srv
            .get("id")
            .or_else(|| srv.get("host"))
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let month = srv
            .get("month")
            .and_then(|v| v.as_str())
            .map(String::from)
            .unwrap_or_else(current_utc_month);
        let entry = new_state.entry(sid.clone()).or_insert_with(|| AlertStateEntry {
            month: month.clone(),
            sent: Vec::new(),
        });
        if entry.month != month {
            entry.month = month;
            entry.sent.clear();
        }
        let sent: HashSet<&str> = entry.sent.iter().map(|s| s.as_str()).collect();
        let tx_gib = srv.get("tx_gib").and_then(|v| v.as_f64()).unwrap_or(0.0);
        let free_gib = srv.get("free_gib").and_then(|v| v.as_f64()).unwrap_or(200.0);
        let soft_gib = srv.get("soft_gib").and_then(|v| v.as_f64()).unwrap_or(180.0);
        let tripped = srv.get("tripped").and_then(|v| v.as_bool()).unwrap_or(false);

        if (tripped || tx_gib >= soft_gib) && !sent.contains("tripped_90") {
            alerts.push(AlertItem {
                server_id: sid,
                key: "tripped_90",
                level: "已触发 180 GiB 熔断",
                server: srv.clone(),
            });
            entry.sent.push("tripped_90".to_string());
        } else if tx_gib >= free_gib * 0.80 && !sent.contains("warn_80") {
            alerts.push(AlertItem {
                server_id: sid,
                key: "warn_80",
                level: "80% 预警",
                server: srv.clone(),
            });
            entry.sent.push("warn_80".to_string());
        }
    }
    (alerts, new_state)
}

fn send_alert_email(
    api_key: &str,
    mail_from: &str,
    mail_to: &str,
    alerts: &[AlertItem],
) -> Result<String, String> {
    let now_str = Local::now().format("%Y-%m-%d %H:%M").to_string();
    let has_tripped = alerts.iter().any(|a| a.key == "tripped_90");
    let names = alerts
        .iter()
        .map(|a| {
            let n = a.server["name"].as_str().unwrap_or("");
            let h = a.server["host"].as_str().unwrap_or("");
            format!("{n}({h})")
        })
        .collect::<Vec<_>>()
        .join("、");
    let prefix = if has_tripped { "【熔断告警】" } else { "【流量预警】" };
    let subject = format!("{prefix}GCP 月度出站提醒：{names}");

    let mut text_lines = vec![format!("GCP 月度出站流量告警（{now_str}）"), String::new()];
    let mut rows_html = String::new();
    for a in alerts {
        let s = &a.server;
        let color = if a.key == "tripped_90" { "#d93025" } else { "#d97706" };
        let name = s["name"].as_str().unwrap_or("");
        let host = s["host"].as_str().unwrap_or("");
        let ip = s["ip"].as_str().unwrap_or("");
        let tx = s["tx_gib"].as_f64().unwrap_or(0.0);
        let soft = s["soft_gib"].as_f64().unwrap_or(180.0);
        let free = s["free_gib"].as_f64().unwrap_or(200.0);
        let rem_soft = s["remaining_soft_gib"].as_f64().unwrap_or(0.0);
        let rem_free = s["remaining_free_gib"].as_f64().unwrap_or(0.0);

        text_lines.push(format!(
            "- {name} ({host} / {ip})：{}｜本月出站 {tx:.2} GiB / 熔断线 {soft:.0} GiB / 免费 {free:.0} GiB｜距熔断剩 {rem_soft:.2} GiB",
            a.level
        ));
        rows_html.push_str(&format!(
            r#"<tr style="border-bottom:1px solid #e5e7eb;"><td style="padding:10px;font-size:13px;"><strong>{}</strong><div style="font-size:11px;color:#6b7280;">{} · {}</div></td><td style="padding:10px;font-size:12px;font-weight:600;color:{color};">{}</td><td style="padding:10px;font-size:13px;text-align:right;">{tx:.2} GiB</td><td style="padding:10px;font-size:13px;text-align:right;font-weight:600;">{rem_soft:.2} GiB</td><td style="padding:10px;font-size:13px;text-align:right;">{rem_free:.2} GiB</td></tr>"#,
            html_escape(name),
            html_escape(host),
            html_escape(ip),
            html_escape(a.level),
        ));
    }
    let banner_bg = if has_tripped { "#b91c1c" } else { "#b45309" };
    let html_body = format!(
        r#"<!DOCTYPE html>
<html lang="zh-CN"><head><meta charset="utf-8"></head>
<body style="margin:0;padding:16px;background:#f3f4f6;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI','PingFang SC',sans-serif;">
  <div style="max-width:640px;margin:0 auto;background:#fff;border-radius:12px;overflow:hidden;border:1px solid #e5e7eb;">
    <div style="background:{banner_bg};padding:18px 22px;color:#fff;">
      <div style="font-size:18px;font-weight:700;">{}</div>
      <div style="font-size:12px;opacity:0.9;margin-top:4px;">检测时间：{now_str} · 数据来源：vnstat 月度真实出站（ens4）</div>
    </div>
    <div style="padding:18px 22px;">
      <table style="width:100%;border-collapse:collapse;border:1px solid #e5e7eb;">
        <thead><tr style="background:#f3f4f6;font-size:12px;color:#4b5563;">
          <th style="padding:8px 10px;text-align:left;">节点</th>
          <th style="padding:8px 10px;text-align:left;">状态</th>
          <th style="padding:8px 10px;text-align:right;">已用出站</th>
          <th style="padding:8px 10px;text-align:right;">距熔断剩余</th>
          <th style="padding:8px 10px;text-align:right;">免费剩余</th>
        </tr></thead>
        <tbody>{rows_html}</tbody>
      </table>
      <p style="font-size:12px;color:#6b7280;margin-top:14px;">
        提示：180 GiB 触发软熔断暂停代理服务，190 GiB 触发关机保护；次月 1 日 UTC 额度自动重置恢复。
      </p>
    </div>
  </div>
</body></html>"#,
        html_escape(&subject)
    );

    let client = Client::builder()
        .timeout(Duration::from_secs(25))
        .build()
        .map_err(|e| e.to_string())?;
    let resp = client
        .post("https://api.resend.com/emails")
        .header("Authorization", format!("Bearer {api_key}"))
        .header("User-Agent", "NAS-GCP-Egress-Monitor/2.0")
        .json(&json!({
            "from": mail_from,
            "to": [mail_to],
            "subject": subject,
            "html": html_body,
            "text": text_lines.join("\n"),
        }))
        .send()
        .map_err(|e| e.to_string())?;
    let val: Value = resp.json().map_err(|e| e.to_string())?;
    val.get("id")
        .and_then(|v| v.as_str())
        .map(String::from)
        .ok_or_else(|| format!("Resend 发信异常: {val}"))
}

pub fn run_once(
    dry_run: bool,
    status_file_override: Option<&Path>,
    env_file: Option<&Path>,
    alert_state_override: Option<&Path>,
) -> Result<(), Box<dyn std::error::Error>> {
    let dotenv = env_file.map(load_dotenv).unwrap_or_default();
    let home = std::env::var("HOME").unwrap_or_else(|_| "/root".into());
    let key_path = env_or_dotenv(
        &dotenv,
        "GCP_EGRESS_SSH_KEY",
        &format!("{home}/.ssh/gcp_egress_ro_ed25519"),
    );
    let status_file = status_file_override.map(PathBuf::from).unwrap_or_else(|| {
        PathBuf::from(env_or_dotenv(
            &dotenv,
            "GCP_EGRESS_STATUS_FILE",
            "/run/gcp-egress/status.json",
        ))
    });
    let alert_state_file = alert_state_override
        .map(PathBuf::from)
        .unwrap_or_else(|| status_file.with_file_name("gcp_egress_alert_state.json"));

    let prev_map: HashMap<String, Value> = fs::read_to_string(&status_file)
        .ok()
        .and_then(|s| serde_json::from_str::<Value>(&s).ok())
        .and_then(|v| v.get("servers").and_then(|a| a.as_array()).cloned())
        .map(|arr| {
            arr.into_iter()
                .filter_map(|s| Some((s.get("id")?.as_str()?.to_string(), s)))
                .collect()
        })
        .unwrap_or_default();

    let now_ts = now_secs();
    let servers = default_servers();
    let mut handles = Vec::new();
    for srv in servers {
        let kp = key_path.clone();
        let prev = prev_map.get(&srv.id).cloned();
        handles.push(std::thread::spawn(move || {
            query_server(&srv, &kp, prev.as_ref(), now_ts)
        }));
    }
    let results: Vec<Value> = handles
        .into_iter()
        .filter_map(|h| h.join().ok())
        .collect();

    let payload = json!({
        "updated_at": now_ts,
        "month": current_utc_month(),
        "servers": results,
    });
    atomic_write(
        &status_file,
        format!("{}\n", serde_json::to_string_pretty(&payload)?).as_bytes(),
        Some(0o644),
    )?;

    for s in &results {
        let online = s["online"].as_bool().unwrap_or(false);
        let flag = if online {
            "ONLINE".to_string()
        } else {
            format!("OFFLINE({})", s["error"].as_str().unwrap_or(""))
        };
        tracing::info!(
            "{}({}): {} tx={:.3}GiB rx={:.3}GiB remain_soft={:.3}GiB status={}",
            s["name"].as_str().unwrap_or(""),
            s["host"].as_str().unwrap_or(""),
            flag,
            s["tx_gib"].as_f64().unwrap_or(0.0),
            s["rx_gib"].as_f64().unwrap_or(0.0),
            s["remaining_soft_gib"].as_f64().unwrap_or(0.0),
            s["status"].as_str().unwrap_or("")
        );
    }

    let alert_state: HashMap<String, AlertStateEntry> = fs::read_to_string(&alert_state_file)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default();
    let (alerts, next_state) = evaluate_alerts(&results, &alert_state);
    if alerts.is_empty() {
        return Ok(());
    }
    if dry_run {
        println!("DRY-RUN: 检测到 {} 条待发送预警（已跳过发信）", alerts.len());
        return Ok(());
    }
    let resend_key = env_or_dotenv(&dotenv, "RESEND_API_KEY", "");
    let resend_from = env_or_dotenv(
        &dotenv,
        "RESEND_FROM",
        "NAS 每日早报 <onboarding@resend.dev>",
    );
    let mail_to = env_or_dotenv(&dotenv, "MAIL_TO", "");
    if resend_key.is_empty() || mail_to.is_empty() {
        tracing::warn!("未配置 RESEND_API_KEY 或 MAIL_TO，跳过发送预警邮件");
        return Ok(());
    }
    let msg_id = send_alert_email(&resend_key, &resend_from, &mail_to, &alerts)?;
    atomic_write(
        &alert_state_file,
        serde_json::to_string_pretty(&next_state)?.as_bytes(),
        Some(0o600),
    )?;
    tracing::info!("已发送 {} 条 GCP 流量预警邮件（id={msg_id}）", alerts.len());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn alerts_fire_once_per_month_and_reset_on_new_month() {
        let srv = default_servers().remove(0);
        let m1 = compute_metrics(
            &srv,
            &json!({"tx_bytes": (165.0 * GIB) as i64, "rx_bytes": 0, "month": "2027-01"}),
            1000,
        );
        let (a1, st1) = evaluate_alerts(&[m1.clone()], &HashMap::new());
        assert_eq!(a1.len(), 1);
        assert_eq!(a1[0].key, "warn_80");

        let (a2, _) = evaluate_alerts(&[m1], &st1);
        assert!(a2.is_empty());

        let m2 = compute_metrics(
            &srv,
            &json!({"tx_bytes": (185.0 * GIB) as i64, "rx_bytes": 0, "month": "2027-01", "tripped": true}),
            1100,
        );
        let (a3, _) = evaluate_alerts(&[m2], &st1);
        assert_eq!(a3.len(), 1);
        assert_eq!(a3[0].key, "tripped_90");
    }
}
