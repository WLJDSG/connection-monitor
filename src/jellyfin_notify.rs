use crate::util::{atomic_write, env_or_dotenv, html_escape, load_dotenv};
use chrono::{DateTime, Local, Utc};
use reqwest::blocking::Client;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WatermarkState {
    pub last_seen_utc: String,
    pub seen_ids: Vec<String>,
    pub updated_at: String,
}

pub fn parse_iso_utc(value: &str) -> DateTime<Utc> {
    if value.is_empty() {
        return DateTime::<Utc>::MIN_UTC;
    }
    DateTime::parse_from_rfc3339(value)
        .map(|dt| dt.with_timezone(&Utc))
        .unwrap_or(DateTime::<Utc>::MIN_UTC)
}

fn format_ep_code(item: &Value) -> String {
    let s = item.get("ParentIndexNumber").and_then(|v| v.as_i64());
    let e = item.get("IndexNumber").and_then(|v| v.as_i64());
    match (s, e) {
        (Some(sv), Some(ev)) => format!("S{sv:02}E{ev:02}"),
        (None, Some(ev)) => format!("E{ev:02}"),
        _ => String::new(),
    }
}

pub fn render_notification(items: &[Value], public_url: &str) -> (String, String, String) {
    let base = public_url.trim_end_matches('/');
    let movies: Vec<&Value> = items
        .iter()
        .filter(|i| i.get("Type").and_then(|v| v.as_str()) == Some("Movie"))
        .collect();
    let episodes: Vec<&Value> = items
        .iter()
        .filter(|i| i.get("Type").and_then(|v| v.as_str()) == Some("Episode"))
        .collect();

    let mut series_map: BTreeMap<String, Vec<&Value>> = BTreeMap::new();
    for ep in &episodes {
        let sname = ep
            .get("SeriesName")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .unwrap_or("未知剧集")
            .to_string();
        series_map.entry(sname).or_default().push(*ep);
    }

    let mut title_parts = Vec::new();
    if !movies.is_empty() {
        title_parts.push(format!("{} 部电影", movies.len()));
    }
    if !series_map.is_empty() {
        title_parts.push(format!("{} 部剧集（共 {} 集）", series_map.len(), episodes.len()));
    }
    let subject = format!("Jellyfin 新片入库：{}", title_parts.join("、"));

    let mut text_lines = vec![subject.clone(), String::new()];
    let mut html_blocks = Vec::new();

    if !movies.is_empty() {
        text_lines.push("【新入库电影】".into());
        let mut movie_rows = String::new();
        for m in movies {
            let name = m.get("Name").and_then(|v| v.as_str()).unwrap_or("未命名");
            let year = m
                .get("ProductionYear")
                .and_then(|v| v.as_i64())
                .map(|y| format!(" ({y})"))
                .unwrap_or_default();
            let overview: String = m
                .get("Overview")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim()
                .chars()
                .take(140)
                .collect();
            let id = m.get("Id").and_then(|v| v.as_str()).unwrap_or("");
            let item_url = format!("{base}/web/index.html#!/details?id={id}");
            text_lines.push(format!("- {name}{year}：{overview}"));
            text_lines.push(format!("  观看链接：{item_url}"));
            let overview_html = if overview.is_empty() {
                String::new()
            } else {
                format!(
                    r#"<div style="font-size:13px;color:#4b5563;margin-top:4px;line-height:1.5;">{}</div>"#,
                    html_escape(&overview)
                )
            };
            movie_rows.push_str(&format!(
                r#"<div style="padding:12px;border:1px solid #e5e7eb;border-radius:8px;margin-bottom:10px;background:#fafafa;"><a href="{}" style="font-size:15px;font-weight:600;color:#1a73e8;text-decoration:none;">{}</a>{}</div>"#,
                html_escape(&item_url),
                html_escape(&format!("{name}{year}")),
                overview_html
            ));
        }
        html_blocks.push(format!(
            r#"<h2 style="font-size:15px;color:#111827;margin:12px 0 8px;">🎬 新入库电影</h2>{movie_rows}"#
        ));
    }

    if !series_map.is_empty() {
        text_lines.push("【新入库剧集】".into());
        let mut series_rows = String::new();
        for (s_name, mut eps) in series_map {
            eps.sort_by_key(|x| {
                (
                    x.get("ParentIndexNumber").and_then(|v| v.as_i64()).unwrap_or(0),
                    x.get("IndexNumber").and_then(|v| v.as_i64()).unwrap_or(0),
                )
            });
            let ep_tags: Vec<String> = eps
                .iter()
                .map(|ep| {
                    let code = format_ep_code(ep);
                    let ename = ep.get("Name").and_then(|v| v.as_str()).unwrap_or("");
                    format!("{code} {ename}").trim().to_string()
                })
                .collect();
            let first_id = eps
                .first()
                .and_then(|e| e.get("Id"))
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let first_url = format!("{base}/web/index.html#!/details?id={first_id}");
            text_lines.push(format!(
                "- {s_name}（新增 {} 集）：{}",
                eps.len(),
                ep_tags.iter().take(10).cloned().collect::<Vec<_>>().join(" / ")
            ));
            text_lines.push(format!("  观看链接：{first_url}"));

            let lis: String = ep_tags
                .iter()
                .take(20)
                .map(|t| format!(r#"<li style="margin:3px 0;font-size:13px;color:#374151;">{}</li>"#, html_escape(t)))
                .collect();
            let more = if ep_tags.len() > 20 {
                format!(
                    r#"<div style="font-size:12px;color:#6b7280;">…等共 {} 集</div>"#,
                    ep_tags.len()
                )
            } else {
                String::new()
            };
            series_rows.push_str(&format!(
                r#"<div style="padding:12px;border:1px solid #e5e7eb;border-radius:8px;margin-bottom:10px;background:#fafafa;"><a href="{}" style="font-size:15px;font-weight:600;color:#1a73e8;text-decoration:none;">{}</a> <span style="font-size:12px;color:#6b7280;">新增 {} 集</span><ul style="margin:6px 0 0;padding-left:18px;">{lis}</ul>{more}</div>"#,
                html_escape(&first_url),
                html_escape(&s_name),
                eps.len()
            ));
        }
        html_blocks.push(format!(
            r#"<h2 style="font-size:15px;color:#111827;margin:12px 0 8px;">📺 新入库剧集</h2>{series_rows}"#
        ));
    }

    let now_str = Local::now().format("%Y-%m-%d %H:%M").to_string();
    let html_body = format!(
        r#"<!DOCTYPE html>
<html lang="zh-CN">
<head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"></head>
<body style="margin:0;padding:16px;background:#f3f4f6;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,'PingFang SC','Microsoft YaHei',sans-serif;">
  <div style="max-width:600px;margin:0 auto;background:#ffffff;border-radius:12px;overflow:hidden;border:1px solid #e5e7eb;">
    <div style="background:linear-gradient(135deg,#0f766e,#115e59);padding:18px 22px;color:#ffffff;">
      <div style="font-size:18px;font-weight:700;">{}</div>
      <div style="font-size:12px;opacity:0.88;margin-top:4px;">检测时间：{now_str} · {}</div>
    </div>
    <div style="padding:16px 22px;">
      {}
      <div style="font-size:11px;color:#9ca3af;margin-top:16px;">由 Flow Jellyfin 入库监控自动发送。</div>
    </div>
  </div>
</body>
</html>"#,
        html_escape(&subject),
        html_escape(public_url),
        html_blocks.join("")
    );

    (subject, text_lines.join("\n"), html_body)
}

fn send_via_resend(
    api_key: &str,
    mail_from: &str,
    mail_to: &str,
    subject: &str,
    text_body: &str,
    html_body: &str,
) -> Result<String, String> {
    let client = Client::builder()
        .timeout(Duration::from_secs(30))
        .build()
        .map_err(|e| e.to_string())?;
    let resp = client
        .post("https://api.resend.com/emails")
        .header("Authorization", format!("Bearer {api_key}"))
        .header("User-Agent", "NAS-Daily-Digest/2.0")
        .json(&json!({
            "from": mail_from,
            "to": [mail_to],
            "subject": subject,
            "html": html_body,
            "text": text_body,
        }))
        .send()
        .map_err(|e| e.to_string())?;
    let val: Value = resp.json().map_err(|e| e.to_string())?;
    val.get("id")
        .and_then(|v| v.as_str())
        .map(String::from)
        .ok_or_else(|| format!("Resend 发信异常: {val}"))
}

fn save_state(path: &Path, last_seen: DateTime<Utc>, seen_ids: Vec<String>) -> std::io::Result<()> {
    let tail: Vec<String> = if seen_ids.len() > 500 {
        seen_ids[seen_ids.len() - 500..].to_vec()
    } else {
        seen_ids
    };
    let state = WatermarkState {
        last_seen_utc: last_seen.to_rfc3339(),
        seen_ids: tail,
        updated_at: Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
    };
    let bytes = serde_json::to_vec_pretty(&state).unwrap_or_default();
    atomic_write(path, &bytes, None)
}

pub fn run_once(
    init_only: bool,
    dry_run: bool,
    env_file: Option<&Path>,
    state_file_override: Option<&Path>,
) -> Result<(), Box<dyn std::error::Error>> {
    let dotenv = env_file.map(load_dotenv).unwrap_or_default();
    let state_path = state_file_override.map(PathBuf::from).unwrap_or_else(|| {
        PathBuf::from(env_or_dotenv(
            &dotenv,
            "JELLYFIN_STATE_FILE",
            "/data/jellyfin_state.json",
        ))
    });

    let jf_url = env_or_dotenv(&dotenv, "JELLYFIN_URL", "http://127.0.0.1:8096");
    let jf_public_url = env_or_dotenv(&dotenv, "JELLYFIN_PUBLIC_URL", &jf_url);
    let jf_key = env_or_dotenv(&dotenv, "JELLYFIN_API_KEY", "");
    let resend_key = env_or_dotenv(&dotenv, "RESEND_API_KEY", "");
    let resend_from = env_or_dotenv(
        &dotenv,
        "RESEND_JELLYFIN_FROM",
        "Jellyfin 入库通知 <onboarding@resend.dev>",
    );
    let mail_to = env_or_dotenv(&dotenv, "MAIL_TO", "");

    if jf_key.is_empty() {
        return Err("缺少 JELLYFIN_API_KEY".into());
    }

    let client = Client::builder().timeout(Duration::from_secs(15)).build()?;
    let url = format!(
        "{}/Items?SortBy=DateCreated&SortOrder=Descending&Recursive=true&IncludeItemTypes=Movie,Episode&Fields=DateCreated,Overview,SeriesName,ProductionYear,ParentIndexNumber,IndexNumber&Limit=50",
        jf_url.trim_end_matches('/')
    );
    let data: Value = client
        .get(&url)
        .header("X-Emby-Token", &jf_key)
        .send()?
        .json()?;
    let items: Vec<Value> = data
        .get("Items")
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default();
    if items.is_empty() {
        tracing::info!("Jellyfin 暂无电影或剧集记录");
        return Ok(());
    }

    if dry_run {
        let sample = &items[..items.len().min(3)];
        let (subject, text_body, html_body) = render_notification(sample, &jf_public_url);
        let preview = state_path.with_file_name("last_jellyfin.html");
        atomic_write(&preview, html_body.as_bytes(), None)?;
        println!("DRY-RUN 完成：{subject}\n预览已写入：{}\n{text_body}", preview.display());
        return Ok(());
    }

    let max_dt = items
        .iter()
        .filter_map(|i| i.get("DateCreated").and_then(|v| v.as_str()))
        .map(parse_iso_utc)
        .max()
        .unwrap_or_else(Utc::now);
    let all_ids: Vec<String> = items
        .iter()
        .filter_map(|i| i.get("Id").and_then(|v| v.as_str()).map(String::from))
        .collect();

    if init_only || !state_path.exists() {
        save_state(&state_path, max_dt, all_ids)?;
        tracing::info!("已初始化 Jellyfin 水位：{}", max_dt.to_rfc3339());
        return Ok(());
    }

    let state: WatermarkState = serde_json::from_str(&fs::read_to_string(&state_path)?)?;
    let last_seen = parse_iso_utc(&state.last_seen_utc);
    let seen_set: HashSet<String> = state.seen_ids.iter().cloned().collect();

    let new_items: Vec<Value> = items
        .into_iter()
        .filter(|i| {
            let id = i.get("Id").and_then(|v| v.as_str()).unwrap_or("");
            let dc = i.get("DateCreated").and_then(|v| v.as_str()).unwrap_or("");
            !id.is_empty() && !seen_set.contains(id) && parse_iso_utc(dc) > last_seen
        })
        .collect();

    if new_items.is_empty() {
        return Ok(());
    }
    if mail_to.is_empty() || resend_key.is_empty() {
        tracing::warn!(
            "检测到 {} 条新入库内容，但 RESEND_API_KEY 或 MAIL_TO 未填写，暂不发送也不推进水位",
            new_items.len()
        );
        return Ok(());
    }

    let (subject, text_body, html_body) = render_notification(&new_items, &jf_public_url);
    let msg_id = send_via_resend(&resend_key, &resend_from, &mail_to, &subject, &text_body, &html_body)?;

    let mut merged_ids = state.seen_ids;
    let mut new_max_dt = last_seen;
    for i in &new_items {
        if let Some(id) = i.get("Id").and_then(|v| v.as_str()) {
            if !seen_set.contains(id) {
                merged_ids.push(id.to_string());
            }
        }
        if let Some(dc) = i.get("DateCreated").and_then(|v| v.as_str()) {
            let dt = parse_iso_utc(dc);
            if dt > new_max_dt {
                new_max_dt = dt;
            }
        }
    }
    save_state(&state_path, new_max_dt, merged_ids)?;
    tracing::info!("已通过 Resend(id={msg_id}) 发送通知：{subject} -> {mail_to}");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_movies_and_grouped_episodes() {
        let items = vec![
            json!({
                "Id": "m1", "Type": "Movie", "Name": "沙丘2", "ProductionYear": 2024,
                "Overview": "史诗科幻", "DateCreated": "2027-01-01T00:00:00.0000000Z"
            }),
            json!({
                "Id": "e1", "Type": "Episode", "SeriesName": "葬送的芙莉莲", "Name": "第一话",
                "ParentIndexNumber": 1, "IndexNumber": 1
            }),
            json!({
                "Id": "e2", "Type": "Episode", "SeriesName": "葬送的芙莉莲", "Name": "第二话",
                "ParentIndexNumber": 1, "IndexNumber": 2
            }),
        ];
        let (subject, text, html) = render_notification(&items, "https://jellyfin.hhdks.top");
        assert!(subject.contains("1 部电影"));
        assert!(subject.contains("1 部剧集（共 2 集）"));
        assert!(text.contains("S01E01 第一话"));
        assert!(html.contains("沙丘2 (2024)"));
    }
}
