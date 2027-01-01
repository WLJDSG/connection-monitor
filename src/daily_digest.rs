use crate::util::{atomic_write, env_or_dotenv, html_escape, load_dotenv};
use chrono::{DateTime, Duration as ChronoDuration, Local, TimeZone, Utc};
use encoding_rs::GBK;
use regex::Regex;
use reqwest::blocking::Client;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

const USER_AGENT: &str = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36";

#[derive(Debug, Clone)]
struct FeedItem {
    source: String,
    title: String,
    url: String,
}

#[derive(Debug, Clone)]
struct HotItem {
    title: String,
    hot: String,
    url: String,
}

#[derive(Debug, Clone)]
struct GhRepo {
    repo: String,
    url: String,
    desc: String,
    lang: String,
    stars_today: String,
}

#[derive(Debug, Clone)]
struct Quote {
    name: String,
    code: String,
    price: String,
    unit: String,
    pct: f64,
    pct_str: String,
    focus: bool,
}

struct Report {
    weibo: Vec<HotItem>,
    weibo_src: String,
    zhihu: Vec<HotItem>,
    tech_ai: Vec<FeedItem>,
    github: Vec<GhRepo>,
    chatgpt_reset: Vec<FeedItem>,
    quotes: Vec<Quote>,
    finance_news: Vec<FeedItem>,
    world_media: Vec<FeedItem>,
    gcp_egress: Option<Value>,
    errors: Vec<String>,
}

fn http_client(timeout_secs: u64) -> Client {
    Client::builder()
        .timeout(Duration::from_secs(timeout_secs))
        .user_agent(USER_AGENT)
        .build()
        .expect("http client")
}

fn http_get_text(url: &str, headers: &[(&str, &str)], timeout_secs: u64, gbk: bool) -> Result<String, String> {
    let client = http_client(timeout_secs);
    let mut req = client.get(url);
    for &(k, v) in headers {
        req = req.header(k, v);
    }
    let resp = req.send().map_err(|e| e.to_string())?;
    let bytes = resp.bytes().map_err(|e| e.to_string())?;
    if gbk {
        let (cow, _, _) = GBK.decode(&bytes);
        Ok(cow.into_owned())
    } else {
        Ok(String::from_utf8_lossy(&bytes).into_owned())
    }
}

fn http_get_json(url: &str, headers: &[(&str, &str)], timeout_secs: u64) -> Result<Value, String> {
    let text = http_get_text(url, headers, timeout_secs, false)?;
    serde_json::from_str(&text).map_err(|e| e.to_string())
}

fn html_unescape(s: &str) -> String {
    s.replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
        .replace("&#x27;", "'")
        .replace("&apos;", "'")
        .replace("&nbsp;", " ")
}

fn clean_text(raw: &str, max_len: usize) -> String {
    let script_re = Regex::new(r"(?is)<(script|style)[^>]*>.*?</(script|style)>").unwrap();
    let tag_re = Regex::new(r"<[^>]+>").unwrap();
    let ws_re = Regex::new(r"\s+").unwrap();
    let no_script = script_re.replace_all(raw, " ");
    let no_tags = tag_re.replace_all(&no_script, " ");
    let unescaped = html_unescape(&no_tags);
    let collapsed = ws_re.replace_all(&unescaped, " ");
    collapsed.trim().chars().take(max_len).collect()
}

fn strip_cdata(s: &str) -> &str {
    let t = s.trim();
    t.strip_prefix("<![CDATA[")
        .and_then(|x| x.strip_suffix("]]>"))
        .unwrap_or(t)
}

fn extract_tag(block: &str, tag: &str) -> String {
    let pat = format!(r"(?is)<{tag}(?:\s[^>]*)?>(.*?)</{tag}>");
    Regex::new(&pat)
        .ok()
        .and_then(|re| re.captures(block))
        .and_then(|c| c.get(1))
        .map(|m| strip_cdata(m.as_str()).trim().to_string())
        .unwrap_or_default()
}

fn parse_rss_items(xml_text: &str, source_name: &str, limit: usize) -> Vec<FeedItem> {
    let mut items = Vec::new();
    let item_re = Regex::new(r"(?is)<item\b[^>]*>(.*?)</item>").unwrap();
    for cap in item_re.captures_iter(xml_text).take(limit) {
        let block = cap.get(1).map(|m| m.as_str()).unwrap_or("");
        let title = clean_text(&extract_tag(block, "title"), 140);
        let url = html_unescape(&extract_tag(block, "link"));
        if !title.is_empty() {
            items.push(FeedItem {
                source: source_name.to_string(),
                title,
                url,
            });
        }
    }
    if !items.is_empty() {
        return items;
    }
    let entry_re = Regex::new(r"(?is)<entry\b[^>]*>(.*?)</entry>").unwrap();
    let href_re = Regex::new(r#"(?i)<link[^>]*\bhref=["']([^"']+)["']"#).unwrap();
    for cap in entry_re.captures_iter(xml_text).take(limit) {
        let block = cap.get(1).map(|m| m.as_str()).unwrap_or("");
        let title = clean_text(&extract_tag(block, "title"), 140);
        let url = href_re
            .captures(block)
            .and_then(|c| c.get(1))
            .map(|m| html_unescape(m.as_str().trim()))
            .unwrap_or_default();
        if !title.is_empty() {
            items.push(FeedItem {
                source: source_name.to_string(),
                title,
                url,
            });
        }
    }
    items
}

fn fetch_weibo(limit: usize) -> (Vec<HotItem>, String) {
    if let Ok(data) = http_get_json(
        "https://weibo.com/ajax/side/hotSearch",
        &[("Referer", "https://weibo.com/"), ("Cookie", "SUB=_2AkMR")],
        12,
    ) {
        let mut items = Vec::new();
        if let Some(arr) = data
            .get("data")
            .and_then(|d| d.get("realtime"))
            .and_then(|v| v.as_array())
        {
            for row in arr {
                if row.get("is_ad").is_some_and(|v| v.as_i64().unwrap_or(0) != 0 || v.as_bool().unwrap_or(false))
                    || row.get("is_gov").is_some_and(|v| v.as_i64().unwrap_or(0) != 0 || v.as_bool().unwrap_or(false))
                {
                    continue;
                }
                let word = row
                    .get("word")
                    .or_else(|| row.get("note"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .trim();
                if word.is_empty() {
                    continue;
                }
                let tagged = format!("#{word}#");
                let q = urlencoding::encode(&tagged);
                items.push(HotItem {
                    title: word.to_string(),
                    hot: row.get("num").map(|v| v.to_string()).unwrap_or_default(),
                    url: format!("https://s.weibo.com/weibo?q={q}"),
                });
                if items.len() >= limit {
                    break;
                }
            }
        }
        if !items.is_empty() {
            return (items, "weibo.com".into());
        }
    }

    if let Ok(data) = http_get_json("https://newsnow.busiyi.world/api/s?id=weibo", &[], 12) {
        let mut items = Vec::new();
        if let Some(arr) = data.get("items").and_then(|v| v.as_array()) {
            for row in arr.iter().take(limit) {
                let title = row.get("title").and_then(|v| v.as_str()).unwrap_or("").trim();
                if title.is_empty() {
                    continue;
                }
                let url = row
                    .get("url")
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.is_empty())
                    .map(String::from)
                    .unwrap_or_else(|| format!("https://s.weibo.com/weibo?q={}", urlencoding::encode(title)));
                items.push(HotItem {
                    title: title.to_string(),
                    hot: String::new(),
                    url,
                });
            }
        }
        if !items.is_empty() {
            return (items, "newsnow".into());
        }
    }

    if let Ok(data) = http_get_json("https://uapis.cn/api/v1/misc/hotboard?type=weibo", &[], 12) {
        let mut items = Vec::new();
        if let Some(arr) = data.get("list").and_then(|v| v.as_array()) {
            for row in arr.iter().take(limit) {
                let title = row.get("title").and_then(|v| v.as_str()).unwrap_or("").trim();
                if title.is_empty() {
                    continue;
                }
                let url = row
                    .get("url")
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.is_empty())
                    .map(String::from)
                    .unwrap_or_else(|| format!("https://s.weibo.com/weibo?q={}", urlencoding::encode(title)));
                items.push(HotItem {
                    title: title.to_string(),
                    hot: row.get("hot_value").map(|v| v.to_string()).unwrap_or_default(),
                    url,
                });
            }
        }
        if !items.is_empty() {
            return (items, "uapis".into());
        }
    }

    (Vec::new(), "failed".into())
}

fn fetch_zhihu(limit: usize) -> Result<Vec<HotItem>, String> {
    let data = http_get_json(
        &format!("https://api.zhihu.com/topstory/hot-list?limit={limit}"),
        &[],
        12,
    )?;
    let mut items = Vec::new();
    if let Some(arr) = data.get("data").and_then(|v| v.as_array()) {
        for row in arr.iter().take(limit) {
            let target = row.get("target");
            let title = target
                .and_then(|t| t.get("title"))
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim();
            if title.is_empty() {
                continue;
            }
            let url = target
                .and_then(|t| t.get("id"))
                .map(|id| format!("https://www.zhihu.com/question/{id}"))
                .or_else(|| {
                    target
                        .and_then(|t| t.get("url"))
                        .and_then(|v| v.as_str())
                        .map(String::from)
                })
                .unwrap_or_default();
            let hot = row
                .get("detail_text")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim()
                .to_string();
            items.push(HotItem {
                title: title.to_string(),
                hot,
                url,
            });
        }
    }
    Ok(items)
}

fn fetch_tech_ai() -> (Vec<FeedItem>, Vec<String>) {
    let feeds = [
        ("量子位", "https://www.qbitai.com/feed", 6usize),
        ("IT之家", "https://www.ithome.com/rss/", 6),
        ("少数派", "https://sspai.com/feed", 5),
        ("OpenAI官方", "https://openai.com/news/rss.xml", 5),
    ];
    let mut all = Vec::new();
    let mut errors = Vec::new();
    for (name, url, lim) in feeds {
        match http_get_text(url, &[], 12, false) {
            Ok(xml) => all.extend(parse_rss_items(&xml, name, lim)),
            Err(e) => errors.push(format!("{name}: {e}")),
        }
    }
    match http_get_json("https://hacker-news.firebaseio.com/v0/topstories.json", &[], 10) {
        Ok(Value::Array(ids)) => {
            for id_v in ids.into_iter().take(8) {
                let Some(tid) = id_v.as_i64() else { continue };
                if let Ok(item) = http_get_json(
                    &format!("https://hacker-news.firebaseio.com/v0/item/{tid}.json"),
                    &[],
                    8,
                ) {
                    if let Some(title) = item.get("title").and_then(|v| v.as_str()) {
                        let url = item
                            .get("url")
                            .and_then(|v| v.as_str())
                            .filter(|s| !s.is_empty())
                            .map(String::from)
                            .unwrap_or_else(|| {
                                format!("https://news.ycombinator.com/item?id={tid}")
                            });
                        all.push(FeedItem {
                            source: "Hacker News".into(),
                            title: title.to_string(),
                            url,
                        });
                    }
                }
            }
        }
        Err(e) => errors.push(format!("HN: {e}")),
        _ => {}
    }
    (all, errors)
}

fn fetch_github_trending(limit: usize) -> Result<Vec<GhRepo>, String> {
    let page = http_get_text("https://github.com/trending?since=daily", &[], 15, false)?;
    let art_re = Regex::new(r#"(?s)<article class="Box-row">(.*?)</article>"#).unwrap();
    let repo_re = Regex::new(r#"(?s)<h2[^>]*>.*?href="(/[^"]+)""#).unwrap();
    let desc_re = Regex::new(r#"(?s)<p class="col-9[^"]*">(.*?)</p>"#).unwrap();
    let lang_re = Regex::new(r#"(?s)itemprop="programmingLanguage">(.*?)</span>"#).unwrap();
    let stars_re = Regex::new(r"(?i)([\d,]+)\s+stars today").unwrap();

    let mut items = Vec::new();
    for cap in art_re.captures_iter(&page).take(limit) {
        let art = cap.get(1).map(|m| m.as_str()).unwrap_or("");
        let Some(rc) = repo_re.captures(art) else { continue };
        let repo_path = rc.get(1).map(|m| m.as_str().trim()).unwrap_or("");
        let repo = repo_path.trim_start_matches('/').to_string();
        let desc = desc_re
            .captures(art)
            .and_then(|c| c.get(1))
            .map(|m| clean_text(m.as_str(), 160))
            .unwrap_or_default();
        let lang = lang_re
            .captures(art)
            .and_then(|c| c.get(1))
            .map(|m| clean_text(m.as_str(), 40))
            .unwrap_or_default();
        let stars_today = stars_re
            .captures(art)
            .and_then(|c| c.get(1))
            .map(|m| m.as_str().to_string())
            .unwrap_or_default();
        items.push(GhRepo {
            repo,
            url: format!("https://github.com{repo_path}"),
            desc,
            lang,
            stars_today,
        });
    }
    Ok(items)
}

fn fetch_chatgpt_reset() -> (Vec<FeedItem>, Vec<String>) {
    let mut signals = Vec::new();
    let mut errors = Vec::new();
    let cutoff = Utc::now() - ChronoDuration::hours(48);

    match http_get_json("https://status.openai.com/api/v2/incidents.json", &[], 12) {
        Ok(data) => {
            if let Some(arr) = data.get("incidents").and_then(|v| v.as_array()) {
                for inc in arr.iter().take(10) {
                    let created = inc
                        .get("created_at")
                        .or_else(|| inc.get("updated_at"))
                        .and_then(|v| v.as_str())
                        .unwrap_or("");
                    if let Ok(dt) = DateTime::parse_from_rfc3339(created) {
                        if dt.with_timezone(&Utc) >= cutoff {
                            let status = inc.get("status").and_then(|v| v.as_str()).unwrap_or("");
                            let name = inc.get("name").and_then(|v| v.as_str()).unwrap_or("");
                            let url = inc
                                .get("shortlink")
                                .and_then(|v| v.as_str())
                                .filter(|s| !s.is_empty())
                                .unwrap_or("https://status.openai.com/");
                            signals.push(FeedItem {
                                source: "OpenAI Status".into(),
                                title: format!("[{status}] {name}"),
                                url: url.to_string(),
                            });
                        }
                    }
                }
            }
        }
        Err(e) => errors.push(format!("OpenAI Status: {e}")),
    }

    let queries = [
        (
            "X/OpenAI英文动态",
            "https://news.google.com/rss/search?q=(site:x.com+OR+OpenAI+OR+ChatGPT+OR+Codex)+(reset+OR+%22usage+limit%22+OR+%22rate+limit%22+OR+quota)+when:2d&hl=en-US&gl=US&ceid=US:en",
            8usize,
        ),
        (
            "ChatGPT中文动态",
            "https://news.google.com/rss/search?q=(ChatGPT+OR+OpenAI+OR+Codex)+(%E9%87%8D%E7%BD%AE+OR+%E9%A2%9D%E5%BA%A6+OR+%E9%99%90%E9%A2%9D)+when:2d&hl=zh-CN&gl=CN&ceid=CN:zh-Hans",
            8,
        ),
    ];
    for (name, url, lim) in queries {
        match http_get_text(url, &[], 12, false) {
            Ok(xml) => signals.extend(parse_rss_items(&xml, name, lim)),
            Err(e) => errors.push(format!("{name}: {e}")),
        }
    }

    let since_ts = cutoff.timestamp();
    let algolia_url = format!(
        "https://hn.algolia.com/api/v1/search_by_date?query=ChatGPT+OR+OpenAI&tags=story&numericFilters=created_at_i>{since_ts}&hitsPerPage=8"
    );
    let mut algolia_res = Err(String::new());
    for attempt in 0..2 {
        algolia_res = http_get_json(&algolia_url, &[], 20);
        if algolia_res.is_ok() {
            break;
        }
        if attempt == 0 {
            std::thread::sleep(Duration::from_secs(2));
        }
    }
    match algolia_res {
        Ok(data) => {
            if let Some(hits) = data.get("hits").and_then(|v| v.as_array()) {
                for hit in hits {
                    let title = hit.get("title").and_then(|v| v.as_str()).unwrap_or("").trim();
                    if title.is_empty() {
                        continue;
                    }
                    let oid = hit.get("objectID").and_then(|v| v.as_str()).unwrap_or("");
                    let url = hit
                        .get("url")
                        .and_then(|v| v.as_str())
                        .filter(|s| !s.is_empty())
                        .map(String::from)
                        .unwrap_or_else(|| format!("https://news.ycombinator.com/item?id={oid}"));
                    signals.push(FeedItem {
                        source: "Hacker News".into(),
                        title: title.to_string(),
                        url,
                    });
                }
            }
        }
        Err(e) => errors.push(format!("HN Algolia: {e}")),
    }

    (signals, errors)
}

fn fetch_market_quotes() -> (Vec<Quote>, Vec<String>) {
    let mut quotes = Vec::new();
    let mut errors = Vec::new();

    match http_get_text(
        "https://hq.sinajs.cn/list=gds_AUTD,hf_XAU,hf_GC",
        &[("Referer", "https://finance.sina.com.cn")],
        10,
        true,
    ) {
        Ok(raw) => {
            let line_re = Regex::new(r#"var hq_str_([^=]+)="([^"]*)";?"#).unwrap();
            for line in raw.lines() {
                let Some(cap) = line_re.captures(line.trim()) else { continue };
                let key = cap.get(1).map(|m| m.as_str()).unwrap_or("");
                let val = cap.get(2).map(|m| m.as_str()).unwrap_or("");
                let meta = match key {
                    "gds_AUTD" => ("上海金/积存金基准", "Au(T+D)", "元/克", true),
                    "hf_XAU" => ("伦敦现货黄金", "XAU", "美元/盎司", true),
                    "hf_GC" => ("纽约COMEX黄金", "GC", "美元/盎司", false),
                    _ => continue,
                };
                let parts: Vec<&str> = val.split(',').collect();
                if parts.len() < 8 {
                    continue;
                }
                if let (Ok(price), Ok(prev)) = (parts[0].parse::<f64>(), parts[7].parse::<f64>()) {
                    let chg = price - prev;
                    let pct = if prev != 0.0 { chg / prev * 100.0 } else { 0.0 };
                    quotes.push(Quote {
                        name: meta.0.into(),
                        code: meta.1.into(),
                        price: format!("{price:.2}"),
                        unit: meta.2.into(),
                        pct,
                        pct_str: format!("{pct:+.2}%"),
                        focus: meta.3,
                    });
                }
            }
        }
        Err(e) => errors.push(format!("新浪黄金: {e}")),
    }

    let codes = "usNDX,sh513100,sh518880,sh000001,sz399006,sh000300,hkHSI,usINX";
    match http_get_text(&format!("https://qt.gtimg.cn/q={codes}"), &[], 10, true) {
        Ok(raw) => {
            let line_re = Regex::new(r#"v_([^=]+)="([^"]*)";?"#).unwrap();
            for line in raw.lines() {
                let Some(cap) = line_re.captures(line.trim()) else { continue };
                let key = cap.get(1).map(|m| m.as_str()).unwrap_or("");
                let val = cap.get(2).map(|m| m.as_str()).unwrap_or("");
                let parts: Vec<&str> = val.split('~').collect();
                if parts.len() < 33 {
                    continue;
                }
                if let (Ok(price), Ok(pct)) = (parts[3].parse::<f64>(), parts[32].parse::<f64>()) {
                    let is_etf = matches!(key, "sh513100" | "sh518880");
                    quotes.push(Quote {
                        name: parts[1].to_string(),
                        code: parts[2].to_string(),
                        price: if is_etf {
                            format!("{price:.3}")
                        } else {
                            format!("{price:.2}")
                        },
                        unit: if is_etf { "元" } else { "点" }.into(),
                        pct,
                        pct_str: format!("{pct:+.2}%"),
                        focus: matches!(key, "usNDX" | "sh513100" | "sh518880"),
                    });
                }
            }
        }
        Err(e) => errors.push(format!("腾讯行情: {e}")),
    }

    (quotes, errors)
}

fn fetch_finance_news(limit: usize) -> Result<Vec<FeedItem>, String> {
    let url = "https://news.google.com/rss/search?q=(%E7%BA%B3%E6%96%AF%E8%BE%BE%E5%85%8B100+OR+%E9%BB%84%E9%87%91+OR+%E7%A7%AF%E5%AD%98%E9%87%91+OR+A%E8%82%A1)+when:1d&hl=zh-CN&gl=CN&ceid=CN:zh-Hans";
    let xml = http_get_text(url, &[], 12, false)?;
    Ok(parse_rss_items(&xml, "财经新闻", limit))
}

fn fetch_world_media() -> (Vec<FeedItem>, Vec<String>) {
    let sources = [
        ("BBC中文", "https://news.google.com/rss/search?q=site:bbc.com/zhongwen+when:2d&hl=zh-CN&gl=CN&ceid=CN:zh-Hans", 6usize),
        ("路透社", "https://news.google.com/rss/search?q=site:reuters.com+when:1d&hl=en-US&gl=US&ceid=US:en", 8),
        ("自由亚洲", "https://news.google.com/rss/search?q=site:rfa.org+when:2d&hl=zh-CN&gl=CN&ceid=CN:zh-Hans", 6),
        ("中国官媒", "https://news.google.com/rss/search?q=(site:news.cn+OR+site:people.com.cn+OR+site:cctv.com)+when:1d&hl=zh-CN&gl=CN&ceid=CN:zh-Hans", 8),
        ("壹苹新闻", "https://news.google.com/rss/search?q=%E5%A3%B9%E8%98%8B%E6%96%B0%E8%81%9E%E7%B6%B2+when:1d&hl=zh-TW&gl=TW&ceid=TW:zh-Hant", 6),
    ];
    let mut all = Vec::new();
    let mut errors = Vec::new();
    for (idx, (name, url, lim)) in sources.iter().enumerate() {
        if idx > 0 {
            std::thread::sleep(Duration::from_millis(500));
        }
        match http_get_text(url, &[], 12, false) {
            Ok(xml) => all.extend(parse_rss_items(&xml, name, *lim)),
            Err(e) => errors.push(format!("{name}: {e}")),
        }
    }
    (all, errors)
}

fn load_gcp_egress(status_file: &Path) -> Option<Value> {
    let raw = fs::read_to_string(status_file).ok()?;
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

fn collect_all(gcp_status_file: &Path) -> Report {
    let mut errors = Vec::new();
    let (weibo, weibo_src) = fetch_weibo(15);
    let zhihu = match fetch_zhihu(15) {
        Ok(v) => v,
        Err(e) => {
            errors.push(format!("知乎: {e}"));
            Vec::new()
        }
    };
    let (tech_ai, tech_errs) = fetch_tech_ai();
    errors.extend(tech_errs);
    let github = match fetch_github_trending(10) {
        Ok(v) => v,
        Err(e) => {
            errors.push(format!("GitHub: {e}"));
            Vec::new()
        }
    };
    let (chatgpt_reset, reset_errs) = fetch_chatgpt_reset();
    errors.extend(reset_errs);
    let (quotes, quote_errs) = fetch_market_quotes();
    errors.extend(quote_errs);
    let finance_news = match fetch_finance_news(10) {
        Ok(v) => v,
        Err(e) => {
            errors.push(format!("财经新闻: {e}"));
            Vec::new()
        }
    };
    let (world_media, world_errs) = fetch_world_media();
    errors.extend(world_errs);
    let gcp_egress = load_gcp_egress(gcp_status_file);

    Report {
        weibo,
        weibo_src,
        zhihu,
        tech_ai,
        github,
        chatgpt_reset,
        quotes,
        finance_news,
        world_media,
        gcp_egress,
        errors,
    }
}

fn build_prompt(data: &Report) -> String {
    let today_str = Local::now().format("%Y年%m月%d日").to_string();
    let reset_lines: Vec<String> = data
        .chatgpt_reset
        .iter()
        .take(20)
        .map(|x| format!("- [{}] {} | {}", x.source, x.title, x.url))
        .collect();
    let quote_lines: Vec<String> = data
        .quotes
        .iter()
        .map(|q| format!("- {}({}): {} {} ({})", q.name, q.code, q.price, q.unit, q.pct_str))
        .collect();
    let fin_lines: Vec<String> = data
        .finance_news
        .iter()
        .take(10)
        .map(|x| format!("- {} | {}", x.title, x.url))
        .collect();
    let tech_lines: Vec<String> = data
        .tech_ai
        .iter()
        .take(28)
        .map(|x| format!("- [{}] {} | {}", x.source, x.title, x.url))
        .collect();
    let gh_lines: Vec<String> = data
        .github
        .iter()
        .take(10)
        .map(|x| {
            let lang = if x.lang.is_empty() { "未知" } else { &x.lang };
            format!(
                "- {} ({}, +{} stars today): {} | {}",
                x.repo, lang, x.stars_today, x.desc, x.url
            )
        })
        .collect();
    let wb_lines: Vec<String> = data
        .weibo
        .iter()
        .take(15)
        .map(|x| format!("- {} | {}", x.title, x.url))
        .collect();
    let zh_lines: Vec<String> = data
        .zhihu
        .iter()
        .take(15)
        .map(|x| format!("- {} ({}) | {}", x.title, x.hot, x.url))
        .collect();

    let join_or = |v: Vec<String>, empty: &str| {
        if v.is_empty() {
            empty.to_string()
        } else {
            v.join("\n")
        }
    };

    format!(
        "你是我的个人每日早报编辑。今天是 {today_str}。\n\
请基于以下真实抓取的数据，生成一份排版清晰、高信息密度、适合手机邮件 2 分钟读完的中文 Markdown 早报。\n\
严格使用以下 5 个二级标题（`## `）：\n\n\
## 1. ChatGPT 主动重置 / 额度动态\n\
- 仔细甄别近 48 小时在 X、OpenAI 官方或社区中，是否有「主动重置额度 / 放宽限额 / 异常恢复 / 计费变化」消息。\n\
- 有实质消息就醒目列出详情、影响范围和 `[来源](链接)`；如果线索里只是普通新闻或无关讨论，请直接一句话明确说明：「近 48 小时暂无 ChatGPT 主动重置或额度放宽消息。」\n\n\
## 2. 纳斯达克100 / 黄金积存金 / 市场要点\n\
- 邮件顶部已内置精确行情表，这里**不要**重复罗列整张价格表，也**绝不**编造未提供的数字。\n\
- 结合纳指100、黄金/积存金（上海金 Au(T+D)）、黄金ETF与财经新闻，提炼 3-5 条关键判断和值得关注的影响因素（附 `[原文](链接)`）。\n\n\
## 3. 科技 & AI 资讯精选\n\
- 挑选最有价值的 4-6 条（偏 AI、开发、互联网），每条一句话核心结论 + `[原文](链接)`。\n\n\
## 4. GitHub 今日热门项目\n\
- 挑选 4-6 个最值得关注的项目，格式：`**owner/repo**（语言，今日 +N stars）：一句话中文亮点 [GitHub](链接)`。\n\n\
## 5. 微博热搜 & 知乎热榜精选\n\
- 过滤娱乐八卦和低价值水文，合并重复话题。分别列出微博精选 4-5 条、知乎精选 4-5 条，每条简短概括并附 `[链接](URL)`。\n\n\
要求：语言克制利落，不写开场白和结束客套话，直接使用提供的真实链接。\n\n\
【ChatGPT 主动重置 / 额度动态原始线索（近48小时）】\n{}\n\n\
【精确行情数据（仅作分析参考，正文不要自行编造数字）】\n{}\n\n\
【财经/基金/积存金新闻】\n{}\n\n\
【科技 & AI 资讯】\n{}\n\n\
【GitHub Daily Trending】\n{}\n\n\
【微博热搜】\n{}\n\n\
【知乎热榜】\n{}",
        join_or(reset_lines, "（未抓取到相关线索）"),
        join_or(quote_lines, "（无）"),
        join_or(fin_lines, "（无）"),
        join_or(tech_lines, "（无）"),
        join_or(gh_lines, "（无）"),
        join_or(wb_lines, "（无）"),
        join_or(zh_lines, "（无）"),
    )
}

fn build_fallback_markdown(data: &Report) -> String {
    let mut lines = vec!["## 早报摘要（大模型暂不可用，以下为直出精选）".to_string()];
    if !data.chatgpt_reset.is_empty() {
        lines.push("## 1. ChatGPT 主动重置 / 额度动态".into());
        for x in data.chatgpt_reset.iter().take(6) {
            lines.push(format!("- [{}] [{}]({})", x.source, x.title, x.url));
        }
    }
    if !data.finance_news.is_empty() {
        lines.push("## 2. 财经与市场资讯".into());
        for x in data.finance_news.iter().take(6) {
            lines.push(format!("- [{}]({})", x.title, x.url));
        }
    }
    if !data.tech_ai.is_empty() {
        lines.push("## 3. 科技 & AI 资讯".into());
        for x in data.tech_ai.iter().take(8) {
            lines.push(format!("- [{}] [{}]({})", x.source, x.title, x.url));
        }
    }
    if !data.github.is_empty() {
        lines.push("## 4. GitHub 今日热门".into());
        for g in data.github.iter().take(6) {
            let lang = if g.lang.is_empty() { "未知" } else { &g.lang };
            lines.push(format!(
                "- **{}**（{}，+{} stars）：{} [GitHub]({})",
                g.repo, lang, g.stars_today, g.desc, g.url
            ));
        }
    }
    if !data.weibo.is_empty() || !data.zhihu.is_empty() {
        lines.push("## 5. 微博热搜 & 知乎热榜".into());
        for w in data.weibo.iter().take(5) {
            lines.push(format!("- 微博：[{}]({})", w.title, w.url));
        }
        for z in data.zhihu.iter().take(5) {
            lines.push(format!("- 知乎：[{}]({})", z.title, z.url));
        }
    }
    lines.join("\n")
}

fn summarize_with_llm(data: &Report, api_base: &str, api_key: &str, model: &str) -> Result<String, String> {
    let prompt = build_prompt(data);
    let url = format!("{}/chat/completions", api_base.trim_end_matches('/'));
    let client = http_client(120);
    let resp = client
        .post(&url)
        .header("Authorization", format!("Bearer {api_key}"))
        .json(&json!({
            "model": model,
            "messages": [{"role": "user", "content": prompt}],
            "temperature": 0.3,
        }))
        .send()
        .map_err(|e| e.to_string())?;
    let val: Value = resp.json().map_err(|e| e.to_string())?;
    val.pointer("/choices/0/message/content")
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| format!("LLM 返回异常: {val}"))
}

fn inline_md_to_html(text: &str) -> String {
    let escaped = html_escape(text);
    let link_re = Regex::new(r"\[([^\]]+)\]\((https?://[^)]+)\)").unwrap();
    let bold_re = Regex::new(r"\*\*([^*]+)\*\*").unwrap();
    let code_re = Regex::new(r"`([^`]+)`").unwrap();
    let s1 = link_re.replace_all(
        &escaped,
        r#"<a href="$2" style="color:#1a73e8;text-decoration:none;">$1</a>"#,
    );
    let s2 = bold_re.replace_all(&s1, "<strong>$1</strong>");
    let s3 = code_re.replace_all(
        &s2,
        r#"<code style="background:#f1f3f4;padding:1px 5px;border-radius:4px;font-size:13px;">$1</code>"#,
    );
    s3.into_owned()
}

fn markdown_to_html(md_text: &str) -> String {
    let bullet_re = Regex::new(r"^[-*•]\s+").unwrap();
    let mut out = Vec::new();
    let mut in_list = false;
    for raw in md_text.lines() {
        let line = raw.trim();
        if line.is_empty() {
            if in_list {
                out.push("</ul>".to_string());
                in_list = false;
            }
            continue;
        }
        if let Some(rest) = line.strip_prefix("## ") {
            if in_list {
                out.push("</ul>".to_string());
                in_list = false;
            }
            out.push(format!(
                r#"<h2 style="font-size:16px;color:#111827;margin:22px 0 10px;padding:6px 0 6px 10px;border-left:4px solid #1a73e8;background:#f8fafc;">{}</h2>"#,
                html_escape(rest.trim())
            ));
        } else if let Some(rest) = line.strip_prefix("### ") {
            if in_list {
                out.push("</ul>".to_string());
                in_list = false;
            }
            out.push(format!(
                r#"<h3 style="font-size:14px;color:#374151;margin:14px 0 6px;">{}</h3>"#,
                html_escape(rest.trim())
            ));
        } else if bullet_re.is_match(line) {
            if !in_list {
                out.push(r#"<ul style="margin:6px 0 12px;padding-left:20px;color:#1f2937;">"#.to_string());
                in_list = true;
            }
            let item = bullet_re.replace(line, "");
            out.push(format!(
                r#"<li style="margin:6px 0;line-height:1.6;font-size:14px;">{}</li>"#,
                inline_md_to_html(&item)
            ));
        } else {
            if in_list {
                out.push("</ul>".to_string());
                in_list = false;
            }
            out.push(format!(
                r#"<p style="margin:6px 0;line-height:1.6;font-size:14px;color:#1f2937;">{}</p>"#,
                inline_md_to_html(line)
            ));
        }
    }
    if in_list {
        out.push("</ul>".to_string());
    }
    out.join("\n")
}

fn render_quote_table(quotes: &[Quote]) -> String {
    if quotes.is_empty() {
        return r#"<p style="color:#6b7280;font-size:13px;">今日未能拉取到行情数据。</p>"#.into();
    }
    let mut ordered = quotes.to_vec();
    ordered.sort_by_key(|q| if q.focus { 0 } else { 1 });
    let mut rows = String::new();
    for q in ordered {
        let color = if q.pct > 0.0 {
            "#d93025"
        } else if q.pct < 0.0 {
            "#188038"
        } else {
            "#5f6368"
        };
        let bg = if q.focus { "#fff8e1" } else { "#ffffff" };
        let badge = if q.focus {
            r#" <span style="font-size:10px;background:#f59e0b;color:#fff;padding:1px 4px;border-radius:3px;">关注</span>"#
        } else {
            ""
        };
        rows.push_str(&format!(
            r#"<tr style="background:{bg};border-bottom:1px solid #e5e7eb;"><td style="padding:8px 10px;font-size:13px;color:#111827;">{}{badge}<div style="font-size:11px;color:#6b7280;">{}</div></td><td style="padding:8px 10px;font-size:13px;font-weight:600;text-align:right;color:#111827;">{} <span style="font-weight:400;font-size:11px;color:#6b7280;">{}</span></td><td style="padding:8px 10px;font-size:13px;font-weight:600;text-align:right;color:{color};">{}</td></tr>"#,
            html_escape(&q.name),
            html_escape(&q.code),
            html_escape(&q.price),
            html_escape(&q.unit),
            html_escape(&q.pct_str),
        ));
    }
    format!(
        r#"<table style="width:100%;border-collapse:collapse;border:1px solid #e5e7eb;border-radius:8px;overflow:hidden;margin:10px 0 18px;"><thead><tr style="background:#f3f4f6;color:#4b5563;font-size:12px;"><th style="padding:7px 10px;text-align:left;">标的</th><th style="padding:7px 10px;text-align:right;">最新价</th><th style="padding:7px 10px;text-align:right;">涨跌幅</th></tr></thead><tbody>{rows}</tbody></table>"#
    )
}

fn format_gcp_egress_text(gcp_egress: Option<&Value>) -> String {
    let Some(servers) = gcp_egress
        .and_then(|g| g.get("servers"))
        .and_then(|v| v.as_array())
        .filter(|a| !a.is_empty())
    else {
        return String::new();
    };
    let mut lines = vec!["【GCP 月度出站额度】".to_string()];
    for s in servers {
        let st = match s.get("status").and_then(|v| v.as_str()).unwrap_or("ok") {
            "warn" => "≥80%预警",
            "tripped" => "已熔断",
            "offline" => "离线",
            _ => "正常",
        };
        let name = s["name"].as_str().or_else(|| s["host"].as_str()).unwrap_or("");
        let sub = s["region"].as_str().or_else(|| s["host"].as_str()).unwrap_or("");
        lines.push(format!(
            "- {name} ({sub}): {st}｜本月出站 {:.2} GiB｜距熔断剩 {:.2} GiB｜免费剩 {:.2} GiB",
            s["tx_gib"].as_f64().unwrap_or(0.0),
            s["remaining_soft_gib"].as_f64().unwrap_or(0.0),
            s["remaining_free_gib"].as_f64().unwrap_or(0.0),
        ));
    }
    lines.join("\n")
}

fn render_gcp_egress_html(gcp_egress: Option<&Value>) -> String {
    let Some(servers) = gcp_egress
        .and_then(|g| g.get("servers"))
        .and_then(|v| v.as_array())
        .filter(|a| !a.is_empty())
    else {
        return String::new();
    };
    let mut rows = String::new();
    for s in servers {
        let (label, fg, bg) = match s.get("status").and_then(|v| v.as_str()).unwrap_or("ok") {
            "warn" => ("≥80% 预警", "#92400e", "#fef3c7"),
            "tripped" => ("已熔断", "#991b1b", "#fee2e2"),
            "offline" => ("离线", "#374151", "#e5e7eb"),
            _ => ("正常", "#065f46", "#d1fae5"),
        };
        let ts = s["checked_at"]
            .as_i64()
            .or_else(|| s["vnstat_updated"].as_i64())
            .unwrap_or(0);
        let ts_str = if ts > 0 {
            Local
                .timestamp_opt(ts, 0)
                .single()
                .map(|dt| dt.format("%m-%d %H:%M").to_string())
                .unwrap_or_else(|| "未知".into())
        } else {
            "未知".into()
        };
        let name = s["name"].as_str().or_else(|| s["host"].as_str()).unwrap_or("");
        let sub = s["region"].as_str().or_else(|| s["host"].as_str()).unwrap_or("");
        rows.push_str(&format!(
            r#"<tr style="border-bottom:1px solid #e5e7eb;"><td style="padding:8px 10px;font-size:13px;color:#111827;"><strong>{}</strong><div style="font-size:11px;color:#6b7280;">{} · 更新 {ts_str}</div></td><td style="padding:8px 10px;text-align:center;"><span style="display:inline-block;padding:2px 7px;border-radius:10px;font-size:11px;font-weight:600;color:{fg};background:{bg};">{label}</span></td><td style="padding:8px 10px;font-size:13px;text-align:right;color:#111827;">{:.2} GiB</td><td style="padding:8px 10px;font-size:13px;font-weight:600;text-align:right;color:#111827;">{:.2} GiB</td><td style="padding:8px 10px;font-size:13px;text-align:right;color:#4b5563;">{:.2} GiB</td></tr>"#,
            html_escape(name),
            html_escape(sub),
            s["tx_gib"].as_f64().unwrap_or(0.0),
            s["remaining_soft_gib"].as_f64().unwrap_or(0.0),
            s["remaining_free_gib"].as_f64().unwrap_or(0.0),
        ));
    }
    format!(
        r#"<div style="font-size:14px;font-weight:600;color:#111827;margin:4px 0 4px;">☁️ GCP 节点月度出站额度（180 GiB 自动熔断）</div><table style="width:100%;border-collapse:collapse;border:1px solid #e5e7eb;border-radius:8px;overflow:hidden;margin:6px 0 18px;"><thead><tr style="background:#f3f4f6;color:#4b5563;font-size:12px;"><th style="padding:7px 10px;text-align:left;">节点</th><th style="padding:7px 10px;text-align:center;">状态</th><th style="padding:7px 10px;text-align:right;">本月出站</th><th style="padding:7px 10px;text-align:right;">距熔断剩</th><th style="padding:7px 10px;text-align:right;">免费剩</th></tr></thead><tbody>{rows}</tbody></table>"#
    )
}

fn render_world_media_html(world_media: &[FeedItem]) -> String {
    if world_media.is_empty() {
        return String::new();
    }
    let mut grouped: BTreeMap<String, Vec<&FeedItem>> = BTreeMap::new();
    for item in world_media {
        grouped.entry(item.source.clone()).or_default().push(item);
    }
    let mut blocks = vec![
        r#"<h2 style="font-size:16px;color:#111827;margin:22px 0 10px;padding:6px 0 6px 10px;border-left:4px solid #0f766e;background:#f0fdfa;">6. 国际与时政媒体直通（BBC / 路透社 / 自由亚洲 / 中国官媒 / 壹苹新闻）</h2><p style="font-size:12px;color:#6b7280;margin:0 0 8px;">直出各媒体最新原文标题与链接（不经大模型改写，零审核拦截、零额外 Token 开销）。</p>"#.to_string()
    ];
    for src in ["BBC中文", "路透社", "自由亚洲", "中国官媒", "壹苹新闻"] {
        let Some(items) = grouped.get(src) else { continue };
        let lis: String = items
            .iter()
            .take(5)
            .map(|x| {
                format!(
                    r#"<li style="margin:5px 0;line-height:1.5;font-size:13px;"><a href="{}" style="color:#1a73e8;text-decoration:none;">{}</a></li>"#,
                    html_escape(&x.url),
                    html_escape(&x.title)
                )
            })
            .collect();
        blocks.push(format!(
            r#"<h3 style="font-size:14px;color:#111827;margin:12px 0 4px;">{}</h3><ul style="margin:4px 0 10px;padding-left:20px;color:#1f2937;">{lis}</ul>"#,
            html_escape(src)
        ));
    }
    blocks.join("\n")
}

fn render_email_html(title: &str, md_body: &str, data: &Report) -> String {
    let now_str = Local::now().format("%Y-%m-%d %H:%M").to_string();
    let quote_html = render_quote_table(&data.quotes);
    let gcp_html = render_gcp_egress_html(data.gcp_egress.as_ref());
    let body_html = markdown_to_html(md_body);
    let world_html = render_world_media_html(&data.world_media);
    let err_note = if data.errors.is_empty() {
        String::new()
    } else {
        let items: Vec<String> = data
            .errors
            .iter()
            .take(5)
            .map(|e| html_escape(e))
            .collect();
        format!(
            r#"<p style="font-size:11px;color:#9ca3af;margin-top:8px;">部分源抓取提示：{}</p>"#,
            items.join("；")
        )
    };
    format!(
        r#"<!DOCTYPE html>
<html lang="zh-CN">
<head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"></head>
<body style="margin:0;padding:16px;background:#f3f4f6;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,'PingFang SC','Microsoft YaHei',sans-serif;">
  <div style="max-width:680px;margin:0 auto;background:#ffffff;border-radius:12px;overflow:hidden;border:1px solid #e5e7eb;">
    <div style="background:linear-gradient(135deg,#1a73e8,#0f4c81);padding:20px 24px;color:#ffffff;">
      <div style="font-size:20px;font-weight:700;">{}</div>
      <div style="font-size:12px;opacity:0.88;margin-top:4px;">生成时间：{now_str} · 微博/知乎/AI/GitHub/ChatGPT重置/纳指黄金/国际时政</div>
    </div>
    <div style="padding:18px 24px;">
      <div style="font-size:14px;font-weight:600;color:#111827;margin-bottom:4px;">📈 重点关注行情（精确数据）</div>
      {quote_html}
      {gcp_html}
      {body_html}
      {world_html}
      <hr style="border:none;border-top:1px solid #e5e7eb;margin:24px 0 12px;">
      <div style="font-size:11px;color:#9ca3af;line-height:1.5;">
        由 Flow (Rust) 每日定时任务自动生成并投递。<br>
        数据源：微博（{} {} 条）、知乎（{} 条）、科技AI（{} 条）、GitHub（{} 条）、ChatGPT重置线索（{} 条）、行情（{} 项）、国际时政（{} 条）。
      </div>
      {err_note}
    </div>
  </div>
</body>
</html>"#,
        html_escape(title),
        html_escape(&data.weibo_src),
        data.weibo.len(),
        data.zhihu.len(),
        data.tech_ai.len(),
        data.github.len(),
        data.chatgpt_reset.len(),
        data.quotes.len(),
        data.world_media.len(),
    )
}

fn send_via_resend(
    api_key: &str,
    mail_from: &str,
    mail_to: &str,
    subject: &str,
    text_body: &str,
    html_body: &str,
) -> Result<String, String> {
    let client = http_client(30);
    let resp = client
        .post("https://api.resend.com/emails")
        .header("Authorization", format!("Bearer {api_key}"))
        .header("User-Agent", "NAS-Daily-Digest/2.1")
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

pub fn run_once(
    dry_run: bool,
    env_file: Option<&Path>,
    out_dir: Option<&Path>,
    gcp_status_override: Option<&Path>,
) -> Result<(), Box<dyn std::error::Error>> {
    let dotenv = env_file.map(load_dotenv).unwrap_or_default();
    let resend_key = env_or_dotenv(&dotenv, "RESEND_API_KEY", "");
    let resend_from = env_or_dotenv(
        &dotenv,
        "RESEND_FROM",
        "NAS 每日早报 <onboarding@resend.dev>",
    );
    let mail_to = env_or_dotenv(&dotenv, "MAIL_TO", "");
    let llm_base = env_or_dotenv(&dotenv, "LLM_API_BASE", "https://api.deepseek.com");
    let llm_key = env_or_dotenv(&dotenv, "LLM_API_KEY", "");
    let llm_model = env_or_dotenv(&dotenv, "LLM_MODEL", "deepseek-flash");

    let gcp_status = gcp_status_override.map(PathBuf::from).unwrap_or_else(|| {
        PathBuf::from(env_or_dotenv(
            &dotenv,
            "GCP_EGRESS_STATUS_FILE",
            "/run/gcp-egress/status.json",
        ))
    });
    let state_dir = out_dir
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/state"));

    let today_str = Local::now().format("%Y-%m-%d").to_string();
    let subject = format!("每日早报 · {today_str}｜热点 / AI / GitHub / 纳指黄金");

    tracing::info!("开始抓取每日早报数据源...");
    let data = collect_all(&gcp_status);
    tracing::info!(
        "抓取完成：微博({})={}, 知乎={}, 科技AI={}, GitHub={}, ChatGPT重置={}, 行情={}, 财经={}, 国际时政={}",
        data.weibo_src,
        data.weibo.len(),
        data.zhihu.len(),
        data.tech_ai.len(),
        data.github.len(),
        data.chatgpt_reset.len(),
        data.quotes.len(),
        data.finance_news.len(),
        data.world_media.len()
    );

    let md_body = if !llm_base.is_empty() && !llm_key.is_empty() {
        match summarize_with_llm(&data, &llm_base, &llm_key, &llm_model) {
            Ok(md) if !md.is_empty() => md,
            Ok(_) => build_fallback_markdown(&data),
            Err(e) => {
                tracing::warn!("大模型总结失败（{e}），降级直出");
                build_fallback_markdown(&data)
            }
        }
    } else {
        build_fallback_markdown(&data)
    };

    let gcp_text = format_gcp_egress_text(data.gcp_egress.as_ref());
    let text_body = if gcp_text.is_empty() {
        md_body.clone()
    } else {
        format!("{gcp_text}\n\n{md_body}")
    };

    let html_body = render_email_html(&subject, &md_body, &data);
    let preview_path = state_dir.join("last_digest.html");
    let _ = atomic_write(&preview_path, html_body.as_bytes(), Some(0o644));
    tracing::info!("已生成早报 HTML 预览：{}", preview_path.display());

    if dry_run {
        println!("DRY-RUN 完成：{subject}");
        return Ok(());
    }
    if resend_key.is_empty() || mail_to.is_empty() {
        tracing::warn!("未配置 RESEND_API_KEY 或 MAIL_TO，跳过发信");
        return Ok(());
    }
    let msg_id = send_via_resend(&resend_key, &resend_from, &mail_to, &subject, &text_body, &html_body)?;
    tracing::info!("已通过 Resend 发送早报至 {mail_to}（id={msg_id}）");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_rss_and_renders_markdown() {
        let xml = r#"<rss><channel><item><title><![CDATA[Hello &amp; World]]></title><link>https://example.com/1</link></item></channel></rss>"#;
        let items = parse_rss_items(xml, "Test", 5);
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].title, "Hello & World");
        assert_eq!(items[0].url, "https://example.com/1");

        let html = markdown_to_html("## 1. 标题\n- **粗体** [链接](https://example.com)");
        assert!(html.contains("<h2"));
        assert!(html.contains("<strong>粗体</strong>"));
        assert!(html.contains(r#"href="https://example.com""#));
    }
}
