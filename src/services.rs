use std::collections::HashMap;
use std::env;
use std::sync::OnceLock;

const HOST_GROUPS: &[(&str, &[&str])] = &[
    ("ChatGPT / OpenAI", &["chatgpt.com", "openai.com", "oaiusercontent.com", "oaistatic.com"]),
    ("Google Gemini", &["gemini.google.com", "generativelanguage.googleapis.com", "aistudio.google.com", "ai.google.dev"]),
    ("Google Play", &["play.google.com", "play.googleapis.com", "play-fe.googleapis.com", "android.clients.google.com"]),
    ("Google 登录", &["accounts.google.com", "oauth2.googleapis.com"]),
    ("Google Drive", &["drive.google.com", "drive.googleapis.com", "docs.google.com"]),
    ("Gmail", &["mail.google.com", "gmail.com", "gmail.googleapis.com"]),
    ("YouTube", &["youtube.com", "youtu.be", "youtube-nocookie.com", "googlevideo.com", "ytimg.com", "youtubei.googleapis.com", "youtube.googleapis.com"]),
    ("Google 地图", &["maps.google.com", "maps.googleapis.com", "maps.gstatic.com"]),
    ("Google 服务", &["google.com", "googleapis.com", "googleusercontent.com", "gstatic.com"]),
    ("Claude / Anthropic", &["claude.ai", "anthropic.com"]),
    ("DeepSeek", &["deepseek.com"]),
    ("GitHub", &["github.com", "githubusercontent.com", "githubassets.com", "ghcr.io"]),
    ("Docker Hub", &["docker.io", "docker.com"]),
    ("哔哩哔哩", &["bilibili.com", "b23.tv", "bilivideo.com", "bilivideo.cn", "bilivideo.net", "hdslb.com"]),
    ("Netflix", &["netflix.com", "nflxvideo.net", "nflximg.net", "nflxext.com", "nflxso.net"]),
    ("抖音", &["douyin.com", "douyinvod.com"]),
    ("TikTok", &["tiktok.com", "tiktokv.com", "tiktokcdn.com"]),
    ("小红书", &["xiaohongshu.com", "xhscdn.com"]),
    ("微信", &["weixin.qq.com", "wechat.com", "wechatpay.cn"]),
    ("腾讯服务", &["qq.com", "qpic.cn", "gtimg.com"]),
    ("Telegram", &["telegram.org", "t.me", "telegra.ph"]),
    ("Discord", &["discord.com", "discord.gg", "discordapp.com", "discordapp.net"]),
    ("WhatsApp", &["whatsapp.com", "whatsapp.net"]),
    ("Instagram", &["instagram.com", "cdninstagram.com"]),
    ("Facebook / Meta", &["facebook.com", "fbcdn.net"]),
    ("X / Twitter", &["x.com", "twitter.com", "twimg.com", "t.co"]),
    ("哔哩哔哩直播", &["live.bilibili.com"]),
    ("Apple iCloud", &["icloud.com", "icloud-content.com", "me.com"]),
    ("Apple App Store", &["apps.apple.com", "itunes.apple.com", "mzstatic.com"]),
    ("Apple 系统更新", &["swcdn.apple.com", "swdist.apple.com", "swscan.apple.com", "swdownload.apple.com", "mesu.apple.com", "updates.cdn-apple.com"]),
    ("Apple 推送通知", &["push.apple.com"]),
    ("Apple 服务", &["apple.com", "cdn-apple.com"]),
    ("Microsoft Teams", &["teams.microsoft.com", "teams.live.com"]),
    ("Microsoft OneDrive", &["onedrive.live.com", "onedrive.com", "1drv.com"]),
    ("Windows 更新", &["windowsupdate.com", "update.microsoft.com", "delivery.mp.microsoft.com"]),
    ("Microsoft 365", &["office.com", "microsoft365.com", "office.net", "sharepoint.com"]),
    ("Microsoft 登录", &["login.live.com", "login.microsoftonline.com"]),
    ("Microsoft 服务", &["microsoft.com", "live.com", "microsoftonline.com", "msn.com"]),
    ("百度", &["baidu.com", "bdstatic.com"]),
    ("淘宝", &["taobao.com", "tbcdn.cn"]),
    ("支付宝", &["alipay.com", "alipayobjects.com"]),
    ("京东", &["jd.com", "360buyimg.com"]),
    ("Steam", &["steampowered.com", "steamcommunity.com", "steamstatic.com", "steamcontent.com"]),
    ("Debian", &["debian.org"]),
    ("TMDB 影视资料", &["themoviedb.org", "tmdb.org"]),
    ("ASSRT 字幕", &["assrt.net"]),
    ("OpenSubtitles 字幕", &["opensubtitles.com", "opensubtitles.org"]),
    ("沉浸式翻译", &["immersivetranslate.com"]),
    ("阿里公共 DNS", &["dns.alidns.com"]),
    ("腾讯 DNSPod 公共 DNS", &["doh.pub", "dot.pub"]),
    ("Google 公共 DNS", &["dns.google"]),
    ("Cloudflare 公共 DNS", &["cloudflare-dns.com", "one.one.one.one"]),
    ("Quad9 公共 DNS", &["dns.quad9.net"]),
    ("NTP 时间同步", &["pool.ntp.org", "time.apple.com", "time.google.com", "time.windows.com"]),
];

fn dns_label(ip: &str) -> Option<&'static str> {
    match ip {
        "223.5.5.5" | "223.6.6.6" => Some("阿里公共 DNS"),
        "119.29.29.29" | "119.28.28.28" | "120.53.53.53" | "1.12.12.12" => Some("腾讯 DNSPod 公共 DNS"),
        "114.114.114.114" | "114.114.115.115" => Some("114 公共 DNS"),
        "8.8.8.8" | "8.8.4.4" | "2001:4860:4860::8888" => Some("Google 公共 DNS"),
        "1.1.1.1" | "1.0.0.1" | "2606:4700:4700::1111" => Some("Cloudflare 公共 DNS"),
        "9.9.9.9" | "149.112.112.112" => Some("Quad9 公共 DNS"),
        _ => None,
    }
}

pub fn normalize_host(host: &str) -> String {
    host.trim().to_ascii_lowercase().trim_end_matches('.').to_string()
}

fn hosts_map() -> &'static HashMap<String, String> {
    static HOSTS: OnceLock<HashMap<String, String>> = OnceLock::new();
    HOSTS.get_or_init(|| {
        let mut map = HashMap::new();
        for (label, suffixes) in HOST_GROUPS {
            for suffix in *suffixes {
                map.insert((*suffix).to_string(), (*label).to_string());
            }
        }
        if let Ok(raw) = env::var("SERVICE_DOMAINS") {
            if !raw.trim().is_empty() {
                if let Ok(overrides) = serde_json::from_str::<HashMap<String, String>>(&raw) {
                    for (host, label) in overrides {
                        let norm = normalize_host(&host);
                        let trimmed = label.trim();
                        if !norm.is_empty() && !trimmed.is_empty() {
                            map.insert(norm, trimmed.to_string());
                        }
                    }
                }
            }
        }
        map
    })
}

pub fn by_domain(host: &str) -> Option<(String, String)> {
    let hosts = hosts_map();
    let norm = normalize_host(host);
    let mut suffix = norm.as_str();
    while !suffix.is_empty() {
        if let Some(label) = hosts.get(suffix) {
            return Some((label.clone(), suffix.to_string()));
        }
        match suffix.split_once('.') {
            Some((_, rest)) => suffix = rest,
            None => break,
        }
    }
    None
}

pub fn identify(host: &str, ip: &str, port: &str, process: &str, inbound: &str) -> (String, String) {
    if let Some((label, suffix)) = by_domain(host) {
        return (label, format!("域名匹配 · {suffix}"));
    }

    let addr_lower = ip.to_ascii_lowercase();
    let address = addr_lower.strip_prefix("::ffff:").unwrap_or(&addr_lower);
    if let Some(label) = dns_label(address) {
        if matches!(port, "53" | "853")
            || (port == "443" && inbound.eq_ignore_ascii_case("inner"))
        {
            return (label.to_string(), format!("DNS 地址匹配 · {address}"));
        }
    }

    if !process.is_empty() {
        let normalized = process.replace('\\', "/");
        if let Some(name) = normalized.trim_end_matches('/').rsplit('/').next() {
            if !name.is_empty() {
                return (name.to_string(), "Mihomo 提供的连接进程".to_string());
            }
        }
    }

    if port == "53" {
        return ("DNS 查询".to_string(), "按目标端口推断".to_string());
    }

    (String::new(), String::new())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identifies_domains_dns_and_process() {
        assert_eq!(
            identify("api.openai.com", "", "443", "", ""),
            ("ChatGPT / OpenAI".into(), "域名匹配 · openai.com".into())
        );
        assert_eq!(
            identify("", "::ffff:8.8.8.8", "53", "", ""),
            ("Google 公共 DNS".into(), "DNS 地址匹配 · 8.8.8.8".into())
        );
        assert_eq!(
            identify("", "1.2.3.4", "443", "/usr/bin/curl", ""),
            ("curl".into(), "Mihomo 提供的连接进程".into())
        );
        assert_eq!(
            identify("", "1.2.3.4", "53", "", ""),
            ("DNS 查询".into(), "按目标端口推断".into())
        );
    }
}
