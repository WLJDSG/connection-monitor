"""Offline application labels for hostnames and a small set of public DNS endpoints."""

import os
import json
from functools import lru_cache

# A parent domain identifies a provider when a more specific product is unknown.
HOST_GROUPS = (
    ("ChatGPT / OpenAI", "chatgpt.com", "openai.com", "oaiusercontent.com", "oaistatic.com"),
    ("Google Gemini", "gemini.google.com", "generativelanguage.googleapis.com",
     "aistudio.google.com", "ai.google.dev"),
    ("Google Play", "play.google.com", "play.googleapis.com", "play-fe.googleapis.com",
     "android.clients.google.com"),
    ("Google 登录", "accounts.google.com", "oauth2.googleapis.com"),
    ("Google Drive", "drive.google.com", "drive.googleapis.com", "docs.google.com"),
    ("Gmail", "mail.google.com", "gmail.com", "gmail.googleapis.com"),
    ("YouTube", "youtube.com", "youtu.be", "youtube-nocookie.com", "googlevideo.com",
     "ytimg.com", "youtubei.googleapis.com", "youtube.googleapis.com"),
    ("Google 地图", "maps.google.com", "maps.googleapis.com", "maps.gstatic.com"),
    ("Google 服务", "google.com", "googleapis.com", "googleusercontent.com", "gstatic.com"),
    ("Claude / Anthropic", "claude.ai", "anthropic.com"),
    ("DeepSeek", "deepseek.com"),
    ("GitHub", "github.com", "githubusercontent.com", "githubassets.com", "ghcr.io"),
    ("Docker Hub", "docker.io", "docker.com"),
    ("哔哩哔哩", "bilibili.com", "b23.tv", "bilivideo.com", "bilivideo.cn", "bilivideo.net", "hdslb.com"),
    ("Netflix", "netflix.com", "nflxvideo.net", "nflximg.net", "nflxext.com", "nflxso.net"),
    ("抖音", "douyin.com", "douyinvod.com"),
    ("TikTok", "tiktok.com", "tiktokv.com", "tiktokcdn.com"),
    ("小红书", "xiaohongshu.com", "xhscdn.com"),
    ("微信", "weixin.qq.com", "wechat.com", "wechatpay.cn"),
    ("腾讯服务", "qq.com", "qpic.cn", "gtimg.com"),
    ("Telegram", "telegram.org", "t.me", "telegra.ph"),
    ("Discord", "discord.com", "discord.gg", "discordapp.com", "discordapp.net"),
    ("WhatsApp", "whatsapp.com", "whatsapp.net"),
    ("Instagram", "instagram.com", "cdninstagram.com"),
    ("Facebook / Meta", "facebook.com", "fbcdn.net"),
    ("X / Twitter", "x.com", "twitter.com", "twimg.com", "t.co"),
    ("哔哩哔哩直播", "live.bilibili.com"),
    ("Apple iCloud", "icloud.com", "icloud-content.com", "me.com"),
    ("Apple App Store", "apps.apple.com", "itunes.apple.com", "mzstatic.com"),
    ("Apple 系统更新", "swcdn.apple.com", "swdist.apple.com", "swscan.apple.com",
     "swdownload.apple.com", "mesu.apple.com", "updates.cdn-apple.com"),
    ("Apple 推送通知", "push.apple.com"),
    ("Apple 服务", "apple.com", "cdn-apple.com"),
    ("Microsoft Teams", "teams.microsoft.com", "teams.live.com"),
    ("Microsoft OneDrive", "onedrive.live.com", "onedrive.com", "1drv.com"),
    ("Windows 更新", "windowsupdate.com", "update.microsoft.com", "delivery.mp.microsoft.com"),
    ("Microsoft 365", "office.com", "microsoft365.com", "office.net", "sharepoint.com"),
    ("Microsoft 登录", "login.live.com", "login.microsoftonline.com"),
    ("Microsoft 服务", "microsoft.com", "live.com", "microsoftonline.com", "msn.com"),
    ("百度", "baidu.com", "bdstatic.com"),
    ("淘宝", "taobao.com", "tbcdn.cn"),
    ("支付宝", "alipay.com", "alipayobjects.com"),
    ("京东", "jd.com", "360buyimg.com"),
    ("Steam", "steampowered.com", "steamcommunity.com", "steamstatic.com", "steamcontent.com"),
    ("Debian", "debian.org"),
    ("TMDB 影视资料", "themoviedb.org", "tmdb.org"),
    ("ASSRT 字幕", "assrt.net"),
    ("OpenSubtitles 字幕", "opensubtitles.com", "opensubtitles.org"),
    ("沉浸式翻译", "immersivetranslate.com"),
    ("阿里公共 DNS", "dns.alidns.com"),
    ("腾讯 DNSPod 公共 DNS", "doh.pub", "dot.pub"),
    ("Google 公共 DNS", "dns.google"),
    ("Cloudflare 公共 DNS", "cloudflare-dns.com", "one.one.one.one"),
    ("Quad9 公共 DNS", "dns.quad9.net"),
    ("NTP 时间同步", "pool.ntp.org", "time.apple.com", "time.google.com", "time.windows.com"),
)

DNS_ADDRESSES = {
    "223.5.5.5": "阿里公共 DNS", "223.6.6.6": "阿里公共 DNS",
    "119.29.29.29": "腾讯 DNSPod 公共 DNS", "119.28.28.28": "腾讯 DNSPod 公共 DNS",
    "120.53.53.53": "腾讯 DNSPod 公共 DNS", "1.12.12.12": "腾讯 DNSPod 公共 DNS",
    "114.114.114.114": "114 公共 DNS", "114.114.115.115": "114 公共 DNS",
    "8.8.8.8": "Google 公共 DNS", "8.8.4.4": "Google 公共 DNS",
    "1.1.1.1": "Cloudflare 公共 DNS", "1.0.0.1": "Cloudflare 公共 DNS",
    "9.9.9.9": "Quad9 公共 DNS", "149.112.112.112": "Quad9 公共 DNS",
    "2606:4700:4700::1111": "Cloudflare 公共 DNS", "2001:4860:4860::8888": "Google 公共 DNS",
}


def normalize_host(host):
    return host.strip().lower().rstrip(".")


def load_hosts():
    hosts = {suffix: label for label, *suffixes in HOST_GROUPS for suffix in suffixes}
    overrides = json.loads(os.getenv("SERVICE_DOMAINS") or "{}")
    if not isinstance(overrides, dict) or not all(
        isinstance(label, str) and label.strip() and normalize_host(host)
        for host, label in overrides.items()
    ):
        raise ValueError("SERVICE_DOMAINS must map domain suffixes to nonempty application names")
    hosts.update({normalize_host(host): label.strip() for host, label in overrides.items()})
    return hosts


HOSTS = load_hosts()


@lru_cache(maxsize=1024)
def by_domain(host):
    suffix = normalize_host(host)
    while suffix:
        if suffix in HOSTS:
            return HOSTS[suffix], suffix
        _, _, suffix = suffix.partition(".")
    return None


def identify(host, ip, port, process, inbound):
    match = by_domain(host)
    if match:
        label, suffix = match
        return label, "域名匹配 · " + suffix

    address = ip.lower().removeprefix("::ffff:")
    if address in DNS_ADDRESSES and (port in ("53", "853") or (port == "443" and inbound.lower() == "inner")):
        return DNS_ADDRESSES[address], "DNS 地址匹配 · " + address

    if process:
        name = process.replace(chr(92), "/").rstrip("/").split("/")[-1]
        if name:
            return name, "Mihomo 提供的连接进程"

    if port == "53":
        return "DNS 查询", "按目标端口推断"
    return "", ""
