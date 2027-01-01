use crate::util::now_secs;
use rand::Rng;
use regex::Regex;
use reqwest::blocking::Client;
use serde_json::Value;
use sha1::Sha1;
use sha2::{Digest, Sha256};
use std::env;

#[derive(Debug)]
pub enum MiwifiError {
    LoginRejected(String),
    HttpStatus(u16),
    Network(String),
    Invalid(String),
}

impl std::fmt::Display for MiwifiError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::LoginRejected(m) | Self::Network(m) | Self::Invalid(m) => write!(f, "{m}"),
            Self::HttpStatus(c) => write!(f, "HTTP {c}"),
        }
    }
}

pub fn router_url() -> String {
    env::var("MIWIFI_URL")
        .unwrap_or_else(|_| "http://miwifi.com/cgi-bin/luci".into())
        .trim_end_matches('/')
        .to_string()
}

pub fn fetch(client: &Client, path: &str, body: Option<String>) -> Result<String, MiwifiError> {
    let base = router_url();
    let url = format!("{base}{path}");
    let req = match body {
        Some(form) => client
            .post(&url)
            .header("Referer", format!("{base}/web"))
            .header("Content-Type", "application/x-www-form-urlencoded")
            .body(form),
        None => client.get(&url).header("Referer", format!("{base}/web")),
    };
    let resp = req
        .send()
        .map_err(|e| MiwifiError::Network(e.to_string()))?;
    let status = resp.status().as_u16();
    if status != 200 {
        return Err(MiwifiError::HttpStatus(status));
    }
    let bytes = resp
        .bytes()
        .map_err(|e| MiwifiError::Network(e.to_string()))?;
    let capped = &bytes[..bytes.len().min(2 * 1024 * 1024)];
    Ok(String::from_utf8_lossy(capped).into_owned())
}

fn hash_hex(algorithm: &str, input: &str) -> String {
    if algorithm == "sha256" {
        hex::encode(Sha256::digest(input.as_bytes()))
    } else {
        hex::encode(Sha1::digest(input.as_bytes()))
    }
}

pub fn login_parameters(client: &Client) -> Result<(String, String, String), MiwifiError> {
    let html = fetch(client, "/web", None)?;
    let key_re = Regex::new(r"\bkey:\s*'([^']+)'").unwrap();
    let dev_re = Regex::new(r"\bdeviceId\s*=\s*'([^']+)'").unwrap();
    let key = key_re
        .captures(&html)
        .and_then(|c| c.get(1))
        .map(|m| m.as_str().to_string());
    let device = dev_re
        .captures(&html)
        .and_then(|c| c.get(1))
        .map(|m| m.as_str().to_string());
    let info_text = fetch(client, "/api/xqsystem/init_info", None)?;
    let info: Value = serde_json::from_str(&info_text)
        .map_err(|_| MiwifiError::Invalid("无法确认小米主路由的登录参数".into()))?;
    let (Some(key), Some(device)) = (key, device) else {
        return Err(MiwifiError::Invalid("无法确认小米主路由的登录参数".into()));
    };
    if info.get("code").and_then(|v| v.as_i64()) != Some(0) {
        return Err(MiwifiError::Invalid("无法确认小米主路由的登录参数".into()));
    }
    let encrypt_mode = info
        .get("newEncryptMode")
        .map(|v| match v {
            Value::String(s) => s.clone(),
            other => other.to_string(),
        })
        .unwrap_or_default();
    let algorithm = if encrypt_mode == "1" { "sha256" } else { "sha1" };
    Ok((key, device, algorithm.to_string()))
}

pub fn login(client: &Client, credential: &Value) -> Result<String, MiwifiError> {
    let (key, device, algorithm) = login_parameters(client)?;
    let digest = credential
        .get("digest")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let expected_len = if algorithm == "sha256" { 64 } else { 40 };
    let key_fp = hex::encode(Sha256::digest(key.as_bytes()));
    if credential.get("algorithm").and_then(|v| v.as_str()) != Some(algorithm.as_str())
        || credential.get("key_fingerprint").and_then(|v| v.as_str()) != Some(key_fp.as_str())
        || digest.len() != expected_len
        || !digest.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(MiwifiError::LoginRejected(
            "主路由登录参数变化，需要更新凭据".into(),
        ));
    }
    let rand_num: u32 = rand::thread_rng().gen_range(0..10000);
    let nonce = format!("0_{device}_{}_{rand_num}", now_secs());
    let challenge = hash_hex(&algorithm, &format!("{nonce}{digest}"));
    let body = format!(
        "username=admin&password={}&nonce={}&logtype=2",
        urlencoding::encode(&challenge),
        urlencoding::encode(&nonce)
    );
    let resp_text = fetch(client, "/api/xqsystem/login", Some(body))?;
    let result: Value = serde_json::from_str(&resp_text)
        .map_err(|_| MiwifiError::Invalid("主路由登录响应无效".into()))?;
    let session = result
        .get("token")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let token_re = Regex::new(r"^[a-fA-F0-9]{32}$").unwrap();
    if result.get("code").and_then(|v| v.as_i64()) != Some(0) || !token_re.is_match(&session) {
        return Err(MiwifiError::LoginRejected(
            "主路由拒绝自动登录，请更新采集凭据".into(),
        ));
    }
    Ok(session)
}
