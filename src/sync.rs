use crate::util::atomic_write;
use ring::signature as ring_sig;
use rustls::client::danger::HandshakeSignatureValid;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::server::WebPkiClientVerifier;
use rustls::{DigitallySignedStruct, DistinguishedName, Error as TlsError, RootCertStore, ServerConfig, SignatureScheme};
use x509_parser::prelude::{FromDer, X509Certificate};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::env;
use std::fs;
use std::io::BufReader;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::time::timeout;
use tokio_rustls::TlsAcceptor;

const MAX_BODY: usize = 8 * 1024 * 1024;

#[derive(Debug)]
struct PinnedOrWebPkiVerifier {
    webpki: Arc<dyn ClientCertVerifier>,
    pinned_certs: Vec<Vec<u8>>,
    subjects: Vec<DistinguishedName>,
}

fn verify_cert_sig_with_ring(
    message: &[u8],
    cert: &CertificateDer<'_>,
    dss: &DigitallySignedStruct,
) -> Result<HandshakeSignatureValid, TlsError> {
    let (_, parsed) = X509Certificate::from_der(cert.as_ref())
        .map_err(|_| TlsError::InvalidCertificate(rustls::CertificateError::BadEncoding))?;
    let key_bytes = parsed.public_key().subject_public_key.data.as_ref();
    let alg: &dyn ring_sig::VerificationAlgorithm = match dss.scheme {
        SignatureScheme::RSA_PSS_SHA256 => &ring_sig::RSA_PSS_2048_8192_SHA256,
        SignatureScheme::RSA_PSS_SHA384 => &ring_sig::RSA_PSS_2048_8192_SHA384,
        SignatureScheme::RSA_PSS_SHA512 => &ring_sig::RSA_PSS_2048_8192_SHA512,
        SignatureScheme::RSA_PKCS1_SHA256 => &ring_sig::RSA_PKCS1_2048_8192_SHA256,
        SignatureScheme::RSA_PKCS1_SHA384 => &ring_sig::RSA_PKCS1_2048_8192_SHA384,
        SignatureScheme::RSA_PKCS1_SHA512 => &ring_sig::RSA_PKCS1_2048_8192_SHA512,
        SignatureScheme::ECDSA_NISTP256_SHA256 => &ring_sig::ECDSA_P256_SHA256_ASN1,
        SignatureScheme::ECDSA_NISTP384_SHA384 => &ring_sig::ECDSA_P384_SHA384_ASN1,
        SignatureScheme::ED25519 => &ring_sig::ED25519,
        _ => return Err(TlsError::InvalidCertificate(rustls::CertificateError::BadSignature)),
    };
    ring_sig::UnparsedPublicKey::new(alg, key_bytes)
        .verify(message, dss.signature())
        .map(|()| HandshakeSignatureValid::assertion())
        .map_err(|_| TlsError::InvalidCertificate(rustls::CertificateError::BadSignature))
}

impl ClientCertVerifier for PinnedOrWebPkiVerifier {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &self.subjects
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> Result<ClientCertVerified, TlsError> {
        if self.pinned_certs.iter().any(|c| c.as_slice() == end_entity.as_ref()) {
            return Ok(ClientCertVerified::assertion());
        }
        self.webpki.verify_client_cert(end_entity, intermediates, now)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        if self.pinned_certs.iter().any(|c| c.as_slice() == cert.as_ref()) {
            return verify_cert_sig_with_ring(message, cert, dss);
        }
        self.webpki.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        if self.pinned_certs.iter().any(|c| c.as_slice() == cert.as_ref()) {
            return verify_cert_sig_with_ring(message, cert, dss);
        }
        self.webpki.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.webpki.supported_verify_schemes()
    }
}

fn load_certs(path: &Path) -> Result<Vec<CertificateDer<'static>>, Box<dyn std::error::Error>> {
    let f = fs::File::open(path)?;
    let mut reader = BufReader::new(f);
    let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut reader)
        .collect::<Result<Vec<_>, _>>()?;
    if certs.is_empty() {
        return Err(format!("No certificates found in {}", path.display()).into());
    }
    Ok(certs)
}

fn load_key(path: &Path) -> Result<PrivateKeyDer<'static>, Box<dyn std::error::Error>> {
    let f = fs::File::open(path)?;
    let mut reader = BufReader::new(f);
    rustls_pemfile::private_key(&mut reader)?
        .ok_or_else(|| format!("No private key found in {}", path.display()).into())
}

pub fn build_tls_config(pair_dir: &Path) -> Result<Arc<ServerConfig>, Box<dyn std::error::Error>> {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let server_certs = load_certs(&pair_dir.join("server.crt"))?;
    let server_key = load_key(&pair_dir.join("server.key"))?;
    let client_certs = load_certs(&pair_dir.join("client.crt"))?;

    let mut roots = RootCertStore::empty();
    let mut pinned = Vec::new();
    for c in &client_certs {
        pinned.push(c.as_ref().to_vec());
        let _ = roots.add(c.clone());
    }
    let webpki = WebPkiClientVerifier::builder(Arc::new(roots)).build()?;
    let subjects = webpki.root_hint_subjects().to_vec();
    let verifier = Arc::new(PinnedOrWebPkiVerifier {
        webpki,
        pinned_certs: pinned,
        subjects,
    });

    let config = ServerConfig::builder()
        .with_client_cert_verifier(verifier)
        .with_single_cert(server_certs, server_key)?;
    Ok(Arc::new(config))
}

fn touch_or_replace_stamp(stamp: &Path, digest: &[u8]) -> std::io::Result<()> {
    if let Ok(existing) = fs::read(stamp) {
        if existing == digest {
            // Update mtime without rewriting contents
            let file = fs::OpenOptions::new().write(true).open(stamp)?;
            file.set_modified(std::time::SystemTime::now())?;
            return Ok(());
        }
    }
    atomic_write(stamp, digest, Some(0o600))
}

pub fn handle_post(
    root: &Path,
    path: &str,
    headers: &HashMap<String, String>,
    body: &[u8],
) -> u16 {
    if headers.contains_key("transfer-encoding") || body.is_empty() || body.len() > MAX_BODY {
        return 400;
    }
    if path != "/check" && path != "/runtime" {
        return 400;
    }
    let active = root.join("active.yaml");
    let stamp = root.join("checked");

    let digest: Vec<u8> = if path == "/check" {
        if body.len() != 64 || !body.iter().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
            return 400;
        }
        let Ok(current) = fs::read(&active) else {
            return 409;
        };
        let actual = hex::encode(Sha256::digest(&current));
        if actual.as_bytes() != body {
            return 409;
        }
        body.to_vec()
    } else {
        let actual = hex::encode(Sha256::digest(body));
        let expected = headers.get("x-flow-sha256").map(|s| s.as_str()).unwrap_or("");
        if actual != expected {
            return 400;
        }
        if atomic_write(&active, body, Some(0o600)).is_err() {
            return 400;
        }
        actual.into_bytes()
    };

    if touch_or_replace_stamp(&stamp, &digest).is_err() {
        return 400;
    }
    204
}

async fn handle_conn<S>(mut stream: S, root: PathBuf)
where
    S: AsyncReadExt + AsyncWriteExt + Unpin,
{
    let mut buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 4096];

    // Read headers
    let header_end = loop {
        match timeout(Duration::from_secs(8), stream.read(&mut tmp)).await {
            Ok(Ok(0)) | Err(_) | Ok(Err(_)) => return,
            Ok(Ok(n)) => {
                buf.extend_from_slice(&tmp[..n]);
                if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    break pos + 4;
                }
                if buf.len() > 64 * 1024 {
                    let _ = send_status(&mut stream, 400).await;
                    return;
                }
            }
        }
    };

    let head = String::from_utf8_lossy(&buf[..header_end - 4]);
    let mut lines = head.split("\r\n");
    let Some(req_line) = lines.next() else {
        let _ = send_status(&mut stream, 400).await;
        return;
    };
    let mut parts = req_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let path = parts.next().unwrap_or("");
    if method != "POST" {
        let _ = send_status(&mut stream, 405).await;
        return;
    }

    let mut headers = HashMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }

    if headers.contains_key("transfer-encoding") {
        let _ = send_status(&mut stream, 400).await;
        return;
    }
    let Ok(content_len) = headers
        .get("content-length")
        .map(|s| s.as_str())
        .unwrap_or("-1")
        .parse::<usize>()
    else {
        let _ = send_status(&mut stream, 400).await;
        return;
    };
    if content_len == 0 || content_len > MAX_BODY {
        let _ = send_status(&mut stream, 400).await;
        return;
    }

    let mut body = Vec::with_capacity(content_len);
    body.extend_from_slice(&buf[header_end..]);
    while body.len() < content_len {
        let remaining = content_len - body.len();
        let to_read = remaining.min(tmp.len());
        match timeout(Duration::from_secs(8), stream.read(&mut tmp[..to_read])).await {
            Ok(Ok(0)) | Err(_) | Ok(Err(_)) => {
                let _ = send_status(&mut stream, 400).await;
                return;
            }
            Ok(Ok(n)) => body.extend_from_slice(&tmp[..n]),
        }
    }
    body.truncate(content_len);

    let status = handle_post(&root, path, &headers, &body);
    let _ = send_status(&mut stream, status).await;
}

async fn send_status<S: AsyncWriteExt + Unpin>(stream: &mut S, code: u16) -> std::io::Result<()> {
    let reason = match code {
        204 => "No Content",
        400 => "Bad Request",
        405 => "Method Not Allowed",
        409 => "Conflict",
        _ => "Error",
    };
    let resp = format!("HTTP/1.1 {code} {reason}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
    stream.write_all(resp.as_bytes()).await?;
    stream.flush().await
}

pub async fn run() -> Result<(), Box<dyn std::error::Error>> {
    let listen = env::var("FLOW_SYNC_LISTEN").unwrap_or_else(|_| "0.0.0.0:18127".into());
    let root = PathBuf::from(env::var("FLOW_SYNC_ROOT").unwrap_or_else(|_| "/runtime".into()));
    let pair = PathBuf::from(env::var("FLOW_SYNC_PAIR").unwrap_or_else(|_| "/pair".into()));

    fs::create_dir_all(&root)?;
    let tls_config = build_tls_config(&pair)?;
    let acceptor = TlsAcceptor::from(tls_config);
    let listener = TcpListener::bind(&listen).await?;
    tracing::info!("flow-sync listening on {listen} (mTLS)");

    loop {
        let Ok((tcp, _)) = listener.accept().await else {
            continue;
        };
        let acceptor = acceptor.clone();
        let root = root.clone();
        tokio::spawn(async move {
            match timeout(Duration::from_secs(8), acceptor.accept(tcp)).await {
                Ok(Ok(tls_stream)) => handle_conn(tls_stream, root).await,
                Ok(Err(e)) => tracing::warn!("flow-sync mTLS accept error: {e}"),
                Err(_) => tracing::warn!("flow-sync mTLS accept timeout"),
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn check_and_runtime_upload_flow() {
        let dir = tempdir().unwrap();
        let yaml = b"mode: rule\nproxies: []\n";
        let digest = hex::encode(Sha256::digest(yaml));

        let headers = HashMap::new();
        // Before upload, /check returns 409
        assert_eq!(handle_post(dir.path(), "/check", &headers, digest.as_bytes()), 409);

        // Wrong digest header returns 400
        let mut bad_headers = HashMap::new();
        bad_headers.insert("x-flow-sha256".to_string(), "0".repeat(64));
        assert_eq!(handle_post(dir.path(), "/runtime", &bad_headers, yaml), 400);

        // Correct upload returns 204
        let mut good_headers = HashMap::new();
        good_headers.insert("x-flow-sha256".to_string(), digest.clone());
        assert_eq!(handle_post(dir.path(), "/runtime", &good_headers, yaml), 204);
        assert_eq!(fs::read(dir.path().join("active.yaml")).unwrap(), yaml);
        assert_eq!(fs::read_to_string(dir.path().join("checked")).unwrap(), digest);

        // Subsequent /check returns 204
        assert_eq!(handle_post(dir.path(), "/check", &headers, digest.as_bytes()), 204);
    }
}
