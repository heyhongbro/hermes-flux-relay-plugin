use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Mutex;

use bytes::Bytes;
use http_body_util::BodyExt;
use hyper::{Method, Request};
use hyper_util::rt::TokioIo;
use thiserror::Error;
use tokio::net::TcpStream;

#[derive(Debug, Error)]
pub enum GuardError {
    #[error("non-loopback target rejected (SSRF guard): {0}")]
    NonLoopbackTarget(SocketAddr),
    #[error("gateway /api/status probe failed: {0}")]
    GatewayProbeFailed(String),
    #[error("forbidden path or traversal attempt: {0}")]
    ForbiddenPath(String),
    #[error("forbidden HTTP method for path: {0}")]
    ForbiddenMethod(String),
}

#[derive(Debug, Clone)]
pub struct GatewayProbeInfo {
    pub auth_required: bool,
    pub version: Option<String>,
    pub install_id: Option<String>,
}

pub fn validate_loopback_target(addr: SocketAddr) -> Result<(), GuardError> {
    let is_canonical_loopback = matches!(
        addr.ip(),
        IpAddr::V4(Ipv4Addr::LOCALHOST) | IpAddr::V6(Ipv6Addr::LOCALHOST)
    );
    if !is_canonical_loopback || addr.port() == 0 {
        return Err(GuardError::NonLoopbackTarget(addr));
    }
    Ok(())
}

pub async fn probe_hermes_gateway_status(addr: SocketAddr) -> Result<GatewayProbeInfo, GuardError> {
    const MAX_GATEWAY_STATUS_BYTES: usize = 256 * 1024;
    validate_loopback_target(addr)?;
    let body = tokio::time::timeout(std::time::Duration::from_secs(5), async {
        let stream = TcpStream::connect(addr)
            .await
            .map_err(|e| GuardError::GatewayProbeFailed(e.to_string()))?;
        let io = TokioIo::new(stream);
        let (mut sender, conn) = hyper::client::conn::http1::handshake(io)
            .await
            .map_err(|e| GuardError::GatewayProbeFailed(e.to_string()))?;
        tokio::spawn(async move {
            let _ = conn.await;
        });

        let origin = format!("http://{addr}");
        let req = Request::builder()
            .method(Method::GET)
            .uri("/api/status")
            .header("host", addr.to_string())
            .header("origin", origin)
            .header("accept", "application/json")
            .body(http_body_util::Empty::<Bytes>::new())
            .map_err(|e| GuardError::GatewayProbeFailed(e.to_string()))?;

        let res = sender
            .send_request(req)
            .await
            .map_err(|e| GuardError::GatewayProbeFailed(e.to_string()))?;
        if res.status() != hyper::StatusCode::OK {
            return Err(GuardError::GatewayProbeFailed(format!(
                "HTTP {}",
                res.status()
            )));
        }
        http_body_util::Limited::new(res.into_body(), MAX_GATEWAY_STATUS_BYTES)
            .collect()
            .await
            .map_err(|e| GuardError::GatewayProbeFailed(e.to_string()))
            .map(|collected| collected.to_bytes())
    })
    .await
    .map_err(|_| GuardError::GatewayProbeFailed("gateway /api/status probe timed out".into()))??;
    let json: serde_json::Value = serde_json::from_slice(&body)
        .map_err(|e| GuardError::GatewayProbeFailed(format!("non-JSON /api/status: {e}")))?;
    let obj = json
        .as_object()
        .ok_or_else(|| GuardError::GatewayProbeFailed("status is not JSON object".into()))?;
    Ok(GatewayProbeInfo {
        auth_required: obj
            .get("auth_required")
            .and_then(|v| v.as_bool())
            .unwrap_or(false),
        version: obj
            .get("version")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string()),
        install_id: obj
            .get("install_id")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string()),
    })
}

fn decode_percent_once(raw: &str) -> Option<String> {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return None;
            }
            let hi = (bytes[i + 1] as char).to_digit(16)?;
            let lo = (bytes[i + 2] as char).to_digit(16)?;
            out.push(((hi << 4) | lo) as u8);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

fn has_forbidden_decoded_chars(path: &str) -> bool {
    if path.is_empty()
        || !path.starts_with('/')
        || path.contains("//")
        || path.contains(';')
        || path.contains('\0')
        || path.contains('\r')
        || path.contains('\n')
        || path.contains('\\')
        || path.contains('?')
        || path.contains('#')
    {
        return true;
    }
    for seg in path.split('/') {
        if seg == ".." || seg == "." {
            return true;
        }
    }
    false
}

fn contains_forbidden_path_encoding(raw_path: &str) -> Option<String> {
    if has_forbidden_decoded_chars(raw_path) {
        return None;
    }
    let lower = raw_path.to_ascii_lowercase();
    if lower.contains("%00")
        || lower.contains("%0a")
        || lower.contains("%0d")
        || lower.contains("%25")
        || lower.contains("%2e")
        || lower.contains("%2f")
        || lower.contains("%5c")
        || lower.contains("%3b")
        || lower.contains("%3f")
        || lower.contains("%23")
    {
        return None;
    }
    let decoded = decode_percent_once(raw_path)?;
    if has_forbidden_decoded_chars(&decoded) {
        return None;
    }
    Some(decoded)
}

/// Strict canonical allowlist for `HTTP_REQ` substreams (blocks `/auth/*` wildcard & `/api/ws`).
pub fn validate_http_request_path(method: &str, raw_path: &str) -> Result<String, GuardError> {
    let Some(decoded) = contains_forbidden_path_encoding(raw_path) else {
        return Err(GuardError::ForbiddenPath(raw_path.to_string()));
    };
    let upper_method = method.to_ascii_uppercase();
    if !matches!(
        upper_method.as_str(),
        "GET" | "POST" | "PUT" | "PATCH" | "DELETE" | "HEAD" | "OPTIONS"
    ) {
        return Err(GuardError::ForbiddenMethod(format!("{upper_method} {raw_path}")));
    }
    let norm_lower = decoded.trim_end_matches('/').to_ascii_lowercase();
    if norm_lower == "/auth/password-login" {
        if upper_method != "POST" {
            return Err(GuardError::ForbiddenMethod(format!("{upper_method} {raw_path}")));
        }
        return Ok(raw_path.to_string());
    }
    if norm_lower == "/api/status" {
        if upper_method != "GET" {
            return Err(GuardError::ForbiddenMethod(format!("{upper_method} {raw_path}")));
        }
        return Ok(raw_path.to_string());
    }
    if norm_lower == "/api/auth/ws-ticket" {
        if upper_method != "POST" {
            return Err(GuardError::ForbiddenMethod(format!("{upper_method} {raw_path}")));
        }
        return Ok(raw_path.to_string());
    }
    if norm_lower == "/api/ws" {
        return Err(GuardError::ForbiddenPath(
            "/api/ws must use WS_TUNNEL substream".into(),
        ));
    }
    if norm_lower == "/api/plugins/hermes-flux-relay/enroll"
        || norm_lower.starts_with("/api/plugins/hermes-flux-relay/enroll/")
    {
        return Err(GuardError::ForbiddenPath(
            "relay enrollment endpoint is direct-only".into(),
        ));
    }
    if norm_lower.starts_with("/api/") {
        return Ok(raw_path.to_string());
    }
    Err(GuardError::ForbiddenPath(raw_path.to_string()))
}

pub fn validate_ws_path(raw_path: &str) -> Result<String, GuardError> {
    let Some(decoded) = contains_forbidden_path_encoding(raw_path) else {
        return Err(GuardError::ForbiddenPath(raw_path.to_string()));
    };
    if decoded != "/api/ws" {
        return Err(GuardError::ForbiddenPath(raw_path.to_string()));
    }
    Ok(raw_path.to_string())
}

/// Memory-only CookieJar keyed strictly by verified `noise.remote_static()`.
#[derive(Debug, Default)]
pub struct CookieJarMap {
    jars: Mutex<HashMap<[u8; 32], HashMap<String, String>>>,
}

impl CookieJarMap {
    pub fn update_from_set_cookie(&self, client_pub_key: &[u8; 32], set_cookie_header: &str) {
        if let Some((nv, _)) = set_cookie_header.split_once(';').or(Some((set_cookie_header, ""))) {
            if let Some((name, val)) = nv.split_once('=') {
                let k = name.trim();
                let v = val.trim();
                if !k.is_empty() {
                    let mut guard = self.jars.lock().expect("cookie jar mutex");
                    guard
                        .entry(*client_pub_key)
                        .or_default()
                        .insert(k.to_string(), v.to_string());
                }
            }
        }
    }

    pub fn cookie_header_for(&self, client_pub_key: &[u8; 32]) -> Option<String> {
        let guard = self.jars.lock().expect("cookie jar mutex");
        let jar = guard.get(client_pub_key)?;
        if jar.is_empty() {
            return None;
        }
        let joined = jar
            .iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect::<Vec<_>>()
            .join("; ");
        Some(joined)
    }

    pub fn evict(&self, client_pub_key: &[u8; 32]) {
        let mut guard = self.jars.lock().expect("cookie jar mutex");
        guard.remove(client_pub_key);
    }
}
