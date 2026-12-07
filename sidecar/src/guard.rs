use std::collections::HashMap;
use std::net::SocketAddr;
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
    if !addr.ip().is_loopback() {
        return Err(GuardError::NonLoopbackTarget(addr));
    }
    Ok(())
}

pub async fn probe_hermes_gateway_status(addr: SocketAddr) -> Result<GatewayProbeInfo, GuardError> {
    validate_loopback_target(addr)?;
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
    let body = res
        .into_body()
        .collect()
        .await
        .map_err(|e| GuardError::GatewayProbeFailed(e.to_string()))?
        .to_bytes();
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

fn contains_forbidden_path_encoding(raw_path: &str) -> bool {
    if raw_path.is_empty()
        || !raw_path.starts_with('/')
        || raw_path.starts_with("//")
        || raw_path.contains('\0')
        || raw_path.contains('\r')
        || raw_path.contains('\n')
        || raw_path.contains('\\')
        || raw_path.contains('?')
        || raw_path.contains('#')
    {
        return true;
    }
    let lower = raw_path.to_ascii_lowercase();
    if lower.contains("%2e") || lower.contains("%2f") || lower.contains("%5c") {
        return true;
    }
    for seg in raw_path.split('/') {
        if seg == ".." || seg == "." {
            return true;
        }
    }
    false
}

/// Strict canonical allowlist for `HTTP_REQ` substreams (blocks `/auth/*` wildcard & `/api/ws`).
pub fn validate_http_request_path(method: &str, raw_path: &str) -> Result<String, GuardError> {
    if contains_forbidden_path_encoding(raw_path) {
        return Err(GuardError::ForbiddenPath(raw_path.to_string()));
    }
    let upper_method = method.to_ascii_uppercase();
    if raw_path == "/auth/password-login" {
        if upper_method != "POST" {
            return Err(GuardError::ForbiddenMethod(format!("{upper_method} {raw_path}")));
        }
        return Ok(raw_path.to_string());
    }
    if raw_path == "/api/status" {
        if upper_method != "GET" {
            return Err(GuardError::ForbiddenMethod(format!("{upper_method} {raw_path}")));
        }
        return Ok(raw_path.to_string());
    }
    if raw_path == "/api/auth/ws-ticket" {
        if upper_method != "POST" {
            return Err(GuardError::ForbiddenMethod(format!("{upper_method} {raw_path}")));
        }
        return Ok(raw_path.to_string());
    }
    if raw_path == "/api/ws" {
        return Err(GuardError::ForbiddenPath(
            "/api/ws must use WS_TUNNEL substream".into(),
        ));
    }
    if raw_path.starts_with("/api/") {
        return Ok(raw_path.to_string());
    }
    Err(GuardError::ForbiddenPath(raw_path.to_string()))
}

pub fn validate_ws_path(raw_path: &str) -> Result<String, GuardError> {
    if contains_forbidden_path_encoding(raw_path) || raw_path != "/api/ws" {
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
