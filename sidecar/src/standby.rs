use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http_body_util::{BodyExt, Full, Limited};
use hyper::client::conn::http1::SendRequest;
use hyper::Request;
use hyper_util::rt::TokioIo;
use rand_core::{OsRng, RngCore};
use rustls::pki_types::ServerName;

const MAX_STANDBY_RESPONSE_BYTES: usize = 64 * 1024;
pub const DEFAULT_STANDBY_POLL_TIMEOUT: Duration = Duration::from_secs(65);
pub const DEFAULT_STANDBY_ERROR_BACKOFF_BASE_MS: u64 = 2_000;
pub const DEFAULT_STANDBY_LEGACY_FALLBACK_BASE_MS: u64 = 15_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StandbyReason {
    RelayDisabled,
    QuotaMaxGateways,
}

impl StandbyReason {
    pub fn as_query_reason(self) -> Option<&'static str> {
        match self {
            Self::RelayDisabled => None,
            Self::QuotaMaxGateways => Some("quota_max_gateways"),
        }
    }

    pub fn from_error_code(code: &str) -> Option<Self> {
        match code.trim() {
            "GATEWAY_RELAY_DISABLED" => Some(Self::RelayDisabled),
            "QUOTA_MAX_GATEWAYS" => Some(Self::QuotaMaxGateways),
            _ => None,
        }
    }

    pub fn from_disconnect_reason(reason: &str) -> Option<Self> {
        let code = reason.strip_prefix("standby_quota:")?;
        Self::from_error_code(code)
    }

    pub fn from_cp_http_body(status: Option<u16>, body: &str) -> Option<Self> {
        if status != Some(403) {
            return None;
        }
        let val = serde_json::from_str::<serde_json::Value>(body).ok()?;
        let code = val
            .get("code")
            .and_then(|v| v.as_str())
            .or_else(|| val.get("error").and_then(|v| v.as_str()))?;
        Self::from_error_code(code)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StandbyPollResult {
    WakeNow,
    ContinueStandby,
    Unauthorized,
    EndpointUnsupported,
    Backoff { delay: Duration, status: Option<u16> },
}

pub fn percent_encode_query_value(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for b in input.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push('%');
            const HEX: &[u8; 16] = b"0123456789ABCDEF";
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0f) as usize] as char);
        }
    }
    out
}

pub fn jittered_standby_backoff(base_ms: u64, attempt: u32, max_ms: u64) -> Duration {
    let factors = [1u64, 3, 8, 30];
    let mult = factors[(attempt as usize).min(factors.len() - 1)];
    let raw = base_ms.saturating_mul(mult).min(max_ms);
    if raw <= 20 {
        return Duration::from_millis(raw.max(1));
    }
    let span = (raw / 5).max(1);
    let rand_val = OsRng.next_u64() % (span.saturating_mul(2).saturating_add(1));
    let jittered = raw.saturating_sub(span).saturating_add(rand_val).max(1);
    Duration::from_millis(jittered)
}

fn parse_retry_after_sec(header_val: Option<&str>, body: &[u8]) -> Option<u64> {
    if let Some(h) = header_val {
        if let Ok(sec) = h.trim().parse::<u64>() {
            return Some(sec.clamp(1, 300));
        }
    }
    serde_json::from_slice::<serde_json::Value>(body)
        .ok()
        .and_then(|v| v.get("retryAfterSec").and_then(|n| n.as_u64()))
        .map(|sec| sec.clamp(1, 300))
}

fn parse_standby_endpoint(
    cp_url: &str,
) -> Result<(bool, String, String, String), String> {
    let trimmed = cp_url.trim().trim_end_matches('/');
    let Some((scheme_raw, rest)) = trimmed.split_once("://") else {
        return Err("control_plane_url must start with http:// or https://".into());
    };
    let (use_tls, default_port) = if scheme_raw.eq_ignore_ascii_case("https") {
        (true, 443u16)
    } else if scheme_raw.eq_ignore_ascii_case("http") {
        (false, 80u16)
    } else {
        return Err("control_plane_url must start with http:// or https://".into());
    };
    let no_frag = rest.split('#').next().unwrap_or(rest);
    let (authority, base_path) = match no_frag.find('/') {
        Some(idx) => (&no_frag[..idx], no_frag[idx..].trim_end_matches('/')),
        None => (no_frag, ""),
    };
    if authority.is_empty()
        || authority.contains('@')
        || authority.contains('\\')
        || authority.contains('?')
        || authority.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return Err("invalid control_plane_url authority".into());
    }
    let (host_only, connect_addr) = if let Some(after_bracket) = authority.strip_prefix('[') {
        let Some(end) = after_bracket.find(']') else {
            return Err("unterminated IPv6 host".into());
        };
        let host = &after_bracket[..end];
        if host.parse::<std::net::Ipv6Addr>().is_err() {
            return Err("invalid IPv6 literal".into());
        }
        let tail = &after_bracket[end + 1..];
        let conn = if tail.is_empty() {
            format!("[{host}]:{default_port}")
        } else if let Some(p_str) = tail.strip_prefix(':') {
            let port: u16 = p_str.parse().map_err(|_| "invalid port".to_string())?;
            if port == 0 {
                return Err("port must be non-zero".into());
            }
            format!("[{host}]:{port}")
        } else {
            return Err("invalid IPv6 authority".into());
        };
        (host.to_string(), conn)
    } else if let Some((host, p_str)) = authority.rsplit_once(':') {
        if host.is_empty() || host.contains(':') {
            return Err("invalid host:port".into());
        }
        let port: u16 = p_str.parse().map_err(|_| "invalid port".to_string())?;
        if port == 0 {
            return Err("port must be non-zero".into());
        }
        (host.to_string(), format!("{host}:{port}"))
    } else {
        (authority.to_string(), format!("{authority}:{default_port}"))
    };

    if !use_tls && !crate::tuf::is_loopback_host(&host_only) {
        return Err("non-loopback control_plane_url must use https://".into());
    }
    Ok((use_tls, authority.to_string(), host_only, format!("{connect_addr}\0{base_path}")))
}

pub struct StandbyKeepAliveClient {
    use_tls: bool,
    authority: String,
    host_only: String,
    connect_addr: String,
    base_path: String,
    extra_root_ca_der: Option<Vec<u8>>,
    sender: Option<SendRequest<Full<Bytes>>>,
    error_attempt: u32,
}

impl StandbyKeepAliveClient {
    pub fn new(cp_url: &str, extra_root_ca_der: Option<Vec<u8>>) -> Result<Self, String> {
        let (use_tls, authority, host_only, packed) = parse_standby_endpoint(cp_url)?;
        let (connect_addr, base_path) = packed.split_once('\0').unwrap_or((&packed, ""));
        Ok(Self {
            use_tls,
            authority,
            host_only,
            connect_addr: connect_addr.to_string(),
            base_path: base_path.to_string(),
            extra_root_ca_der,
            sender: None,
            error_attempt: 0,
        })
    }

    pub fn drop_connection(&mut self) {
        self.sender = None;
    }

    async fn connect(&self) -> Result<SendRequest<Full<Bytes>>, Box<dyn std::error::Error + Send + Sync>> {
        let tcp = if self.use_tls {
            tokio::net::TcpStream::connect(&self.connect_addr).await?
        } else {
            let addrs: Vec<SocketAddr> = tokio::net::lookup_host(&self.connect_addr).await?.collect();
            let loopback_addr = addrs
                .into_iter()
                .find(|a| a.ip().is_loopback())
                .ok_or_else(|| {
                    std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        "plaintext http:// resolved to non-loopback address",
                    )
                })?;
            tokio::net::TcpStream::connect(loopback_addr).await?
        };
        let _ = tcp.set_nodelay(true);

        if self.use_tls {
            let mut root_store = rustls::RootCertStore::empty();
            if let Some(ref der) = self.extra_root_ca_der {
                root_store.add(rustls::pki_types::CertificateDer::from(der.clone()))?;
            }
            root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            let mut tls_cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
                rustls::crypto::ring::default_provider(),
            ))
            .with_safe_default_protocol_versions()?
            .with_root_certificates(root_store)
            .with_no_client_auth();
            tls_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
            let connector = tokio_rustls::TlsConnector::from(Arc::new(tls_cfg));
            let server_name = ServerName::try_from(self.host_only.clone())?;
            let tls_stream = connector.connect(server_name, tcp).await?;
            let (sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls_stream)).await?;
            tokio::spawn(async move {
                let _ = conn.await;
            });
            Ok(sender)
        } else {
            let (sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tcp)).await?;
            tokio::spawn(async move {
                let _ = conn.await;
            });
            Ok(sender)
        }
    }

    async fn get_ready_sender(
        &mut self,
        connect_timeout: Duration,
    ) -> Result<(SendRequest<Full<Bytes>>, bool), Box<dyn std::error::Error + Send + Sync>> {
        if let Some(mut existing) = self.sender.take() {
            if !existing.is_closed() && existing.ready().await.is_ok() {
                return Ok((existing, true));
            }
        }
        let mut fresh = tokio::time::timeout(connect_timeout, self.connect()).await??;
        fresh.ready().await?;
        Ok((fresh, false))
    }

    pub async fn poll_once(
        &mut self,
        instance_id: &str,
        bearer_token: Option<&str>,
        reason: StandbyReason,
        poll_timeout: Duration,
        error_backoff_base_ms: u64,
    ) -> StandbyPollResult {
        let mut uri = format!(
            "{}/v1/scheduler/standby?instance_id={}",
            self.base_path,
            percent_encode_query_value(instance_id),
        );
        if let Some(r) = reason.as_query_reason() {
            uri.push_str("&reason=");
            uri.push_str(r);
        }

        let connect_timeout = Duration::from_secs(10).min(poll_timeout);
        let (mut sender, reused) = match self.get_ready_sender(connect_timeout).await {
            Ok(pair) => pair,
            Err(_) => {
                let delay = jittered_standby_backoff(error_backoff_base_ms, self.error_attempt, 60_000);
                self.error_attempt = self.error_attempt.saturating_add(1);
                return StandbyPollResult::Backoff { delay, status: None };
            }
        };

        let build_req = || {
            let mut b = Request::builder()
                .method("GET")
                .uri(&uri)
                .header("host", &self.authority)
                .header("accept", "application/json")
                .header("connection", "keep-alive");
            if let Some(tok) = bearer_token {
                b = b.header("authorization", format!("Bearer {tok}"));
            }
            b.body(Full::new(Bytes::new()))
        };

        let send_res = tokio::time::timeout(poll_timeout, async {
            let req = build_req()?;
            let res = sender.send_request(req).await?;
            let status = res.status().as_u16();
            let retry_after = res
                .headers()
                .get("retry-after")
                .and_then(|v| v.to_str().ok())
                .map(ToString::to_string);
            let is_close = res
                .headers()
                .get("connection")
                .and_then(|v| v.to_str().ok())
                .is_some_and(|v| v.eq_ignore_ascii_case("close"));
            let body = Limited::new(res.into_body(), MAX_STANDBY_RESPONSE_BYTES)
                .collect()
                .await?
                .to_bytes();
            Ok::<_, Box<dyn std::error::Error + Send + Sync>>((status, retry_after, is_close, body))
        })
        .await;

        let (status, retry_after, is_close, body) = match send_res {
            Ok(Ok(tuple)) => tuple,
            Ok(Err(_)) if reused => {
                // Transparently retry once if a pooled keep-alive socket was closed by peer.
                let Ok(mut fresh) = tokio::time::timeout(connect_timeout, self.connect()).await.unwrap_or_else(|_| Err("connect timeout".into())) else {
                    let delay = jittered_standby_backoff(error_backoff_base_ms, self.error_attempt, 60_000);
                    self.error_attempt = self.error_attempt.saturating_add(1);
                    return StandbyPollResult::Backoff { delay, status: None };
                };
                if fresh.ready().await.is_err() {
                    let delay = jittered_standby_backoff(error_backoff_base_ms, self.error_attempt, 60_000);
                    self.error_attempt = self.error_attempt.saturating_add(1);
                    return StandbyPollResult::Backoff { delay, status: None };
                }
                let retry_res = tokio::time::timeout(poll_timeout, async {
                    let req = build_req()?;
                    let res = fresh.send_request(req).await?;
                    let st = res.status().as_u16();
                    let ra = res
                        .headers()
                        .get("retry-after")
                        .and_then(|v| v.to_str().ok())
                        .map(ToString::to_string);
                    let cl = res
                        .headers()
                        .get("connection")
                        .and_then(|v| v.to_str().ok())
                        .is_some_and(|v| v.eq_ignore_ascii_case("close"));
                    let b = Limited::new(res.into_body(), MAX_STANDBY_RESPONSE_BYTES)
                        .collect()
                        .await?
                        .to_bytes();
                    Ok::<_, Box<dyn std::error::Error + Send + Sync>>((st, ra, cl, b))
                })
                .await;
                sender = fresh;
                match retry_res {
                    Ok(Ok(t)) => t,
                    _ => {
                        let delay = jittered_standby_backoff(error_backoff_base_ms, self.error_attempt, 60_000);
                        self.error_attempt = self.error_attempt.saturating_add(1);
                        return StandbyPollResult::Backoff { delay, status: None };
                    }
                }
            }
            _ => {
                let delay = jittered_standby_backoff(error_backoff_base_ms, self.error_attempt, 60_000);
                self.error_attempt = self.error_attempt.saturating_add(1);
                return StandbyPollResult::Backoff { delay, status: None };
            }
        };

        // Keep the socket alive across 204/200 polls unless server asked to close.
        if !is_close && !sender.is_closed() && (status == 204 || status == 200) {
            self.sender = Some(sender);
        }

        match status {
            204 => {
                self.error_attempt = 0;
                StandbyPollResult::ContinueStandby
            }
            200 => {
                let parsed = serde_json::from_slice::<serde_json::Value>(&body)
                    .ok()
                    .and_then(|v| v.get("relayEnabled").and_then(|b| b.as_bool()));
                match parsed {
                    Some(true) => {
                        self.error_attempt = 0;
                        StandbyPollResult::WakeNow
                    }
                    Some(false) => {
                        self.error_attempt = 0;
                        StandbyPollResult::ContinueStandby
                    }
                    None => {
                        self.drop_connection();
                        let delay = jittered_standby_backoff(error_backoff_base_ms, self.error_attempt, 60_000);
                        self.error_attempt = self.error_attempt.saturating_add(1);
                        StandbyPollResult::Backoff { delay, status: Some(200) }
                    }
                }
            }
            401 => {
                self.drop_connection();
                StandbyPollResult::Unauthorized
            }
            404 => {
                self.drop_connection();
                let is_missing_endpoint = serde_json::from_slice::<serde_json::Value>(&body)
                    .ok()
                    .and_then(|v| v.get("error").and_then(|e| e.as_str()).map(|s| s == "NOT_FOUND"))
                    .unwrap_or(true);
                if is_missing_endpoint {
                    StandbyPollResult::EndpointUnsupported
                } else {
                    let delay = jittered_standby_backoff(error_backoff_base_ms, self.error_attempt, 60_000);
                    self.error_attempt = self.error_attempt.saturating_add(1);
                    StandbyPollResult::Backoff { delay, status: Some(404) }
                }
            }
            _ => {
                self.drop_connection();
                let base_delay = jittered_standby_backoff(error_backoff_base_ms, self.error_attempt, 60_000);
                self.error_attempt = self.error_attempt.saturating_add(1);
                let delay = parse_retry_after_sec(retry_after.as_deref(), &body)
                    .map(Duration::from_secs)
                    .map(|ra| ra.max(base_delay))
                    .unwrap_or(base_delay);
                StandbyPollResult::Backoff {
                    delay,
                    status: Some(status),
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{percent_encode_query_value, StandbyReason};

    #[test]
    fn standby_reason_classification_and_encoding() {
        assert_eq!(
            StandbyReason::from_cp_http_body(Some(403), r#"{"code":"GATEWAY_RELAY_DISABLED"}"#),
            Some(StandbyReason::RelayDisabled)
        );
        assert_eq!(
            StandbyReason::from_cp_http_body(Some(403), r#"{"error":"QUOTA_MAX_GATEWAYS"}"#),
            Some(StandbyReason::QuotaMaxGateways)
        );
        assert_eq!(
            StandbyReason::from_cp_http_body(Some(401), r#"{"code":"GATEWAY_RELAY_DISABLED"}"#),
            None
        );
        assert_eq!(
            StandbyReason::from_disconnect_reason("standby_quota:QUOTA_MAX_GATEWAYS"),
            Some(StandbyReason::QuotaMaxGateways)
        );
        assert_eq!(StandbyReason::from_disconnect_reason("ws_closed"), None);
        assert_eq!(percent_encode_query_value("inst_a-b.c~1/2"), "inst_a-b.c~1%2F2");
    }
}
