use std::collections::{HashMap, HashSet, VecDeque};
use std::net::SocketAddr;
use std::sync::{
    atomic::{AtomicBool, AtomicI64, AtomicU32, AtomicU64, AtomicUsize, Ordering},
    Arc, Mutex,
};
use std::time::{SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use ed25519_dalek::VerifyingKey;
use futures_util::{SinkExt, StreamExt};
use hermes_relay_protocol::noise::{ResponderHandshake, TransportState};
use hermes_relay_protocol::pkce::sign_gw_auth_pop;
use hermes_relay_protocol::prologue::{encode_prologue, PrologueFields};
use hermes_relay_protocol::wire::{
    clamp_agent_version, control_command::Command, decode_auth_ack_v2_frame,
    encode_auth_hello_v2_frame, negotiate_transport_profile, tunnel_frame::Body, ConnectAck,
    NoiseData, SessionCredit, SignedEnvelope, TunnelFrame, TRANSPORT_PROFILE_V1,
    TRANSPORT_PROFILE_V2,
};
use hermes_relay_protocol::spki::{decode_spki_pin_sha256, spki_sha256_digest};
use hermes_relay_protocol::{AEAD_TAG_LEN, MAX_NOISE_PLAINTEXT_LEN, PROTOCOL_VERSION};
use prost::Message;
use rand_core::{OsRng, RngCore};
use tokio::sync::{mpsc, oneshot, watch, Notify, RwLock, Semaphore};
use tokio_tungstenite::tungstenite::Message as WsMessage;
use tokio_tungstenite::Connector;
use tracing::{error, info, warn};

use crate::guard::{probe_hermes_gateway_status, validate_loopback_target, CookieJarMap};
use crate::health::{HealthTriggerReason, TunnelHealthMonitor};
use crate::identity::{RevokedDeviceRecord, SidecarIdentity, SidecarStateStore};
use crate::mux::{
    fair_low_channel, PrioritizedMuxSender, StreamDispatchTable, YamuxFrame, YamuxParser,
    FAIR_LOW_PER_STREAM_CAP, YAMUX_FLAG_FIN, YAMUX_FLAG_RST, YAMUX_FLAG_SYN, YAMUX_TYPE_DATA,
    YAMUX_TYPE_PING,
};
use crate::policy::{ProbeMethod, ProbeMode, SidecarRuntimePolicy};
use crate::proxy::run_substream_handler_with_cancel;
use crate::standby::{
    jittered_standby_backoff, StandbyKeepAliveClient, StandbyPollResult, StandbyReason,
    DEFAULT_STANDBY_ERROR_BACKOFF_BASE_MS, DEFAULT_STANDBY_LEGACY_FALLBACK_BASE_MS,
    DEFAULT_STANDBY_POLL_TIMEOUT,
};
use crate::telemetry::{DiagnosticContext, SharedRuntimeDiag, SidecarTelemetryCollector};
use crate::tuf::{TufError, TufVerifier};

const CLIENT_CREDIT_WINDOW: u64 = 65_536;
const CLIENT_CREDIT_WAIT_ABORT: std::time::Duration = std::time::Duration::from_secs(60);
const MAX_CTRL_PENDING: usize = 4_096;
const MAX_SESSION_SEND_CREDIT_CAP: i64 = 4 * 1024 * 1024;
const UPLINK_CREDIT_TAIL_FLUSH_MS: u64 = 35;
pub const DEFAULT_IDLE_HEARTBEAT_MS: u64 = 10_000;
const DEFAULT_CP_HTTP_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);
const ON_DEMAND_SYNC_HTTP_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(8);
const ON_DEMAND_SYNC_TOTAL_BUDGET: std::time::Duration = std::time::Duration::from_secs(10);
const ON_DEMAND_SYNC_FAILURE_COOLDOWN: std::time::Duration = std::time::Duration::from_secs(3);
const GATEWAY_TOKEN_UNSUPPORTED_COOLDOWN: std::time::Duration = std::time::Duration::from_secs(300);
const GATEWAY_TOKEN_FAILURE_BACKOFF: std::time::Duration = std::time::Duration::from_secs(3);
const GATEWAY_TOKEN_REFRESH_MARGIN_SECS: u64 = 120;

/// Computes the proportional credit reserve dedicated to `ctrl_mux` + `high_rx`, ensuring
/// `low_rx` always retains headroom even when a legacy POP grants a tiny 16–32 KiB window.
pub fn compute_high_reserve(observed_window: u64) -> u64 {
    if observed_window == 0 {
        return 0;
    }
    (observed_window / 4)
        .clamp(4 * 1024, 64 * 1024)
        .min(observed_window / 2)
}

#[derive(Debug)]
struct CreditFlowTracker {
    observed_window: u64,
    cwnd_bytes: u64,
    delivery_samples_ring: VecDeque<f64>,
    last_credit_at: Option<tokio::time::Instant>,
    pending_sample_bytes: u64,
    sent_bytes_total: u64,
    acked_bytes_total: u64,
    send_milestones: VecDeque<(tokio::time::Instant, u64)>,
    min_rtt_sec: Option<f64>,
    app_limited: bool,
    sample_app_limited: bool,
}

impl CreditFlowTracker {
    const INITIAL_SLOW_START_CWND: u64 = 96 * 1024;
    const BTLBW_WINDOW_SAMPLES: usize = 6;

    fn new(initial_window: u64) -> Self {
        let base_headroom = initial_window.saturating_sub(compute_high_reserve(initial_window));
        Self {
            observed_window: initial_window,
            cwnd_bytes: base_headroom.min(Self::INITIAL_SLOW_START_CWND).max(48 * 1024),
            delivery_samples_ring: VecDeque::with_capacity(Self::BTLBW_WINDOW_SAMPLES),
            last_credit_at: None,
            pending_sample_bytes: 0,
            sent_bytes_total: 0,
            acked_bytes_total: 0,
            send_milestones: VecDeque::with_capacity(64),
            min_rtt_sec: None,
            app_limited: false,
            sample_app_limited: false,
        }
    }

    fn on_bytes_sent(&mut self, wire_bytes: u64, now: tokio::time::Instant) {
        self.app_limited = false;
        if wire_bytes == 0 {
            return;
        }
        self.sent_bytes_total = self.sent_bytes_total.saturating_add(wire_bytes);
        if self.send_milestones.len() >= 64 {
            self.send_milestones.pop_front();
        }
        self.send_milestones.push_back((now, self.sent_bytes_total));
    }

    fn mark_app_limited(&mut self) {
        if self.sent_bytes_total > 0 || self.pending_sample_bytes > 0 {
            self.app_limited = true;
            self.sample_app_limited = true;
        }
    }

    fn btl_bw_bytes_per_sec(&self) -> f64 {
        self.delivery_samples_ring
            .iter()
            .copied()
            .fold(0.0_f64, f64::max)
    }

    fn on_credit_received(
        &mut self,
        delta_bytes: u64,
        new_credit: i64,
        now: tokio::time::Instant,
    ) {
        if new_credit > 0 {
            self.observed_window = self.observed_window.max(new_credit as u64);
        }
        if delta_bytes == 0 {
            return;
        }
        self.acked_bytes_total = self.acked_bytes_total.saturating_add(delta_bytes);
        let mut latest_matched_sent: Option<tokio::time::Instant> = None;
        while let Some(&(sent_at, milestone)) = self.send_milestones.front() {
            if milestone <= self.acked_bytes_total {
                self.send_milestones.pop_front();
                latest_matched_sent = Some(sent_at);
            } else {
                break;
            }
        }
        if let Some(sent_at) = latest_matched_sent {
            let rtt_sec = now.saturating_duration_since(sent_at).as_secs_f64();
            if (0.001..=5.0).contains(&rtt_sec) {
                self.min_rtt_sec = Some(self.min_rtt_sec.map_or(rtt_sec, |prev| prev.min(rtt_sec)));
            }
        }

        let base_headroom = self
            .observed_window
            .saturating_sub(compute_high_reserve(self.observed_window));
        let mut instant_sample_rate: Option<f64> = None;
        let mut was_app_limited = self.sample_app_limited;

        if let Some(prev) = self.last_credit_at {
            let dt = now.saturating_duration_since(prev).as_secs_f64();
            if dt > 1.0 {
                // Idle gap: reset anchor so idle time never poisons delivery rate.
                self.pending_sample_bytes = 0;
                self.last_credit_at = Some(now);
                self.sample_app_limited = self.app_limited;
            } else {
                let total_bytes = self.pending_sample_bytes.saturating_add(delta_bytes);
                if dt >= 0.100 && total_bytes >= 64 * 1024 {
                    self.pending_sample_bytes = 0;
                    self.last_credit_at = Some(now);
                    was_app_limited = self.sample_app_limited;
                    self.sample_app_limited = self.app_limited;
                    instant_sample_rate = Some(total_bytes as f64 / dt);
                } else {
                    self.pending_sample_bytes = total_bytes;
                }
            }
        } else {
            self.last_credit_at = Some(now);
            self.sample_app_limited = self.app_limited;
        }

        if let Some(sample_rate) = instant_sample_rate {
            let accept_sample = !was_app_limited
                || (!self.delivery_samples_ring.is_empty()
                    && sample_rate > self.btl_bw_bytes_per_sec());
            if accept_sample {
                if self.delivery_samples_ring.len() >= Self::BTLBW_WINDOW_SAMPLES {
                    self.delivery_samples_ring.pop_front();
                }
                self.delivery_samples_ring.push_back(sample_rate);
            }
        }

        // Slow-start ramp: before the first >=64 KiB delivery sample arrives, cap pre-sample growth
        // at 128 KiB so a slow WAN cannot be flooded past ~250ms on cold start. Once bandwidth
        // estimation is active, ramp freely up to full base_headroom.
        let pre_sample_cap = base_headroom.min(128 * 1024);
        let cwnd_ceiling = if self.delivery_samples_ring.is_empty() {
            pre_sample_cap.max(Self::INITIAL_SLOW_START_CWND)
        } else {
            base_headroom.max(Self::INITIAL_SLOW_START_CWND)
        };
        self.cwnd_bytes = self
            .cwnd_bytes
            .saturating_add(delta_bytes)
            .min(cwnd_ceiling);
    }

    /// Returns `(low_allowed_wire_bytes, high_reserve, base_low_headroom)`.
    ///
    /// Combines TCP slow-start (`96 KiB` initial cwnd) with a BBR-style windowed-max bottleneck
    /// bandwidth filter (`btl_bw_bytes_per_sec` over the last 6 non-app-limited `>= 64 KiB` credit batches)
    /// and measured min-RTT BDP sizing so high-RTT WAN links keep the pipe full while capping queue bloat.
    fn low_allowed_bytes(&self, current_credit: i64, effective_bps: u64) -> (u64, u64, u64) {
        let cur = current_credit.max(0) as u64;
        let win = self.observed_window.max(cur);
        let high_reserve = compute_high_reserve(win);
        let base_headroom = win.saturating_sub(high_reserve);
        let effective_bytes_per_sec = (effective_bps as f64) / 8.0;
        let btl_bw = self.btl_bw_bytes_per_sec();
        let wan_is_bottleneck = effective_bytes_per_sec > 0.0
            && !self.delivery_samples_ring.is_empty()
            && btl_bw > 0.0
            && btl_bw < effective_bytes_per_sec * 0.50;
        let max_low_inflight = if wan_is_bottleneck {
            let target_window_sec = match self.min_rtt_sec {
                Some(min_rtt) => (min_rtt * 1.15).clamp(0.12, 0.50),
                None => 0.12,
            };
            let floor_bytes = if self.min_rtt_sec.is_some_and(|r| r >= 0.15) {
                64.0 * 1024.0
            } else {
                48.0 * 1024.0
            };
            let wan_cap =
                (btl_bw * target_window_sec).clamp(floor_bytes, base_headroom as f64) as u64;
            base_headroom.min(wan_cap)
        } else {
            base_headroom.min(self.cwnd_bytes)
        };
        let in_flight = win.saturating_sub(cur);
        let low_allowed = max_low_inflight
            .saturating_sub(in_flight)
            .min(cur.saturating_sub(high_reserve));
        (low_allowed, high_reserve, base_headroom)
    }
}

fn saturating_add_send_credit(send_credit: &AtomicI64, delta: u64, cap: i64) -> (u64, i64) {
    let clamped_delta = delta.min(cap as u64) as i64;
    let mut cur = send_credit.load(Ordering::Acquire);
    loop {
        let base = cur.max(0);
        let next = base.saturating_add(clamped_delta).min(cap);
        match send_credit.compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => return (next.saturating_sub(base) as u64, next),
            Err(actual) => cur = actual,
        }
    }
}

fn try_reserve_credit(send_credit: &AtomicI64, needed: i64) -> bool {
    if needed <= 0 {
        return true;
    }
    let mut cur = send_credit.load(Ordering::Acquire);
    loop {
        if cur < needed {
            return false;
        }
        match send_credit.compare_exchange_weak(
            cur,
            cur - needed,
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(_) => return true,
            Err(actual) => cur = actual,
        }
    }
}

const YAMUX_HEADER_LEN: usize = 12;

fn plan_yamux_chunk_wire_bytes(
    yf: &YamuxFrame,
    avail_wire: u64,
    chunk_limit: usize,
    min_data_floor: usize,
) -> Option<usize> {
    let min_wire = (YAMUX_HEADER_LEN + AEAD_TAG_LEN) as u64;
    if avail_wire < min_wire {
        return None;
    }
    if yf.frame_type != YAMUX_TYPE_DATA || yf.data.is_empty() {
        return Some(YAMUX_HEADER_LEN + AEAD_TAG_LEN);
    }
    let max_data = ((avail_wire as usize) - YAMUX_HEADER_LEN - AEAD_TAG_LEN)
        .min(chunk_limit.saturating_sub(YAMUX_HEADER_LEN));
    if max_data == 0 {
        return None;
    }
    if yf.data.len() <= max_data {
        Some(YAMUX_HEADER_LEN + yf.data.len() + AEAD_TAG_LEN)
    } else if max_data >= min_data_floor.max(1) {
        Some(YAMUX_HEADER_LEN + max_data + AEAD_TAG_LEN)
    } else {
        None
    }
}

/// Attempts to carve a complete, self-contained `YamuxFrame` from `pending` that fits within
/// both `avail_wire` credit bytes and `chunk_limit` Noise plaintext bytes.
/// Splitting `YAMUX_TYPE_DATA` at valid Yamux frame boundaries ensures `ctrl`/`high` can
/// preempt `low` at any time without ever interleaving mid-Yamux-frame bytes.
fn take_yamux_chunk(
    pending: &mut Option<YamuxFrame>,
    avail_wire: u64,
    chunk_limit: usize,
    min_data_floor: usize,
) -> Option<(YamuxFrame, usize)> {
    let yf = pending.as_mut()?;
    let min_wire = (YAMUX_HEADER_LEN + AEAD_TAG_LEN) as u64;
    if avail_wire < min_wire {
        return None;
    }
    if yf.frame_type != YAMUX_TYPE_DATA || yf.data.is_empty() {
        let taken = pending.take()?;
        return Some((taken, YAMUX_HEADER_LEN + AEAD_TAG_LEN));
    }

    let max_data = ((avail_wire as usize) - YAMUX_HEADER_LEN - AEAD_TAG_LEN)
        .min(chunk_limit.saturating_sub(YAMUX_HEADER_LEN));
    if max_data == 0 {
        return None;
    }

    if yf.data.len() <= max_data {
        let taken = pending.take()?;
        let wire_bytes = YAMUX_HEADER_LEN + taken.data.len() + AEAD_TAG_LEN;
        return Some((taken, wire_bytes));
    }

    if max_data >= min_data_floor.max(1) {
        let send_data = yf.data.split_to(max_data);
        let send_flags = yf.flags & !YAMUX_FLAG_FIN;
        yf.flags &= !YAMUX_FLAG_SYN;
        yf.length = yf.data.len() as u32;
        let wire_bytes = YAMUX_HEADER_LEN + send_data.len() + AEAD_TAG_LEN;
        let chunk_yf = YamuxFrame {
            frame_type: YAMUX_TYPE_DATA,
            flags: send_flags,
            stream_id: yf.stream_id,
            length: send_data.len() as u32,
            data: send_data,
        };
        return Some((chunk_yf, wire_bytes));
    }

    None
}

struct ActiveClientGuard(Arc<AtomicUsize>);

impl ActiveClientGuard {
    fn new(counter: Arc<AtomicUsize>) -> Self {
        counter.fetch_add(1, Ordering::AcqRel);
        Self(counter)
    }
}

impl Drop for ActiveClientGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}
pub const DEFAULT_IDLE_BLACKHOLE_TIMEOUT_MS: u64 = 30_000;
pub const ACTIVE_HEARTBEAT_MS: u64 = 3_000;
pub const ACTIVE_BLACKHOLE_TIMEOUT_MS: u64 = 12_000;

fn next_random_u64() -> u64 {
    OsRng.next_u64()
}

fn is_terminal_close_reason(reason: &str) -> bool {
    reason.starts_with("terminal_close:")
}

pub fn is_tunnel_active(
    has_active_streams: bool,
    last_data_activity_ms: u64,
    now_ms_val: u64,
) -> bool {
    is_tunnel_active_with_grace(has_active_streams, last_data_activity_ms, now_ms_val, 30_000)
}

pub fn is_tunnel_active_with_grace(
    has_active_streams: bool,
    last_data_activity_ms: u64,
    now_ms_val: u64,
    grace_window_ms: u64,
) -> bool {
    has_active_streams
        || (last_data_activity_ms != u64::MAX
            && last_data_activity_ms > 0
            && now_ms_val.saturating_sub(last_data_activity_ms) < grace_window_ms)
}

fn elapsed_ms_since(origin: tokio::time::Instant) -> u64 {
    (tokio::time::Instant::now().saturating_duration_since(origin).as_millis() as u64).max(1)
}

pub fn probe_ws_url(host: &str, port: u16, use_tls: bool) -> String {
    let url_host = crate::tuf::format_url_host(host);
    let scheme = if use_tls { "wss" } else { "ws" };
    format!("{scheme}://{url_host}:{port}/")
}

pub fn effective_heartbeat_timings(base_hb_ms: u64, base_bh_ms: u64, is_active: bool) -> (u64, u64) {
    if base_hb_ms == 0 {
        return (0, base_bh_ms);
    }
    if base_hb_ms < 5_000 {
        return (base_hb_ms, base_bh_ms);
    }
    if is_active {
        let active_bh = if base_bh_ms > 0 {
            base_bh_ms.min(ACTIVE_BLACKHOLE_TIMEOUT_MS)
        } else {
            0
        };
        (ACTIVE_HEARTBEAT_MS, active_bh)
    } else {
        (base_hb_ms, base_bh_ms)
    }
}

pub fn migration_jitter_delay_ms(jitter_max_ms: u32, deadline_sec: u32) -> u64 {
    if jitter_max_ms == 0 {
        return 0;
    }
    let cap_ms = if deadline_sec > 0 {
        (jitter_max_ms as u64).min((deadline_sec as u64).saturating_mul(1000) / 2)
    } else {
        (jitter_max_ms as u64).min(30_000)
    };
    if cap_ms == 0 {
        0
    } else {
        next_random_u64() % (cap_ms + 1)
    }
}

pub fn effective_heartbeat_timings_with_policy(
    policy: &SidecarRuntimePolicy,
    hb_override_ms: u64,
    bh_override_ms: u64,
    is_active: bool,
) -> (u64, u64, bool) {
    if hb_override_ms > 0 || bh_override_ms > 0 {
        let (hb, bh) = effective_heartbeat_timings(hb_override_ms, bh_override_ms, is_active);
        return (hb, bh, hb >= 5_000 && policy.suppress_heartbeat_on_traffic);
    }
    if is_active {
        (
            policy.active_heartbeat_ms,
            policy.active_blackhole_timeout_ms,
            policy.suppress_heartbeat_on_traffic,
        )
    } else {
        (
            policy.idle_heartbeat_ms,
            policy.idle_blackhole_timeout_ms,
            policy.suppress_heartbeat_on_traffic,
        )
    }
}

fn jitter_pct_interval_ms(base_ms: u64, jitter_pct: u8) -> u64 {
    if base_ms == 0 || jitter_pct == 0 || base_ms < 5_000 {
        return base_ms;
    }
    let pct = jitter_pct.min(50) as u64;
    let span = pct.saturating_mul(20);
    let base_min = 1000u64.saturating_sub(pct.saturating_mul(10));
    let factor = base_min + (next_random_u64() % (span + 1));
    (base_ms.saturating_mul(factor) / 1000).max(1_000)
}

fn jitter_secs_with_pct(base_secs: u64, jitter_pct: u8) -> u64 {
    if base_secs == 0 || jitter_pct == 0 {
        return base_secs;
    }
    let pct = jitter_pct.min(50) as u64;
    let span = pct.saturating_mul(20);
    let base_min = 1000u64.saturating_sub(pct.saturating_mul(10));
    let factor = base_min + (next_random_u64() % (span + 1));
    (base_secs.saturating_mul(factor) / 1000).max(1)
}

pub fn next_jittered_backoff_ms(attempt: u32) -> u64 {
    next_jittered_backoff_ms_with_policy(&SidecarRuntimePolicy::local_fallback(), attempt)
}

pub fn next_jittered_backoff_ms_with_policy(policy: &SidecarRuntimePolicy, attempt: u32) -> u64 {
    let sched = &policy.reconnect_backoff_schedule_ms;
    let idx = (attempt as usize).min(sched.len().saturating_sub(1));
    let base_ms = sched.get(idx).copied().unwrap_or(15_000);
    let pct = policy.reconnect_jitter_pct.min(50) as u64;
    if pct == 0 {
        return base_ms.max(250);
    }
    let span = pct.saturating_mul(20);
    let base_min = 1000u64.saturating_sub(pct.saturating_mul(10));
    let factor = base_min + (next_random_u64() % (span + 1));
    (base_ms.saturating_mul(factor) / 1000).max(250)
}

pub fn next_jittered_max_session_secs() -> u64 {
    next_jittered_max_session_secs_with_policy(&SidecarRuntimePolicy::local_fallback())
}

pub fn next_jittered_max_session_secs_with_policy(policy: &SidecarRuntimePolicy) -> u64 {
    let max_sec = policy.max_session_sec.max(60);
    let jitter = policy.max_session_jitter_sec.min(max_sec.saturating_sub(60));
    if jitter <= 60 {
        return max_sec;
    }
    max_sec.saturating_sub(60 + (next_random_u64() % (jitter.saturating_sub(59).max(1))))
}

fn extract_ticket_max_session_secs(ticket_bytes: &[u8]) -> Option<u64> {
    let env: serde_json::Value = serde_json::from_slice(ticket_bytes).ok()?;
    let payload_arr = env.get("payload_bytes")?.as_array()?;
    let raw: Vec<u8> = payload_arr
        .iter()
        .filter_map(|v| v.as_u64().and_then(|n| u8::try_from(n).ok()))
        .collect();
    let payload: serde_json::Value = serde_json::from_slice(&raw).ok()?;
    payload.get("max_session_sec")?.as_u64()
}

pub fn verify_spki_pin_against_der(cert_der: &[u8], expected_pin_b64: &str) -> Result<(), &'static str> {
    let expected = decode_spki_pin_sha256(expected_pin_b64).ok_or("INVALID_SPKI_PIN")?;
    let actual = spki_sha256_digest(cert_der).ok_or("BAD_CERT_SPKI")?;
    if actual != expected {
        return Err("SPKI_PIN_MISMATCH");
    }
    Ok(())
}

#[derive(Debug)]
struct SpkiPinnedServerCertVerifier {
    inner: Arc<dyn rustls::client::danger::ServerCertVerifier>,
    expected_pin_b64: String,
}

impl rustls::client::danger::ServerCertVerifier for SpkiPinnedServerCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &rustls::pki_types::CertificateDer<'_>,
        intermediates: &[rustls::pki_types::CertificateDer<'_>],
        server_name: &rustls::pki_types::ServerName<'_>,
        ocsp_response: &[u8],
        now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        self.inner
            .verify_server_cert(end_entity, intermediates, server_name, ocsp_response, now)?;
        match verify_spki_pin_against_der(end_entity.as_ref(), &self.expected_pin_b64) {
            Ok(()) => Ok(rustls::client::danger::ServerCertVerified::assertion()),
            Err("BAD_CERT_SPKI") => Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::BadEncoding,
            )),
            Err(_) => Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::ApplicationVerificationFailure,
            )),
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

pub fn build_tls_client_config(
    expected_pin: Option<&str>,
    allow_resumption: bool,
) -> Result<rustls::ClientConfig, Box<dyn std::error::Error + Send + Sync>> {
    build_tls_client_config_with_extra_root(expected_pin, allow_resumption, None)
}

pub fn build_tls_client_config_with_extra_root(
    expected_pin: Option<&str>,
    allow_resumption: bool,
    extra_root_ca_der: Option<&[u8]>,
) -> Result<rustls::ClientConfig, Box<dyn std::error::Error + Send + Sync>> {
    build_tls_client_config_with_alpn(expected_pin, allow_resumption, extra_root_ca_der, false)
}

pub fn build_tls_client_config_with_alpn(
    expected_pin: Option<&str>,
    allow_resumption: bool,
    extra_root_ca_der: Option<&[u8]>,
    http1_only: bool,
) -> Result<rustls::ClientConfig, Box<dyn std::error::Error + Send + Sync>> {
    let mut root_store = rustls::RootCertStore::empty();
    root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    if let Some(ca_der) = extra_root_ca_der {
        root_store.add(rustls::pki_types::CertificateDer::from(ca_der.to_vec()))?;
    }
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut tls_cfg = if let Some(pin) = expected_pin.map(str::trim).filter(|s| !s.is_empty()) {
        let _ = decode_spki_pin_sha256(pin).ok_or("invalid spki_pin_sha256 in PopManifest")?;
        let webpki = rustls::client::WebPkiServerVerifier::builder_with_provider(
            Arc::new(root_store),
            Arc::clone(&provider),
        )
        .build()?;
        let verifier = Arc::new(SpkiPinnedServerCertVerifier {
            inner: webpki,
            expected_pin_b64: pin.to_string(),
        });
        rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()?
            .dangerous()
            .with_custom_certificate_verifier(verifier)
            .with_no_client_auth()
    } else {
        rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()?
            .with_root_certificates(root_store)
            .with_no_client_auth()
    };
    if !allow_resumption {
        tls_cfg.resumption = rustls::client::Resumption::disabled();
    }
    if http1_only {
        tls_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    }
    Ok(tls_cfg)
}

#[derive(Debug, Clone)]
pub enum SidecarEvent {
    Authenticated { pop_id: String },
    ClientConnected { client_id: String, client_pub_key: [u8; 32] },
    ClientRevoked { client_pub_key: [u8; 32] },
    PingSample { ok: bool, rtt_ms: Option<u32> },
    PolicyUpdated { policy: SidecarRuntimePolicy },
    ReprobeNowRequested { reason: String, target_pop_ids: Vec<String>, jitter_max_ms: u32 },
    MigrateRequested { target_pop_id: String, deadline_sec: u32, jitter_max_ms: u32 },
    PendingMigrateEnvelope { envelope: SignedEnvelope, target_pop_id: String },
    ForceReconnectRequested { jitter_max_ms: u32 },
    Disconnected { reason: String },
}

#[derive(Clone)]
pub struct SidecarConfig {
    pub instance_id: String,
    pub pop_ws_url: String,
    pub pop_ticket: Vec<u8>,
    pub gateway_addr: SocketAddr,
    pub identity: Arc<SidecarIdentity>,
    pub state_store: Arc<SidecarStateStore>,
    pub root_verifying_key: VerifyingKey,
    pub initial_manifest: Option<SignedEnvelope>,
    pub control_plane_url: Option<String>,
    pub gateway_token: Option<String>,
}

enum ClientSessionState {
    AwaitingMsg1 {
        expected_client_pub_key: [u8; 32],
        handshake: ResponderHandshake,
        pending_send_credit: i64,
        credit_announced: bool,
    },
    Active {
        client_pub_key: [u8; 32],
        inbound_tx: mpsc::Sender<Vec<u8>>,
        mux: PrioritizedMuxSender,
        streams: Arc<StreamDispatchTable>,
        send_credit: Arc<AtomicI64>,
        send_credit_notify: Arc<Notify>,
        credit_tracker: Arc<Mutex<CreditFlowTracker>>,
    },
}

fn teardown_session_state(state: ClientSessionState) {
    if let ClientSessionState::Active {
        streams,
        send_credit_notify,
        ..
    } = state
    {
        streams.clear();
        send_credit_notify.notify_waiters();
    }
}

pub struct SidecarHandle {
    shutdown_tx: Mutex<Option<oneshot::Sender<()>>>,
    events_rx: Mutex<Option<mpsc::UnboundedReceiver<SidecarEvent>>>,
    ready: Arc<AtomicBool>,
    latest_median_rtt_ms: Arc<AtomicU32>,
    negotiated_transport_profile: Arc<AtomicU32>,
    pop_agent_version: Arc<Mutex<Option<String>>>,
    sessions: Arc<RwLock<HashMap<String, ClientSessionState>>>,
}

impl SidecarHandle {
    pub fn is_ready(&self) -> bool {
        self.ready.load(Ordering::Relaxed)
    }

    pub fn negotiated_transport_profile(&self) -> u32 {
        self.negotiated_transport_profile.load(Ordering::Acquire)
    }

    pub fn pop_agent_version(&self) -> Option<String> {
        self.pop_agent_version
            .lock()
            .expect("pop_agent_version mutex")
            .clone()
    }

    pub fn current_median_rtt_ms(&self) -> Option<u32> {
        let v = self.latest_median_rtt_ms.load(Ordering::Relaxed);
        (v > 0).then_some(v)
    }

    pub async fn active_streams_count(&self) -> usize {
        let map = self.sessions.read().await;
        map.values()
            .map(|st| match st {
                ClientSessionState::Active { streams, .. } => streams.active_count(),
                ClientSessionState::AwaitingMsg1 { .. } => 0,
            })
            .sum()
    }

    pub async fn has_active_streams(&self) -> bool {
        self.active_streams_count().await > 0
    }

    pub fn take_events_rx(&self) -> Option<mpsc::UnboundedReceiver<SidecarEvent>> {
        self.events_rx.lock().expect("events_rx").take()
    }

    pub fn shutdown(&self) {
        if let Some(tx) = self.shutdown_tx.lock().expect("shutdown").take() {
            let _ = tx.send(());
        }
    }
}

pub async fn start_sidecar(config: SidecarConfig) -> Result<SidecarHandle, Box<dyn std::error::Error + Send + Sync>> {
    start_sidecar_with_heartbeat(config, 0, 0).await
}

pub async fn start_sidecar_with_extra_root(
    config: SidecarConfig,
    extra_root_ca_der: Option<Vec<u8>>,
) -> Result<SidecarHandle, Box<dyn std::error::Error + Send + Sync>> {
    start_sidecar_with_heartbeat_and_extra_root(config, 0, 0, extra_root_ca_der).await
}

pub async fn start_sidecar_with_heartbeat(
    config: SidecarConfig,
    heartbeat_interval_ms: u64,
    blackhole_timeout_ms: u64,
) -> Result<SidecarHandle, Box<dyn std::error::Error + Send + Sync>> {
    start_sidecar_with_heartbeat_and_extra_root(
        config,
        heartbeat_interval_ms,
        blackhole_timeout_ms,
        None,
    )
    .await
}

pub async fn start_sidecar_with_heartbeat_and_extra_root(
    config: SidecarConfig,
    heartbeat_interval_ms: u64,
    blackhole_timeout_ms: u64,
    extra_root_ca_der: Option<Vec<u8>>,
) -> Result<SidecarHandle, Box<dyn std::error::Error + Send + Sync>> {
    let (_tx, rx) = watch::channel(SidecarRuntimePolicy::local_fallback());
    start_sidecar_with_policy(
        config,
        rx,
        heartbeat_interval_ms,
        blackhole_timeout_ms,
        extra_root_ca_der,
        None,
    )
    .await
}

pub async fn start_sidecar_with_policy(
    config: SidecarConfig,
    policy_rx: watch::Receiver<SidecarRuntimePolicy>,
    heartbeat_interval_ms: u64,
    blackhole_timeout_ms: u64,
    extra_root_ca_der: Option<Vec<u8>>,
    telemetry: Option<Arc<SidecarTelemetryCollector>>,
) -> Result<SidecarHandle, Box<dyn std::error::Error + Send + Sync>> {
    start_sidecar_with_policy_and_cookies(
        config,
        policy_rx,
        heartbeat_interval_ms,
        blackhole_timeout_ms,
        extra_root_ca_der,
        telemetry,
        Arc::new(CookieJarMap::default()),
    )
    .await
}

pub async fn start_sidecar_with_policy_and_cookies(
    config: SidecarConfig,
    policy_rx: watch::Receiver<SidecarRuntimePolicy>,
    heartbeat_interval_ms: u64,
    blackhole_timeout_ms: u64,
    extra_root_ca_der: Option<Vec<u8>>,
    telemetry: Option<Arc<SidecarTelemetryCollector>>,
    cookie_jars: Arc<CookieJarMap>,
) -> Result<SidecarHandle, Box<dyn std::error::Error + Send + Sync>> {
    let token_provider = config.control_plane_url.as_ref().map(|cp_url| {
        Arc::new(GatewayTokenProvider::new(
            cp_url.clone(),
            config.instance_id.clone(),
            Arc::clone(&config.identity),
            config.gateway_token.clone(),
        ))
    });
    start_sidecar_with_policy_cookies_and_auth(
        config,
        policy_rx,
        heartbeat_interval_ms,
        blackhole_timeout_ms,
        extra_root_ca_der,
        telemetry,
        cookie_jars,
        token_provider,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn start_sidecar_with_policy_cookies_and_auth(
    config: SidecarConfig,
    mut policy_rx: watch::Receiver<SidecarRuntimePolicy>,
    heartbeat_interval_ms: u64,
    blackhole_timeout_ms: u64,
    extra_root_ca_der: Option<Vec<u8>>,
    telemetry: Option<Arc<SidecarTelemetryCollector>>,
    cookie_jars: Arc<CookieJarMap>,
    token_provider: Option<Arc<GatewayTokenProvider>>,
) -> Result<SidecarHandle, Box<dyn std::error::Error + Send + Sync>> {
    let _ = rustls::crypto::ring::default_provider().install_default();
    validate_loopback_target(config.gateway_addr)?;
    let (pop_use_tls, pop_host_only, pop_port, normalized_pop_ws_url) =
        parse_pop_ws_url_for_auth(&config.pop_ws_url)?;

    let mut anti_rollback = config.state_store.load_anti_rollback()?;
    let keyring = parse_env_root_keyring();
    verify_or_pin_root_vk_with_keyring(&mut anti_rollback, &config.root_verifying_key, &keyring)?;
    let mut tuf = TufVerifier::new(
        config.root_verifying_key,
        config.instance_id.clone(),
        config.identity.noise_static_pub_bytes(),
        anti_rollback,
    )
    .with_root_keyring(keyring);
    if let Some(env) = &config.initial_manifest {
        tuf.load_bootstrap_manifest(env, now_ms())?;
    }
    if !pop_use_tls
        && !crate::tuf::is_loopback_host(&pop_host_only)
        && (pop_port == 443 || !tuf.ws_url_allows_plaintext(&normalized_pop_ws_url))
    {
        return Err(
            "non-loopback pop_ws_url must use wss:// (plaintext ws:// not authorized by signed PopManifest)"
                .into(),
        );
    }
    let probe = probe_hermes_gateway_status(config.gateway_addr).await?;
    info!(?probe, "verified local Hermes Gateway via /api/status");
    config.state_store.save_anti_rollback(tuf.anti_rollback_state())?;
    let expected_pin = tuf
        .pop_pin_for_ws_url(&normalized_pop_ws_url)
        .map(str::to_string);

    let (ws_stream, _) = if pop_use_tls {
        let tls_cfg = build_tls_client_config_with_extra_root(
            expected_pin.as_deref(),
            true,
            extra_root_ca_der.as_deref(),
        )?;
        let (stream, resp) = tokio_tungstenite::connect_async_tls_with_config(
            &normalized_pop_ws_url,
            None,
            true,
            Some(Connector::Rustls(Arc::new(tls_cfg))),
        )
        .await?;
        (stream, resp)
    } else {
        tokio_tungstenite::connect_async_with_config(&normalized_pop_ws_url, None, true).await?
    };
    let (mut ws_tx, mut ws_rx) = ws_stream.split();

    // Send first-frame binary AUTH_HELLO with Part B hop capability advertisement
    let advertised_agent_version = format!("sidecar/{}", env!("CARGO_PKG_VERSION"));
    let hello_bytes = encode_auth_hello_v2_frame(
        config.pop_ticket.clone(),
        TRANSPORT_PROFILE_V2,
        &advertised_agent_version,
    );
    ws_tx.send(WsMessage::Binary(hello_bytes)).await?;

    let (ctrl_out_tx, mut ctrl_out_rx) = mpsc::channel::<TunnelFrame>(256);
    let (data_out_tx, mut data_out_rx) = mpsc::channel::<TunnelFrame>(256);
    let (events_tx, events_rx) = mpsc::unbounded_channel::<SidecarEvent>();
    let (shutdown_tx, mut shutdown_rx) = oneshot::channel::<()>();
    let ready = Arc::new(AtomicBool::new(false));
    let ready_clone = Arc::clone(&ready);
    let latest_median_rtt_ms = Arc::new(AtomicU32::new(0));
    let latest_median_rtt_clone = Arc::clone(&latest_median_rtt_ms);
    let negotiated_transport_profile = Arc::new(AtomicU32::new(TRANSPORT_PROFILE_V1));
    let negotiated_transport_profile_clone = Arc::clone(&negotiated_transport_profile);
    let pop_agent_version: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
    let pop_agent_version_clone = Arc::clone(&pop_agent_version);

    let sessions: Arc<RwLock<HashMap<String, ClientSessionState>>> =
        Arc::new(RwLock::new(HashMap::new()));
    let sessions_handle = Arc::clone(&sessions);
    let active_clients_count = Arc::new(AtomicUsize::new(0));
    let authorized: Arc<RwLock<HashSet<[u8; 32]>>> = Arc::new(RwLock::new(
        config.state_store.load_authorized_clients()?,
    ));
    let revoked_hex: Arc<RwLock<HashSet<String>>> = Arc::new(RwLock::new(
        config
            .state_store
            .load_revoked_devices()?
            .into_iter()
            .map(|r| r.client_pub_key_hex.to_ascii_lowercase())
            .collect(),
    ));
    if let Some(ref cp_url) = config.control_plane_url {
        if let Err(e) = sync_authorized_devices_from_cp_with_auth(
            cp_url,
            &config.instance_id,
            token_provider.as_deref(),
            config.gateway_token.as_deref(),
            &config.state_store,
            &authorized,
            &revoked_hex,
            DEFAULT_CP_HTTP_TIMEOUT,
        )
        .await
        {
            warn!(error = %e, "initial authorized devices sync failed; using local cache");
        }
    }

    let throttled_state = Arc::new(Mutex::new((false, None::<u32>, None::<u32>)));
    let low_pace_bps = Arc::new(AtomicU64::new(0));
    let time_origin = tokio::time::Instant::now();
    let last_data_activity_ms = Arc::new(AtomicU64::new(u64::MAX));
    let last_data_writer = Arc::clone(&last_data_activity_ms);

    let writer_task = tokio::spawn(async move {
        loop {
            tokio::select! {
                biased;
                ctrl = ctrl_out_rx.recv() => {
                    match ctrl {
                        Some(frame) => {
                            if ws_tx.send(WsMessage::Binary(frame.encode_to_vec())).await.is_err() {
                                break;
                            }
                        }
                        None => break,
                    }
                }
                data = data_out_rx.recv() => {
                    match data {
                        Some(frame) => {
                            last_data_writer.store(elapsed_ms_since(time_origin), Ordering::Relaxed);
                            if ws_tx.send(WsMessage::Binary(frame.encode_to_vec())).await.is_err() {
                                break;
                            }
                        }
                        None => break,
                    }
                }
            }
        }
    });

    tokio::spawn(async move {
        let mut last_any_inbound_at = tokio::time::Instant::now();
        let mut last_data_inbound_at: Option<tokio::time::Instant> = None;
        let mut last_rtt_sample_at: Option<tokio::time::Instant> = None;
        let mut active_entered_at = last_any_inbound_at;
        let mut was_active = false;
        let mut ping_nonce: u64 = 1;
        let mut inflight_pings: HashMap<u64, tokio::time::Instant> = HashMap::new();
        let mut rtt_window: VecDeque<u32> = VecDeque::with_capacity(10);
        let mut cur_pop_id: Option<String> = None;
        let init_pol = policy_rx.borrow().clone();
        let (initial_hb_ms, _, _) = effective_heartbeat_timings_with_policy(
            &init_pol,
            heartbeat_interval_ms,
            blackhole_timeout_ms,
            false,
        );
        let mut next_hb_at = if initial_hb_ms > 0 {
            tokio::time::Instant::now()
                + std::time::Duration::from_millis(jitter_pct_interval_ms(
                    initial_hb_ms,
                    init_pol.heartbeat_jitter_pct,
                ))
        } else {
            tokio::time::Instant::now()
        };
        let mut disconnect_reason: Option<String> = None;
        let mut last_on_demand_sync_failed_at: Option<tokio::time::Instant> = None;

        loop {
            let pol = policy_rx.borrow_and_update().clone();
            let active_streams_now = {
                let map = sessions.read().await;
                map.values()
                    .map(|st| match st {
                        ClientSessionState::Active { streams, .. } => streams.active_count(),
                        ClientSessionState::AwaitingMsg1 { .. } => 0,
                    })
                    .sum::<usize>()
            };
            let now_inst = tokio::time::Instant::now();
            let now_rel_ms = elapsed_ms_since(time_origin);
            let is_active = is_tunnel_active_with_grace(
                active_streams_now > 0,
                last_data_activity_ms.load(Ordering::Relaxed),
                now_rel_ms,
                pol.active_grace_window_ms,
            );
            let (eff_hb_ms, eff_bh_ms, suppress_on_traffic) =
                effective_heartbeat_timings_with_policy(
                    &pol,
                    heartbeat_interval_ms,
                    blackhole_timeout_ms,
                    is_active,
                );
            if is_active && !was_active {
                active_entered_at = now_inst;
                if eff_hb_ms > 0 {
                    next_hb_at = next_hb_at.min(active_entered_at + std::time::Duration::from_millis(eff_hb_ms));
                }
            } else if !is_active && was_active && eff_hb_ms > 0 {
                let cap_next = now_inst + std::time::Duration::from_millis(jitter_pct_interval_ms(eff_hb_ms, pol.heartbeat_jitter_pct));
                if next_hb_at > cap_next {
                    next_hb_at = cap_next;
                }
            }
            was_active = is_active;
            let bh_anchor = if last_any_inbound_at >= active_entered_at || !is_active {
                last_any_inbound_at
            } else {
                active_entered_at
            };
            let bh_deadline = bh_anchor + std::time::Duration::from_millis(eff_bh_ms.max(1));
            let ping_timeout_dur = std::time::Duration::from_millis(pol.ping_timeout_ms.max(200));
            let next_ping_timeout_at = inflight_pings
                .values()
                .map(|sent| *sent + ping_timeout_dur)
                .min();
            let ping_sleep_until = next_ping_timeout_at
                .unwrap_or_else(|| now_inst + std::time::Duration::from_secs(86_400));

            tokio::select! {
                _ = &mut shutdown_rx => {
                    break;
                }
                Ok(()) = policy_rx.changed() => {
                    let updated = policy_rx.borrow().clone();
                    let (new_hb, _, _) = effective_heartbeat_timings_with_policy(
                        &updated,
                        heartbeat_interval_ms,
                        blackhole_timeout_ms,
                        is_active,
                    );
                    if new_hb > 0 {
                        next_hb_at = tokio::time::Instant::now()
                            + std::time::Duration::from_millis(jitter_pct_interval_ms(new_hb, updated.heartbeat_jitter_pct));
                    }
                }
                _ = tokio::time::sleep_until(ping_sleep_until), if next_ping_timeout_at.is_some() => {
                    let check_now = tokio::time::Instant::now();
                    let expired_keys: Vec<u64> = inflight_pings
                        .iter()
                        .filter_map(|(k, sent)| (check_now >= *sent + ping_timeout_dur).then_some(*k))
                        .collect();
                    for k in expired_keys {
                        inflight_pings.remove(&k);
                        let _ = events_tx.send(SidecarEvent::PingSample { ok: false, rtt_ms: None });
                    }
                }
                _ = tokio::time::sleep_until(bh_deadline), if eff_bh_ms > 0 => {
                    warn!(eff_bh_ms, "sidecar heartbeat blackhole timeout elapsed");
                    if let Some(ref tel) = telemetry {
                        tel.record_error(
                            "sidecar_tunnel_error",
                            "BLACKHOLE_TIMEOUT",
                            vec!["BLACKHOLE_TIMEOUT".into()],
                            DiagnosticContext {
                                pop_id: cur_pop_id.clone(),
                                stage: Some("tunnel".into()),
                                policy_version: Some(pol.policy_version),
                                active_streams: Some(active_streams_now),
                                ..Default::default()
                            },
                            pol.telemetry.include_backtrace,
                        );
                        if tel.should_flush_fatal_now() {
                            let tel_c = Arc::clone(tel);
                            let max_e = pol.telemetry.max_unique_errors_per_flush;
                            let inc_bt = pol.telemetry.include_backtrace;
                            tokio::spawn(async move { tel_c.flush_now(max_e, inc_bt).await; });
                        }
                    }
                    disconnect_reason = Some("blackhole_timeout".into());
                    break;
                }
                _ = tokio::time::sleep_until(next_hb_at), if eff_hb_ms > 0 => {
                    let send_now = tokio::time::Instant::now();
                    let recent_data_inbound = last_data_inbound_at
                        .is_some_and(|t| send_now.saturating_duration_since(t) < std::time::Duration::from_millis(eff_hb_ms));
                    let need_rtt_floor = pol.rtt_sample_floor_ms > 0
                        && last_rtt_sample_at.is_none_or(|t| {
                            send_now.saturating_duration_since(t) >= std::time::Duration::from_millis(pol.rtt_sample_floor_ms)
                        });
                    if !(suppress_on_traffic && recent_data_inbound && !need_rtt_floor) {
                        ping_nonce = ping_nonce.wrapping_add(1);
                        if inflight_pings.len() >= 32 {
                            inflight_pings.retain(|_, ts| ts.elapsed() < std::time::Duration::from_secs(30));
                        }
                        inflight_pings.insert(ping_nonce, send_now);
                        let _ = ctrl_out_tx.try_send(TunnelFrame {
                            version: 1,
                            client_id: String::new(),
                            transport_epoch: 0,
                            body: Some(Body::PingPong(hermes_relay_protocol::wire::PingPong {
                                is_pong: false,
                                nonce: ping_nonce,
                                timestamp_ms: now_ms(),
                            })),
                        });
                    }
                    next_hb_at = send_now
                        + std::time::Duration::from_millis(jitter_pct_interval_ms(eff_hb_ms, pol.heartbeat_jitter_pct));
                }
                msg_opt = ws_rx.next() => {
                    let msg = match msg_opt {
                        Some(Ok(m)) => m,
                        _ => {
                            if let Some(ref tel) = telemetry {
                                tel.record_error(
                                    "sidecar_tunnel_error",
                                    "WS_READ_ERROR",
                                    vec!["WS_CLOSED".into()],
                                    DiagnosticContext {
                                        pop_id: cur_pop_id.clone(),
                                        stage: Some("tunnel".into()),
                                        policy_version: Some(pol.policy_version),
                                        active_streams: Some(active_streams_now),
                                        ..Default::default()
                                    },
                                    pol.telemetry.include_backtrace,
                                );
                            }
                            disconnect_reason = Some("ws_closed".into());
                            break;
                        }
                    };
                    last_any_inbound_at = tokio::time::Instant::now();
                    let raw = match msg {
                        WsMessage::Binary(b) => b,
                        WsMessage::Close(frame_opt) => {
                            let code = frame_opt.as_ref().map(|cf| u16::from(cf.code));
                            if let Some(ref tel) = telemetry {
                                tel.record_error(
                                    "ws_close_abnormal",
                                    "WS_CLOSE_FRAME",
                                    vec![format!("WS_CLOSE_{}", code.unwrap_or(0))],
                                    DiagnosticContext {
                                        pop_id: cur_pop_id.clone(),
                                        stage: Some("tunnel".into()),
                                        ws_close_code: code,
                                        policy_version: Some(pol.policy_version),
                                        active_streams: Some(active_streams_now),
                                        ..Default::default()
                                    },
                                    pol.telemetry.include_backtrace,
                                );
                                if tel.should_flush_fatal_now() {
                                    let tel_c = Arc::clone(tel);
                                    let max_e = pol.telemetry.max_unique_errors_per_flush;
                                    let inc_bt = pol.telemetry.include_backtrace;
                                    tokio::spawn(async move { tel_c.flush_now(max_e, inc_bt).await; });
                                }
                            }
                            disconnect_reason = Some(match code {
                                Some(4003) => "terminal_close:4003:DEVICE_REVOKED".into(),
                                Some(4009) => "terminal_close:4009:SESSION_DISPLACED".into(),
                                Some(4010) => "terminal_close:4010:CREDIT_VIOLATION".into(),
                                Some(c) => format!("ws_closed:{c}"),
                                None => "ws_closed".into(),
                            });
                            break;
                        }
                        _ => continue,
                    };
                    let frame = match TunnelFrame::decode(raw.as_slice()) {
                        Ok(f) => f,
                        Err(_) => continue,
                    };

                    match frame.body {
                        Some(Body::PingPong(pp)) if pp.is_pong => {
                            if let Some(sent_at) = inflight_pings.remove(&pp.nonce) {
                                let now_pong = tokio::time::Instant::now();
                                let sample_ms = now_pong
                                    .saturating_duration_since(sent_at)
                                    .as_millis()
                                    .clamp(1, 10_000) as u32;
                                last_rtt_sample_at = Some(now_pong);
                                if rtt_window.len() >= 10 {
                                    rtt_window.pop_front();
                                }
                                rtt_window.push_back(sample_ms);
                                let mut sorted: Vec<u32> = rtt_window.iter().copied().collect();
                                sorted.sort_unstable();
                                let median = sorted[sorted.len() / 2];
                                latest_median_rtt_clone.store(median, Ordering::Relaxed);
                                if let Some(ref tel) = telemetry {
                                    tel.record_perf("sidecar_pop_rtt_ms", sample_ms as u64);
                                }
                                let _ = events_tx.send(SidecarEvent::PingSample {
                                    ok: true,
                                    rtt_ms: Some(sample_ms),
                                });
                            }
                        }
                        Some(Body::AuthAck(ack)) => {
                            if !ack.ok {
                                if StandbyReason::from_error_code(&ack.error_code).is_some() {
                                    warn!(err = %ack.error_code, "AUTH_ACK entered standby quota state");
                                    disconnect_reason =
                                        Some(format!("standby_quota:{}", ack.error_code.trim()));
                                    break;
                                }
                                warn!(err = %ack.error_code, "AUTH_ACK failed");
                                if let Some(ref tel) = telemetry {
                                    tel.record_error(
                                        "sidecar_tunnel_error",
                                        "AUTH_ACK_REJECTED",
                                        vec![ack.error_code.clone()],
                                        DiagnosticContext {
                                            pop_id: cur_pop_id.clone(),
                                            stage: Some("auth".into()),
                                            policy_version: Some(pol.policy_version),
                                            ..Default::default()
                                        },
                                        pol.telemetry.include_backtrace,
                                    );
                                }
                                break;
                            }
                            cur_pop_id = Some(ack.pop_id.clone());
                            let (neg_profile, clamped_pop_ver) =
                                match decode_auth_ack_v2_frame(&raw) {
                                    Ok(v2) => (
                                        negotiate_transport_profile(
                                            TRANSPORT_PROFILE_V2,
                                            v2.transport_profile,
                                        ),
                                        (!v2.agent_version.is_empty())
                                            .then(|| clamp_agent_version(&v2.agent_version)),
                                    ),
                                    Err(_) => (TRANSPORT_PROFILE_V1, None),
                                };
                            *pop_agent_version_clone
                                .lock()
                                .expect("pop_agent_version mutex") = clamped_pop_ver;
                            negotiated_transport_profile_clone
                                .store(neg_profile, Ordering::Release);
                            ready_clone.store(true, Ordering::Release);
                            let _ = events_tx.send(SidecarEvent::Authenticated { pop_id: ack.pop_id });
                        }
                        Some(Body::QuotaState(qs)) => {
                            let rec_chunk = Some(qs.recommended_chunk_bytes).filter(|&v| v > 0);
                            let rec_win = Some(qs.recommended_window_bytes).filter(|&v| v > 0);
                            let effective_bps = if qs.throttled {
                                if qs.monthly_remaining_bytes == 0 && qs.throttled_bps > 0 {
                                    qs.throttled_bps
                                } else if qs.sustained_bps > 0 {
                                    qs.sustained_bps
                                } else {
                                    qs.throttled_bps
                                }
                            } else {
                                qs.sustained_bps
                            };
                            low_pace_bps.store(effective_bps, Ordering::Relaxed);
                            *throttled_state.lock().expect("ts") = (qs.throttled, rec_chunk, rec_win);
                            let map = sessions.read().await;
                            for st in map.values() {
                                if let ClientSessionState::Active { mux, .. } = st {
                                    mux.set_throttled(qs.throttled, rec_chunk, rec_win);
                                }
                            }
                        }
                        Some(Body::CmdEnvelope(env)) => {
                            if let Ok(disk_ar) = config.state_store.load_anti_rollback() {
                                if disk_ar.manifest_version > tuf.anti_rollback_state().manifest_version {
                                    if let Ok(Some(cached_m)) = config.state_store.load_cached_manifest() {
                                        if let Some(raw_m) = decode_base64(&cached_m) {
                                            if let Ok(m_env) = SignedEnvelope::decode(raw_m.as_slice()) {
                                                let _ = tuf.load_bootstrap_manifest(&m_env, now_ms());
                                            }
                                        }
                                    }
                                }
                                tuf.sync_anti_rollback_floor(&disk_ar);
                            }
                            match tuf.verify_command(&env, now_ms()) {
                                Ok(cmd) => {
                                    if let Ok(disk_ar) = config.state_store.load_anti_rollback() {
                                        tuf.sync_anti_rollback_floor(&disk_ar);
                                    }
                                    if let Err(e) = config.state_store.save_anti_rollback(tuf.anti_rollback_state()) {
                                        warn!(error = %e, "failed to persist anti-rollback state");
                                    }
                                    match cmd.command {
                                        Some(Command::DisconnectRevoked(rev)) => {
                                            if let Ok(pk) = <[u8; 32]>::try_from(rev.client_pub_key.as_slice()) {
                                                let pk_hex = hex::encode(pk);
                                                revoked_hex.write().await.insert(pk_hex.clone());
                                                if let Err(e) = config.state_store.append_revoked_device(RevokedDeviceRecord {
                                                    client_pub_key_hex: pk_hex,
                                                    revocation_epoch: rev.revocation_epoch,
                                                    reason: rev.reason,
                                                }) {
                                                    warn!(error = %e, "failed to persist revoked device");
                                                }
                                                cookie_jars.evict(&pk);
                                                let evicted: Vec<ClientSessionState> = {
                                                    let mut map = sessions.write().await;
                                                    let keys: Vec<String> = map
                                                        .iter()
                                                        .filter_map(|(k, st)| {
                                                            let matched = match st {
                                                                ClientSessionState::AwaitingMsg1 { expected_client_pub_key, .. } => *expected_client_pub_key == pk,
                                                                ClientSessionState::Active { client_pub_key, .. } => *client_pub_key == pk,
                                                            };
                                                            matched.then(|| k.clone())
                                                        })
                                                        .collect();
                                                    keys.into_iter().filter_map(|k| map.remove(&k)).collect()
                                                };
                                                for st in evicted {
                                                    teardown_session_state(st);
                                                }
                                                let _ = events_tx.send(SidecarEvent::ClientRevoked { client_pub_key: pk });
                                            }
                                        }
                                        Some(Command::MigratePop(m)) => {
                                            let _ = events_tx.send(SidecarEvent::MigrateRequested {
                                                target_pop_id: m.target_pop_id,
                                                deadline_sec: m.deadline_sec,
                                                jitter_max_ms: m.jitter_max_ms,
                                            });
                                        }
                                        Some(Command::ForceReconnect(fr)) => {
                                            let _ = events_tx.send(SidecarEvent::ForceReconnectRequested {
                                                jitter_max_ms: fr.jitter_max_ms,
                                            });
                                        }
                                        Some(Command::UpdatePolicy(up)) => {
                                            if let Ok(parsed) = SidecarRuntimePolicy::parse_and_clamp(&up.policy_json) {
                                                let eff_ver = up.policy_version.max(parsed.policy_version);
                                                let mut final_pol = parsed;
                                                final_pol.policy_version = eff_ver;
                                                let _ = config.state_store.save_cached_policy(&format!(
                                                    "cmd:{}",
                                                    encode_base64(&env.encode_to_vec())
                                                ));
                                                let _ = events_tx.send(SidecarEvent::PolicyUpdated { policy: final_pol });
                                            }
                                        }
                                        Some(Command::ReprobeNow(rn)) => {
                                            let _ = events_tx.send(SidecarEvent::ReprobeNowRequested {
                                                reason: rn.reason,
                                                target_pop_ids: rn.candidate_pop_ids,
                                                jitter_max_ms: rn.jitter_max_ms,
                                            });
                                        }
                                        _ => {}
                                    }
                                }
                                Err(TufError::UntrustedTargetPop(target_pop_id)) => {
                                    // Defer root-verified manifest refresh + re-verification to the supervisor so ws_rx stays non-blocking.
                                    let _ = events_tx.send(SidecarEvent::PendingMigrateEnvelope {
                                        envelope: env,
                                        target_pop_id,
                                    });
                                }
                                Err(e) => {
                                    warn!(error = %e, "rejected untrusted/replayed CMD_* envelope");
                                    if let Some(ref tel) = telemetry {
                                        tel.record_error(
                                            "sidecar_tuf_error",
                                            "TUF_COMMAND_REJECTED",
                                            vec![e.error_code().to_string()],
                                            DiagnosticContext {
                                                pop_id: cur_pop_id.clone(),
                                                stage: Some("tunnel".into()),
                                                policy_version: Some(pol.policy_version),
                                                ..Default::default()
                                            },
                                            pol.telemetry.include_backtrace,
                                        );
                                    }
                                }
                            }
                        }
                        Some(Body::ConnectReq(creq)) => {
                            let cid = frame.client_id.clone();
                            let reject = |code: &str| {
                                let _ = ctrl_out_tx.try_send(TunnelFrame {
                                    version: 1,
                                    client_id: cid.clone(),
                                    transport_epoch: 0,
                                    body: Some(Body::ConnectAck(ConnectAck {
                                        ok: false,
                                        error_code: code.to_string(),
                                    })),
                                });
                            };
                            if creq.tunnel_kind != "client_admin" || creq.instance_id != config.instance_id {
                                reject("INVALID_TUNNEL_OR_INSTANCE");
                                continue;
                            }
                            let Ok(client_pk) = <[u8; 32]>::try_from(creq.client_pub_key.as_slice()) else {
                                reject("INVALID_CLIENT_PUBKEY");
                                continue;
                            };
                            let client_pk_hex = hex::encode(client_pk);
                            if revoked_hex.read().await.contains(&client_pk_hex) {
                                reject("DEVICE_REVOKED");
                                continue;
                            }
                            let mut cp_sync_failed = false;
                            if !authorized.read().await.contains(&client_pk) {
                                if let Some(ref cp_url) = config.control_plane_url {
                                    if last_on_demand_sync_failed_at
                                        .is_some_and(|t| t.elapsed() < ON_DEMAND_SYNC_FAILURE_COOLDOWN)
                                    {
                                        cp_sync_failed = true;
                                    } else {
                                        let sync_res = tokio::time::timeout(
                                            ON_DEMAND_SYNC_TOTAL_BUDGET,
                                            sync_authorized_devices_from_cp_with_auth(
                                                cp_url,
                                                &config.instance_id,
                                                token_provider.as_deref(),
                                                config.gateway_token.as_deref(),
                                                &config.state_store,
                                                &authorized,
                                                &revoked_hex,
                                                ON_DEMAND_SYNC_HTTP_TIMEOUT,
                                            ),
                                        )
                                        .await;
                                        match sync_res {
                                            Ok(Ok(newly_revoked)) => {
                                                last_on_demand_sync_failed_at = None;
                                                if !newly_revoked.is_empty() {
                                                    let evicted: Vec<ClientSessionState> = {
                                                        let mut map = sessions.write().await;
                                                        let mut out = Vec::new();
                                                        for pk in &newly_revoked {
                                                            cookie_jars.evict(pk);
                                                            let keys: Vec<String> = map
                                                                .iter()
                                                                .filter_map(|(k, st)| {
                                                                    let matched = match st {
                                                                        ClientSessionState::AwaitingMsg1 { expected_client_pub_key, .. } => expected_client_pub_key == pk,
                                                                        ClientSessionState::Active { client_pub_key, .. } => client_pub_key == pk,
                                                                    };
                                                                    matched.then(|| k.clone())
                                                                })
                                                                .collect();
                                                            for k in keys {
                                                                if let Some(st) = map.remove(&k) {
                                                                    out.push(st);
                                                                }
                                                            }
                                                        }
                                                        out
                                                    };
                                                    for st in evicted {
                                                        teardown_session_state(st);
                                                    }
                                                    for pk in newly_revoked {
                                                        let _ = events_tx.send(SidecarEvent::ClientRevoked { client_pub_key: pk });
                                                    }
                                                }
                                            }
                                            Ok(Err(e)) => {
                                                cp_sync_failed = true;
                                                last_on_demand_sync_failed_at = Some(tokio::time::Instant::now());
                                                warn!(error = %e, "on-demand device sync failed");
                                                if let Some(ref tel) = telemetry {
                                                    tel.record_error(
                                                        "sidecar_tunnel_error",
                                                        "DEVICE_SYNC_FAILED",
                                                        vec!["DEVICE_SYNC_FAILED".into()],
                                                        DiagnosticContext {
                                                            pop_id: cur_pop_id.clone(),
                                                            stage: Some("auth".into()),
                                                            policy_version: Some(pol.policy_version),
                                                            ..Default::default()
                                                        },
                                                        pol.telemetry.include_backtrace,
                                                    );
                                                }
                                            }
                                            Err(_) => {
                                                cp_sync_failed = true;
                                                last_on_demand_sync_failed_at = Some(tokio::time::Instant::now());
                                                warn!("on-demand device sync timed out");
                                                if let Some(ref tel) = telemetry {
                                                    tel.record_error(
                                                        "sidecar_tunnel_error",
                                                        "DEVICE_SYNC_FAILED",
                                                        vec!["DEVICE_SYNC_TIMEOUT".into()],
                                                        DiagnosticContext {
                                                            pop_id: cur_pop_id.clone(),
                                                            stage: Some("auth".into()),
                                                            policy_version: Some(pol.policy_version),
                                                            ..Default::default()
                                                        },
                                                        pol.telemetry.include_backtrace,
                                                    );
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                            if revoked_hex.read().await.contains(&client_pk_hex) {
                                reject("DEVICE_REVOKED");
                                continue;
                            }
                            if !authorized.read().await.contains(&client_pk) {
                                if cp_sync_failed {
                                    reject("DEVICE_SYNC_FAILED");
                                } else {
                                    reject("UNAUTHORIZED_CLIENT");
                                }
                                continue;
                            }
                            let Ok(prologue) = encode_prologue(&PrologueFields {
                                version: PROTOCOL_VERSION,
                                instance_id: &config.instance_id,
                                client_pub_key: client_pk,
                                gw_pub_key: config.identity.noise_static_pub_bytes(),
                                tunnel_kind: &creq.tunnel_kind,
                            }) else {
                                reject("PROLOGUE_ERROR");
                                continue;
                            };
                            let handshake = ResponderHandshake::new(
                                config.identity.noise_static_secret.to_bytes(),
                                &prologue,
                                None,
                            );
                            let prev = sessions.write().await.insert(
                                cid,
                                ClientSessionState::AwaitingMsg1 {
                                    expected_client_pub_key: client_pk,
                                    handshake,
                                    pending_send_credit: 0,
                                    credit_announced: false,
                                },
                            );
                            if let Some(old) = prev {
                                teardown_session_state(old);
                            }
                        }
                        Some(Body::SessionCredit(sc)) => {
                            let now_credit = tokio::time::Instant::now();
                            last_data_inbound_at = Some(now_credit);
                            last_data_activity_ms.store(elapsed_ms_since(time_origin), Ordering::Relaxed);
                            let cid = frame.client_id;
                            let mut handled = false;
                            {
                                let map = sessions.read().await;
                                if let Some(ClientSessionState::Active {
                                    send_credit,
                                    send_credit_notify,
                                    credit_tracker,
                                    ..
                                }) = map.get(&cid)
                                {
                                    let (added, new_credit) = saturating_add_send_credit(
                                        send_credit,
                                        sc.credit_bytes,
                                        MAX_SESSION_SEND_CREDIT_CAP,
                                    );
                                    if added > 0 {
                                        credit_tracker
                                            .lock()
                                            .expect("ct")
                                            .on_credit_received(added, new_credit, now_credit);
                                        send_credit_notify.notify_waiters();
                                    }
                                    handled = true;
                                }
                            }
                            if !handled {
                                let mut map = sessions.write().await;
                                match map.get_mut(&cid) {
                                    Some(ClientSessionState::AwaitingMsg1 {
                                        pending_send_credit,
                                        credit_announced,
                                        ..
                                    }) => {
                                        let delta_i64 = sc
                                            .credit_bytes
                                            .min(MAX_SESSION_SEND_CREDIT_CAP as u64)
                                            as i64;
                                        *pending_send_credit = pending_send_credit
                                            .saturating_add(delta_i64)
                                            .min(MAX_SESSION_SEND_CREDIT_CAP);
                                        *credit_announced = true;
                                    }
                                    Some(ClientSessionState::Active {
                                        send_credit,
                                        send_credit_notify,
                                        credit_tracker,
                                        ..
                                    }) => {
                                        let (added, new_credit) = saturating_add_send_credit(
                                            send_credit,
                                            sc.credit_bytes,
                                            MAX_SESSION_SEND_CREDIT_CAP,
                                        );
                                        if added > 0 {
                                            credit_tracker
                                                .lock()
                                                .expect("ct")
                                                .on_credit_received(added, new_credit, now_credit);
                                            send_credit_notify.notify_waiters();
                                        }
                                    }
                                    None => {}
                                }
                            }
                        }
                        Some(Body::ClientDisconnect(_)) => {
                            let cid = frame.client_id;
                            let removed = sessions.write().await.remove(&cid);
                            if let Some(st) = removed {
                                teardown_session_state(st);
                            }
                        }
                        Some(Body::NoiseData(nd)) => {
                            let cid = frame.client_id.clone();
                            // Fast path: read-lock only for active sessions (no write-lock remove/reinsert churn).
                            let active_tx = {
                                let map = sessions.read().await;
                                match map.get(&cid) {
                                    Some(ClientSessionState::Active { inbound_tx, .. }) => {
                                        Some(inbound_tx.clone())
                                    }
                                    _ => None,
                                }
                            };
                            if let Some(inbound_tx) = active_tx {
                                last_data_inbound_at = Some(tokio::time::Instant::now());
                                last_data_activity_ms.store(elapsed_ms_since(time_origin), Ordering::Relaxed);
                                // NEVER silently drop a Noise ciphertext frame (permanent AEAD nonce desync).
                                match inbound_tx.try_send(nd.ciphertext) {
                                    Ok(()) => {}
                                    Err(mpsc::error::TrySendError::Full(ct)) => {
                                        match tokio::time::timeout(
                                            std::time::Duration::from_millis(250),
                                            inbound_tx.send(ct),
                                        )
                                        .await
                                        {
                                            Ok(Ok(())) => {}
                                            _ => {
                                                warn!(
                                                    client_id = %cid,
                                                    "client inbound_tx wedged/closed; tearing down session to prevent Noise AEAD nonce desync"
                                                );
                                                let removed = sessions.write().await.remove(&cid);
                                                if let Some(st) = removed {
                                                    teardown_session_state(st);
                                                }
                                            }
                                        }
                                    }
                                    Err(mpsc::error::TrySendError::Closed(_)) => {
                                        let removed = sessions.write().await.remove(&cid);
                                        if let Some(st) = removed {
                                            teardown_session_state(st);
                                        }
                                    }
                                }
                                continue;
                            }

                            let mut map = sessions.write().await;
                            let Some(entry) = map.remove(&cid) else {
                                continue;
                            };
                            match entry {
                                ClientSessionState::AwaitingMsg1 {
                                    expected_client_pub_key,
                                    mut handshake,
                                    pending_send_credit,
                                    credit_announced,
                                } => {
                                    let Ok(remote_static) = handshake.read_msg1(&nd.ciphertext) else {
                                        let _ = ctrl_out_tx.try_send(TunnelFrame {
                                            version: 1,
                                            client_id: cid,
                                            transport_epoch: 0,
                                            body: Some(Body::ConnectAck(ConnectAck {
                                                ok: false,
                                                error_code: "NOISE_HANDSHAKE_FAILED".into(),
                                            })),
                                        });
                                        continue;
                                    };
                                    // Mandatory post-handshake binding assertion
                                    if remote_static != expected_client_pub_key {
                                        continue;
                                    }
                                    let Ok((msg2, transport)) = handshake.write_msg2(b"") else {
                                        continue;
                                    };
                                    let _ = ctrl_out_tx.try_send(TunnelFrame {
                                        version: 1,
                                        client_id: cid.clone(),
                                        transport_epoch: 0,
                                        body: Some(Body::ConnectAck(ConnectAck {
                                            ok: true,
                                            error_code: String::new(),
                                        })),
                                    });
                                    let base_credit = if credit_announced {
                                        pending_send_credit
                                    } else {
                                        CLIENT_CREDIT_WINDOW as i64
                                    };
                                    let msg2_len = msg2.len() as i64;
                                    let send_credit = Arc::new(AtomicI64::new(
                                        base_credit.saturating_sub(msg2_len).max(0),
                                    ));
                                    let send_credit_notify = Arc::new(Notify::new());
                                    let credit_tracker = Arc::new(Mutex::new(
                                        CreditFlowTracker::new(base_credit.max(0) as u64),
                                    ));
                                    let msg2_frame = TunnelFrame {
                                        version: 1,
                                        client_id: cid.clone(),
                                        transport_epoch: 0,
                                        body: Some(Body::NoiseData(NoiseData { ciphertext: msg2 })),
                                    };
                                    match data_out_tx.try_send(msg2_frame) {
                                        Ok(()) => {}
                                        Err(mpsc::error::TrySendError::Full(f)) => {
                                            if data_out_tx.send(f).await.is_err() {
                                                break;
                                            }
                                        }
                                        Err(mpsc::error::TrySendError::Closed(_)) => break,
                                    }
                                    let (th, rc, rw) = *throttled_state.lock().expect("ts");
                                    let (inbound_tx, mux, streams) = spawn_client_session(
                                        cid.clone(),
                                        transport,
                                        ctrl_out_tx.clone(),
                                        data_out_tx.clone(),
                                        config.gateway_addr,
                                        Arc::clone(&cookie_jars),
                                        Arc::clone(&low_pace_bps),
                                        Arc::clone(&active_clients_count),
                                        Arc::clone(&send_credit),
                                        Arc::clone(&send_credit_notify),
                                        Arc::clone(&credit_tracker),
                                        Arc::clone(&sessions),
                                        telemetry.clone(),
                                    );
                                    mux.set_throttled(th, rc, rw);
                                    // Evict any prior stale/zombie session for the same authenticated client_pub_key
                                    // or matching cid, tearing down all active substreams after releasing write lock.
                                    let evicted_keys: Vec<String> = map
                                        .iter()
                                        .filter_map(|(existing_cid, st)| {
                                            let matched = existing_cid == &cid
                                                || matches!(
                                                    st,
                                                    ClientSessionState::Active { client_pub_key, .. }
                                                        if *client_pub_key == remote_static
                                                );
                                            matched.then(|| existing_cid.clone())
                                        })
                                        .collect();
                                    let evicted: Vec<ClientSessionState> = evicted_keys
                                        .into_iter()
                                        .filter_map(|k| map.remove(&k))
                                        .collect();
                                    map.insert(
                                        cid.clone(),
                                        ClientSessionState::Active {
                                            client_pub_key: remote_static,
                                            inbound_tx,
                                            mux,
                                            streams,
                                            send_credit,
                                            send_credit_notify,
                                            credit_tracker,
                                        },
                                    );
                                    drop(map);
                                    for st in evicted {
                                        teardown_session_state(st);
                                    }
                                    let _ = events_tx.send(SidecarEvent::ClientConnected {
                                        client_id: cid,
                                        client_pub_key: remote_static,
                                    });
                                    last_data_inbound_at = Some(tokio::time::Instant::now());
                                    last_data_activity_ms.store(elapsed_ms_since(time_origin), Ordering::Relaxed);
                                }
                                ClientSessionState::Active {
                                    client_pub_key,
                                    inbound_tx,
                                    mux,
                                    streams,
                                    send_credit,
                                    send_credit_notify,
                                    credit_tracker,
                                } => {
                                    // Race fallback if state transitioned between read and write locks
                                    let tx_clone = inbound_tx.clone();
                                    map.insert(
                                        cid.clone(),
                                        ClientSessionState::Active {
                                            client_pub_key,
                                            inbound_tx,
                                            mux,
                                            streams,
                                            send_credit,
                                            send_credit_notify,
                                            credit_tracker,
                                        },
                                    );
                                    drop(map);
                                    last_data_inbound_at = Some(tokio::time::Instant::now());
                                    last_data_activity_ms.store(elapsed_ms_since(time_origin), Ordering::Relaxed);
                                    if let Err(mpsc::error::TrySendError::Full(ct)) =
                                        tx_clone.try_send(nd.ciphertext)
                                    {
                                        if tokio::time::timeout(
                                            std::time::Duration::from_millis(250),
                                            tx_clone.send(ct),
                                        )
                                        .await
                                        .is_err()
                                        {
                                            let removed = sessions.write().await.remove(&cid);
                                            if let Some(st) = removed {
                                                teardown_session_state(st);
                                            }
                                        }
                                    }
                                }
                            }
                        }
                        _ => {}
                    }
                }
            }
        }
        // Drain all active sessions explicitly because SidecarHandle holds an Arc clone to `sessions`.
        let drained_sessions: Vec<ClientSessionState> = sessions
            .write()
            .await
            .drain()
            .map(|(_, st)| st)
            .collect();
        for st in drained_sessions {
            teardown_session_state(st);
        }
        writer_task.abort();
        if let Some(reason) = disconnect_reason {
            let _ = events_tx.send(SidecarEvent::Disconnected { reason });
        }
    });

    Ok(SidecarHandle {
        shutdown_tx: Mutex::new(Some(shutdown_tx)),
        events_rx: Mutex::new(Some(events_rx)),
        ready,
        latest_median_rtt_ms,
        negotiated_transport_profile,
        pop_agent_version,
        sessions: sessions_handle,
    })
}

#[allow(clippy::too_many_arguments)]
fn spawn_client_session(
    client_id: String,
    transport: TransportState,
    ctrl_out_tx: mpsc::Sender<TunnelFrame>,
    data_out_tx: mpsc::Sender<TunnelFrame>,
    gateway_addr: SocketAddr,
    cookie_jars: Arc<CookieJarMap>,
    low_pace_bps: Arc<AtomicU64>,
    active_clients_count: Arc<AtomicUsize>,
    send_credit: Arc<AtomicI64>,
    send_credit_notify: Arc<Notify>,
    credit_tracker: Arc<Mutex<CreditFlowTracker>>,
    sessions: Arc<RwLock<HashMap<String, ClientSessionState>>>,
    telemetry: Option<Arc<SidecarTelemetryCollector>>,
) -> (mpsc::Sender<Vec<u8>>, PrioritizedMuxSender, Arc<StreamDispatchTable>) {
    let (inbound_tx, mut inbound_rx) = mpsc::channel::<Vec<u8>>(1024);
    let (ctrl_mux_tx, mut ctrl_mux_rx) = mpsc::channel::<YamuxFrame>(512);
    let (high_tx, mut high_rx) = mpsc::channel::<YamuxFrame>(128);
    let (low_tx, mut low_rx) = fair_low_channel(FAIR_LOW_PER_STREAM_CAP);
    let mux = PrioritizedMuxSender::new_fair(ctrl_mux_tx, high_tx, low_tx);
    let streams = Arc::new(StreamDispatchTable::default());

    let client_pub_key = transport.remote_static;
    let mux_in = mux.clone();
    let streams_in = Arc::clone(&streams);
    let cid_in = client_id.clone();

    let (session_close_tx, mut session_close_rx) = oneshot::channel::<()>();
    let mut recv_cipher = transport.recv;
    let mut send_cipher = transport.send;

    // Task A: Inbound decrypt & Yamux dispatch (owns recv_cipher; decoupled from ctrl_mux_tx backpressure)
    let cid_rx = cid_in.clone();
    let ctrl_out_rx_credit = ctrl_out_tx.clone();
    let low_pace_bps_rx = Arc::clone(&low_pace_bps);
    let telemetry_in = telemetry.clone();
    tokio::spawn(async move {
        let mut parser = YamuxParser::new();
        let mut consumed_since_credit: u64 = 0;
        let mut tail_flush_deadline: Option<tokio::time::Instant> = None;

        async fn flush_uplink_credit(
            ctrl_out_rx_credit: &mpsc::Sender<TunnelFrame>,
            cid_rx: &str,
            consumed_since_credit: &mut u64,
            tail_flush_deadline: &mut Option<tokio::time::Instant>,
        ) -> bool {
            if *consumed_since_credit == 0 {
                *tail_flush_deadline = None;
                return true;
            }
            let credit_frame = TunnelFrame {
                version: 1,
                client_id: cid_rx.to_string(),
                transport_epoch: 0,
                body: Some(Body::SessionCredit(SessionCredit {
                    credit_bytes: *consumed_since_credit,
                })),
            };
            // Only zero consumed_since_credit AFTER confirmed send (never leak uplink credit).
            match ctrl_out_rx_credit.try_send(credit_frame) {
                Ok(()) => {
                    *consumed_since_credit = 0;
                    *tail_flush_deadline = None;
                    true
                }
                Err(mpsc::error::TrySendError::Full(frame)) => {
                    if ctrl_out_rx_credit.send(frame).await.is_ok() {
                        *consumed_since_credit = 0;
                        *tail_flush_deadline = None;
                        true
                    } else {
                        false
                    }
                }
                Err(mpsc::error::TrySendError::Closed(_)) => false,
            }
        }

        'inbound: loop {
            let flush_at = tail_flush_deadline.unwrap_or_else(tokio::time::Instant::now);
            let ct = tokio::select! {
                biased;
                maybe_ct = inbound_rx.recv() => match maybe_ct {
                    Some(ct) => ct,
                    None => {
                        let _ = flush_uplink_credit(
                            &ctrl_out_rx_credit,
                            &cid_rx,
                            &mut consumed_since_credit,
                            &mut tail_flush_deadline,
                        )
                        .await;
                        break 'inbound;
                    }
                },
                _ = tokio::time::sleep_until(flush_at), if tail_flush_deadline.is_some() => {
                    if !flush_uplink_credit(
                        &ctrl_out_rx_credit,
                        &cid_rx,
                        &mut consumed_since_credit,
                        &mut tail_flush_deadline,
                    )
                    .await
                    {
                        break 'inbound;
                    }
                    continue 'inbound;
                }
            };
            consumed_since_credit = consumed_since_credit.saturating_add(ct.len() as u64);
            let credit_threshold = if low_pace_bps_rx.load(Ordering::Relaxed) > 0 {
                4_096
            } else {
                16_384
            };
            if consumed_since_credit >= credit_threshold {
                if !flush_uplink_credit(
                    &ctrl_out_rx_credit,
                    &cid_rx,
                    &mut consumed_since_credit,
                    &mut tail_flush_deadline,
                )
                .await
                {
                    break 'inbound;
                }
            } else if tail_flush_deadline.is_none() {
                tail_flush_deadline = Some(
                    tokio::time::Instant::now()
                        + std::time::Duration::from_millis(UPLINK_CREDIT_TAIL_FLUSH_MS),
                );
            }
            let Ok(pt) = recv_cipher.decrypt_with_ad(b"", &ct) else {
                break;
            };
            let Ok(frames) = parser.push_and_parse(&pt) else {
                break;
            };
            for yf in frames {
                match yf.frame_type {
                    YAMUX_TYPE_DATA => {
                        let is_syn = (yf.flags & YAMUX_FLAG_SYN) != 0;
                        let is_fin = (yf.flags & YAMUX_FLAG_FIN) != 0;
                        let is_rst = (yf.flags & YAMUX_FLAG_RST) != 0;
                        if is_syn {
                            let (stx, srx) = mpsc::channel::<(Bytes, bool)>(128);
                            let cancel_rx = streams_in.insert_with_cancel(yf.stream_id, stx.clone());
                            let ack_yf = PrioritizedMuxSender::make_ack_frame(yf.stream_id);
                            if let Err(err) = mux_in.try_send_ctrl_frame(ack_yf) {
                                match err {
                                    mpsc::error::TrySendError::Full(f) => {
                                        if tokio::time::timeout(
                                            std::time::Duration::from_millis(200),
                                            mux_in.send_ctrl_frame(f),
                                        )
                                        .await
                                        .is_err()
                                        {
                                            break 'inbound;
                                        }
                                    }
                                    mpsc::error::TrySendError::Closed(_) => break 'inbound,
                                }
                            }
                            let m = mux_in.clone();
                            let st_tbl = Arc::clone(&streams_in);
                            let jars = Arc::clone(&cookie_jars);
                            let tel = telemetry_in.clone();
                            tokio::spawn(run_substream_handler_with_cancel(
                                yf.stream_id,
                                srx,
                                cancel_rx,
                                m,
                                st_tbl,
                                gateway_addr,
                                client_pub_key,
                                jars,
                                tel,
                            ));
                            if !yf.data.is_empty() || is_fin {
                                let _ = stx.send((yf.data, is_fin)).await;
                            }
                            if is_fin {
                                streams_in.close_inbound(yf.stream_id);
                            }
                        } else if is_rst {
                            streams_in.cancel(yf.stream_id);
                            mux_in.drop_low_stream(yf.stream_id);
                        } else if let Some(stx) = streams_in.get(yf.stream_id) {
                            let _ = stx.send((yf.data, is_fin)).await;
                            if is_fin {
                                streams_in.close_inbound(yf.stream_id);
                            }
                        }
                    }
                    YAMUX_TYPE_PING if (yf.flags & YAMUX_FLAG_SYN) != 0 => {
                        let ping_ack = PrioritizedMuxSender::make_ping_ack_frame(yf.length);
                        if let Err(err) = mux_in.try_send_ctrl_frame(ping_ack) {
                            match err {
                                mpsc::error::TrySendError::Full(f) => {
                                    if tokio::time::timeout(
                                        std::time::Duration::from_millis(200),
                                        mux_in.send_ctrl_frame(f),
                                    )
                                    .await
                                    .is_err()
                                    {
                                        break 'inbound;
                                    }
                                }
                                mpsc::error::TrySendError::Closed(_) => break 'inbound,
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
        streams_in.clear();
        let _ = session_close_tx.send(());
    });

    // Task B: Outbound credit-paced encrypt (owns send_cipher; ctrl > high > fair low).
    // Always drains ctrl_mux_rx into ctrl_queue even when !credit_ready, strictly enforces
    // send_credit >= needed (never underflows negative), reserves proportional high_reserve,
    // and paces low_rx adaptively using QuotaState effective_bps and EWMA delivery cap.
    let mux_out = mux.clone();
    let telemetry_out = telemetry;
    tokio::spawn(async move {
        let mut low_sender_guard: Option<ActiveClientGuard> = None;
        let mut last_low_send_at: Option<tokio::time::Instant> = None;
        let mut low_next_send_at = tokio::time::Instant::now();
        let mut credit_stalled_since: Option<tokio::time::Instant> = None;
        let mut ctrl_queue: VecDeque<YamuxFrame> = VecDeque::new();
        let mut high_pending: Option<YamuxFrame> = None;
        let mut low_pending: Option<YamuxFrame> = None;

        loop {
            let now_inst = tokio::time::Instant::now();
            let low_is_active = low_pending.is_some()
                || low_rx.has_queued()
                || last_low_send_at.is_some_and(|t| {
                    now_inst.saturating_duration_since(t) < std::time::Duration::from_millis(300)
                });
            if low_is_active {
                low_sender_guard
                    .get_or_insert_with(|| ActiveClientGuard::new(Arc::clone(&active_clients_count)));
            } else {
                low_sender_guard = None;
            }
            let effective_bps = low_pace_bps.load(Ordering::Relaxed);
            let active_clients = active_clients_count.load(Ordering::Relaxed).max(1) as u64;
            let low_target_bps = if effective_bps > 0 {
                (((effective_bps as u128) * 92) / 100 / (active_clients as u128)) as u64
            } else {
                0
            };
            let low_ready = low_target_bps == 0 || now_inst >= low_next_send_at;
            let chunk_limit = mux_out
                .max_chunk_bytes()
                .clamp(512, MAX_NOISE_PLAINTEXT_LEN);

            let cur_credit = send_credit.load(Ordering::Acquire).max(0) as u64;
            let (low_allowed, _high_reserve, low_headroom) = credit_tracker
                .lock()
                .expect("ct")
                .low_allowed_bytes(cur_credit as i64, effective_bps);

            // 1. Always try sending ctrl first if credit fits (complete Yamux frame)
            if let Some(front) = ctrl_queue.front() {
                let encoded = front.encode();
                let wire_bytes = encoded.len() + AEAD_TAG_LEN;
                if (wire_bytes as u64) <= cur_credit
                    && try_reserve_credit(&send_credit, wire_bytes as i64)
                {
                    if let Some(stalled_at) = credit_stalled_since.take() {
                        let stall_ms = now_inst
                            .saturating_duration_since(stalled_at)
                            .as_millis() as u64;
                        if stall_ms >= 100 {
                            if let Some(ref tel) = telemetry_out {
                                tel.record_perf("sidecar_credit_stall_ms", stall_ms);
                            }
                        }
                    }
                    ctrl_queue.pop_front();
                    credit_tracker
                        .lock()
                        .expect("ct")
                        .on_bytes_sent(wire_bytes as u64, now_inst);
                    if !encrypt_and_send_slice(&mut send_cipher, &data_out_tx, &cid_in, &encoded)
                        .await
                    {
                        break;
                    }
                    continue;
                }
            }

            // 2. Next try sending high priority (uses full credit including high_reserve)
            if ctrl_queue.is_empty() {
                if let Some(wire_bytes) = high_pending
                    .as_ref()
                    .and_then(|yf| plan_yamux_chunk_wire_bytes(yf, cur_credit, chunk_limit, 256))
                {
                    if try_reserve_credit(&send_credit, wire_bytes as i64) {
                        if let Some((chunk_yf, _)) =
                            take_yamux_chunk(&mut high_pending, cur_credit, chunk_limit, 256)
                        {
                            if let Some(stalled_at) = credit_stalled_since.take() {
                                let stall_ms = now_inst
                                    .saturating_duration_since(stalled_at)
                                    .as_millis() as u64;
                                if stall_ms >= 100 {
                                    if let Some(ref tel) = telemetry_out {
                                        tel.record_perf("sidecar_credit_stall_ms", stall_ms);
                                    }
                                }
                            }
                            let encoded = chunk_yf.encode();
                            credit_tracker
                                .lock()
                                .expect("ct")
                                .on_bytes_sent(wire_bytes as u64, now_inst);
                            if !encrypt_and_send_slice(
                                &mut send_cipher,
                                &data_out_tx,
                                &cid_in,
                                &encoded,
                            )
                            .await
                            {
                                break;
                            }
                            continue;
                        }
                    }
                }
            }

            // 3. Finally try sending low priority (only above high_reserve & within EWMA cap & paced)
            if ctrl_queue.is_empty() && high_pending.is_none() && low_ready {
                let min_low_floor =
                    (low_headroom.saturating_sub((YAMUX_HEADER_LEN + AEAD_TAG_LEN) as u64)
                        as usize)
                        .clamp(1, 2048);
                if let Some(wire_bytes) = low_pending.as_ref().and_then(|yf| {
                    plan_yamux_chunk_wire_bytes(yf, low_allowed, chunk_limit, min_low_floor)
                }) {
                    if try_reserve_credit(&send_credit, wire_bytes as i64) {
                        if let Some((chunk_yf, _)) = take_yamux_chunk(
                            &mut low_pending,
                            low_allowed,
                            chunk_limit,
                            min_low_floor,
                        ) {
                            if let Some(stalled_at) = credit_stalled_since.take() {
                                let stall_ms = now_inst
                                    .saturating_duration_since(stalled_at)
                                    .as_millis() as u64;
                                if stall_ms >= 100 {
                                    if let Some(ref tel) = telemetry_out {
                                        tel.record_perf("sidecar_credit_stall_ms", stall_ms);
                                    }
                                }
                            }
                            let encoded = chunk_yf.encode();
                            credit_tracker
                                .lock()
                                .expect("ct")
                                .on_bytes_sent(wire_bytes as u64, now_inst);
                            if !encrypt_and_send_slice(
                                &mut send_cipher,
                                &data_out_tx,
                                &cid_in,
                                &encoded,
                            )
                            .await
                            {
                                break;
                            }
                            let after_send = tokio::time::Instant::now();
                            last_low_send_at = Some(after_send);
                            if low_target_bps > 0 {
                                let wait_us = ((wire_bytes as u64) * 8 * 1_000_000)
                                    / low_target_bps.max(8_000);
                                let wait =
                                    std::time::Duration::from_micros(wait_us.min(1_500_000));
                                let burst_floor = after_send
                                    .checked_sub(std::time::Duration::from_millis(25))
                                    .unwrap_or(after_send);
                                low_next_send_at = low_next_send_at.max(burst_floor) + wait;
                            }
                            continue;
                        }
                    }
                }
            }

            let credit_notified = send_credit_notify.notified();
            tokio::pin!(credit_notified);
            credit_notified.as_mut().enable();

            // Re-check credit after enabling notify to eliminate missed-wakeup races
            let cur_credit_after = send_credit.load(Ordering::Acquire).max(0) as u64;
            if cur_credit_after > cur_credit {
                continue;
            }

            let min_yamux_wire = (YAMUX_HEADER_LEN + AEAD_TAG_LEN) as u64;
            let can_accept_ctrl = ctrl_queue.len() < MAX_CTRL_PENDING;
            let can_pop_high = high_pending.is_none();
            let can_pop_low =
                low_pending.is_none() && low_ready && low_allowed >= min_yamux_wire;
            let has_credit_blocked_work = !ctrl_queue.is_empty()
                || high_pending.is_some()
                || (low_ready
                    && (low_pending.is_some()
                        || (low_allowed < min_yamux_wire && low_rx.has_queued())));

            if has_credit_blocked_work {
                if credit_stalled_since.is_none() {
                    credit_stalled_since = Some(now_inst);
                }
            } else {
                credit_stalled_since = None;
                if ctrl_queue.is_empty()
                    && high_pending.is_none()
                    && low_pending.is_none()
                    && !low_rx.has_queued()
                {
                    credit_tracker.lock().expect("ct").mark_app_limited();
                }
            }

            let credit_abort_at = credit_stalled_since
                .map(|t| t + CLIENT_CREDIT_WAIT_ABORT)
                .unwrap_or_else(|| now_inst + CLIENT_CREDIT_WAIT_ABORT);
            let listen_credit = has_credit_blocked_work || low_allowed < min_yamux_wire;

            let low_idle_release_at = last_low_send_at
                .map(|t| t + std::time::Duration::from_millis(300))
                .unwrap_or(now_inst);
            let wait_low_idle_release = low_sender_guard.is_some()
                && low_pending.is_none()
                && !low_rx.has_queued();

            tokio::select! {
                biased;
                _ = &mut session_close_rx => {
                    break;
                }
                c_opt = ctrl_mux_rx.recv(), if can_accept_ctrl => {
                    match c_opt {
                        Some(yf) => ctrl_queue.push_back(yf),
                        None => break,
                    }
                }
                h_opt = high_rx.recv(), if can_pop_high => {
                    match h_opt {
                        Some(yf) => high_pending = Some(yf),
                        None => break,
                    }
                }
                l_opt = low_rx.recv(), if can_pop_low => {
                    match l_opt {
                        Some(yf) => low_pending = Some(yf),
                        None => break,
                    }
                }
                _ = &mut credit_notified, if listen_credit => {}
                _ = tokio::time::sleep_until(credit_abort_at), if credit_stalled_since.is_some() => {
                    if let Some(stalled_at) = credit_stalled_since.take() {
                        let stall_ms = tokio::time::Instant::now()
                            .saturating_duration_since(stalled_at)
                            .as_millis() as u64;
                        if let Some(ref tel) = telemetry_out {
                            tel.record_perf("sidecar_credit_stall_ms", stall_ms);
                            tel.record_error(
                                "sidecar_tunnel_error",
                                "CLIENT_CREDIT_STALL_ABORT",
                                vec!["CLIENT_CREDIT_WAIT_ABORT".into()],
                                DiagnosticContext {
                                    stage: Some("tunnel".into()),
                                    ..Default::default()
                                },
                                true,
                            );
                        }
                    }
                    warn!(client_id = %cid_in, "client downlink credit stalled for 60s; closing session");
                    break;
                }
                _ = tokio::time::sleep_until(low_next_send_at), if !low_ready => {}
                _ = tokio::time::sleep_until(low_idle_release_at), if wait_low_idle_release => {
                    low_sender_guard = None;
                }
            }
        }

        let removed = {
            let mut map = sessions.write().await;
            let should_remove = matches!(
                map.get(&cid_in),
                Some(ClientSessionState::Active { send_credit: sc, .. }) if Arc::ptr_eq(sc, &send_credit)
            );
            if should_remove {
                map.remove(&cid_in)
            } else {
                None
            }
        };
        if let Some(st) = removed {
            teardown_session_state(st);
        }
    });

    (inbound_tx, mux, streams)
}

async fn encrypt_and_send_slice(
    send_cipher: &mut hermes_relay_protocol::noise::CipherState,
    data_out_tx: &mpsc::Sender<TunnelFrame>,
    cid_in: &str,
    plaintext: &[u8],
) -> bool {
    let Ok(ct) = send_cipher.encrypt_with_ad(b"", plaintext) else {
        return false;
    };
    data_out_tx
        .send(TunnelFrame {
            version: 1,
            client_id: cid_in.to_string(),
            transport_epoch: 0,
            body: Some(Body::NoiseData(NoiseData { ciphertext: ct })),
        })
        .await
        .is_ok()
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

#[derive(Clone)]
pub struct SidecarSupervisorConfig {
    pub instance_id: String,
    pub control_plane_url: String,
    pub gateway_token: Option<String>,
    pub gateway_addr: SocketAddr,
    pub identity: Arc<SidecarIdentity>,
    pub state_store: Arc<SidecarStateStore>,
    pub root_verifying_key: VerifyingKey,
    pub initial_manifest: SignedEnvelope,
    pub heartbeat_interval_ms: u64,
    pub blackhole_timeout_ms: u64,
    pub preferred_pop_id: Option<String>,
    pub preferred_region: Option<String>,
}

#[derive(Clone)]
pub struct SupervisorOptions {
    pub hb_override_ms: Option<u64>,
    pub bh_override_ms: Option<u64>,
    pub policy_override: Option<SidecarRuntimePolicy>,
    pub telemetry: Option<Arc<SidecarTelemetryCollector>>,
    pub shared_diag: Option<Arc<Mutex<SharedRuntimeDiag>>>,
    pub skip_cold_start_probe_if_unseeded: bool,
    pub extra_root_ca_der: Option<Vec<u8>>,
    pub cookie_jars: Option<Arc<CookieJarMap>>,
    pub manifest_refresh_interval: Option<std::time::Duration>,
    pub unknown_pop_refresh_cooldown: Option<std::time::Duration>,
    pub standby_poll_timeout: Option<std::time::Duration>,
    pub standby_error_backoff_base_ms: Option<u64>,
    pub standby_legacy_fallback_base_ms: Option<u64>,
}

impl Default for SupervisorOptions {
    fn default() -> Self {
        Self {
            hb_override_ms: None,
            bh_override_ms: None,
            policy_override: None,
            telemetry: None,
            shared_diag: None,
            skip_cold_start_probe_if_unseeded: true,
            extra_root_ca_der: None,
            cookie_jars: None,
            manifest_refresh_interval: None,
            unknown_pop_refresh_cooldown: None,
            standby_poll_timeout: None,
            standby_error_backoff_base_ms: None,
            standby_legacy_fallback_base_ms: None,
        }
    }
}

pub struct SidecarSupervisorHandle {
    shutdown_tx: Mutex<Option<oneshot::Sender<()>>>,
    policy_rx: watch::Receiver<SidecarRuntimePolicy>,
    terminal_stop_rx: watch::Receiver<Option<String>>,
}

impl SidecarSupervisorHandle {
    pub fn current_policy(&self) -> SidecarRuntimePolicy {
        self.policy_rx.borrow().clone()
    }

    pub fn policy_watch(&self) -> watch::Receiver<SidecarRuntimePolicy> {
        self.policy_rx.clone()
    }

    pub async fn wait_terminal_stop(&self) -> Option<String> {
        let mut rx = self.terminal_stop_rx.clone();
        if let Some(reason) = rx.borrow().clone() {
            return Some(reason);
        }
        while rx.changed().await.is_ok() {
            if let Some(reason) = rx.borrow().clone() {
                return Some(reason);
            }
        }
        None
    }

    pub fn shutdown(&self) {
        if let Some(tx) = self.shutdown_tx.lock().expect("sup shutdown").take() {
            let _ = tx.send(());
        }
    }
}

fn filter_probe_endpoints(
    endpoints: &[(String, String, u16)],
    policy: &SidecarRuntimePolicy,
    target_pop_ids: Option<&[String]>,
    exclude_pop_ids: &[String],
    preferred_region: Option<&str>,
    tuf: &TufVerifier,
) -> Vec<(String, String, u16)> {
    let excluded: HashSet<&str> = exclude_pop_ids.iter().map(String::as_str).collect();
    let allow_set: Option<HashSet<&str>> = if let Some(explicit) = target_pop_ids.filter(|s| !s.is_empty()) {
        Some(explicit.iter().map(String::as_str).collect())
    } else {
        policy
            .probe_candidate_pop_ids
            .as_ref()
            .filter(|v| !v.is_empty())
            .map(|v| v.iter().map(String::as_str).collect())
    };
    let mut filtered: Vec<(String, String, u16)> = endpoints
        .iter()
        .filter(|(pid, _, _)| !excluded.contains(pid.as_str()))
        .filter(|(pid, _, _)| allow_set.as_ref().is_none_or(|set| set.contains(pid.as_str())))
        .filter(|(pid, _, _)| {
            preferred_region.is_none_or(|pref_r| tuf.pop_region(pid) == Some(pref_r))
        })
        .cloned()
        .collect();
    if filtered.len() > policy.max_probe_candidates {
        filtered.truncate(policy.max_probe_candidates);
    }
    filtered
}

fn update_shared_diag(
    shared_diag: Option<&Arc<Mutex<SharedRuntimeDiag>>>,
    pop_id: Option<&str>,
    stage: &str,
    policy_version: u64,
) {
    if let Some(sd) = shared_diag {
        if let Ok(mut g) = sd.lock() {
            if let Some(p) = pop_id {
                g.pop_id = Some(p.to_string());
            }
            g.stage = stage.to_string();
            g.policy_version = policy_version;
        }
    }
}

pub async fn start_sidecar_supervisor(
    cfg: SidecarSupervisorConfig,
) -> Result<SidecarSupervisorHandle, Box<dyn std::error::Error + Send + Sync>> {
    let opts = SupervisorOptions {
        hb_override_ms: (cfg.heartbeat_interval_ms > 0).then_some(cfg.heartbeat_interval_ms),
        bh_override_ms: (cfg.blackhole_timeout_ms > 0).then_some(cfg.blackhole_timeout_ms),
        ..Default::default()
    };
    start_sidecar_supervisor_with_options(cfg, opts).await
}

pub async fn start_sidecar_supervisor_with_options(
    cfg: SidecarSupervisorConfig,
    opts: SupervisorOptions,
) -> Result<SidecarSupervisorHandle, Box<dyn std::error::Error + Send + Sync>> {
    let mut anti_rollback = cfg.state_store.load_anti_rollback()?;
    let keyring = parse_env_root_keyring();
    verify_or_pin_root_vk_with_keyring(&mut anti_rollback, &cfg.root_verifying_key, &keyring)?;
    let mut tuf = TufVerifier::new(
        cfg.root_verifying_key,
        cfg.instance_id.clone(),
        cfg.identity.noise_static_pub_bytes(),
        anti_rollback,
    )
    .with_root_keyring(keyring);
    let mut active_manifest = cfg.initial_manifest.clone();
    let token_provider = Arc::new(GatewayTokenProvider::new(
        cfg.control_plane_url.clone(),
        cfg.instance_id.clone(),
        Arc::clone(&cfg.identity),
        cfg.gateway_token.clone(),
    ));
    let mut bootstrap_res = tuf.load_bootstrap_manifest(&active_manifest, now_ms());
    if let Err(ref e) = bootstrap_res {
        warn!(error = %e, "initial bootstrap manifest invalid/expired; refreshing via scheduler assign");
        if let Some(env) = fetch_verified_manifest(&cfg.control_plane_url, None, &mut tuf).await {
            active_manifest = env;
            bootstrap_res = Ok(Default::default());
        }
    }

    let mut active_policy = if let Some(ref ov) = opts.policy_override {
        ov.clone().clamp()
    } else if let Ok(Some(cached_str)) = cfg.state_store.load_cached_policy() {
        load_cached_policy_verified(&mut tuf, &cached_str)
            .unwrap_or_else(SidecarRuntimePolicy::local_fallback)
    } else {
        SidecarRuntimePolicy::local_fallback()
    };

    let init_rtts = if cfg.preferred_pop_id.is_some()
        || active_policy.probe_mode == ProbeMode::Disabled
        || (opts.skip_cold_start_probe_if_unseeded && active_policy.probe_candidate_pop_ids.is_none())
    {
        HashMap::new()
    } else {
        let cand_eps = filter_probe_endpoints(
            &tuf.pop_endpoints(),
            &active_policy,
            None,
            &[],
            cfg.preferred_region.as_deref(),
            &tuf,
        );
        probe_pop_rtts_with_policy_and_plaintext(
            &cand_eps,
            tuf.pop_pins(),
            tuf.pop_plaintext_ids(),
            &[],
            &active_policy,
            opts.extra_root_ca_der.as_deref(),
        )
        .await
    };
    let init_rtts_opt = (!init_rtts.is_empty()).then_some(&init_rtts);
    let init_assign_res = request_pop_assignment_full_with_auth(
        &cfg.control_plane_url,
        &cfg.instance_id,
        Some(token_provider.as_ref()),
        cfg.gateway_token.as_deref(),
        cfg.preferred_pop_id.as_deref(),
        cfg.preferred_region.as_deref(),
        &[],
        init_rtts_opt,
    )
    .await;

    let mut initial_standby: Option<StandbyReason> = None;
    let mut initial_tunnel_params: Option<(String, Vec<u8>)> = None;
    match init_assign_res {
        Ok((pop_id, ticket, fresh_manifest, init_policy_env)) => {
            if let Some(env) = fresh_manifest {
                tuf.load_bootstrap_manifest(&env, now_ms())?;
                active_manifest = env;
            } else {
                bootstrap_res?;
            }
            if opts.policy_override.is_none() {
                if let Some(p_env) = init_policy_env {
                    if let Ok(disk_ar) = cfg.state_store.load_anti_rollback() {
                        tuf.sync_anti_rollback_floor(&disk_ar);
                    }
                    match tuf.verify_runtime_policy(&p_env, now_ms()) {
                        Ok(verified_pol) => {
                            active_policy = verified_pol;
                            let _ = cfg
                                .state_store
                                .save_cached_policy(&encode_base64(&p_env.encode_to_vec()));
                        }
                        Err(e) => {
                            warn!(error = %e, "ignoring invalid runtimePolicyEnvelopeB64 from assign");
                        }
                    }
                }
            }
            initial_tunnel_params = Some((pop_id, ticket));
        }
        Err(err) => {
            if let Some(reason) = extract_standby_reason_from_err(err.as_ref()) {
                bootstrap_res?;
                initial_standby = Some(reason);
            } else {
                return Err(err);
            }
        }
    }

    if let Ok(disk_ar) = cfg.state_store.load_anti_rollback() {
        tuf.sync_anti_rollback_floor(&disk_ar);
    }
    cfg.state_store.save_anti_rollback(tuf.anti_rollback_state())?;
    let _ = cfg
        .state_store
        .save_cached_manifest(&encode_base64(&active_manifest.encode_to_vec()));

    let (policy_tx, policy_rx) = watch::channel(active_policy.clone());
    let sup_policy_rx = policy_rx.clone();
    let hb_ov = opts.hb_override_ms.unwrap_or(0);
    let bh_ov = opts.bh_override_ms.unwrap_or(0);
    let telemetry = opts.telemetry.clone();
    let shared_diag = opts.shared_diag.clone();
    let extra_ca = opts.extra_root_ca_der.clone();
    let cookie_jars = opts
        .cookie_jars
        .clone()
        .unwrap_or_else(|| Arc::new(CookieJarMap::default()));

    let initial_active = if let Some((pop_id, ticket)) = initial_tunnel_params {
        let first_ws_url = tuf
            .resolve_pop_ws_url(&pop_id)
            .ok_or_else(|| format!("untrusted initial POP from scheduler: {pop_id}"))?;
        let ticket_cap = extract_ticket_max_session_secs(&ticket)
            .unwrap_or(active_policy.max_session_sec)
            .clamp(3_600, 604_800);
        update_shared_diag(
            shared_diag.as_ref(),
            Some(&pop_id),
            "tunnel",
            active_policy.policy_version,
        );
        let handle = start_sidecar_with_policy_cookies_and_auth(
            build_supervisor_sidecar_config(&cfg, first_ws_url, ticket, &active_manifest),
            policy_rx.clone(),
            hb_ov,
            bh_ov,
            extra_ca.clone(),
            telemetry.clone(),
            Arc::clone(&cookie_jars),
            Some(Arc::clone(&token_provider)),
        )
        .await?;
        let events = handle.take_events_rx().expect("events rx");
        Some((pop_id, handle, events, ticket_cap))
    } else {
        update_shared_diag(
            shared_diag.as_ref(),
            None,
            "standby",
            active_policy.policy_version,
        );
        None
    };

    let (shutdown_tx, mut shutdown_rx) = oneshot::channel::<()>();
    let (terminal_stop_tx, terminal_stop_rx) = watch::channel::<Option<String>>(None);
    let policy_override_locked = opts.policy_override.is_some();
    let standby_poll_timeout = opts
        .standby_poll_timeout
        .unwrap_or(DEFAULT_STANDBY_POLL_TIMEOUT);
    let standby_error_backoff_base_ms = opts
        .standby_error_backoff_base_ms
        .unwrap_or(DEFAULT_STANDBY_ERROR_BACKOFF_BASE_MS);
    let standby_legacy_fallback_base_ms = opts
        .standby_legacy_fallback_base_ms
        .unwrap_or(DEFAULT_STANDBY_LEGACY_FALLBACK_BASE_MS);

    tokio::spawn(async move {
        let mut health_monitor = TunnelHealthMonitor::new(&active_policy);
        let mut better_pop_streak: HashMap<String, u8> = HashMap::new();
        let manifest_refresh_every = opts
            .manifest_refresh_interval
            .unwrap_or_else(|| std::time::Duration::from_secs(300));
        let mut next_manifest_refresh_at = tokio::time::Instant::now() + manifest_refresh_every;
        let mut last_unknown_pop_refresh_at: Option<tokio::time::Instant> = None;
        let unknown_pop_refresh_cooldown = opts
            .unknown_pop_refresh_cooldown
            .unwrap_or_else(|| std::time::Duration::from_secs(2));
        let mut standby_client =
            StandbyKeepAliveClient::new(&cfg.control_plane_url, extra_ca.clone()).ok();

        let mut pending_active = initial_active;
        let mut pending_standby = initial_standby;

        let compute_next_hybrid_reprobe_at = |pol: &SidecarRuntimePolicy, now: tokio::time::Instant| {
            if pol.probe_mode == ProbeMode::Hybrid && pol.periodic_reprobe_interval_sec > 0 {
                let jittered = jitter_secs_with_pct(
                    pol.periodic_reprobe_interval_sec,
                    pol.periodic_reprobe_jitter_pct,
                );
                Some(now + std::time::Duration::from_secs(jittered))
            } else {
                None
            }
        };

        enum FailoverAction {
            None,
            Failover { exclude_current: bool },
            EnterStandby(StandbyReason),
            StopTerminal(String),
        }

        'outer: loop {
            let (mut current_pop_id, mut current_handle, mut current_events, active_ticket_cap_secs) =
                if let Some(active) = pending_active.take() {
                    active
                } else {
                    let reason = pending_standby.take().unwrap_or(StandbyReason::RelayDisabled);
                    update_shared_diag(
                        shared_diag.as_ref(),
                        None,
                        "standby",
                        active_policy.policy_version,
                    );
                    let mut cur_reason = reason;
                    let mut unsupported_fallback_attempt: u32 = 0;
                    let mut wake_error_attempt: u32 = 0;
                    let mut use_legacy_fallback = standby_client.is_none();
                    let mut bounce_streak: u32 = 0;
                    loop {
                        if use_legacy_fallback {
                            let delay = jittered_standby_backoff(
                                standby_legacy_fallback_base_ms,
                                unsupported_fallback_attempt,
                                60_000,
                            );
                            unsupported_fallback_attempt = unsupported_fallback_attempt.saturating_add(1);
                            tokio::select! {
                                _ = &mut shutdown_rx => break 'outer,
                                _ = tokio::time::sleep_until(next_manifest_refresh_at) => {
                                    next_manifest_refresh_at = tokio::time::Instant::now() + manifest_refresh_every;
                                    if let Some(env) = fetch_manifest_envelope(&cfg.control_plane_url).await {
                                        try_apply_refreshed_manifest(
                                            &mut tuf,
                                            &cfg.state_store,
                                            &mut active_manifest,
                                            Some(env),
                                        );
                                    }
                                    continue;
                                }
                                _ = tokio::time::sleep(delay) => {}
                            }
                        } else if let Some(ref mut sc) = standby_client {
                            let tok_res = token_provider.current_token(standby_poll_timeout).await;
                            let bearer = tok_res.ok().flatten();
                            let poll_res = tokio::select! {
                                _ = &mut shutdown_rx => break 'outer,
                                _ = tokio::time::sleep_until(next_manifest_refresh_at) => {
                                    next_manifest_refresh_at = tokio::time::Instant::now() + manifest_refresh_every;
                                    if let Some(env) = fetch_manifest_envelope(&cfg.control_plane_url).await {
                                        try_apply_refreshed_manifest(
                                            &mut tuf,
                                            &cfg.state_store,
                                            &mut active_manifest,
                                            Some(env),
                                        );
                                    }
                                    continue;
                                }
                                r = sc.poll_once(
                                    &cfg.instance_id,
                                    bearer.as_deref(),
                                    cur_reason,
                                    standby_poll_timeout,
                                    standby_error_backoff_base_ms,
                                ) => r,
                            };
                            match poll_res {
                                StandbyPollResult::ContinueStandby => {
                                    wake_error_attempt = 0;
                                    tokio::select! {
                                        _ = &mut shutdown_rx => break 'outer,
                                        _ = tokio::time::sleep(std::time::Duration::from_millis(25)) => {}
                                    }
                                    continue;
                                }
                                StandbyPollResult::Unauthorized => {
                                    let _ = token_provider
                                        .refresh_after_401(bearer.as_deref(), standby_poll_timeout)
                                        .await;
                                    continue;
                                }
                                StandbyPollResult::EndpointUnsupported => {
                                    use_legacy_fallback = true;
                                    unsupported_fallback_attempt = 0;
                                    continue;
                                }
                                StandbyPollResult::Backoff { delay, .. } => {
                                    tokio::select! {
                                        _ = &mut shutdown_rx => break 'outer,
                                        _ = tokio::time::sleep(delay) => {}
                                    }
                                    continue;
                                }
                                StandbyPollResult::WakeNow => {}
                            }
                        }

                        let assign_res = request_pop_assignment_full_with_auth(
                            &cfg.control_plane_url,
                            &cfg.instance_id,
                            Some(token_provider.as_ref()),
                            cfg.gateway_token.as_deref(),
                            cfg.preferred_pop_id.as_deref(),
                            cfg.preferred_region.as_deref(),
                            &[],
                            None,
                        )
                        .await;
                        match assign_res {
                            Ok((next_pop_id, next_ticket, fresh_manifest, next_pol_env)) => {
                                try_apply_refreshed_manifest(
                                    &mut tuf,
                                    &cfg.state_store,
                                    &mut active_manifest,
                                    fresh_manifest,
                                );
                                if !policy_override_locked {
                                    apply_verified_assign_policy(
                                        &mut tuf,
                                        &cfg.state_store,
                                        next_pol_env,
                                        &mut active_policy,
                                        &policy_tx,
                                        &mut health_monitor,
                                        shared_diag.as_ref(),
                                    );
                                }
                                if let Some(next_ws_url) = tuf.resolve_pop_ws_url(&next_pop_id) {
                                    let ticket_cap = extract_ticket_max_session_secs(&next_ticket)
                                        .unwrap_or(active_policy.max_session_sec)
                                        .clamp(3_600, 604_800);
                                    match connect_and_wait_authenticated_outcome(
                                        build_supervisor_sidecar_config(
                                            &cfg,
                                            next_ws_url,
                                            next_ticket,
                                            &active_manifest,
                                        ),
                                        policy_rx.clone(),
                                        hb_ov,
                                        bh_ov,
                                        extra_ca.clone(),
                                        telemetry.clone(),
                                        Arc::clone(&cookie_jars),
                                        Some(Arc::clone(&token_provider)),
                                    )
                                    .await
                                    {
                                        ConnectOutcome::Connected(new_handle, new_events) => {
                                            wake_error_attempt = 0;
                                            health_monitor.on_network_or_session_reset();
                                            better_pop_streak.clear();
                                            update_shared_diag(
                                                shared_diag.as_ref(),
                                                Some(&next_pop_id),
                                                "tunnel",
                                                active_policy.policy_version,
                                            );
                                            break (next_pop_id, new_handle, new_events, ticket_cap);
                                        }
                                        ConnectOutcome::EnterStandby(next_reason) => {
                                            cur_reason = next_reason;
                                            bounce_streak = bounce_streak.saturating_add(1);
                                            if bounce_streak >= 2 {
                                                let guard_ms = standby_error_backoff_base_ms.min(1_000).max(50);
                                                tokio::select! {
                                                    _ = &mut shutdown_rx => break 'outer,
                                                    _ = tokio::time::sleep(std::time::Duration::from_millis(guard_ms)) => {}
                                                }
                                            }
                                        }
                                        ConnectOutcome::Failed => {
                                            let delay = jittered_standby_backoff(
                                                standby_error_backoff_base_ms,
                                                wake_error_attempt,
                                                60_000,
                                            );
                                            wake_error_attempt = wake_error_attempt.saturating_add(1);
                                            tokio::select! {
                                                _ = &mut shutdown_rx => break 'outer,
                                                _ = tokio::time::sleep(delay) => {}
                                            }
                                        }
                                    }
                                } else {
                                    if let Some(env) = fetch_manifest_envelope(&cfg.control_plane_url).await {
                                        try_apply_refreshed_manifest(
                                            &mut tuf,
                                            &cfg.state_store,
                                            &mut active_manifest,
                                            Some(env),
                                        );
                                    }
                                    let delay = jittered_standby_backoff(
                                        standby_error_backoff_base_ms,
                                        wake_error_attempt,
                                        60_000,
                                    );
                                    wake_error_attempt = wake_error_attempt.saturating_add(1);
                                    tokio::select! {
                                        _ = &mut shutdown_rx => break 'outer,
                                        _ = tokio::time::sleep(delay) => {}
                                    }
                                }
                            }
                            Err(err) => {
                                if let Some(next_reason) = extract_standby_reason_from_err(err.as_ref()) {
                                    cur_reason = next_reason;
                                    bounce_streak = bounce_streak.saturating_add(1);
                                    if bounce_streak >= 2 {
                                        let guard_ms = standby_error_backoff_base_ms.min(1_000).max(50);
                                        tokio::select! {
                                            _ = &mut shutdown_rx => break 'outer,
                                            _ = tokio::time::sleep(std::time::Duration::from_millis(guard_ms)) => {}
                                        }
                                    }
                                } else {
                                    let delay = jittered_standby_backoff(
                                        standby_error_backoff_base_ms,
                                        wake_error_attempt,
                                        60_000,
                                    );
                                    wake_error_attempt = wake_error_attempt.saturating_add(1);
                                    tokio::select! {
                                        _ = &mut shutdown_rx => break 'outer,
                                        _ = tokio::time::sleep(delay) => {}
                                    }
                                }
                            }
                        }
                    }
                };

            let mut session_started_at = tokio::time::Instant::now();
            let mut session_hard_cap_at =
                session_started_at + std::time::Duration::from_secs(active_ticket_cap_secs);
            let mut max_session_deadline = (session_started_at
                + std::time::Duration::from_secs(next_jittered_max_session_secs_with_policy(&active_policy)))
            .min(session_hard_cap_at);
            let mut periodic_reprobe_at =
                compute_next_hybrid_reprobe_at(&active_policy, session_started_at);
            let mut perf_interval_secs = active_policy.telemetry.perf_sample_interval_sec.max(10);
            let mut next_perf_sample_at =
                tokio::time::Instant::now() + std::time::Duration::from_secs(perf_interval_secs);
            let mut perf_scheduled_at = next_perf_sample_at;

            loop {
            let far_future = tokio::time::Instant::now() + std::time::Duration::from_secs(86_400 * 30);
            let hybrid_sleep_at = periodic_reprobe_at.unwrap_or(far_future);
            let hybrid_enabled = periodic_reprobe_at.is_some();

            tokio::select! {
                _ = &mut shutdown_rx => {
                    current_handle.shutdown();
                    break 'outer;
                }
                _ = tokio::time::sleep_until(next_perf_sample_at) => {
                    let now_lag = tokio::time::Instant::now();
                    let lag_ms = now_lag.saturating_duration_since(perf_scheduled_at).as_millis() as u64;
                    if let Some(ref tel) = telemetry {
                        tel.record_perf("sidecar_event_loop_lag_ms", lag_ms);
                    }
                    perf_interval_secs = active_policy.telemetry.perf_sample_interval_sec.max(10);
                    perf_scheduled_at = now_lag + std::time::Duration::from_secs(perf_interval_secs);
                    next_perf_sample_at = perf_scheduled_at;
                }
                _ = tokio::time::sleep_until(next_manifest_refresh_at) => {
                    next_manifest_refresh_at = tokio::time::Instant::now() + manifest_refresh_every;
                    let fetched = tokio::select! {
                        _ = &mut shutdown_rx => {
                            current_handle.shutdown();
                            break;
                        }
                        res = fetch_manifest_envelope(&cfg.control_plane_url) => res,
                    };
                    if let Some(env) = fetched {
                        try_apply_refreshed_manifest(
                            &mut tuf,
                            &cfg.state_store,
                            &mut active_manifest,
                            Some(env),
                        );
                    }
                }
                _ = tokio::time::sleep_until(max_session_deadline) => {
                    if current_handle.has_active_streams().await {
                        max_session_deadline = tokio::time::Instant::now()
                            + std::time::Duration::from_secs(active_policy.rotation_busy_retry_sec.max(10));
                        continue;
                    }
                    let rtts = if active_policy.rotation_reprobe && active_policy.probe_mode != ProbeMode::Disabled {
                        let cand_eps = filter_probe_endpoints(
                            &tuf.pop_endpoints(),
                            &active_policy,
                            None,
                            &[],
                            cfg.preferred_region.as_deref(),
                            &tuf,
                        );
                        probe_pop_rtts_with_policy_and_plaintext(
                            &cand_eps,
                            tuf.pop_pins(),
                            tuf.pop_plaintext_ids(),
                            &[],
                            &active_policy,
                            extra_ca.as_deref(),
                        )
                        .await
                    } else {
                        HashMap::new()
                    };
                    let rtts_opt = (!rtts.is_empty()).then_some(&rtts);
                    let sticky_pref = cfg.preferred_pop_id.as_deref().or(if active_policy.rotation_reprobe {
                        None
                    } else {
                        Some(current_pop_id.as_str())
                    });
                    if let Ok((assigned_pop, next_ticket, fresh_manifest, next_pol_env)) =
                        request_pop_assignment_full_with_auth(
                            &cfg.control_plane_url,
                            &cfg.instance_id,
                            Some(token_provider.as_ref()),
                            cfg.gateway_token.as_deref(),
                            sticky_pref,
                            cfg.preferred_region.as_deref(),
                            &[],
                            rtts_opt,
                        )
                        .await
                    {
                        try_apply_refreshed_manifest(&mut tuf, &cfg.state_store, &mut active_manifest, fresh_manifest);
                        if !policy_override_locked {
                            apply_verified_assign_policy(
                                &mut tuf,
                                &cfg.state_store,
                                next_pol_env,
                                &mut active_policy,
                                &policy_tx,
                                &mut health_monitor,
                                shared_diag.as_ref(),
                            );
                        }
                        if let Some(assigned_ws) = tuf.resolve_pop_ws_url(&assigned_pop) {
                            let ticket_cap = extract_ticket_max_session_secs(&next_ticket)
                                .unwrap_or(active_policy.max_session_sec)
                                .clamp(3_600, 604_800);
                            if let Some((new_handle, new_events)) = connect_and_wait_authenticated_with_policy_and_auth(
                                build_supervisor_sidecar_config(&cfg, assigned_ws, next_ticket, &active_manifest),
                                policy_rx.clone(),
                                hb_ov,
                                bh_ov,
                                extra_ca.clone(),
                                telemetry.clone(),
                                Arc::clone(&cookie_jars),
                                Some(Arc::clone(&token_provider)),
                            )
                            .await
                            {
                                info!(pop = %assigned_pop, "MAX_SESSION_SECS Make-Before-Break rotated POP session");
                                current_handle.shutdown();
                                current_pop_id = assigned_pop;
                                current_handle = new_handle;
                                current_events = new_events;
                                health_monitor.on_network_or_session_reset();
                                better_pop_streak.clear();
                                session_started_at = tokio::time::Instant::now();
                                session_hard_cap_at = session_started_at + std::time::Duration::from_secs(ticket_cap);
                                max_session_deadline = (session_started_at
                                    + std::time::Duration::from_secs(next_jittered_max_session_secs_with_policy(&active_policy)))
                                .min(session_hard_cap_at);
                                periodic_reprobe_at = compute_next_hybrid_reprobe_at(&active_policy, session_started_at);
                                update_shared_diag(shared_diag.as_ref(), Some(&current_pop_id), "tunnel", active_policy.policy_version);
                                continue;
                            }
                        }
                    }
                    max_session_deadline = tokio::time::Instant::now()
                        + std::time::Duration::from_secs(active_policy.rotation_busy_retry_sec.max(10));
                }
                _ = tokio::time::sleep_until(hybrid_sleep_at), if hybrid_enabled => {
                    let now_hr = tokio::time::Instant::now();
                    periodic_reprobe_at = compute_next_hybrid_reprobe_at(&active_policy, now_hr);
                    if cfg.preferred_pop_id.is_some()
                        || active_policy.probe_mode != ProbeMode::Hybrid
                        || health_monitor.in_switch_cooldown(now_hr)
                    {
                        continue;
                    }
                    let Some(curr_rtt_ms) = current_handle.current_median_rtt_ms() else {
                        continue;
                    };
                    if curr_rtt_ms <= active_policy.good_rtt_skip_ms {
                        continue;
                    }
                    if !active_policy.allow_probe_when_active && current_handle.has_active_streams().await {
                        continue;
                    }
                    let cand_eps = filter_probe_endpoints(
                        &tuf.pop_endpoints(),
                        &active_policy,
                        None,
                        &[current_pop_id.clone()],
                        cfg.preferred_region.as_deref(),
                        &tuf,
                    );
                    if cand_eps.is_empty() {
                        continue;
                    }
                    let alt_rtts = probe_candidates_with_telemetry(
                        &cand_eps,
                        tuf.pop_pins(),
                        tuf.pop_plaintext_ids(),
                        &[current_pop_id.clone()],
                        &active_policy,
                        extra_ca.as_deref(),
                        telemetry.as_ref(),
                        "hybrid_periodic",
                    )
                    .await;
                    let best_alt = alt_rtts
                        .iter()
                        .min_by_key(|(_, ms)| **ms)
                        .map(|(pid, ms)| (pid.clone(), *ms));
                    let Some((cand_pop, cand_ms)) = best_alt else {
                        better_pop_streak.clear();
                        health_monitor.record_reprobe_outcome(false, now_hr);
                        continue;
                    };
                    if !active_policy.should_migrate_by_hysteresis(curr_rtt_ms, cand_ms) {
                        better_pop_streak.clear();
                        health_monitor.record_reprobe_outcome(false, now_hr);
                        continue;
                    }
                    let next_streak = better_pop_streak.get(&cand_pop).copied().unwrap_or(0).saturating_add(1);
                    better_pop_streak.clear();
                    better_pop_streak.insert(cand_pop.clone(), next_streak);
                    if next_streak < active_policy.migrate_required_streak
                        || (active_policy.migrate_require_idle && current_handle.has_active_streams().await)
                    {
                        continue;
                    }
                    let mut all_rtts = alt_rtts;
                    all_rtts.insert(current_pop_id.clone(), curr_rtt_ms);
                    let mut switched = false;
                    if let Ok((assigned_pop, next_ticket, fresh_manifest, next_pol_env)) =
                        request_pop_assignment_full_with_auth(
                            &cfg.control_plane_url,
                            &cfg.instance_id,
                            Some(token_provider.as_ref()),
                            cfg.gateway_token.as_deref(),
                            None,
                            cfg.preferred_region.as_deref(),
                            &[],
                            Some(&all_rtts),
                        )
                        .await
                    {
                        try_apply_refreshed_manifest(&mut tuf, &cfg.state_store, &mut active_manifest, fresh_manifest);
                        if !policy_override_locked {
                            apply_verified_assign_policy(
                                &mut tuf,
                                &cfg.state_store,
                                next_pol_env,
                                &mut active_policy,
                                &policy_tx,
                                &mut health_monitor,
                                shared_diag.as_ref(),
                            );
                        }
                        if assigned_pop != current_pop_id {
                            if let Some(assigned_ws) = tuf.resolve_pop_ws_url(&assigned_pop) {
                                let ticket_cap = extract_ticket_max_session_secs(&next_ticket)
                                    .unwrap_or(active_policy.max_session_sec)
                                    .clamp(3_600, 604_800);
                                if let Some((new_handle, new_events)) = connect_and_wait_authenticated_with_policy_and_auth(
                                    build_supervisor_sidecar_config(&cfg, assigned_ws, next_ticket, &active_manifest),
                                    policy_rx.clone(),
                                    hb_ov,
                                    bh_ov,
                                    extra_ca.clone(),
                                    telemetry.clone(),
                                    Arc::clone(&cookie_jars),
                                    Some(Arc::clone(&token_provider)),
                                )
                                .await
                                {
                                    info!(old = %current_pop_id, new = %assigned_pop, old_rtt_ms = curr_rtt_ms, new_rtt_ms = cand_ms, "hybrid Make-Before-Break switched POP");
                                    current_handle.shutdown();
                                    current_pop_id = assigned_pop;
                                    current_handle = new_handle;
                                    current_events = new_events;
                                    better_pop_streak.clear();
                                    switched = true;
                                    session_started_at = tokio::time::Instant::now();
                                    session_hard_cap_at = session_started_at + std::time::Duration::from_secs(ticket_cap);
                                    max_session_deadline = (session_started_at
                                        + std::time::Duration::from_secs(next_jittered_max_session_secs_with_policy(&active_policy)))
                                    .min(session_hard_cap_at);
                                    periodic_reprobe_at = compute_next_hybrid_reprobe_at(&active_policy, session_started_at);
                                    update_shared_diag(shared_diag.as_ref(), Some(&current_pop_id), "tunnel", active_policy.policy_version);
                                }
                            }
                        }
                    }
                    health_monitor.record_reprobe_outcome(switched, tokio::time::Instant::now());
                }
                ev_opt = current_events.recv() => {
                    let action = match ev_opt {
                        None => FailoverAction::Failover { exclude_current: true },
                        Some(SidecarEvent::PolicyUpdated { policy: new_pol }) => {
                            if !policy_override_locked {
                                active_policy = new_pol.clamp();
                                let _ = policy_tx.send(active_policy.clone());
                                health_monitor.update_policy(&active_policy);
                                let new_deadline = (session_started_at
                                    + std::time::Duration::from_secs(next_jittered_max_session_secs_with_policy(&active_policy)))
                                .min(session_hard_cap_at);
                                max_session_deadline = new_deadline;
                                periodic_reprobe_at = compute_next_hybrid_reprobe_at(&active_policy, tokio::time::Instant::now());
                                update_shared_diag(shared_diag.as_ref(), None, "tunnel", active_policy.policy_version);
                            }
                            FailoverAction::None
                        }
                        Some(SidecarEvent::PingSample { ok, rtt_ms }) => {
                            let now_sample = tokio::time::Instant::now();
                            let dec = health_monitor.record_sample(ok, rtt_ms, now_sample);
                            if dec.degraded && cfg.preferred_pop_id.is_none() && !health_monitor.in_switch_cooldown(now_sample) {
                                let curr_rtt_opt = current_handle.current_median_rtt_ms().or(rtt_ms);
                                let skip_good = dec.reason == HealthTriggerReason::HighRtt
                                    && curr_rtt_opt.is_some_and(|ms| ms <= active_policy.good_rtt_skip_ms);
                                let skip_busy = !active_policy.allow_probe_when_active
                                    && current_handle.has_active_streams().await;
                                if !skip_good && !skip_busy {
                                    let cand_eps = filter_probe_endpoints(
                                        &tuf.pop_endpoints(),
                                        &active_policy,
                                        None,
                                        &[current_pop_id.clone()],
                                        cfg.preferred_region.as_deref(),
                                        &tuf,
                                    );
                                    let alt_rtts = if cand_eps.is_empty() {
                                        HashMap::new()
                                    } else {
                                        probe_candidates_with_telemetry(
                                            &cand_eps,
                                            tuf.pop_pins(),
                                            tuf.pop_plaintext_ids(),
                                            &[current_pop_id.clone()],
                                            &active_policy,
                                            extra_ca.as_deref(),
                                            telemetry.as_ref(),
                                            "passive_degraded",
                                        )
                                        .await
                                    };
                                    let best_alt = alt_rtts
                                        .iter()
                                        .min_by_key(|(_, ms)| **ms)
                                        .map(|(pid, ms)| (pid.clone(), *ms));
                                    let mut switched = false;
                                    let mut streak_pending = false;
                                    if let Some((cand_pop, cand_ms)) = best_alt {
                                        let current_cmp = curr_rtt_opt.unwrap_or(active_policy.degraded_rtt_threshold_ms.saturating_mul(2));
                                        let hysteresis_ok = dec.reason == HealthTriggerReason::PingTimeout
                                            || active_policy.should_migrate_by_hysteresis(current_cmp, cand_ms);
                                        if hysteresis_ok {
                                            let next_streak = if dec.reason == HealthTriggerReason::PingTimeout {
                                                active_policy.migrate_required_streak
                                            } else {
                                                better_pop_streak.get(&cand_pop).copied().unwrap_or(0).saturating_add(1)
                                            };
                                            better_pop_streak.clear();
                                            better_pop_streak.insert(cand_pop.clone(), next_streak);
                                            if next_streak < active_policy.migrate_required_streak {
                                                streak_pending = true;
                                            }
                                            if next_streak >= active_policy.migrate_required_streak
                                                && !(active_policy.migrate_require_idle && current_handle.has_active_streams().await)
                                            {
                                                let mut all_rtts = alt_rtts;
                                                if let Some(cm) = curr_rtt_opt {
                                                    all_rtts.insert(current_pop_id.clone(), cm);
                                                }
                                                if let Ok((assigned_pop, next_ticket, fresh_manifest, next_pol_env)) =
                                                    request_pop_assignment_full_with_auth(
                                                        &cfg.control_plane_url,
                                                        &cfg.instance_id,
                                                        Some(token_provider.as_ref()),
                                                        cfg.gateway_token.as_deref(),
                                                        None,
                                                        cfg.preferred_region.as_deref(),
                                                        &[],
                                                        Some(&all_rtts),
                                                    )
                                                    .await
                                                {
                                                    try_apply_refreshed_manifest(&mut tuf, &cfg.state_store, &mut active_manifest, fresh_manifest);
                                                    if !policy_override_locked {
                                                        apply_verified_assign_policy(
                                                            &mut tuf,
                                                            &cfg.state_store,
                                                            next_pol_env,
                                                            &mut active_policy,
                                                            &policy_tx,
                                                            &mut health_monitor,
                                                            shared_diag.as_ref(),
                                                        );
                                                    }
                                                    if assigned_pop != current_pop_id {
                                                        if let Some(assigned_ws) = tuf.resolve_pop_ws_url(&assigned_pop) {
                                                            let ticket_cap = extract_ticket_max_session_secs(&next_ticket)
                                                                .unwrap_or(active_policy.max_session_sec)
                                                                .clamp(3_600, 604_800);
                                                            if let Some((new_handle, new_events)) = connect_and_wait_authenticated_with_policy_and_auth(
                                                                build_supervisor_sidecar_config(&cfg, assigned_ws, next_ticket, &active_manifest),
                                                                policy_rx.clone(),
                                                                hb_ov,
                                                                bh_ov,
                                                                extra_ca.clone(),
                                                                telemetry.clone(),
                                                                Arc::clone(&cookie_jars),
                                                                Some(Arc::clone(&token_provider)),
                                                            )
                                                            .await
                                                            {
                                                                info!(old = %current_pop_id, new = %assigned_pop, reason = ?dec.reason, "passive degraded Make-Before-Break switched POP");
                                                                current_handle.shutdown();
                                                                current_pop_id = assigned_pop;
                                                                current_handle = new_handle;
                                                                current_events = new_events;
                                                                better_pop_streak.clear();
                                                                switched = true;
                                                                session_started_at = tokio::time::Instant::now();
                                                                session_hard_cap_at = session_started_at + std::time::Duration::from_secs(ticket_cap);
                                                                max_session_deadline = (session_started_at
                                                                    + std::time::Duration::from_secs(next_jittered_max_session_secs_with_policy(&active_policy)))
                                                                .min(session_hard_cap_at);
                                                                periodic_reprobe_at = compute_next_hybrid_reprobe_at(&active_policy, session_started_at);
                                                                update_shared_diag(shared_diag.as_ref(), Some(&current_pop_id), "tunnel", active_policy.policy_version);
                                                            }
                                                        }
                                                    }
                                                }
                                            }
                                        } else {
                                            better_pop_streak.clear();
                                        }
                                    } else {
                                        better_pop_streak.clear();
                                    }
                                    if streak_pending && !switched {
                                        health_monitor.mark_reprobe_checked_non_failed(tokio::time::Instant::now());
                                    } else {
                                        health_monitor.record_reprobe_outcome(switched, tokio::time::Instant::now());
                                    }
                                }
                            }
                            FailoverAction::None
                        }
                        Some(SidecarEvent::ReprobeNowRequested { reason, target_pop_ids, jitter_max_ms }) => {
                            let delay_ms = migration_jitter_delay_ms(jitter_max_ms, 0);
                            if delay_ms > 0 {
                                tokio::select! {
                                    _ = &mut shutdown_rx => {
                                        current_handle.shutdown();
                                        break;
                                    }
                                    _ = tokio::time::sleep(std::time::Duration::from_millis(delay_ms)) => {}
                                }
                            }
                            info!(%reason, count = target_pop_ids.len(), "executing CMD_REPROBE_NOW");
                            let cand_eps = filter_probe_endpoints(
                                &tuf.pop_endpoints(),
                                &active_policy,
                                Some(&target_pop_ids),
                                &[],
                                cfg.preferred_region.as_deref(),
                                &tuf,
                            );
                            let mut rtts = if cand_eps.is_empty() {
                                HashMap::new()
                            } else {
                                probe_candidates_with_telemetry(
                                    &cand_eps,
                                    tuf.pop_pins(),
                                    tuf.pop_plaintext_ids(),
                                    &[],
                                    &active_policy,
                                    extra_ca.as_deref(),
                                    telemetry.as_ref(),
                                    "cmd_reprobe_now",
                                )
                                .await
                            };
                            if let Some(curr_ms) = current_handle.current_median_rtt_ms() {
                                rtts.entry(current_pop_id.clone()).or_insert(curr_ms);
                            }
                            let rtts_opt = (!rtts.is_empty()).then_some(&rtts);
                            if let Ok((assigned_pop, next_ticket, fresh_manifest, next_pol_env)) =
                                request_pop_assignment_full_with_auth(
                                    &cfg.control_plane_url,
                                    &cfg.instance_id,
                                    Some(token_provider.as_ref()),
                                    cfg.gateway_token.as_deref(),
                                    cfg.preferred_pop_id.as_deref(),
                                    cfg.preferred_region.as_deref(),
                                    &[],
                                    rtts_opt,
                                )
                                .await
                            {
                                try_apply_refreshed_manifest(&mut tuf, &cfg.state_store, &mut active_manifest, fresh_manifest);
                                if !policy_override_locked {
                                    apply_verified_assign_policy(
                                        &mut tuf,
                                        &cfg.state_store,
                                        next_pol_env,
                                        &mut active_policy,
                                        &policy_tx,
                                        &mut health_monitor,
                                        shared_diag.as_ref(),
                                    );
                                }
                                if assigned_pop != current_pop_id
                                    && !(active_policy.migrate_require_idle && current_handle.has_active_streams().await)
                                {
                                    if let Some(assigned_ws) = tuf.resolve_pop_ws_url(&assigned_pop) {
                                        let ticket_cap = extract_ticket_max_session_secs(&next_ticket)
                                            .unwrap_or(active_policy.max_session_sec)
                                            .clamp(3_600, 604_800);
                                        if let Some((new_handle, new_events)) = connect_and_wait_authenticated_with_policy_and_auth(
                                            build_supervisor_sidecar_config(&cfg, assigned_ws, next_ticket, &active_manifest),
                                            policy_rx.clone(),
                                            hb_ov,
                                            bh_ov,
                                            extra_ca.clone(),
                                            telemetry.clone(),
                                            Arc::clone(&cookie_jars),
                                            Some(Arc::clone(&token_provider)),
                                        )
                                        .await
                                        {
                                            current_handle.shutdown();
                                            current_pop_id = assigned_pop;
                                            current_handle = new_handle;
                                            current_events = new_events;
                                            health_monitor.record_reprobe_outcome(true, tokio::time::Instant::now());
                                            session_started_at = tokio::time::Instant::now();
                                            session_hard_cap_at = session_started_at + std::time::Duration::from_secs(ticket_cap);
                                            max_session_deadline = (session_started_at
                                                + std::time::Duration::from_secs(next_jittered_max_session_secs_with_policy(&active_policy)))
                                            .min(session_hard_cap_at);
                                            periodic_reprobe_at = compute_next_hybrid_reprobe_at(&active_policy, session_started_at);
                                            update_shared_diag(shared_diag.as_ref(), Some(&current_pop_id), "tunnel", active_policy.policy_version);
                                        }
                                    }
                                }
                            }
                            FailoverAction::None
                        }
                        Some(SidecarEvent::Disconnected { reason }) => {
                            if let Some(standby_reason) = StandbyReason::from_disconnect_reason(&reason) {
                                info!(pop = %current_pop_id, %reason, "POP disconnected with standby quota; entering standby without failover");
                                FailoverAction::EnterStandby(standby_reason)
                            } else if is_terminal_close_reason(&reason) {
                                error!(pop = %current_pop_id, %reason, "received terminal POP close code; stopping supervisor without failover");
                                FailoverAction::StopTerminal(reason)
                            } else {
                                warn!(pop = %current_pop_id, %reason, "POP disconnected; failing over to standby POP");
                                FailoverAction::Failover { exclude_current: true }
                            }
                        }
                        Some(SidecarEvent::ForceReconnectRequested { jitter_max_ms }) => {
                            let delay_ms = migration_jitter_delay_ms(jitter_max_ms, 0);
                            if delay_ms > 0 {
                                tokio::select! {
                                    _ = &mut shutdown_rx => {
                                        current_handle.shutdown();
                                        break;
                                    }
                                    _ = tokio::time::sleep(std::time::Duration::from_millis(delay_ms)) => {}
                                }
                            }
                            FailoverAction::Failover { exclude_current: false }
                        }
                        Some(ev @ (SidecarEvent::MigrateRequested { .. } | SidecarEvent::PendingMigrateEnvelope { .. })) => {
                            let migrate_params = match ev {
                                SidecarEvent::MigrateRequested {
                                    target_pop_id,
                                    deadline_sec,
                                    jitter_max_ms,
                                } => Some((target_pop_id, deadline_sec, jitter_max_ms)),
                                SidecarEvent::PendingMigrateEnvelope {
                                    envelope,
                                    target_pop_id,
                                } => {
                                    if let Ok(disk_ar) = cfg.state_store.load_anti_rollback() {
                                        tuf.sync_anti_rollback_floor(&disk_ar);
                                    }
                                    let now_inst = tokio::time::Instant::now();
                                    let allow_refresh = last_unknown_pop_refresh_at
                                        .is_none_or(|prev| now_inst.saturating_duration_since(prev) >= unknown_pop_refresh_cooldown);
                                    if !tuf.has_pop(&target_pop_id) && allow_refresh {
                                        last_unknown_pop_refresh_at = Some(now_inst);
                                        let refreshed = tokio::select! {
                                            _ = &mut shutdown_rx => {
                                                current_handle.shutdown();
                                                break;
                                            }
                                            res = fetch_manifest_envelope(&cfg.control_plane_url) => res,
                                        };
                                        if let Some(fresh_env) = refreshed {
                                            try_apply_refreshed_manifest(
                                                &mut tuf,
                                                &cfg.state_store,
                                                &mut active_manifest,
                                                Some(fresh_env),
                                            );
                                        }
                                    }
                                    match tuf.verify_command(&envelope, now_ms()) {
                                        Ok(cmd) => {
                                            if let Ok(disk_ar) = cfg.state_store.load_anti_rollback() {
                                                tuf.sync_anti_rollback_floor(&disk_ar);
                                            }
                                            if let Err(e) = cfg.state_store.save_anti_rollback(tuf.anti_rollback_state()) {
                                                warn!(error = %e, "failed to persist anti-rollback state after refreshed migrate verify");
                                            }
                                            match cmd.command {
                                                Some(Command::MigratePop(m)) => {
                                                    Some((m.target_pop_id, m.deadline_sec, m.jitter_max_ms))
                                                }
                                                _ => None,
                                            }
                                        }
                                        Err(e) => {
                                            warn!(error = %e, target_pop = %target_pop_id, "rejected untrusted/replayed CMD_MIGRATE_POP after manifest refresh");
                                            if let Some(ref tel) = telemetry {
                                                tel.record_error(
                                                    "sidecar_tuf_error",
                                                    "TUF_COMMAND_REJECTED",
                                                    vec![e.error_code().to_string()],
                                                    DiagnosticContext {
                                                        pop_id: Some(current_pop_id.clone()),
                                                        stage: Some("tunnel".into()),
                                                        policy_version: Some(active_policy.policy_version),
                                                        ..Default::default()
                                                    },
                                                    active_policy.telemetry.include_backtrace,
                                                );
                                            }
                                            None
                                        }
                                    }
                                }
                                _ => None,
                            };
                            let Some((target_pop_id, deadline_sec, jitter_max_ms)) = migrate_params else {
                                continue;
                            };
                            let Some(_target_ws_url) = tuf.resolve_pop_ws_url(&target_pop_id) else {
                                warn!(pop = %target_pop_id, "ignoring migrate to untrusted POP");
                                continue;
                            };
                            let delay_ms = migration_jitter_delay_ms(jitter_max_ms, deadline_sec);
                            if delay_ms > 0 {
                                tokio::select! {
                                    _ = &mut shutdown_rx => {
                                        current_handle.shutdown();
                                        break;
                                    }
                                    _ = tokio::time::sleep(std::time::Duration::from_millis(delay_ms)) => {}
                                }
                            }
                            info!(from = %current_pop_id, to = %target_pop_id, delay_ms, "starting Make-Before-Break POP migration");
                            let mut rtt_hints = HashMap::new();
                            if let Some(curr_ms) = current_handle.current_median_rtt_ms() {
                                rtt_hints.insert(current_pop_id.clone(), curr_ms);
                            }
                            let rtt_hints_opt = (!rtt_hints.is_empty()).then_some(&rtt_hints);
                            let Ok((assigned_pop, next_ticket, fresh_manifest, next_pol_env)) =
                                request_pop_assignment_full_with_auth(
                                    &cfg.control_plane_url,
                                    &cfg.instance_id,
                                    Some(token_provider.as_ref()),
                                    cfg.gateway_token.as_deref(),
                                    Some(&target_pop_id),
                                    cfg.preferred_region.as_deref(),
                                    &[],
                                    rtt_hints_opt,
                                )
                                .await
                            else {
                                continue;
                            };
                            try_apply_refreshed_manifest(
                                &mut tuf,
                                &cfg.state_store,
                                &mut active_manifest,
                                fresh_manifest,
                            );
                            if !policy_override_locked {
                                apply_verified_assign_policy(
                                    &mut tuf,
                                    &cfg.state_store,
                                    next_pol_env,
                                    &mut active_policy,
                                    &policy_tx,
                                    &mut health_monitor,
                                    shared_diag.as_ref(),
                                );
                            }
                            let Some(assigned_ws) = tuf.resolve_pop_ws_url(&assigned_pop) else {
                                continue;
                            };
                            let ticket_cap = extract_ticket_max_session_secs(&next_ticket)
                                .unwrap_or(active_policy.max_session_sec)
                                .clamp(3_600, 604_800);
                            if let Some((new_handle, new_events)) = connect_and_wait_authenticated_with_policy_and_auth(
                                build_supervisor_sidecar_config(&cfg, assigned_ws, next_ticket, &active_manifest),
                                policy_rx.clone(),
                                hb_ov,
                                bh_ov,
                                extra_ca.clone(),
                                telemetry.clone(),
                                Arc::clone(&cookie_jars),
                                Some(Arc::clone(&token_provider)),
                            )
                            .await
                            {
                                info!(old = %current_pop_id, new = %assigned_pop, "Make-Before-Break authenticated on new POP; draining old POP");
                                current_handle.shutdown();
                                current_pop_id = assigned_pop;
                                current_handle = new_handle;
                                current_events = new_events;
                                health_monitor.on_network_or_session_reset();
                                better_pop_streak.clear();
                                session_started_at = tokio::time::Instant::now();
                                session_hard_cap_at = session_started_at + std::time::Duration::from_secs(ticket_cap);
                                max_session_deadline = (session_started_at
                                    + std::time::Duration::from_secs(next_jittered_max_session_secs_with_policy(&active_policy)))
                                .min(session_hard_cap_at);
                                periodic_reprobe_at = compute_next_hybrid_reprobe_at(&active_policy, session_started_at);
                                update_shared_diag(shared_diag.as_ref(), Some(&current_pop_id), "tunnel", active_policy.policy_version);
                            }
                            FailoverAction::None
                        }
                        Some(_) => FailoverAction::None,
                    };

                    if let FailoverAction::StopTerminal(reason) = action {
                        let _ = terminal_stop_tx.send(Some(reason));
                        current_handle.shutdown();
                        break 'outer;
                    }
                    if let FailoverAction::EnterStandby(standby_reason) = action {
                        current_handle.shutdown();
                        pending_standby = Some(standby_reason);
                        break;
                    }
                    if let FailoverAction::Failover { exclude_current } = action {
                        current_handle.shutdown();
                        update_shared_diag(shared_diag.as_ref(), Some(&current_pop_id), "connect", active_policy.policy_version);
                        let failover_started_at = tokio::time::Instant::now();
                        let mut attempt: u32 = 0;
                        let mut exclude = if exclude_current {
                            vec![current_pop_id.clone()]
                        } else {
                            Vec::new()
                        };
                        let mut shutdown_requested = false;
                        let mut enter_standby_from_failover: Option<StandbyReason> = None;
                        loop {
                            let rtts = if attempt == 0 && active_policy.probe_mode != ProbeMode::Disabled {
                                let cand_eps = filter_probe_endpoints(
                                    &tuf.pop_endpoints(),
                                    &active_policy,
                                    None,
                                    &exclude,
                                    cfg.preferred_region.as_deref(),
                                    &tuf,
                                );
                                if cand_eps.is_empty() {
                                    HashMap::new()
                                } else {
                                    probe_candidates_with_telemetry(
                                        &cand_eps,
                                        tuf.pop_pins(),
                                        tuf.pop_plaintext_ids(),
                                        &exclude,
                                        &active_policy,
                                        extra_ca.as_deref(),
                                        telemetry.as_ref(),
                                        "failover",
                                    )
                                    .await
                                }
                            } else {
                                HashMap::new()
                            };
                            let rtts_opt = (!rtts.is_empty()).then_some(&rtts);
                            let pref_pop = cfg
                                .preferred_pop_id
                                .as_deref()
                                .filter(|p| !exclude.iter().any(|ex| ex == p));
                            match request_pop_assignment_full_with_auth(
                                &cfg.control_plane_url,
                                &cfg.instance_id,
                                Some(token_provider.as_ref()),
                                cfg.gateway_token.as_deref(),
                                pref_pop,
                                cfg.preferred_region.as_deref(),
                                &exclude,
                                rtts_opt,
                            )
                            .await
                            {
                                Ok((next_pop_id, next_ticket, fresh_manifest, next_pol_env)) => {
                                    try_apply_refreshed_manifest(
                                        &mut tuf,
                                        &cfg.state_store,
                                        &mut active_manifest,
                                        fresh_manifest,
                                    );
                                    if !policy_override_locked {
                                        apply_verified_assign_policy(
                                            &mut tuf,
                                            &cfg.state_store,
                                            next_pol_env,
                                            &mut active_policy,
                                            &policy_tx,
                                            &mut health_monitor,
                                            shared_diag.as_ref(),
                                        );
                                    }
                                    if let Some(next_ws_url) = tuf.resolve_pop_ws_url(&next_pop_id) {
                                        let ticket_cap = extract_ticket_max_session_secs(&next_ticket)
                                            .unwrap_or(active_policy.max_session_sec)
                                            .clamp(3_600, 604_800);
                                        match connect_and_wait_authenticated_outcome(
                                            build_supervisor_sidecar_config(&cfg, next_ws_url, next_ticket, &active_manifest),
                                            policy_rx.clone(),
                                            hb_ov,
                                            bh_ov,
                                            extra_ca.clone(),
                                            telemetry.clone(),
                                            Arc::clone(&cookie_jars),
                                            Some(Arc::clone(&token_provider)),
                                        )
                                        .await
                                        {
                                            ConnectOutcome::Connected(new_handle, new_events) => {
                                                if let Some(ref tel) = telemetry {
                                                    let rec_ms = tokio::time::Instant::now()
                                                        .saturating_duration_since(failover_started_at)
                                                        .as_millis() as u64;
                                                    tel.record_perf("sidecar_reconnect_duration_ms", rec_ms);
                                                }
                                                current_pop_id = next_pop_id;
                                                current_handle = new_handle;
                                                current_events = new_events;
                                                health_monitor.on_network_or_session_reset();
                                                better_pop_streak.clear();
                                                session_started_at = tokio::time::Instant::now();
                                                session_hard_cap_at = session_started_at + std::time::Duration::from_secs(ticket_cap);
                                                max_session_deadline = (session_started_at
                                                    + std::time::Duration::from_secs(next_jittered_max_session_secs_with_policy(&active_policy)))
                                                .min(session_hard_cap_at);
                                                periodic_reprobe_at = compute_next_hybrid_reprobe_at(&active_policy, session_started_at);
                                                update_shared_diag(shared_diag.as_ref(), Some(&current_pop_id), "tunnel", active_policy.policy_version);
                                                break;
                                            }
                                            ConnectOutcome::EnterStandby(sr) => {
                                                enter_standby_from_failover = Some(sr);
                                                break;
                                            }
                                            ConnectOutcome::Failed => {}
                                        }
                                    }
                                }
                                Err(err) => {
                                    if let Some(sr) = extract_standby_reason_from_err(err.as_ref()) {
                                        enter_standby_from_failover = Some(sr);
                                        break;
                                    }
                                }
                            }
                            if let Some(ref tel) = telemetry {
                                tel.record_error(
                                    "sidecar_assign_error",
                                    "FAILOVER_RETRY",
                                    vec!["ASSIGN_OR_CONNECT_FAILED".into()],
                                    DiagnosticContext {
                                        pop_id: Some(current_pop_id.clone()),
                                        stage: Some("assign".into()),
                                        failover_attempt: Some(attempt),
                                        policy_version: Some(active_policy.policy_version),
                                        ..Default::default()
                                    },
                                    active_policy.telemetry.include_backtrace,
                                );
                            }
                            exclude.clear();
                            let backoff_ms = next_jittered_backoff_ms_with_policy(&active_policy, attempt);
                            attempt = attempt.saturating_add(1);
                            warn!(backoff_ms, attempt, "failover assign failed; retrying with jittered backoff");
                            tokio::select! {
                                _ = &mut shutdown_rx => {
                                    shutdown_requested = true;
                                    break;
                                }
                                _ = tokio::time::sleep(std::time::Duration::from_millis(backoff_ms)) => {}
                            }
                        }
                        if let Some(sr) = enter_standby_from_failover {
                            pending_standby = Some(sr);
                            break;
                        }
                        if shutdown_requested {
                            break 'outer;
                        }
                    }
                }
            }
            }
        }
    });

    Ok(SidecarSupervisorHandle {
        shutdown_tx: Mutex::new(Some(shutdown_tx)),
        policy_rx: sup_policy_rx,
        terminal_stop_rx,
    })
}

#[allow(dead_code)]
async fn connect_and_wait_authenticated_with_policy(
    cfg: SidecarConfig,
    policy_rx: watch::Receiver<SidecarRuntimePolicy>,
    hb_ms: u64,
    bh_ms: u64,
    extra_root_ca_der: Option<Vec<u8>>,
    telemetry: Option<Arc<SidecarTelemetryCollector>>,
    cookie_jars: Arc<CookieJarMap>,
) -> Option<(SidecarHandle, mpsc::UnboundedReceiver<SidecarEvent>)> {
    let token_provider = cfg.control_plane_url.as_ref().map(|cp_url| {
        Arc::new(GatewayTokenProvider::new(
            cp_url.clone(),
            cfg.instance_id.clone(),
            Arc::clone(&cfg.identity),
            cfg.gateway_token.clone(),
        ))
    });
    connect_and_wait_authenticated_with_policy_and_auth(
        cfg,
        policy_rx,
        hb_ms,
        bh_ms,
        extra_root_ca_der,
        telemetry,
        cookie_jars,
        token_provider,
    )
    .await
}

enum ConnectOutcome {
    Connected(SidecarHandle, mpsc::UnboundedReceiver<SidecarEvent>),
    EnterStandby(StandbyReason),
    Failed,
}

#[allow(clippy::too_many_arguments)]
async fn connect_and_wait_authenticated_outcome(
    cfg: SidecarConfig,
    policy_rx: watch::Receiver<SidecarRuntimePolicy>,
    hb_ms: u64,
    bh_ms: u64,
    extra_root_ca_der: Option<Vec<u8>>,
    telemetry: Option<Arc<SidecarTelemetryCollector>>,
    cookie_jars: Arc<CookieJarMap>,
    token_provider: Option<Arc<GatewayTokenProvider>>,
) -> ConnectOutcome {
    let Ok(new_handle) = start_sidecar_with_policy_cookies_and_auth(
        cfg,
        policy_rx,
        hb_ms,
        bh_ms,
        extra_root_ca_der,
        telemetry,
        cookie_jars,
        token_provider,
    )
    .await
    else {
        return ConnectOutcome::Failed;
    };
    let Some(mut new_events) = new_handle.take_events_rx() else {
        new_handle.shutdown();
        return ConnectOutcome::Failed;
    };
    let mut authed = false;
    let mut standby_reason: Option<StandbyReason> = None;
    let wait_res = tokio::time::timeout(std::time::Duration::from_secs(10), async {
        while let Some(nev) = new_events.recv().await {
            if matches!(nev, SidecarEvent::Authenticated { .. }) {
                authed = true;
                break;
            }
            if let SidecarEvent::Disconnected { ref reason } = nev {
                if let Some(sr) = StandbyReason::from_disconnect_reason(reason) {
                    standby_reason = Some(sr);
                }
                break;
            }
        }
    })
    .await;
    if wait_res.is_ok() && authed {
        ConnectOutcome::Connected(new_handle, new_events)
    } else if let Some(sr) = standby_reason {
        new_handle.shutdown();
        ConnectOutcome::EnterStandby(sr)
    } else {
        new_handle.shutdown();
        ConnectOutcome::Failed
    }
}

fn extract_standby_reason_from_err(err: &(dyn std::error::Error + 'static)) -> Option<StandbyReason> {
    err.downcast_ref::<CpHttpError>()
        .and_then(|cp| StandbyReason::from_cp_http_body(cp.status, &cp.body))
}

#[allow(clippy::too_many_arguments)]
async fn connect_and_wait_authenticated_with_policy_and_auth(
    cfg: SidecarConfig,
    policy_rx: watch::Receiver<SidecarRuntimePolicy>,
    hb_ms: u64,
    bh_ms: u64,
    extra_root_ca_der: Option<Vec<u8>>,
    telemetry: Option<Arc<SidecarTelemetryCollector>>,
    cookie_jars: Arc<CookieJarMap>,
    token_provider: Option<Arc<GatewayTokenProvider>>,
) -> Option<(SidecarHandle, mpsc::UnboundedReceiver<SidecarEvent>)> {
    match connect_and_wait_authenticated_outcome(
        cfg,
        policy_rx,
        hb_ms,
        bh_ms,
        extra_root_ca_der,
        telemetry,
        cookie_jars,
        token_provider,
    )
    .await
    {
        ConnectOutcome::Connected(h, rx) => Some((h, rx)),
        ConnectOutcome::EnterStandby(_) | ConnectOutcome::Failed => None,
    }
}

fn build_supervisor_sidecar_config(
    cfg: &SidecarSupervisorConfig,
    pop_ws_url: String,
    pop_ticket: Vec<u8>,
    active_manifest: &SignedEnvelope,
) -> SidecarConfig {
    SidecarConfig {
        instance_id: cfg.instance_id.clone(),
        pop_ws_url,
        pop_ticket,
        gateway_addr: cfg.gateway_addr,
        identity: Arc::clone(&cfg.identity),
        state_store: Arc::clone(&cfg.state_store),
        root_verifying_key: cfg.root_verifying_key,
        initial_manifest: Some(active_manifest.clone()),
        control_plane_url: Some(cfg.control_plane_url.clone()),
        gateway_token: cfg.gateway_token.clone(),
    }
}

#[allow(dead_code)]
async fn connect_and_wait_authenticated(
    cfg: SidecarConfig,
    hb_ms: u64,
    bh_ms: u64,
) -> Option<(SidecarHandle, mpsc::UnboundedReceiver<SidecarEvent>)> {
    let (_tx, rx) = watch::channel(SidecarRuntimePolicy::local_fallback());
    connect_and_wait_authenticated_with_policy(
        cfg,
        rx,
        hb_ms,
        bh_ms,
        None,
        None,
        Arc::new(CookieJarMap::default()),
    )
    .await
}

#[derive(Debug, Clone)]
struct CpHttpError {
    status: Option<u16>,
    body: String,
    message: String,
}

impl CpHttpError {
    fn http(status: u16, body: String) -> Self {
        let message = format!("control plane HTTP {status}: {body}");
        Self {
            status: Some(status),
            body,
            message,
        }
    }

    fn other(message: impl Into<String>) -> Self {
        Self {
            status: None,
            body: String::new(),
            message: message.into(),
        }
    }

    fn is_unauthorized(&self) -> bool {
        self.status == Some(401)
    }

    fn is_endpoint_not_found(&self) -> bool {
        if self.status != Some(404) {
            return false;
        }
        if let Ok(val) = serde_json::from_str::<serde_json::Value>(&self.body) {
            if let Some(code) = val.get("error").and_then(|v| v.as_str()) {
                return code == "NOT_FOUND";
            }
        }
        true
    }
}

impl std::fmt::Display for CpHttpError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for CpHttpError {}

#[derive(Debug, Clone)]
struct CachedGatewayToken {
    token: String,
    refresh_at: tokio::time::Instant,
}

#[derive(Debug, Default)]
struct GatewayTokenState {
    cached: Option<CachedGatewayToken>,
    unsupported_until: Option<tokio::time::Instant>,
    backoff_until: Option<tokio::time::Instant>,
}

fn compute_gateway_token_refresh_at(ttl_sec: u64, now: tokio::time::Instant) -> tokio::time::Instant {
    let clamped = ttl_sec.clamp(1, 86_400);
    let lead = if clamped > GATEWAY_TOKEN_REFRESH_MARGIN_SECS * 2 {
        GATEWAY_TOKEN_REFRESH_MARGIN_SECS
    } else {
        (clamped / 5).max(1).min(clamped)
    };
    now + std::time::Duration::from_secs(clamped.saturating_sub(lead))
}

struct GatewayTokenProvider {
    cp_url: String,
    instance_id: String,
    identity: Arc<SidecarIdentity>,
    static_fallback: Option<String>,
    state: tokio::sync::Mutex<GatewayTokenState>,
    refresh_lock: tokio::sync::Mutex<()>,
}

impl GatewayTokenProvider {
    fn new(
        cp_url: String,
        instance_id: String,
        identity: Arc<SidecarIdentity>,
        static_fallback: Option<String>,
    ) -> Self {
        let normalized_fallback = static_fallback
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        Self {
            cp_url: cp_url.trim_end_matches('/').to_string(),
            instance_id,
            identity,
            static_fallback: normalized_fallback,
            state: tokio::sync::Mutex::new(GatewayTokenState::default()),
            refresh_lock: tokio::sync::Mutex::new(()),
        }
    }

    async fn current_token(
        &self,
        timeout: std::time::Duration,
    ) -> Result<Option<String>, CpHttpError> {
        let now = tokio::time::Instant::now();
        let (cached_tok, cooldown_active) = {
            let guard = self.state.lock().await;
            let cooldown = guard.unsupported_until.is_some_and(|u| now < u)
                || guard.backoff_until.is_some_and(|u| now < u);
            if let Some(ref c) = guard.cached {
                if now < c.refresh_at {
                    return Ok(Some(c.token.clone()));
                }
                (c.token.clone(), cooldown)
            } else {
                // Defer PoP minting until a protected request actually returns 401 so
                // minimal no-auth mock/local CPs continue working without extra calls.
                return Ok(self.static_fallback.clone());
            }
        };
        if cooldown_active {
            return Ok(Some(cached_tok));
        }
        match self.mint_single_flight(None, true, timeout).await {
            Ok(Some(tok)) => Ok(Some(tok)),
            Ok(None) => Ok(Some(cached_tok)),
            Err(e) => {
                warn!(error = %e, "proactive gateway token refresh failed; using existing token until expiry");
                Ok(Some(cached_tok))
            }
        }
    }

    async fn refresh_after_401(
        &self,
        failed_token: Option<&str>,
        timeout: std::time::Duration,
    ) -> Result<Option<String>, CpHttpError> {
        self.mint_single_flight(failed_token, false, timeout).await
    }

    async fn mint_single_flight(
        &self,
        failed_token: Option<&str>,
        proactive: bool,
        timeout: std::time::Duration,
    ) -> Result<Option<String>, CpHttpError> {
        let _flight = self.refresh_lock.lock().await;
        let now = tokio::time::Instant::now();
        {
            let guard = self.state.lock().await;
            if let Some(ref c) = guard.cached {
                let fresh = now < c.refresh_at;
                let different_from_failed = failed_token.is_none_or(|ft| c.token != ft);
                if fresh && (proactive || different_from_failed) {
                    return Ok(Some(c.token.clone()));
                }
            }
            if guard.unsupported_until.is_some_and(|u| now < u)
                || guard.backoff_until.is_some_and(|u| now < u)
            {
                return Ok(None);
            }
        }

        let mint_res = self.mint_token_http(timeout).await;
        let after = tokio::time::Instant::now();
        let mut guard = self.state.lock().await;
        match mint_res {
            Ok((token, ttl_sec)) => {
                guard.cached = Some(CachedGatewayToken {
                    token: token.clone(),
                    refresh_at: compute_gateway_token_refresh_at(ttl_sec, after),
                });
                guard.unsupported_until = None;
                guard.backoff_until = None;
                Ok(Some(token))
            }
            Err(e) => {
                if e.is_endpoint_not_found() {
                    guard.unsupported_until = Some(after + GATEWAY_TOKEN_UNSUPPORTED_COOLDOWN);
                    warn!(error = %e, "control plane does not support /v1/auth/gateway/token; entering 5m cooldown");
                } else {
                    guard.backoff_until = Some(after + GATEWAY_TOKEN_FAILURE_BACKOFF);
                    warn!(error = %e, "gateway token mint failed; entering brief backoff");
                }
                Err(e)
            }
        }
    }

    async fn mint_token_http(&self, timeout: std::time::Duration) -> Result<(String, u64), CpHttpError> {
        let timestamp_ms = now_ms();
        let mut nonce_bytes = [0u8; 16];
        OsRng.fill_bytes(&mut nonce_bytes);
        let nonce = hex::encode(nonce_bytes);
        let gw_pub = self.identity.noise_static_pub_bytes();
        let sig = sign_gw_auth_pop(
            &self.identity.identity_signing_key,
            &self.instance_id,
            &gw_pub,
            timestamp_ms,
            &nonce,
        )
        .map_err(|e| CpHttpError::other(format!("failed to sign gateway auth PoP: {e}")))?;
        let body = serde_json::json!({
            "instanceId": self.instance_id,
            "gwPubKeyHex": hex::encode(gw_pub),
            "timestampMs": timestamp_ms,
            "nonce": nonce,
            "signatureHex": hex::encode(sig),
        });
        let url = format!("{}/v1/auth/gateway/token", self.cp_url);
        let val = control_plane_http_json_typed(&url, "POST", None, Some(&body), timeout).await?;
        let token = val
            .get("gatewayToken")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| CpHttpError::other("missing gatewayToken in token mint response"))?
            .to_string();
        let ttl_sec = val
            .get("ttlSec")
            .and_then(|v| v.as_u64())
            .unwrap_or(3600);
        Ok((token, ttl_sec))
    }
}

async fn send_authed_cp_json(
    url: &str,
    method: &str,
    token_provider: Option<&GatewayTokenProvider>,
    static_token: Option<&str>,
    body: Option<&serde_json::Value>,
    timeout: std::time::Duration,
) -> Result<serde_json::Value, Box<dyn std::error::Error + Send + Sync>> {
    let Some(tp) = token_provider else {
        return control_plane_http_json_typed(url, method, static_token, body, timeout)
            .await
            .map_err(|e| Box::new(e) as Box<dyn std::error::Error + Send + Sync>);
    };
    let active_token = tp
        .current_token(timeout)
        .await
        .map_err(|e| Box::new(e) as Box<dyn std::error::Error + Send + Sync>)?;
    match control_plane_http_json_typed(url, method, active_token.as_deref(), body, timeout).await {
        Ok(val) => Ok(val),
        Err(orig_err) if orig_err.is_unauthorized() => {
            if let Ok(Some(fresh_tok)) = tp.refresh_after_401(active_token.as_deref(), timeout).await {
                if active_token.as_deref() != Some(fresh_tok.as_str()) {
                    return control_plane_http_json_typed(
                        url,
                        method,
                        Some(fresh_tok.as_str()),
                        body,
                        timeout,
                    )
                    .await
                    .map_err(|e| Box::new(e) as Box<dyn std::error::Error + Send + Sync>);
                }
            }
            Err(Box::new(orig_err))
        }
        Err(err) => Err(Box::new(err)),
    }
}

async fn control_plane_http_json(
    url: &str,
    method: &str,
    bearer_token: Option<&str>,
    body: Option<&serde_json::Value>,
) -> Result<serde_json::Value, Box<dyn std::error::Error + Send + Sync>> {
    control_plane_http_json_typed(url, method, bearer_token, body, DEFAULT_CP_HTTP_TIMEOUT)
        .await
        .map_err(|e| Box::new(e) as Box<dyn std::error::Error + Send + Sync>)
}

const MAX_CP_HTTP_RESPONSE_BYTES: usize = 2 * 1024 * 1024;
const MAX_POP_PING_RESPONSE_BYTES: usize = 16 * 1024;

fn parse_pop_ws_url_for_auth(
    url: &str,
) -> Result<(bool, String, u16, String), Box<dyn std::error::Error + Send + Sync>> {
    let Some((scheme_raw, rest)) = url.split_once("://") else {
        return Err("pop_ws_url must start with wss:// (or authorized ws://)".into());
    };
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..end];
    if scheme_raw.eq_ignore_ascii_case("wss") {
        let (host_only, connect_addr) = parse_authority_host_and_connect(authority, 443)
            .map_err(|e| format!("invalid pop_ws_url: {e}"))?;
        let port = connect_addr
            .rsplit_once(':')
            .and_then(|(_, p)| p.parse::<u16>().ok())
            .unwrap_or(443);
        return Ok((true, host_only, port, format!("wss://{rest}")));
    }
    if scheme_raw.eq_ignore_ascii_case("ws") {
        let (host_only, connect_addr) = parse_authority_host_and_connect(authority, 80)
            .map_err(|e| format!("invalid pop_ws_url: {e}"))?;
        let port = connect_addr
            .rsplit_once(':')
            .and_then(|(_, p)| p.parse::<u16>().ok())
            .unwrap_or(80);
        return Ok((false, host_only, port, format!("ws://{rest}")));
    }
    Err("pop_ws_url must start with wss:// (or authorized ws://)".into())
}

fn parse_authority_host_and_connect(
    authority: &str,
    default_port: u16,
) -> Result<(String, String), String> {
    if authority.is_empty()
        || authority.contains('@')
        || authority.contains('\\')
        || authority.contains('?')
        || authority.contains('#')
        || authority.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return Err("invalid authority".into());
    }
    if let Some(rest) = authority.strip_prefix('[') {
        let Some(end) = rest.find(']') else {
            return Err("unterminated IPv6 host".into());
        };
        let host = &rest[..end];
        if host.parse::<std::net::Ipv6Addr>().is_err() {
            return Err("invalid IPv6 literal inside brackets".into());
        }
        let after = &rest[end + 1..];
        let connect_addr = if after.is_empty() {
            format!("[{host}]:{default_port}")
        } else if let Some(port_str) = after.strip_prefix(':') {
            let port: u16 = port_str.parse().map_err(|_| "invalid port".to_string())?;
            if port == 0 {
                return Err("port must be non-zero".into());
            }
            format!("[{host}]:{port}")
        } else {
            return Err("unexpected characters after IPv6 host".into());
        };
        return Ok((host.to_string(), connect_addr));
    }
    if let Some((host, port_str)) = authority.rsplit_once(':') {
        if host.is_empty() || host.contains(':') {
            return Err("invalid host:port".into());
        }
        let port: u16 = port_str.parse().map_err(|_| "invalid port".to_string())?;
        if port == 0 {
            return Err("port must be non-zero".into());
        }
        return Ok((host.to_string(), format!("{host}:{port}")));
    }
    Ok((authority.to_string(), format!("{authority}:{default_port}")))
}

async fn control_plane_http_json_typed(
    url: &str,
    method: &str,
    bearer_token: Option<&str>,
    body: Option<&serde_json::Value>,
    timeout: std::time::Duration,
) -> Result<serde_json::Value, CpHttpError> {
    use http_body_util::{BodyExt, Full, Limited};
    use hyper::Request;
    use hyper_util::rt::TokioIo;
    use rustls::pki_types::ServerName;

    let Some((scheme_raw, rest)) = url.split_once("://") else {
        return Err(CpHttpError::other(
            "control_plane_url must start with http:// or https://",
        ));
    };
    let (use_tls, default_port) = if scheme_raw.eq_ignore_ascii_case("https") {
        (true, 443u16)
    } else if scheme_raw.eq_ignore_ascii_case("http") {
        (false, 80u16)
    } else {
        return Err(CpHttpError::other(
            "control_plane_url must start with http:// or https://",
        ));
    };
    let no_frag = rest.split('#').next().unwrap_or(rest);
    let (authority, path) = match no_frag.find(['/', '?']) {
        Some(idx) if no_frag.as_bytes()[idx] == b'/' => (&no_frag[..idx], &no_frag[idx..]),
        Some(idx) => (&no_frag[..idx], ""),
        None => (no_frag, "/"),
    };
    let req_uri = if path.is_empty() {
        format!("/{}", &no_frag[authority.len()..])
    } else {
        path.to_string()
    };
    let (host_only, connect_addr) = parse_authority_host_and_connect(authority, default_port)
        .map_err(|e| CpHttpError::other(format!("invalid control_plane_url authority: {e}")))?;
    if !use_tls && !crate::tuf::is_loopback_host(&host_only) {
        return Err(CpHttpError::other(
            "non-loopback control_plane_url must use https://",
        ));
    }

    let body_bytes = match body {
        Some(v) => serde_json::to_vec(v).map_err(|e| CpHttpError::other(e.to_string()))?,
        None => Vec::new(),
    };
    let mut builder = Request::builder()
        .method(method)
        .uri(&req_uri)
        .header("host", authority)
        .header("accept", "application/json");
    if body.is_some() {
        builder = builder.header("content-type", "application/json");
    }
    if let Some(tok) = bearer_token {
        builder = builder.header("authorization", format!("Bearer {tok}"));
    }
    let req = builder
        .body(Full::new(Bytes::from(body_bytes)))
        .map_err(|e| CpHttpError::other(e.to_string()))?;

    let (status, raw) = tokio::time::timeout(timeout, async {
        let tcp = if use_tls {
            tokio::net::TcpStream::connect(&connect_addr).await?
        } else {
            let addrs: Vec<SocketAddr> = tokio::net::lookup_host(&connect_addr).await?.collect();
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
        let (status, raw) = if use_tls {
            let mut root_store = rustls::RootCertStore::empty();
            root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            let tls_cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
                rustls::crypto::ring::default_provider(),
            ))
            .with_safe_default_protocol_versions()?
            .with_root_certificates(root_store)
            .with_no_client_auth();
            let connector = tokio_rustls::TlsConnector::from(Arc::new(tls_cfg));
            let server_name = ServerName::try_from(host_only)?;
            let tls_stream = connector.connect(server_name, tcp).await?;
            let io = TokioIo::new(tls_stream);
            let (mut sender, conn) = hyper::client::conn::http1::handshake(io).await?;
            tokio::spawn(async move {
                let _ = conn.await;
            });
            let res = sender.send_request(req).await?;
            let status = res.status();
            let raw = Limited::new(res.into_body(), MAX_CP_HTTP_RESPONSE_BYTES)
                .collect()
                .await?
                .to_bytes();
            (status, raw)
        } else {
            let io = TokioIo::new(tcp);
            let (mut sender, conn) = hyper::client::conn::http1::handshake(io).await?;
            tokio::spawn(async move {
                let _ = conn.await;
            });
            let res = sender.send_request(req).await?;
            let status = res.status();
            let raw = Limited::new(res.into_body(), MAX_CP_HTTP_RESPONSE_BYTES)
                .collect()
                .await?
                .to_bytes();
            (status, raw)
        };
        Ok::<_, Box<dyn std::error::Error + Send + Sync>>((status, raw))
    })
    .await
    .map_err(|_| CpHttpError::other(format!("control plane request timed out: {url}")))?
    .map_err(|e| CpHttpError::other(e.to_string()))?;

    if !status.is_success() {
        return Err(CpHttpError::http(
            status.as_u16(),
            String::from_utf8_lossy(&raw).into_owned(),
        ));
    }

    serde_json::from_slice(&raw).map_err(|e| CpHttpError::other(e.to_string()))
}

pub fn parse_env_root_keyring() -> Vec<VerifyingKey> {
    let Ok(raw) = std::env::var("HERMES_RELAY_ROOT_KEYRING_HEX") else {
        return Vec::new();
    };
    raw.split(',')
        .filter_map(|item| {
            let trimmed = item.trim();
            if trimmed.is_empty() {
                return None;
            }
            let bytes = hex::decode(trimmed).ok()?;
            let arr = <[u8; 32]>::try_from(bytes.as_slice()).ok()?;
            VerifyingKey::from_bytes(&arr).ok()
        })
        .collect()
}

pub fn verify_or_pin_root_vk_with_keyring(
    state: &mut crate::identity::AntiRollbackState,
    root_vk: &VerifyingKey,
    allowed_keyring: &[VerifyingKey],
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let vk_hex = hex::encode(root_vk.to_bytes());
    if let Some(ref pinned) = state.pinned_root_vk_hex {
        if !pinned.eq_ignore_ascii_case(&vk_hex) {
            if allowed_keyring.contains(root_vk) {
                state.pinned_root_vk_hex = Some(vk_hex);
                return Ok(());
            }
            return Err("TUF root verifying key mismatch against pinned key".into());
        }
    } else {
        state.pinned_root_vk_hex = Some(vk_hex);
    }
    Ok(())
}

pub fn verify_or_pin_root_vk(
    state: &mut crate::identity::AntiRollbackState,
    root_vk: &VerifyingKey,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    verify_or_pin_root_vk_with_keyring(state, root_vk, &[])
}

pub fn apply_cp_device_list(
    list: &[serde_json::Value],
    state_store: &SidecarStateStore,
    authorized: &mut HashSet<[u8; 32]>,
    revoked_hex: &mut HashSet<String>,
) -> Result<Vec<[u8; 32]>, Box<dyn std::error::Error + Send + Sync>> {
    let mut auth_changed = false;
    let mut newly_revoked = Vec::new();
    let mut cp_active = HashSet::new();
    for item in list {
        let Some(hex_pk) = item.get("clientPubKeyHex").and_then(|v| v.as_str()) else {
            continue;
        };
        let Ok(bytes) = hex::decode(hex_pk.trim()) else {
            continue;
        };
        let Ok(arr) = <[u8; 32]>::try_from(bytes.as_slice()) else {
            continue;
        };
        let pk_lower = hex::encode(arr);
        if item.get("revokedAtMs").is_some_and(|v| !v.is_null()) {
            if authorized.remove(&arr) {
                auth_changed = true;
            }
            if revoked_hex.insert(pk_lower.clone()) {
                newly_revoked.push(arr);
                let rev_epoch = item
                    .get("revocationEpoch")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(0);
                state_store.append_revoked_device(RevokedDeviceRecord {
                    client_pub_key_hex: pk_lower,
                    revocation_epoch: rev_epoch,
                    reason: "cp_sync_revoked".to_string(),
                })?;
            }
            continue;
        }
        if !revoked_hex.contains(&pk_lower) {
            cp_active.insert(arr);
            if authorized.insert(arr) {
                auth_changed = true;
            }
        }
    }
    let stale_keys: Vec<[u8; 32]> = authorized
        .iter()
        .copied()
        .filter(|pk| !cp_active.contains(pk))
        .collect();
    for pk in stale_keys {
        if authorized.remove(&pk) {
            auth_changed = true;
        }
        if !newly_revoked.contains(&pk) {
            newly_revoked.push(pk);
        }
    }
    if auth_changed {
        state_store.save_authorized_clients(authorized)?;
    }
    Ok(newly_revoked)
}

#[allow(dead_code)]
async fn sync_authorized_devices_from_cp(
    cp_url: &str,
    instance_id: &str,
    gateway_token: Option<&str>,
    state_store: &SidecarStateStore,
    authorized: &Arc<RwLock<HashSet<[u8; 32]>>>,
    revoked_hex: &Arc<RwLock<HashSet<String>>>,
) -> Result<Vec<[u8; 32]>, Box<dyn std::error::Error + Send + Sync>> {
    sync_authorized_devices_from_cp_with_auth(
        cp_url,
        instance_id,
        None,
        gateway_token,
        state_store,
        authorized,
        revoked_hex,
        DEFAULT_CP_HTTP_TIMEOUT,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn sync_authorized_devices_from_cp_with_auth(
    cp_url: &str,
    instance_id: &str,
    token_provider: Option<&GatewayTokenProvider>,
    static_token: Option<&str>,
    state_store: &SidecarStateStore,
    authorized: &Arc<RwLock<HashSet<[u8; 32]>>>,
    revoked_hex: &Arc<RwLock<HashSet<String>>>,
    timeout: std::time::Duration,
) -> Result<Vec<[u8; 32]>, Box<dyn std::error::Error + Send + Sync>> {
    let trimmed = cp_url.trim_end_matches('/');
    let url = format!("{trimmed}/v1/instances/{instance_id}/devices");
    let val = send_authed_cp_json(&url, "GET", token_provider, static_token, None, timeout).await?;
    let Some(list) = val.get("devices").and_then(|d| d.as_array()) else {
        return Err("control plane /devices response missing devices array".into());
    };
    let mut auth_guard = authorized.write().await;
    let mut rev_guard = revoked_hex.write().await;
    apply_cp_device_list(list, state_store, &mut auth_guard, &mut rev_guard)
}

#[allow(clippy::too_many_arguments)]
async fn probe_candidates_with_telemetry(
    endpoints: &[(String, String, u16)],
    pop_pins: &HashMap<String, String>,
    plaintext_pops: &HashSet<String>,
    exclude_pop_ids: &[String],
    policy: &SidecarRuntimePolicy,
    extra_root_ca_der: Option<&[u8]>,
    telemetry: Option<&Arc<SidecarTelemetryCollector>>,
    reason: &str,
) -> HashMap<String, u32> {
    let t0 = tokio::time::Instant::now();
    let rtts = probe_pop_rtts_with_policy_and_plaintext(
        endpoints,
        pop_pins,
        plaintext_pops,
        exclude_pop_ids,
        policy,
        extra_root_ca_der,
    )
    .await;
    if let Some(tel) = telemetry {
        let elapsed_ms = tokio::time::Instant::now().saturating_duration_since(t0).as_millis() as u64;
        tel.record_perf("sidecar_probe_duration_ms", elapsed_ms);
        if !endpoints.is_empty() && rtts.is_empty() {
            tel.record_error(
                "sidecar_probe_error",
                "ALL_CANDIDATES_PROBE_FAILED",
                vec!["PROBE_EMPTY_RESULTS".into()],
                DiagnosticContext {
                    stage: Some("probe".into()),
                    policy_version: Some(policy.policy_version),
                    reprobe_reason: Some(reason.to_string()),
                    ..Default::default()
                },
                false,
            );
        }
    }
    rtts
}

#[allow(clippy::too_many_arguments)]
fn apply_verified_assign_policy(
    tuf: &mut TufVerifier,
    state_store: &SidecarStateStore,
    policy_env: Option<SignedEnvelope>,
    active_policy: &mut SidecarRuntimePolicy,
    policy_tx: &watch::Sender<SidecarRuntimePolicy>,
    health_monitor: &mut TunnelHealthMonitor,
    shared_diag: Option<&Arc<Mutex<SharedRuntimeDiag>>>,
) {
    let Some(p_env) = policy_env else {
        return;
    };
    if let Ok(disk_ar) = state_store.load_anti_rollback() {
        tuf.sync_anti_rollback_floor(&disk_ar);
    }
    match tuf.verify_runtime_policy(&p_env, now_ms()) {
        Ok(vp) => {
            *active_policy = vp;
            let _ = policy_tx.send(active_policy.clone());
            health_monitor.update_policy(active_policy);
            let _ = state_store.save_cached_policy(&encode_base64(&p_env.encode_to_vec()));
            if let Err(e) = state_store.save_anti_rollback(tuf.anti_rollback_state()) {
                warn!(error = %e, "failed to persist anti-rollback state after assign policy");
            }
            update_shared_diag(shared_diag, None, "tunnel", active_policy.policy_version);
        }
        Err(e) => {
            warn!(error = %e, "ignoring invalid/replayed runtimePolicyEnvelopeB64 from assign");
        }
    }
}

fn load_cached_policy_verified(tuf: &mut TufVerifier, raw: &str) -> Option<SidecarRuntimePolicy> {
    if let Some(cmd_b64) = raw.strip_prefix("cmd:") {
        let env_bytes = decode_base64(cmd_b64)?;
        let env = SignedEnvelope::decode(env_bytes.as_slice()).ok()?;
        return tuf.verify_cached_policy_command(&env).ok();
    }
    let env_bytes = decode_base64(raw)?;
    let env = SignedEnvelope::decode(env_bytes.as_slice()).ok()?;
    tuf.verify_runtime_policy(&env, now_ms()).ok()
}

fn try_apply_refreshed_manifest(
    tuf: &mut TufVerifier,
    state_store: &SidecarStateStore,
    active_manifest: &mut SignedEnvelope,
    fresh_manifest: Option<SignedEnvelope>,
) {
    if let Some(env) = fresh_manifest {
        let prev_manifest_version = tuf.anti_rollback_state().manifest_version;
        let prev_bytes = active_manifest.encode_to_vec();
        if let Ok(disk_ar) = state_store.load_anti_rollback() {
            tuf.sync_anti_rollback_floor(&disk_ar);
        }
        match tuf.load_bootstrap_manifest(&env, now_ms()) {
            Ok(_) => {
                let next_bytes = env.encode_to_vec();
                let new_manifest_version = tuf.anti_rollback_state().manifest_version;
                let changed = next_bytes != prev_bytes || new_manifest_version != prev_manifest_version;
                *active_manifest = env;
                if !changed {
                    return;
                }
                // Persist the verified catalog BEFORE advancing anti_rollback.json so readers never observe mv=N+1 with catalog vN.
                if let Err(e) = state_store.save_cached_manifest(&encode_base64(&next_bytes)) {
                    warn!(error = %e, "failed to persist last_known_good_catalog; keeping previous anti-rollback floor");
                    return;
                }
                if let Err(e) = state_store.save_anti_rollback(tuf.anti_rollback_state()) {
                    warn!(error = %e, "failed to persist refreshed anti-rollback state");
                }
            }
            Err(e) => {
                warn!(error = %e, "ignoring invalid/stale refreshed popManifestB64");
            }
        }
    }
}

async fn fetch_manifest_envelope(control_plane_url: &str) -> Option<SignedEnvelope> {
    let url = format!("{}/v1/pops/manifest", control_plane_url.trim_end_matches('/'));
    let val = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        control_plane_http_json(&url, "GET", None, None),
    )
    .await
    .ok()?
    .ok()?;
    let b64 = val.get("popManifestB64").and_then(|v| v.as_str())?;
    let raw = decode_base64(b64)?;
    SignedEnvelope::decode(raw.as_slice()).ok()
}

async fn fetch_verified_manifest(
    control_plane_url: &str,
    gateway_token: Option<&str>,
    tuf: &mut TufVerifier,
) -> Option<SignedEnvelope> {
    let url = format!("{}/v1/pops/manifest", control_plane_url.trim_end_matches('/'));
    let val = control_plane_http_json(&url, "GET", gateway_token, None).await.ok()?;
    let b64 = val.get("popManifestB64").and_then(|v| v.as_str())?;
    let raw = decode_base64(b64)?;
    let env = SignedEnvelope::decode(raw.as_slice()).ok()?;
    tuf.load_bootstrap_manifest(&env, now_ms()).ok()?;
    Some(env)
}

pub fn median_probe_samples(samples: &[u32]) -> Option<u32> {
    if samples.is_empty() {
        return None;
    }
    if samples.len() == 1 {
        return Some(samples[0]);
    }
    let mut trimmed: Vec<u32> = samples[1..].to_vec();
    trimmed.sort_unstable();
    Some(trimmed[trimmed.len() / 2])
}

pub fn should_migrate_by_hysteresis(current_rtt_ms: u32, candidate_rtt_ms: u32) -> bool {
    candidate_rtt_ms.saturating_add(50) <= current_rtt_ms
        && (candidate_rtt_ms as f64) <= (current_rtt_ms as f64) * 0.65
}

fn is_loopback_probe_host(host: &str) -> bool {
    crate::tuf::is_loopback_host(host)
}

pub async fn probe_single_pop_sample_with_extra_root(
    host: &str,
    port: u16,
    use_tls: bool,
    expected_pin: Option<&str>,
    extra_root_ca_der: Option<&[u8]>,
    sample_budget: std::time::Duration,
) -> Option<u32> {
    if !use_tls && !is_loopback_probe_host(host) {
        return None;
    }
    let tls_cfg = if use_tls {
        Some(Arc::new(
            build_tls_client_config_with_alpn(expected_pin, true, extra_root_ca_der, false).ok()?,
        ))
    } else {
        None
    };
    probe_ws_upgrade_sample(host, port, tls_cfg, false, sample_budget).await
}

async fn probe_ws_upgrade_sample(
    host: &str,
    port: u16,
    tls_cfg: Option<Arc<rustls::ClientConfig>>,
    allow_non_loopback_plaintext: bool,
    sample_budget: std::time::Duration,
) -> Option<u32> {
    use rustls::pki_types::ServerName;

    if tls_cfg.is_none() && !allow_non_loopback_plaintext && !is_loopback_probe_host(host) {
        return None;
    }
    let bare_host = host
        .trim()
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host.trim());
    let url = probe_ws_url(bare_host, port, tls_cfg.is_some());
    tokio::time::timeout(sample_budget, async {
        let addrs: Vec<SocketAddr> = tokio::net::lookup_host((bare_host, port))
            .await
            .ok()?
            .take(4)
            .collect();
        for addr in addrs {
            if tls_cfg.is_none() && !allow_non_loopback_plaintext && !addr.ip().is_loopback() {
                continue;
            }
            let Ok(tcp) = tokio::net::TcpStream::connect(addr).await else {
                continue;
            };
            if let Some(ref cfg) = tls_cfg {
                let connector = tokio_rustls::TlsConnector::from(Arc::clone(cfg));
                let Ok(server_name) = ServerName::try_from(bare_host.to_string()) else {
                    return None;
                };
                let Ok(tls) = connector.connect(server_name, tcp).await else {
                    continue;
                };
                let t0 = tokio::time::Instant::now();
                let Ok((mut ws, _)) = tokio_tungstenite::client_async(url.as_str(), tls).await else {
                    continue;
                };
                let ms = t0.elapsed().as_millis().clamp(1, 10_000) as u32;
                let _ = ws.close(None).await;
                return Some(ms);
            } else {
                let t0 = tokio::time::Instant::now();
                let Ok((mut ws, _)) = tokio_tungstenite::client_async(url.as_str(), tcp).await else {
                    continue;
                };
                let ms = t0.elapsed().as_millis().clamp(1, 10_000) as u32;
                let _ = ws.close(None).await;
                return Some(ms);
            }
        }
        None
    })
    .await
    .ok()
    .flatten()
}

enum HttpPingOutcome {
    OkMedian(u32),
    FallbackToWsUpgrade,
    Failed,
}

async fn send_keepalive_ping_batch<IO>(
    mut sender: hyper::client::conn::http1::SendRequest<http_body_util::Empty<Bytes>>,
    authority: &str,
    samples_count: usize,
    single_timeout: std::time::Duration,
    deadline: tokio::time::Instant,
) -> HttpPingOutcome
where
    IO: Send + 'static,
{
    let _ = std::marker::PhantomData::<IO>;
    let mut measured = Vec::with_capacity(samples_count);
    for i in 0..(1 + samples_count) {
        let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
        if rem.is_zero() {
            break;
        }
        let step_budget = rem.min(single_timeout);
        let Ok(req) = hyper::Request::builder()
            .method("GET")
            .uri("/ping")
            .header("host", authority)
            .header("connection", "keep-alive")
            .body(http_body_util::Empty::<Bytes>::new())
        else {
            return HttpPingOutcome::Failed;
        };
        let t0 = tokio::time::Instant::now();
        let resp_res = tokio::time::timeout(step_budget, async {
            let res = sender.send_request(req).await?;
            let status = res.status();
            if status.as_u16() != 204 && status.as_u16() != 200 {
                return Ok::<_, Box<dyn std::error::Error + Send + Sync>>(status);
            }
            use http_body_util::{BodyExt, Limited};
            let _ = Limited::new(res.into_body(), MAX_POP_PING_RESPONSE_BYTES)
                .collect()
                .await?;
            Ok::<_, Box<dyn std::error::Error + Send + Sync>>(status)
        })
        .await;
        match resp_res {
            Ok(Ok(status)) => {
                if status.as_u16() == 204 || status.as_u16() == 200 {
                    let ms = t0.elapsed().as_millis().clamp(1, 10_000) as u32;
                    if i > 0 {
                        measured.push(ms);
                    }
                } else if i == 0 {
                    return HttpPingOutcome::FallbackToWsUpgrade;
                } else {
                    break;
                }
            }
            _ => {
                if i == 0 {
                    // TCP/TLS succeeded, so abrupt HTTP close/non-HTTP response indicates a legacy WS-only POP.
                    return HttpPingOutcome::FallbackToWsUpgrade;
                }
                break;
            }
        }
    }
    if measured.is_empty() {
        HttpPingOutcome::Failed
    } else {
        measured.sort_unstable();
        HttpPingOutcome::OkMedian(measured[measured.len() / 2])
    }
}

async fn probe_http_ping_keepalive(
    host: &str,
    port: u16,
    use_tls: bool,
    allow_non_loopback_plaintext: bool,
    expected_pin: Option<&str>,
    extra_root_ca_der: Option<&[u8]>,
    samples_count: usize,
    single_timeout: std::time::Duration,
    deadline: tokio::time::Instant,
) -> HttpPingOutcome {
    use hyper_util::rt::TokioIo;
    use rustls::pki_types::ServerName;

    if !use_tls && !allow_non_loopback_plaintext && !is_loopback_probe_host(host) {
        return HttpPingOutcome::Failed;
    }
    let bare_host = host
        .trim()
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host.trim());
    let url_host = crate::tuf::format_url_host(host);
    let authority = format!("{url_host}:{port}");
    let total_rem = deadline.saturating_duration_since(tokio::time::Instant::now());
    if total_rem.is_zero() {
        return HttpPingOutcome::Failed;
    }

    let Ok(addrs) = tokio::time::timeout(total_rem.min(single_timeout), tokio::net::lookup_host((bare_host, port))).await else {
        return HttpPingOutcome::Failed;
    };
    let Ok(addrs_iter) = addrs else {
        return HttpPingOutcome::Failed;
    };
    let addrs: Vec<SocketAddr> = addrs_iter.take(4).collect();
    for addr in addrs {
        if !use_tls && !allow_non_loopback_plaintext && !addr.ip().is_loopback() {
            continue;
        }
        let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
        if rem.is_zero() {
            return HttpPingOutcome::Failed;
        }
        let Ok(Ok(tcp)) = tokio::time::timeout(rem.min(single_timeout), tokio::net::TcpStream::connect(addr)).await else {
            continue;
        };
        if use_tls {
            let Ok(tls_cfg) = build_tls_client_config_with_alpn(expected_pin, true, extra_root_ca_der, true) else {
                return HttpPingOutcome::Failed;
            };
            let connector = tokio_rustls::TlsConnector::from(Arc::new(tls_cfg));
            let Ok(server_name) = ServerName::try_from(bare_host.to_string()) else {
                return HttpPingOutcome::Failed;
            };
            let rem_tls = deadline.saturating_duration_since(tokio::time::Instant::now());
            let Ok(Ok(tls)) = tokio::time::timeout(rem_tls.min(single_timeout), connector.connect(server_name, tcp)).await else {
                continue;
            };
            let io = TokioIo::new(tls);
            let Ok((sender, conn)) = hyper::client::conn::http1::handshake(io).await else {
                continue;
            };
            tokio::spawn(async move {
                let _ = conn.await;
            });
            return send_keepalive_ping_batch::<()>(sender, &authority, samples_count, single_timeout, deadline).await;
        } else {
            let io = TokioIo::new(tcp);
            let Ok((sender, conn)) = hyper::client::conn::http1::handshake(io).await else {
                continue;
            };
            tokio::spawn(async move {
                let _ = conn.await;
            });
            return send_keepalive_ping_batch::<()>(sender, &authority, samples_count, single_timeout, deadline).await;
        }
    }
    HttpPingOutcome::Failed
}

async fn probe_ws_upgrade_resumed(
    host: &str,
    port: u16,
    use_tls: bool,
    allow_non_loopback_plaintext: bool,
    expected_pin: Option<&str>,
    extra_root_ca_der: Option<&[u8]>,
    samples_count: usize,
    single_timeout: std::time::Duration,
    deadline: tokio::time::Instant,
) -> Option<u32> {
    let tls_cfg = if use_tls {
        Some(Arc::new(
            build_tls_client_config_with_alpn(expected_pin, true, extra_root_ca_der, false).ok()?,
        ))
    } else {
        None
    };
    let mut all_samples = Vec::with_capacity(1 + samples_count);
    for _ in 0..(1 + samples_count) {
        let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
        if rem.is_zero() {
            break;
        }
        let step_budget = rem.min(single_timeout);
        if let Some(ms) = probe_ws_upgrade_sample(
            host,
            port,
            tls_cfg.clone(),
            allow_non_loopback_plaintext,
            step_budget,
        )
        .await
        {
            all_samples.push(ms);
        } else {
            break;
        }
    }
    if all_samples.len() < 2 {
        return None;
    }
    median_probe_samples(&all_samples)
}

pub async fn probe_pop_rtts(
    endpoints: &[(String, String, u16)],
    exclude_pop_ids: &[String],
    timeout_ms: u64,
) -> HashMap<String, u32> {
    let empty_pins = HashMap::new();
    probe_pop_rtts_with_pins(endpoints, &empty_pins, exclude_pop_ids, timeout_ms).await
}

pub async fn probe_pop_rtts_with_pins(
    endpoints: &[(String, String, u16)],
    pop_pins: &HashMap<String, String>,
    exclude_pop_ids: &[String],
    timeout_ms: u64,
) -> HashMap<String, u32> {
    let mut pol = SidecarRuntimePolicy::local_fallback();
    pol.probe_total_timeout_ms = timeout_ms.clamp(500, 10_000);
    pol.probe_samples = 2;
    pol.probe_concurrency = endpoints.len().clamp(1, 4);
    probe_pop_rtts_with_policy(endpoints, pop_pins, exclude_pop_ids, &pol, None).await
}

pub async fn probe_pop_rtts_with_policy(
    endpoints: &[(String, String, u16)],
    pop_pins: &HashMap<String, String>,
    exclude_pop_ids: &[String],
    policy: &SidecarRuntimePolicy,
    extra_root_ca_der: Option<&[u8]>,
) -> HashMap<String, u32> {
    let empty_plaintext = HashSet::new();
    probe_pop_rtts_with_policy_and_plaintext(
        endpoints,
        pop_pins,
        &empty_plaintext,
        exclude_pop_ids,
        policy,
        extra_root_ca_der,
    )
    .await
}

pub async fn probe_pop_rtts_with_policy_and_plaintext(
    endpoints: &[(String, String, u16)],
    pop_pins: &HashMap<String, String>,
    plaintext_pops: &HashSet<String>,
    exclude_pop_ids: &[String],
    policy: &SidecarRuntimePolicy,
    extra_root_ca_der: Option<&[u8]>,
) -> HashMap<String, u32> {
    let excluded: HashSet<&str> = exclude_pop_ids.iter().map(String::as_str).collect();
    let total_budget = std::time::Duration::from_millis(policy.probe_total_timeout_ms.max(500));
    let single_timeout = std::time::Duration::from_millis(policy.probe_single_timeout_ms.max(300));
    let samples_count = policy.probe_samples.clamp(1, 5);
    let sem = Arc::new(Semaphore::new(policy.probe_concurrency.clamp(1, 4)));
    let deadline = tokio::time::Instant::now() + total_budget;

    let futures = endpoints
        .iter()
        .filter(|(pop_id, _, _)| !excluded.contains(pop_id.as_str()))
        .map(|(pop_id, host, port)| {
            let pop_id = pop_id.clone();
            let host = host.clone();
            let port = *port;
            let expected_pin = pop_pins.get(&pop_id).cloned();
            let allow_pop_plaintext =
                plaintext_pops.contains(&pop_id) && expected_pin.is_none() && port != 443;
            let sem_c = Arc::clone(&sem);
            let method = policy.probe_method;
            async move {
                let Ok(_permit) = tokio::time::timeout_at(deadline, sem_c.acquire()).await else {
                    return None;
                };
                let is_loopback = is_loopback_probe_host(&host);
                let use_tls = expected_pin.is_some()
                    || (!(is_loopback && port != 443) && !allow_pop_plaintext);
                let median_ms = match method {
                    ProbeMethod::HttpPingKeepalive => {
                        match probe_http_ping_keepalive(
                            &host,
                            port,
                            use_tls,
                            allow_pop_plaintext,
                            expected_pin.as_deref(),
                            extra_root_ca_der,
                            samples_count,
                            single_timeout,
                            deadline,
                        )
                        .await
                        {
                            HttpPingOutcome::OkMedian(ms) => Some(ms),
                            HttpPingOutcome::FallbackToWsUpgrade => {
                                probe_ws_upgrade_resumed(
                                    &host,
                                    port,
                                    use_tls,
                                    allow_pop_plaintext,
                                    expected_pin.as_deref(),
                                    extra_root_ca_der,
                                    samples_count,
                                    single_timeout,
                                    deadline,
                                )
                                .await
                            }
                            HttpPingOutcome::Failed => None,
                        }
                    }
                    ProbeMethod::WsUpgrade => {
                        probe_ws_upgrade_resumed(
                            &host,
                            port,
                            use_tls,
                            allow_pop_plaintext,
                            expected_pin.as_deref(),
                            extra_root_ca_der,
                            samples_count,
                            single_timeout,
                            deadline,
                        )
                        .await
                    }
                }?;
                if !is_loopback && median_ms < 3 {
                    warn!(
                        pop_id = %pop_id,
                        rtt_ms = median_ms,
                        "anomalous <3ms WAN RTT probe; possible proxy interception"
                    );
                }
                Some((pop_id, median_ms))
            }
        });
    futures_util::future::join_all(futures)
        .await
        .into_iter()
        .flatten()
        .collect()
}

pub async fn request_pop_assignment(
    control_plane_url: &str,
    instance_id: &str,
    gateway_token: Option<&str>,
    preferred_pop_id: Option<&str>,
    exclude_pop_ids: &[String],
) -> Result<(String, Vec<u8>, Option<SignedEnvelope>), Box<dyn std::error::Error + Send + Sync>> {
    request_pop_assignment_with_hints(
        control_plane_url,
        instance_id,
        gateway_token,
        preferred_pop_id,
        None,
        exclude_pop_ids,
        None,
    )
    .await
}

pub async fn request_pop_assignment_with_rtt(
    control_plane_url: &str,
    instance_id: &str,
    gateway_token: Option<&str>,
    preferred_pop_id: Option<&str>,
    exclude_pop_ids: &[String],
    rtt_ms_by_pop: Option<&HashMap<String, u32>>,
) -> Result<(String, Vec<u8>, Option<SignedEnvelope>), Box<dyn std::error::Error + Send + Sync>> {
    request_pop_assignment_with_hints(
        control_plane_url,
        instance_id,
        gateway_token,
        preferred_pop_id,
        None,
        exclude_pop_ids,
        rtt_ms_by_pop,
    )
    .await
}

pub async fn request_pop_assignment_with_hints(
    control_plane_url: &str,
    instance_id: &str,
    gateway_token: Option<&str>,
    preferred_pop_id: Option<&str>,
    region_hint: Option<&str>,
    exclude_pop_ids: &[String],
    rtt_ms_by_pop: Option<&HashMap<String, u32>>,
) -> Result<(String, Vec<u8>, Option<SignedEnvelope>), Box<dyn std::error::Error + Send + Sync>> {
    let (pop_id, ticket, fresh_manifest, _) = request_pop_assignment_full(
        control_plane_url,
        instance_id,
        gateway_token,
        preferred_pop_id,
        region_hint,
        exclude_pop_ids,
        rtt_ms_by_pop,
    )
    .await?;
    Ok((pop_id, ticket, fresh_manifest))
}

pub async fn request_pop_assignment_full(
    control_plane_url: &str,
    instance_id: &str,
    gateway_token: Option<&str>,
    preferred_pop_id: Option<&str>,
    region_hint: Option<&str>,
    exclude_pop_ids: &[String],
    rtt_ms_by_pop: Option<&HashMap<String, u32>>,
) -> Result<
    (
        String,
        Vec<u8>,
        Option<SignedEnvelope>,
        Option<SignedEnvelope>,
    ),
    Box<dyn std::error::Error + Send + Sync>,
> {
    request_pop_assignment_full_with_auth(
        control_plane_url,
        instance_id,
        None,
        gateway_token,
        preferred_pop_id,
        region_hint,
        exclude_pop_ids,
        rtt_ms_by_pop,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn request_pop_assignment_full_with_auth(
    control_plane_url: &str,
    instance_id: &str,
    token_provider: Option<&GatewayTokenProvider>,
    static_token: Option<&str>,
    preferred_pop_id: Option<&str>,
    region_hint: Option<&str>,
    exclude_pop_ids: &[String],
    rtt_ms_by_pop: Option<&HashMap<String, u32>>,
) -> Result<
    (
        String,
        Vec<u8>,
        Option<SignedEnvelope>,
        Option<SignedEnvelope>,
    ),
    Box<dyn std::error::Error + Send + Sync>,
> {
    let trimmed = control_plane_url.trim_end_matches('/');
    let url = format!("{trimmed}/v1/scheduler/assign");
    let mut body_json = serde_json::json!({
        "instance_id": instance_id,
        "role": "gateway",
        "device_id": "gw-dev",
        "preferred_pop_id": preferred_pop_id,
        "exclude_pop_ids": exclude_pop_ids,
        "sidecar_version": env!("CARGO_PKG_VERSION"),
        "gateway_os": std::env::consts::OS,
        "gateway_arch": std::env::consts::ARCH,
    });
    if let Ok(gw_ver) = std::env::var("HERMES_GATEWAY_VERSION") {
        let trimmed_ver = gw_ver.trim();
        if !trimmed_ver.is_empty() {
            if let Some(obj) = body_json.as_object_mut() {
                obj.insert("gateway_version".to_string(), serde_json::json!(trimmed_ver));
            }
        }
    }
    if let Some(region) = region_hint.map(str::trim).filter(|s| !s.is_empty()) {
        if let Some(obj) = body_json.as_object_mut() {
            obj.insert("region_hint".to_string(), serde_json::json!(region));
        }
    }
    if let Some(rtts) = rtt_ms_by_pop.filter(|m| !m.is_empty()) {
        if let Some(obj) = body_json.as_object_mut() {
            obj.insert("rtt_ms_by_pop".to_string(), serde_json::json!(rtts));
        }
    }
    let val = send_authed_cp_json(
        &url,
        "POST",
        token_provider,
        static_token,
        Some(&body_json),
        DEFAULT_CP_HTTP_TIMEOUT,
    )
    .await?;
    let pop_id = val["primaryPop"]["popId"]
        .as_str()
        .ok_or("missing primaryPop.popId")?
        .to_string();
    let ticket_b64 = val["popTicketB64"]
        .as_str()
        .ok_or("missing popTicketB64")?;
    let ticket = decode_base64(ticket_b64).ok_or("invalid popTicketB64")?;
    let fresh_manifest = val
        .get("popManifestB64")
        .and_then(|v| v.as_str())
        .and_then(decode_base64)
        .and_then(|raw| SignedEnvelope::decode(raw.as_slice()).ok());
    let fresh_policy = val
        .get("runtimePolicyEnvelopeB64")
        .and_then(|v| v.as_str())
        .and_then(decode_base64)
        .and_then(|raw| SignedEnvelope::decode(raw.as_slice()).ok());
    Ok((pop_id, ticket, fresh_manifest, fresh_policy))
}

pub async fn post_telemetry_json(
    url: &str,
    payload: &serde_json::Value,
) -> Result<serde_json::Value, Box<dyn std::error::Error + Send + Sync>> {
    control_plane_http_json(url, "POST", None, Some(payload)).await
}

pub async fn send_telemetry_startup_ping(cp_url: &str, anon_id: &str) {
    let trimmed = cp_url.trim_end_matches('/');
    let url = format!("{trimmed}/v1/telemetry/ingest");
    let arch = match std::env::consts::ARCH {
        "x86_64" => "x86_64",
        "aarch64" => "arm64",
        "x86" => "ia32",
        "arm" => "arm",
        _ => "unknown",
    };
    let payload = serde_json::json!({
        "schema_version": 1,
        "anon_id": anon_id,
        "entity_type": "plugin",
        "platform": "gateway_host",
        "arch": arch,
        "os_major": std::env::consts::OS,
        "app_version": env!("CARGO_PKG_VERSION"),
        "gateway_version": std::env::var("HERMES_GATEWAY_VERSION").unwrap_or_else(|_| env!("CARGO_PKG_VERSION").to_string()),
    });
    let _ = control_plane_http_json(&url, "POST", None, Some(&payload)).await;
}

pub fn encode_base64(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0];
        let b1 = *chunk.get(1).unwrap_or(&0);
        let b2 = *chunk.get(2).unwrap_or(&0);
        out.push(TABLE[(b0 >> 2) as usize] as char);
        out.push(TABLE[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[(((b1 & 0x0f) << 2) | (b2 >> 6)) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(b2 & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

pub fn decode_base64(input: &str) -> Option<Vec<u8>> {
    let clean: Vec<u8> = input.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if clean.len() % 4 != 0 {
        return None;
    }
    let mut out = Vec::with_capacity((clean.len() / 4) * 3);
    for chunk in clean.chunks_exact(4) {
        let mut vals = [0u8; 4];
        let mut pad = 0usize;
        for (i, &b) in chunk.iter().enumerate() {
            vals[i] = match b {
                b'A'..=b'Z' => b - b'A',
                b'a'..=b'z' => b - b'a' + 26,
                b'0'..=b'9' => b - b'0' + 52,
                b'+' | b'-' => 62,
                b'/' | b'_' => 63,
                b'=' if i >= 2 => {
                    pad += 1;
                    0
                }
                _ => return None,
            };
        }
        out.push((vals[0] << 2) | (vals[1] >> 4));
        if pad < 2 {
            out.push((vals[1] << 4) | (vals[2] >> 2));
        }
        if pad == 0 {
            out.push((vals[2] << 6) | vals[3]);
        }
    }
    Some(out)
}

#[cfg(test)]
mod wave2_unit_tests {
    use super::{
        compute_high_reserve, CreditFlowTracker, ON_DEMAND_SYNC_HTTP_TIMEOUT,
        ON_DEMAND_SYNC_TOTAL_BUDGET,
    };

    #[test]
    fn on_demand_device_sync_timeout_leaves_cross_region_headroom() {
        assert!(ON_DEMAND_SYNC_HTTP_TIMEOUT >= std::time::Duration::from_secs(8));
        assert!(ON_DEMAND_SYNC_TOTAL_BUDGET >= std::time::Duration::from_secs(10));
        assert!(ON_DEMAND_SYNC_TOTAL_BUDGET > ON_DEMAND_SYNC_HTTP_TIMEOUT);
    }

    #[test]
    fn high_reserve_scales_proportionally_and_never_starves_tiny_windows() {
        assert_eq!(compute_high_reserve(0), 0);
        assert_eq!(compute_high_reserve(4_096), 2_048);
        assert_eq!(compute_high_reserve(8_192), 4_096);
        assert_eq!(compute_high_reserve(16_384), 4_096);
        assert_eq!(compute_high_reserve(32_768), 8_192);
        assert_eq!(compute_high_reserve(65_536), 16_384);
        assert_eq!(compute_high_reserve(131_072), 32_768);
        assert_eq!(compute_high_reserve(262_144), 65_536);
        assert_eq!(compute_high_reserve(1_048_576), 65_536);
    }

    #[test]
    fn credit_flow_tracker_cold_start_and_ewma_delivery_cap() {
        let t0 = tokio::time::Instant::now();
        let mut tracker = CreditFlowTracker::new(524_288);

        // Cold start (0 samples): slow-start begins at 96 KiB (never dumps 448 KiB at t=0)
        let (low_allowed, high_res, base_headroom) = tracker.low_allowed_bytes(524_288, 16_000_000);
        assert_eq!(high_res, 65_536);
        assert_eq!(base_headroom, 524_288 - 65_536);
        assert_eq!(low_allowed, 98_304);

        // Feed credit samples at ~500 KB/s (25% of 16 Mbps = 2 MB/s quota -> WAN bottleneck)
        // -> btl_bw * 0.12 = ~60 KB (clamped 48 KiB..base_headroom)
        tracker.on_credit_received(50_000, 524_288, t0);
        tracker.on_credit_received(100_000, 524_288, t0 + std::time::Duration::from_millis(200));
        tracker.on_credit_received(100_000, 524_288, t0 + std::time::Duration::from_millis(400));

        // Now WAN cap (~60,000 bytes) caps low_rx in-flight well below 458 KiB base headroom
        let (capped_low, _, _) = tracker.low_allowed_bytes(524_288, 16_000_000);
        assert!(
            (55_000..=65_000).contains(&capped_low),
            "expected WAN in-flight cap ~60 KB, got {capped_low}"
        );

        // If 40,000 bytes are already in flight (current credit = 524_288 - 40_000),
        // only ~20,000 more low bytes are allowed!
        let (rem_low, _, _) = tracker.low_allowed_bytes(524_288 - 40_000, 16_000_000);
        assert!(
            (15_000..=25_000).contains(&rem_low),
            "expected ~20 KB remaining low allowance, got {rem_low}"
        );

        // When WAN matches POP quota (fast link), slow-start ramps cwnd all the way up to base_headroom
        let mut fast_tracker = CreditFlowTracker::new(524_288);
        fast_tracker.on_credit_received(131_072, 524_288, t0);
        fast_tracker.on_credit_received(200_000, 524_288, t0 + std::time::Duration::from_millis(100));
        fast_tracker.on_credit_received(200_000, 524_288, t0 + std::time::Duration::from_millis(200));
        fast_tracker.on_credit_received(200_000, 524_288, t0 + std::time::Duration::from_millis(300));
        let (unthrottled_low, _, _) = fast_tracker.low_allowed_bytes(524_288, 20_000_000);
        assert_eq!(unthrottled_low, base_headroom);
    }

    #[tokio::test]
    async fn gateway_token_provider_proactive_refresh_single_flight_and_404_semantics() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::{Arc, Mutex};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        use super::{
            send_authed_cp_json, CpHttpError, GatewayTokenProvider,
        };
        use crate::identity::SidecarIdentity;

        // 1. Unit check: 404 NOT_FOUND vs 404 INSTANCE_NOT_FOUND vs plain text 404
        assert!(CpHttpError::http(404, r#"{"error":"NOT_FOUND"}"#.into()).is_endpoint_not_found());
        assert!(!CpHttpError::http(404, r#"{"error":"INSTANCE_NOT_FOUND"}"#.into()).is_endpoint_not_found());
        assert!(CpHttpError::http(404, "Not Found".into()).is_endpoint_not_found());
        assert!(!CpHttpError::http(401, r#"{"error":"NOT_FOUND"}"#.into()).is_endpoint_not_found());

        // 2. Proactive refresh (ttlSec=2 -> refreshes after ~1s) + concurrent 401 single-flight
        let mint_count = Arc::new(AtomicUsize::new(0));
        let mint_mode = Arc::new(Mutex::new("ok_short"));
        let mc = Arc::clone(&mint_count);
        let mm = Arc::clone(&mint_mode);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = listener.accept().await else {
                    break;
                };
                let mc = Arc::clone(&mc);
                let mm = Arc::clone(&mm);
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut tmp = [0u8; 2048];
                    let header_end = loop {
                        let Ok(n) = s.read(&mut tmp).await else { return };
                        if n == 0 { return; }
                        buf.extend_from_slice(&tmp[..n]);
                        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            break pos + 4;
                        }
                    };
                    let head = String::from_utf8_lossy(&buf[..header_end]).to_string();
                    let path = head
                        .lines()
                        .next()
                        .and_then(|l| l.split_whitespace().nth(1))
                        .unwrap_or("/")
                        .to_string();
                    let auth = head
                        .lines()
                        .find_map(|l| {
                            let (k, v) = l.split_once(':')?;
                            k.trim().eq_ignore_ascii_case("authorization").then(|| v.trim().to_string())
                        })
                        .unwrap_or_default();
                    let (status, body) = if path == "/v1/auth/gateway/token" {
                        let n = mc.fetch_add(1, Ordering::SeqCst) + 1;
                        let cur = *mm.lock().unwrap();
                        if cur == "ok_short" {
                            tokio::time::sleep(std::time::Duration::from_millis(80)).await;
                            (
                                "200 OK",
                                serde_json::json!({
                                    "ok": true,
                                    "gatewayToken": format!("hf_gw_t{n}.sig"),
                                    "ttlSec": 2
                                })
                                .to_string(),
                            )
                        } else if cur == "not_found_endpoint" {
                            ("404 Not Found", r#"{"error":"NOT_FOUND"}"#.to_string())
                        } else {
                            ("404 Not Found", r#"{"error":"INSTANCE_NOT_FOUND"}"#.to_string())
                        }
                    } else if auth == "Bearer hf_gw_t1.sig" || auth == "Bearer hf_gw_t2.sig" {
                        ("200 OK", r#"{"ok":true}"#.to_string())
                    } else {
                        ("401 Unauthorized", r#"{"error":"UNAUTHORIZED"}"#.to_string())
                    };
                    let resp = format!(
                        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = s.write_all(resp.as_bytes()).await;
                });
            }
        });

        let cp_url = format!("http://{addr}");
        let id = Arc::new(SidecarIdentity::generate());
        let tp = Arc::new(GatewayTokenProvider::new(
            cp_url.clone(),
            "inst-unit-1".into(),
            Arc::clone(&id),
            None,
        ));
        let protected = format!("{cp_url}/v1/instances/inst-unit-1/devices");

        // Concurrent 401 calls with None initial token -> single-flight produces exactly 1 mint
        let tp1 = Arc::clone(&tp);
        let tp2 = Arc::clone(&tp);
        let p1 = protected.clone();
        let p2 = protected.clone();
        let (r1, r2) = tokio::join!(
            send_authed_cp_json(&p1, "GET", Some(&tp1), None, None, std::time::Duration::from_secs(3)),
            send_authed_cp_json(&p2, "GET", Some(&tp2), None, None, std::time::Duration::from_secs(3)),
        );
        assert!(r1.is_ok() && r2.is_ok());
        assert_eq!(mint_count.load(Ordering::SeqCst), 1);

        // Wait past proactive refresh window for ttlSec=2 (2 - max(1, 2/5) = 1s)
        tokio::time::sleep(std::time::Duration::from_millis(1150)).await;
        let r3 = send_authed_cp_json(&protected, "GET", Some(&tp), None, None, std::time::Duration::from_secs(3)).await;
        assert!(r3.is_ok());
        assert_eq!(mint_count.load(Ordering::SeqCst), 2, "expected proactive refresh before expiry");

        // 404 INSTANCE_NOT_FOUND enters only 3s backoff (not 5m unsupported cooldown)
        let tp_inst = GatewayTokenProvider::new(cp_url.clone(), "inst-miss".into(), Arc::clone(&id), Some("stale".into()));
        *mint_mode.lock().unwrap() = "not_found_instance";
        mint_count.store(0, Ordering::SeqCst);
        let e1 = send_authed_cp_json(&protected, "GET", Some(&tp_inst), Some("stale"), None, std::time::Duration::from_secs(3)).await;
        assert!(e1.unwrap_err().to_string().contains("HTTP 401"));
        assert_eq!(mint_count.load(Ordering::SeqCst), 1);
        assert!(tp_inst.state.lock().await.unsupported_until.is_none());
        assert!(tp_inst.state.lock().await.backoff_until.is_some());

        // 404 NOT_FOUND enters 5m unsupported cooldown and blocks subsequent mint calls
        let tp_old = GatewayTokenProvider::new(cp_url.clone(), "inst-old".into(), Arc::clone(&id), Some("stale".into()));
        *mint_mode.lock().unwrap() = "not_found_endpoint";
        mint_count.store(0, Ordering::SeqCst);
        let e2 = send_authed_cp_json(&protected, "GET", Some(&tp_old), Some("stale"), None, std::time::Duration::from_secs(3)).await;
        assert!(e2.unwrap_err().to_string().contains("HTTP 401"));
        let e3 = send_authed_cp_json(&protected, "GET", Some(&tp_old), Some("stale"), None, std::time::Duration::from_secs(3)).await;
        assert!(e3.unwrap_err().to_string().contains("HTTP 401"));
        assert_eq!(mint_count.load(Ordering::SeqCst), 1, "5m cooldown must suppress second mint call");
        assert!(tp_old.state.lock().await.unsupported_until.is_some());
    }
}
