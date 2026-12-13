use std::collections::{HashMap, HashSet, VecDeque};
use std::net::SocketAddr;
use std::sync::{
    atomic::{AtomicBool, AtomicI64, AtomicU32, AtomicU64, Ordering},
    Arc, Mutex,
};
use std::time::{SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use ed25519_dalek::VerifyingKey;
use futures_util::{SinkExt, StreamExt};
use hermes_relay_protocol::noise::{ResponderHandshake, TransportState};
use hermes_relay_protocol::prologue::{encode_prologue, PrologueFields};
use hermes_relay_protocol::wire::{
    control_command::Command, tunnel_frame::Body, AuthHello, ConnectAck, NoiseData, SessionCredit,
    SignedEnvelope, TunnelFrame,
};
use hermes_relay_protocol::spki::{decode_spki_pin_sha256, spki_sha256_digest};
use hermes_relay_protocol::{MAX_SESSION_SECS, PROTOCOL_VERSION};
use prost::Message;
use rand_core::{OsRng, RngCore};
use tokio::sync::{mpsc, oneshot, Notify, RwLock};
use tokio_tungstenite::tungstenite::Message as WsMessage;
use tokio_tungstenite::Connector;
use tracing::{error, info, warn};

use crate::guard::{probe_hermes_gateway_status, validate_loopback_target, CookieJarMap};
use crate::identity::{RevokedDeviceRecord, SidecarIdentity, SidecarStateStore};
use crate::mux::{
    PrioritizedMuxSender, StreamDispatchTable, YamuxFrame, YamuxParser, YAMUX_FLAG_FIN,
    YAMUX_FLAG_RST, YAMUX_FLAG_SYN, YAMUX_TYPE_DATA, YAMUX_TYPE_PING,
};
use crate::proxy::run_substream_handler;
use crate::tuf::TufVerifier;

const CLIENT_CREDIT_WINDOW: u64 = 65_536;
const CLIENT_CREDIT_WAIT_ABORT: std::time::Duration = std::time::Duration::from_secs(60);
pub const DEFAULT_IDLE_HEARTBEAT_MS: u64 = 10_000;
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
    has_active_streams
        || (last_data_activity_ms > 0 && now_ms_val.saturating_sub(last_data_activity_ms) < 30_000)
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

fn jitter_idle_interval_ms(base_ms: u64) -> u64 {
    if base_ms < 5_000 {
        return base_ms;
    }
    let factor = 900 + (next_random_u64() % 201);
    (base_ms.saturating_mul(factor) / 1000).max(1_000)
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

pub fn next_jittered_backoff_ms(attempt: u32) -> u64 {
    let base_secs = match attempt {
        0 => 1u64,
        1 => 2u64,
        2 => 5u64,
        _ => 15u64,
    };
    let factor = 750 + (next_random_u64() % 501);
    base_secs.saturating_mul(factor).max(250)
}

pub fn next_jittered_max_session_secs() -> u64 {
    MAX_SESSION_SECS.saturating_sub(60 + (next_random_u64() % 7_141))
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
    Ok(tls_cfg)
}

#[derive(Debug, Clone)]
pub enum SidecarEvent {
    Authenticated { pop_id: String },
    ClientConnected { client_id: String, client_pub_key: [u8; 32] },
    ClientRevoked { client_pub_key: [u8; 32] },
    MigrateRequested { target_pop_id: String, deadline_sec: u32, jitter_max_ms: u32 },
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
    },
}

pub struct SidecarHandle {
    shutdown_tx: Mutex<Option<oneshot::Sender<()>>>,
    events_rx: Mutex<Option<mpsc::UnboundedReceiver<SidecarEvent>>>,
    ready: Arc<AtomicBool>,
    latest_median_rtt_ms: Arc<AtomicU32>,
    sessions: Arc<RwLock<HashMap<String, ClientSessionState>>>,
}

impl SidecarHandle {
    pub fn is_ready(&self) -> bool {
        self.ready.load(Ordering::Relaxed)
    }

    pub fn current_median_rtt_ms(&self) -> Option<u32> {
        let v = self.latest_median_rtt_ms.load(Ordering::Relaxed);
        (v > 0).then_some(v)
    }

    pub async fn has_active_streams(&self) -> bool {
        let map = self.sessions.read().await;
        map.values().any(|st| {
            matches!(
                st,
                ClientSessionState::Active { streams, .. } if streams.active_count() > 0
            )
        })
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
    let _ = rustls::crypto::ring::default_provider().install_default();
    validate_loopback_target(config.gateway_addr)?;
    let probe = probe_hermes_gateway_status(config.gateway_addr).await?;
    info!(?probe, "verified local Hermes Gateway via /api/status");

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
    config.state_store.save_anti_rollback(tuf.anti_rollback_state())?;
    let expected_pin = tuf.pop_pin_for_ws_url(&config.pop_ws_url).map(str::to_string);

    let (ws_stream, _) = if config.pop_ws_url.starts_with("wss://") {
        let tls_cfg = build_tls_client_config_with_extra_root(
            expected_pin.as_deref(),
            true,
            extra_root_ca_der.as_deref(),
        )?;
        let (stream, resp) = tokio_tungstenite::connect_async_tls_with_config(
            &config.pop_ws_url,
            None,
            false,
            Some(Connector::Rustls(Arc::new(tls_cfg))),
        )
        .await?;
        (stream, resp)
    } else {
        tokio_tungstenite::connect_async(&config.pop_ws_url).await?
    };
    let (mut ws_tx, mut ws_rx) = ws_stream.split();

    // Send first-frame binary AUTH_HELLO
    let hello = TunnelFrame {
        version: 1,
        client_id: String::new(),
        transport_epoch: 0,
        body: Some(Body::AuthHello(AuthHello {
            pop_ticket: config.pop_ticket.clone(),
        })),
    };
    ws_tx.send(WsMessage::Binary(hello.encode_to_vec())).await?;

    let (ctrl_out_tx, mut ctrl_out_rx) = mpsc::channel::<TunnelFrame>(256);
    let (data_out_tx, mut data_out_rx) = mpsc::channel::<TunnelFrame>(256);
    let (events_tx, events_rx) = mpsc::unbounded_channel::<SidecarEvent>();
    let (shutdown_tx, mut shutdown_rx) = oneshot::channel::<()>();
    let ready = Arc::new(AtomicBool::new(false));
    let ready_clone = Arc::clone(&ready);
    let latest_median_rtt_ms = Arc::new(AtomicU32::new(0));
    let latest_median_rtt_clone = Arc::clone(&latest_median_rtt_ms);

    let cookie_jars = Arc::new(CookieJarMap::default());
    let sessions: Arc<RwLock<HashMap<String, ClientSessionState>>> =
        Arc::new(RwLock::new(HashMap::new()));
    let sessions_handle = Arc::clone(&sessions);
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
        if let Err(e) = sync_authorized_devices_from_cp(
            cp_url,
            &config.instance_id,
            config.gateway_token.as_deref(),
            &config.state_store,
            &authorized,
            &revoked_hex,
        )
        .await
        {
            warn!(error = %e, "initial authorized devices sync failed; using local cache");
        }
    }

    let throttled_state = Arc::new(Mutex::new((false, None::<u32>, None::<u32>)));
    let low_pace_bps = Arc::new(AtomicU64::new(0));
    let last_data_activity_ms = Arc::new(AtomicU64::new(0));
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
                            last_data_writer.store(now_ms(), Ordering::Relaxed);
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
        let mut last_inbound_at = tokio::time::Instant::now();
        let mut active_entered_at = last_inbound_at;
        let mut was_active = false;
        let mut ping_nonce: u64 = 1;
        let mut inflight_pings: HashMap<u64, std::time::Instant> = HashMap::new();
        let mut rtt_window: VecDeque<u32> = VecDeque::with_capacity(10);
        let initial_hb_ms = effective_heartbeat_timings(heartbeat_interval_ms, blackhole_timeout_ms, false).0;
        let mut next_hb_at = if initial_hb_ms > 0 {
            tokio::time::Instant::now() + std::time::Duration::from_millis(jitter_idle_interval_ms(initial_hb_ms))
        } else {
            tokio::time::Instant::now()
        };
        let mut disconnect_reason: Option<String> = None;

        loop {
            let has_streams = {
                let map = sessions.read().await;
                map.values().any(|st| {
                    matches!(st, ClientSessionState::Active { streams, .. } if streams.active_count() > 0)
                })
            };
            let is_active = is_tunnel_active(
                has_streams,
                last_data_activity_ms.load(Ordering::Relaxed),
                now_ms(),
            );
            let (eff_hb_ms, eff_bh_ms) =
                effective_heartbeat_timings(heartbeat_interval_ms, blackhole_timeout_ms, is_active);
            if is_active && !was_active {
                active_entered_at = tokio::time::Instant::now();
                if eff_hb_ms > 0 {
                    next_hb_at = next_hb_at.min(active_entered_at + std::time::Duration::from_millis(eff_hb_ms));
                }
            }
            was_active = is_active;
            let bh_anchor = if last_inbound_at >= active_entered_at || !is_active {
                last_inbound_at
            } else {
                active_entered_at
            };
            let bh_deadline = bh_anchor + std::time::Duration::from_millis(eff_bh_ms.max(1));

            tokio::select! {
                _ = &mut shutdown_rx => {
                    break;
                }
                _ = tokio::time::sleep_until(bh_deadline), if eff_bh_ms > 0 => {
                    warn!(eff_bh_ms, "sidecar heartbeat blackhole timeout elapsed");
                    disconnect_reason = Some("blackhole_timeout".into());
                    break;
                }
                _ = tokio::time::sleep_until(next_hb_at), if eff_hb_ms > 0 => {
                    ping_nonce = ping_nonce.wrapping_add(1);
                    if inflight_pings.len() >= 32 {
                        inflight_pings.retain(|_, ts| ts.elapsed() < std::time::Duration::from_secs(30));
                    }
                    inflight_pings.insert(ping_nonce, std::time::Instant::now());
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
                    next_hb_at = tokio::time::Instant::now()
                        + std::time::Duration::from_millis(jitter_idle_interval_ms(eff_hb_ms));
                }
                msg_opt = ws_rx.next() => {
                    let msg = match msg_opt {
                        Some(Ok(m)) => m,
                        _ => {
                            disconnect_reason = Some("ws_closed".into());
                            break;
                        }
                    };
                    last_inbound_at = tokio::time::Instant::now();
                    let raw = match msg {
                        WsMessage::Binary(b) => b,
                        WsMessage::Close(frame_opt) => {
                            let code = frame_opt.as_ref().map(|cf| u16::from(cf.code));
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
                                let sample_ms = sent_at.elapsed().as_millis().clamp(1, 10_000) as u32;
                                if rtt_window.len() >= 10 {
                                    rtt_window.pop_front();
                                }
                                rtt_window.push_back(sample_ms);
                                let mut sorted: Vec<u32> = rtt_window.iter().copied().collect();
                                sorted.sort_unstable();
                                let median = sorted[sorted.len() / 2];
                                latest_median_rtt_clone.store(median, Ordering::Relaxed);
                            }
                        }
                        Some(Body::AuthAck(ack)) => {
                            if !ack.ok {
                                warn!(err = %ack.error_code, "AUTH_ACK failed");
                                break;
                            }
                            ready_clone.store(true, Ordering::Relaxed);
                            let _ = events_tx.send(SidecarEvent::Authenticated { pop_id: ack.pop_id });
                        }
                        Some(Body::QuotaState(qs)) => {
                            let rec_chunk = Some(qs.recommended_chunk_bytes).filter(|&v| v > 0);
                            let rec_win = Some(qs.recommended_window_bytes).filter(|&v| v > 0);
                            let pace_bps = if qs.throttled {
                                if qs.monthly_remaining_bytes == 0 && qs.throttled_bps > 0 {
                                    qs.throttled_bps
                                } else {
                                    qs.sustained_bps
                                }
                            } else {
                                0
                            };
                            low_pace_bps.store(pace_bps, Ordering::Relaxed);
                            *throttled_state.lock().expect("ts") = (qs.throttled, rec_chunk, rec_win);
                            let map = sessions.read().await;
                            for st in map.values() {
                                if let ClientSessionState::Active { mux, .. } = st {
                                    mux.set_throttled(qs.throttled, rec_chunk, rec_win);
                                }
                            }
                        }
                        Some(Body::CmdEnvelope(env)) => {
                            match tuf.verify_command(&env, now_ms()) {
                                Ok(cmd) => {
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
                                                let mut map = sessions.write().await;
                                                map.retain(|_, st| match st {
                                                    ClientSessionState::AwaitingMsg1 { expected_client_pub_key, .. } => *expected_client_pub_key != pk,
                                                    ClientSessionState::Active { client_pub_key, .. } => *client_pub_key != pk,
                                                });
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
                                        _ => {}
                                    }
                                }
                                Err(e) => {
                                    warn!(error = %e, "rejected untrusted/replayed CMD_* envelope");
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
                            if revoked_hex.read().await.contains(&hex::encode(client_pk)) {
                                reject("DEVICE_REVOKED");
                                continue;
                            }
                            if !authorized.read().await.contains(&client_pk) {
                                if let Some(ref cp_url) = config.control_plane_url {
                                    match sync_authorized_devices_from_cp(
                                        cp_url,
                                        &config.instance_id,
                                        config.gateway_token.as_deref(),
                                        &config.state_store,
                                        &authorized,
                                        &revoked_hex,
                                    )
                                    .await
                                    {
                                        Ok(newly_revoked) if !newly_revoked.is_empty() => {
                                            let mut map = sessions.write().await;
                                            for pk in newly_revoked {
                                                cookie_jars.evict(&pk);
                                                map.retain(|_, st| match st {
                                                    ClientSessionState::AwaitingMsg1 { expected_client_pub_key, .. } => *expected_client_pub_key != pk,
                                                    ClientSessionState::Active { client_pub_key, .. } => *client_pub_key != pk,
                                                });
                                                let _ = events_tx.send(SidecarEvent::ClientRevoked { client_pub_key: pk });
                                            }
                                        }
                                        Ok(_) => {}
                                        Err(e) => {
                                            warn!(error = %e, "on-demand device sync failed");
                                        }
                                    }
                                }
                            }
                            if !authorized.read().await.contains(&client_pk) {
                                reject("UNAUTHORIZED_CLIENT");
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
                            sessions.write().await.insert(
                                cid,
                                ClientSessionState::AwaitingMsg1 {
                                    expected_client_pub_key: client_pk,
                                    handshake,
                                    pending_send_credit: 0,
                                    credit_announced: false,
                                },
                            );
                        }
                        Some(Body::SessionCredit(sc)) => {
                            let cid = frame.client_id;
                            let mut handled = false;
                            {
                                let map = sessions.read().await;
                                if let Some(ClientSessionState::Active {
                                    send_credit,
                                    send_credit_notify,
                                    ..
                                }) = map.get(&cid)
                                {
                                    send_credit.fetch_add(sc.credit_bytes as i64, Ordering::Release);
                                    send_credit_notify.notify_waiters();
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
                                        *pending_send_credit =
                                            pending_send_credit.saturating_add(sc.credit_bytes as i64);
                                        *credit_announced = true;
                                    }
                                    Some(ClientSessionState::Active {
                                        send_credit,
                                        send_credit_notify,
                                        ..
                                    }) => {
                                        send_credit
                                            .fetch_add(sc.credit_bytes as i64, Ordering::Release);
                                        send_credit_notify.notify_waiters();
                                    }
                                    None => {}
                                }
                            }
                        }
                        Some(Body::NoiseData(nd)) => {
                            let cid = frame.client_id.clone();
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
                                    let send_credit = Arc::new(AtomicI64::new(
                                        base_credit.saturating_sub(msg2.len() as i64),
                                    ));
                                    let send_credit_notify = Arc::new(Notify::new());
                                    let _ = data_out_tx.try_send(TunnelFrame {
                                        version: 1,
                                        client_id: cid.clone(),
                                        transport_epoch: 0,
                                        body: Some(Body::NoiseData(NoiseData { ciphertext: msg2 })),
                                    });
                                    let (th, rc, rw) = *throttled_state.lock().expect("ts");
                                    let (inbound_tx, mux, streams) = spawn_client_session(
                                        cid.clone(),
                                        transport,
                                        ctrl_out_tx.clone(),
                                        data_out_tx.clone(),
                                        config.gateway_addr,
                                        Arc::clone(&cookie_jars),
                                        Arc::clone(&low_pace_bps),
                                        Arc::clone(&send_credit),
                                        Arc::clone(&send_credit_notify),
                                        Arc::clone(&sessions),
                                    );
                                    mux.set_throttled(th, rc, rw);
                                    map.insert(
                                        cid.clone(),
                                        ClientSessionState::Active {
                                            client_pub_key: remote_static,
                                            inbound_tx,
                                            mux,
                                            streams,
                                            send_credit,
                                            send_credit_notify,
                                        },
                                    );
                                    let _ = events_tx.send(SidecarEvent::ClientConnected {
                                        client_id: cid,
                                        client_pub_key: remote_static,
                                    });
                                    last_data_activity_ms.store(now_ms(), Ordering::Relaxed);
                                }
                                ClientSessionState::Active {
                                    client_pub_key,
                                    inbound_tx,
                                    mux,
                                    streams,
                                    send_credit,
                                    send_credit_notify,
                                } => {
                                    last_data_activity_ms.store(now_ms(), Ordering::Relaxed);
                                    let _ = inbound_tx.try_send(nd.ciphertext);
                                    map.insert(
                                        cid,
                                        ClientSessionState::Active {
                                            client_pub_key,
                                            inbound_tx,
                                            mux,
                                            streams,
                                            send_credit,
                                            send_credit_notify,
                                        },
                                    );
                                }
                            }
                        }
                        _ => {}
                    }
                }
            }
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
    send_credit: Arc<AtomicI64>,
    send_credit_notify: Arc<Notify>,
    sessions: Arc<RwLock<HashMap<String, ClientSessionState>>>,
) -> (mpsc::Sender<Vec<u8>>, PrioritizedMuxSender, Arc<StreamDispatchTable>) {
    let (inbound_tx, mut inbound_rx) = mpsc::channel::<Vec<u8>>(1024);
    let (ctrl_mux_tx, mut ctrl_mux_rx) = mpsc::channel::<YamuxFrame>(256);
    let (high_tx, mut high_rx) = mpsc::channel::<YamuxFrame>(128);
    let (low_tx, mut low_rx) = mpsc::channel::<YamuxFrame>(128);
    let mux = PrioritizedMuxSender::new(ctrl_mux_tx, high_tx, low_tx);
    let streams = Arc::new(StreamDispatchTable::default());

    let client_pub_key = transport.remote_static;
    let mux_in = mux.clone();
    let streams_in = Arc::clone(&streams);
    let cid_in = client_id.clone();

    let (session_close_tx, mut session_close_rx) = oneshot::channel::<()>();
    let mut recv_cipher = transport.recv;
    let mut send_cipher = transport.send;

    // Task A: Inbound decrypt & Yamux dispatch (owns recv_cipher, never blocks on outbound credit/encryption)
    let cid_rx = cid_in.clone();
    let ctrl_out_rx_credit = ctrl_out_tx.clone();
    let low_pace_bps_rx = Arc::clone(&low_pace_bps);
    tokio::spawn(async move {
        let mut parser = YamuxParser::new();
        let mut consumed_since_credit: u64 = 0;
        while let Some(ct) = inbound_rx.recv().await {
            consumed_since_credit += ct.len() as u64;
            let credit_threshold = if low_pace_bps_rx.load(Ordering::Relaxed) > 0 {
                4_096
            } else {
                16_384
            };
            if consumed_since_credit >= credit_threshold {
                let delta = consumed_since_credit;
                consumed_since_credit = 0;
                let _ = ctrl_out_rx_credit.try_send(TunnelFrame {
                    version: 1,
                    client_id: cid_rx.clone(),
                    transport_epoch: 0,
                    body: Some(Body::SessionCredit(SessionCredit { credit_bytes: delta })),
                });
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
                            streams_in.insert(yf.stream_id, stx.clone());
                            let _ = mux_in.send_ack(yf.stream_id).await;
                            let m = mux_in.clone();
                            let st_tbl = Arc::clone(&streams_in);
                            let jars = Arc::clone(&cookie_jars);
                            tokio::spawn(run_substream_handler(
                                yf.stream_id,
                                srx,
                                m,
                                st_tbl,
                                gateway_addr,
                                client_pub_key,
                                jars,
                            ));
                            if !yf.data.is_empty() || is_fin {
                                let _ = stx.send((yf.data, is_fin)).await;
                            }
                        } else if is_rst {
                            streams_in.remove(yf.stream_id);
                        } else if let Some(stx) = streams_in.get(yf.stream_id) {
                            let _ = stx.send((yf.data, is_fin)).await;
                            if is_fin {
                                streams_in.remove(yf.stream_id);
                            }
                        }
                    }
                    YAMUX_TYPE_PING => {
                        if (yf.flags & YAMUX_FLAG_SYN) != 0 {
                            let _ = mux_in.send_ping_ack(yf.length).await;
                        }
                    }
                    _ => {}
                }
            }
        }
        let _ = session_close_tx.send(());
    });

    // Task B: Outbound credit-paced encrypt (owns send_cipher; ctrl > high > low)
    let mux_out = mux.clone();
    tokio::spawn(async move {
        let mut low_next_send_at = tokio::time::Instant::now();
        let mut credit_stalled_since: Option<tokio::time::Instant> = None;

        loop {
            let pace_bps = low_pace_bps.load(Ordering::Relaxed);
            let now_inst = tokio::time::Instant::now();
            let low_ready = pace_bps == 0 || now_inst >= low_next_send_at;
            let credit_notified = send_credit_notify.notified();
            tokio::pin!(credit_notified);
            credit_notified.as_mut().enable();
            let credit_ready = send_credit.load(Ordering::Acquire) >= 0;
            if credit_ready {
                credit_stalled_since = None;
            } else if credit_stalled_since.is_none() {
                credit_stalled_since = Some(now_inst);
            }
            let credit_abort_at = credit_stalled_since
                .map(|t| t + CLIENT_CREDIT_WAIT_ABORT)
                .unwrap_or_else(|| now_inst + CLIENT_CREDIT_WAIT_ABORT);
            tokio::select! {
                biased;
                _ = &mut session_close_rx => {
                    break;
                }
                c_opt = ctrl_mux_rx.recv(), if credit_ready => {
                    let Some(yf) = c_opt else { break; };
                    if send_yamux_encrypted(&mut send_cipher, &data_out_tx, &cid_in, &mux_out, &yf, &send_credit).await == 0 {
                        break;
                    }
                }
                h_opt = high_rx.recv(), if credit_ready => {
                    let Some(yf) = h_opt else { break; };
                    if send_yamux_encrypted(&mut send_cipher, &data_out_tx, &cid_in, &mux_out, &yf, &send_credit).await == 0 {
                        break;
                    }
                }
                l_opt = low_rx.recv(), if credit_ready && low_ready => {
                    let Some(yf) = l_opt else { break; };
                    let sent_bytes = send_yamux_encrypted(&mut send_cipher, &data_out_tx, &cid_in, &mux_out, &yf, &send_credit).await;
                    if sent_bytes == 0 {
                        break;
                    }
                    if pace_bps > 0 {
                        let wait_ms = ((sent_bytes as u64) * 8 * 1000) / pace_bps.max(8_000);
                        low_next_send_at = tokio::time::Instant::now()
                            + std::time::Duration::from_millis(wait_ms.min(1_500));
                    }
                }
                _ = &mut credit_notified, if !credit_ready => {}
                _ = tokio::time::sleep_until(credit_abort_at), if !credit_ready => {
                    warn!(client_id = %cid_in, "client downlink credit stalled for 60s; closing session");
                    break;
                }
                _ = tokio::time::sleep_until(low_next_send_at), if credit_ready && !low_ready => {}
            }
        }

        let mut map = sessions.write().await;
        let should_remove = matches!(
            map.get(&cid_in),
            Some(ClientSessionState::Active { send_credit: sc, .. }) if Arc::ptr_eq(sc, &send_credit)
        );
        if should_remove {
            map.remove(&cid_in);
        }
    });

    (inbound_tx, mux, streams)
}

async fn send_yamux_encrypted(
    send_cipher: &mut hermes_relay_protocol::noise::CipherState,
    data_out_tx: &mpsc::Sender<TunnelFrame>,
    cid_in: &str,
    mux_in: &PrioritizedMuxSender,
    yf: &YamuxFrame,
    send_credit: &AtomicI64,
) -> usize {
    let encoded = yf.encode();
    let chunk_limit = mux_in.max_chunk_bytes().min(hermes_relay_protocol::MAX_NOISE_PLAINTEXT_LEN);
    let mut off = 0usize;
    let mut total_sent = 0usize;
    while off < encoded.len() {
        let end = (off + chunk_limit).min(encoded.len());
        let Ok(ct) = send_cipher.encrypt_with_ad(b"", &encoded[off..end]) else {
            return 0;
        };
        total_sent += ct.len();
        send_credit.fetch_sub(ct.len() as i64, Ordering::AcqRel);
        if data_out_tx
            .send(TunnelFrame {
                version: 1,
                client_id: cid_in.to_string(),
                transport_epoch: 0,
                body: Some(Body::NoiseData(NoiseData { ciphertext: ct })),
            })
            .await
            .is_err()
        {
            return 0;
        }
        off = end;
    }
    total_sent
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

pub struct SidecarSupervisorHandle {
    shutdown_tx: Mutex<Option<oneshot::Sender<()>>>,
}

impl SidecarSupervisorHandle {
    pub fn shutdown(&self) {
        if let Some(tx) = self.shutdown_tx.lock().expect("sup shutdown").take() {
            let _ = tx.send(());
        }
    }
}

pub async fn start_sidecar_supervisor(
    cfg: SidecarSupervisorConfig,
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
    let mut bootstrap_res = tuf.load_bootstrap_manifest(&active_manifest, now_ms());
    if let Err(ref e) = bootstrap_res {
        warn!(error = %e, "initial bootstrap manifest invalid/expired; refreshing via scheduler assign");
        if let Some(env) =
            fetch_verified_manifest(&cfg.control_plane_url, cfg.gateway_token.as_deref(), &mut tuf).await
        {
            active_manifest = env;
            bootstrap_res = Ok(Default::default());
        }
    }

    let init_rtts = probe_pop_rtts_with_pins(&tuf.pop_endpoints(), tuf.pop_pins(), &[], 2500).await;
    let init_rtts_opt = (!init_rtts.is_empty()).then_some(&init_rtts);
    let (mut current_pop_id, current_ticket, fresh_manifest) = request_pop_assignment_with_hints(
        &cfg.control_plane_url,
        &cfg.instance_id,
        cfg.gateway_token.as_deref(),
        cfg.preferred_pop_id.as_deref(),
        cfg.preferred_region.as_deref(),
        &[],
        init_rtts_opt,
    )
    .await?;
    if let Some(env) = fresh_manifest {
        tuf.load_bootstrap_manifest(&env, now_ms())?;
        active_manifest = env;
    } else {
        bootstrap_res?;
    }
    cfg.state_store.save_anti_rollback(tuf.anti_rollback_state())?;
    let _ = cfg
        .state_store
        .save_cached_manifest(&encode_base64(&active_manifest.encode_to_vec()));
    let first_ws_url = tuf
        .resolve_pop_ws_url(&current_pop_id)
        .ok_or_else(|| format!("untrusted initial POP from scheduler: {current_pop_id}"))?;

    let mut current_handle = start_sidecar_with_heartbeat(
        build_supervisor_sidecar_config(&cfg, first_ws_url, current_ticket.clone(), &active_manifest),
        cfg.heartbeat_interval_ms,
        cfg.blackhole_timeout_ms,
    )
    .await?;
    let mut current_events = current_handle.take_events_rx().expect("events rx");

    let (shutdown_tx, mut shutdown_rx) = oneshot::channel::<()>();

    tokio::spawn(async move {
        let mut reprobe_interval = tokio::time::interval(std::time::Duration::from_secs(300));
        reprobe_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        reprobe_interval.tick().await;
        let mut last_proactive_switch_at: Option<tokio::time::Instant> = None;
        let mut better_pop_streak: HashMap<String, u8> = HashMap::new();
        let mut max_session_deadline =
            tokio::time::Instant::now() + std::time::Duration::from_secs(next_jittered_max_session_secs());
        enum FailoverAction {
            None,
            Failover { exclude_current: bool },
            StopTerminal,
        }

        loop {
            tokio::select! {
                _ = &mut shutdown_rx => {
                    current_handle.shutdown();
                    break;
                }
                _ = tokio::time::sleep_until(max_session_deadline) => {
                    max_session_deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(60);
                    if !current_handle.has_active_streams().await {
                        let rtts = probe_pop_rtts_with_pins(&tuf.pop_endpoints(), tuf.pop_pins(), &[], 2500).await;
                        let rtts_opt = (!rtts.is_empty()).then_some(&rtts);
                        if let Ok((assigned_pop, next_ticket, fresh_manifest)) = request_pop_assignment_with_hints(
                            &cfg.control_plane_url,
                            &cfg.instance_id,
                            cfg.gateway_token.as_deref(),
                            cfg.preferred_pop_id.as_deref(),
                            cfg.preferred_region.as_deref(),
                            &[],
                            rtts_opt,
                        ).await {
                            try_apply_refreshed_manifest(&mut tuf, &cfg.state_store, &mut active_manifest, fresh_manifest);
                            if let Some(assigned_ws) = tuf.resolve_pop_ws_url(&assigned_pop) {
                                if let Some((new_handle, new_events)) = connect_and_wait_authenticated(
                                    build_supervisor_sidecar_config(&cfg, assigned_ws, next_ticket, &active_manifest),
                                    cfg.heartbeat_interval_ms,
                                    cfg.blackhole_timeout_ms,
                                )
                                .await
                                {
                                    info!(pop = %assigned_pop, "MAX_SESSION_SECS Make-Before-Break rotated POP session");
                                    current_handle.shutdown();
                                    current_pop_id = assigned_pop;
                                    current_handle = new_handle;
                                    current_events = new_events;
                                    max_session_deadline = tokio::time::Instant::now()
                                        + std::time::Duration::from_secs(next_jittered_max_session_secs());
                                }
                            }
                        }
                    }
                }
                _ = reprobe_interval.tick() => {
                    if cfg.preferred_pop_id.is_some() {
                        continue;
                    }
                    if let Some(last_sw) = last_proactive_switch_at {
                        if last_sw.elapsed() < std::time::Duration::from_secs(600) {
                            continue;
                        }
                    }
                    let Some(curr_rtt_ms) = current_handle.current_median_rtt_ms() else {
                        continue;
                    };
                    let alt_rtts = probe_pop_rtts_with_pins(
                        &tuf.pop_endpoints(),
                        tuf.pop_pins(),
                        &[current_pop_id.clone()],
                        2500,
                    )
                    .await;
                    let best_alt = alt_rtts
                        .iter()
                        .filter(|(pid, _)| {
                            cfg.preferred_region
                                .as_deref()
                                .is_none_or(|pref_r| tuf.pop_region(pid) == Some(pref_r))
                        })
                        .min_by_key(|(_, ms)| **ms)
                        .map(|(pid, ms)| (pid.clone(), *ms));
                    let Some((cand_pop, cand_ms)) = best_alt else {
                        better_pop_streak.clear();
                        continue;
                    };
                    if !should_migrate_by_hysteresis(curr_rtt_ms, cand_ms) {
                        better_pop_streak.clear();
                        continue;
                    }
                    let next_streak = better_pop_streak.get(&cand_pop).copied().unwrap_or(0).saturating_add(1);
                    better_pop_streak.clear();
                    better_pop_streak.insert(cand_pop.clone(), next_streak);
                    if next_streak < 3 || current_handle.has_active_streams().await {
                        continue;
                    }
                    let mut all_rtts = alt_rtts;
                    all_rtts.insert(current_pop_id.clone(), curr_rtt_ms);
                    if let Ok((assigned_pop, next_ticket, fresh_manifest)) = request_pop_assignment_with_hints(
                        &cfg.control_plane_url,
                        &cfg.instance_id,
                        cfg.gateway_token.as_deref(),
                        None,
                        cfg.preferred_region.as_deref(),
                        &[],
                        Some(&all_rtts),
                    ).await {
                        try_apply_refreshed_manifest(
                            &mut tuf,
                            &cfg.state_store,
                            &mut active_manifest,
                            fresh_manifest,
                        );
                        if assigned_pop != current_pop_id {
                            if let Some(assigned_ws) = tuf.resolve_pop_ws_url(&assigned_pop) {
                                if let Some((new_handle, new_events)) = connect_and_wait_authenticated(
                                    build_supervisor_sidecar_config(&cfg, assigned_ws, next_ticket, &active_manifest),
                                    cfg.heartbeat_interval_ms,
                                    cfg.blackhole_timeout_ms,
                                )
                                .await
                                {
                                    info!(old = %current_pop_id, new = %assigned_pop, old_rtt_ms = curr_rtt_ms, new_rtt_ms = cand_ms, "hysteresis Make-Before-Break switched POP");
                                    current_handle.shutdown();
                                    current_pop_id = assigned_pop;
                                    current_handle = new_handle;
                                    current_events = new_events;
                                    last_proactive_switch_at = Some(tokio::time::Instant::now());
                                    better_pop_streak.clear();
                                    max_session_deadline = tokio::time::Instant::now()
                                        + std::time::Duration::from_secs(next_jittered_max_session_secs());
                                }
                            }
                        }
                    }
                }
                ev_opt = current_events.recv() => {
                    let action = match ev_opt {
                        None => FailoverAction::Failover { exclude_current: true },
                        Some(SidecarEvent::Disconnected { reason }) => {
                            if is_terminal_close_reason(&reason) {
                                error!(pop = %current_pop_id, %reason, "received terminal POP close code; stopping supervisor without failover");
                                FailoverAction::StopTerminal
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
                        Some(SidecarEvent::MigrateRequested { target_pop_id, deadline_sec, jitter_max_ms }) => {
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
                            let Ok((assigned_pop, next_ticket, fresh_manifest)) = request_pop_assignment_with_hints(
                                &cfg.control_plane_url,
                                &cfg.instance_id,
                                cfg.gateway_token.as_deref(),
                                Some(&target_pop_id),
                                cfg.preferred_region.as_deref(),
                                &[],
                                rtt_hints_opt,
                            ).await else {
                                continue;
                            };
                            try_apply_refreshed_manifest(
                                &mut tuf,
                                &cfg.state_store,
                                &mut active_manifest,
                                fresh_manifest,
                            );
                            let Some(assigned_ws) = tuf.resolve_pop_ws_url(&assigned_pop) else {
                                continue;
                            };
                            if let Some((new_handle, new_events)) = connect_and_wait_authenticated(
                                build_supervisor_sidecar_config(&cfg, assigned_ws, next_ticket, &active_manifest),
                                cfg.heartbeat_interval_ms,
                                cfg.blackhole_timeout_ms,
                            )
                            .await
                            {
                                info!(old = %current_pop_id, new = %assigned_pop, "Make-Before-Break authenticated on new POP; draining old POP");
                                current_handle.shutdown();
                                current_pop_id = assigned_pop;
                                current_handle = new_handle;
                                current_events = new_events;
                                max_session_deadline = tokio::time::Instant::now()
                                    + std::time::Duration::from_secs(next_jittered_max_session_secs());
                            }
                            FailoverAction::None
                        }
                        Some(_) => FailoverAction::None,
                    };

                    if let FailoverAction::StopTerminal = action {
                        current_handle.shutdown();
                        break;
                    }
                    if let FailoverAction::Failover { exclude_current } = action {
                        current_handle.shutdown();
                        let mut attempt: u32 = 0;
                        let mut exclude = if exclude_current {
                            vec![current_pop_id.clone()]
                        } else {
                            Vec::new()
                        };
                        let mut shutdown_requested = false;
                        loop {
                            let rtts = probe_pop_rtts_with_pins(
                                &tuf.pop_endpoints(),
                                tuf.pop_pins(),
                                &exclude,
                                2500,
                            )
                            .await;
                            let rtts_opt = (!rtts.is_empty()).then_some(&rtts);
                            let pref_pop = cfg
                                .preferred_pop_id
                                .as_deref()
                                .filter(|p| !exclude.iter().any(|ex| ex == p));
                            if let Ok((next_pop_id, next_ticket, fresh_manifest)) = request_pop_assignment_with_hints(
                                &cfg.control_plane_url,
                                &cfg.instance_id,
                                cfg.gateway_token.as_deref(),
                                pref_pop,
                                cfg.preferred_region.as_deref(),
                                &exclude,
                                rtts_opt,
                            ).await {
                                try_apply_refreshed_manifest(
                                    &mut tuf,
                                    &cfg.state_store,
                                    &mut active_manifest,
                                    fresh_manifest,
                                );
                                if let Some(next_ws_url) = tuf.resolve_pop_ws_url(&next_pop_id) {
                                    if let Some((new_handle, new_events)) = connect_and_wait_authenticated(
                                        build_supervisor_sidecar_config(&cfg, next_ws_url, next_ticket, &active_manifest),
                                        cfg.heartbeat_interval_ms,
                                        cfg.blackhole_timeout_ms,
                                    )
                                    .await
                                    {
                                        current_pop_id = next_pop_id;
                                        current_handle = new_handle;
                                        current_events = new_events;
                                        max_session_deadline = tokio::time::Instant::now()
                                            + std::time::Duration::from_secs(next_jittered_max_session_secs());
                                        break;
                                    }
                                }
                            }
                            exclude.clear();
                            let backoff_ms = next_jittered_backoff_ms(attempt);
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
                        if shutdown_requested {
                            break;
                        }
                    }
                }
            }
        }
    });

    Ok(SidecarSupervisorHandle {
        shutdown_tx: Mutex::new(Some(shutdown_tx)),
    })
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

async fn connect_and_wait_authenticated(
    cfg: SidecarConfig,
    hb_ms: u64,
    bh_ms: u64,
) -> Option<(SidecarHandle, mpsc::UnboundedReceiver<SidecarEvent>)> {
    let new_handle = start_sidecar_with_heartbeat(cfg, hb_ms, bh_ms).await.ok()?;
    let mut new_events = new_handle.take_events_rx()?;
    let mut authed = false;
    let wait_res = tokio::time::timeout(std::time::Duration::from_secs(10), async {
        while let Some(nev) = new_events.recv().await {
            if matches!(nev, SidecarEvent::Authenticated { .. }) {
                authed = true;
                break;
            }
        }
    })
    .await;
    if wait_res.is_ok() && authed {
        Some((new_handle, new_events))
    } else {
        new_handle.shutdown();
        None
    }
}

async fn control_plane_http_json(
    url: &str,
    method: &str,
    bearer_token: Option<&str>,
    body: Option<&serde_json::Value>,
) -> Result<serde_json::Value, Box<dyn std::error::Error + Send + Sync>> {
    use http_body_util::{BodyExt, Full};
    use hyper::Request;
    use hyper_util::rt::TokioIo;
    use rustls::pki_types::ServerName;

    let (use_tls, rest, default_port) = if let Some(r) = url.strip_prefix("https://") {
        (true, r, 443u16)
    } else if let Some(r) = url.strip_prefix("http://") {
        (false, r, 80u16)
    } else {
        return Err("control_plane_url must start with http:// or https://".into());
    };
    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    let host_only = authority.split(':').next().unwrap_or(authority).to_string();
    let connect_addr = if authority.contains(':') {
        authority.to_string()
    } else {
        format!("{authority}:{default_port}")
    };

    let body_bytes = match body {
        Some(v) => serde_json::to_vec(v)?,
        None => Vec::new(),
    };
    let mut builder = Request::builder()
        .method(method)
        .uri(path)
        .header("host", authority)
        .header("accept", "application/json");
    if body.is_some() {
        builder = builder.header("content-type", "application/json");
    }
    if let Some(tok) = bearer_token {
        builder = builder.header("authorization", format!("Bearer {tok}"));
    }
    let req = builder.body(Full::new(Bytes::from(body_bytes)))?;

    let (status, raw) = tokio::time::timeout(std::time::Duration::from_secs(10), async {
        let tcp = tokio::net::TcpStream::connect(&connect_addr).await?;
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
            let raw = res.into_body().collect().await?.to_bytes();
            (status, raw)
        } else {
            let io = TokioIo::new(tcp);
            let (mut sender, conn) = hyper::client::conn::http1::handshake(io).await?;
            tokio::spawn(async move {
                let _ = conn.await;
            });
            let res = sender.send_request(req).await?;
            let status = res.status();
            let raw = res.into_body().collect().await?.to_bytes();
            (status, raw)
        };
        Ok::<_, Box<dyn std::error::Error + Send + Sync>>((status, raw))
    })
    .await
    .map_err(|_| format!("control plane request timed out: {url}"))??;

    if !status.is_success() {
        return Err(format!(
            "control plane HTTP {}: {}",
            status.as_u16(),
            String::from_utf8_lossy(&raw)
        )
        .into());
    }

    Ok(serde_json::from_slice(&raw)?)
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
        if !revoked_hex.contains(&pk_lower) && authorized.insert(arr) {
            auth_changed = true;
        }
    }
    if auth_changed {
        state_store.save_authorized_clients(authorized)?;
    }
    Ok(newly_revoked)
}

async fn sync_authorized_devices_from_cp(
    cp_url: &str,
    instance_id: &str,
    gateway_token: Option<&str>,
    state_store: &SidecarStateStore,
    authorized: &Arc<RwLock<HashSet<[u8; 32]>>>,
    revoked_hex: &Arc<RwLock<HashSet<String>>>,
) -> Result<Vec<[u8; 32]>, Box<dyn std::error::Error + Send + Sync>> {
    let trimmed = cp_url.trim_end_matches('/');
    let url = format!("{trimmed}/v1/instances/{instance_id}/devices");
    let val = control_plane_http_json(&url, "GET", gateway_token, None).await?;
    let Some(list) = val.get("devices").and_then(|d| d.as_array()) else {
        return Ok(Vec::new());
    };
    let mut auth_guard = authorized.write().await;
    let mut rev_guard = revoked_hex.write().await;
    apply_cp_device_list(list, state_store, &mut auth_guard, &mut rev_guard)
}

fn try_apply_refreshed_manifest(
    tuf: &mut TufVerifier,
    state_store: &SidecarStateStore,
    active_manifest: &mut SignedEnvelope,
    fresh_manifest: Option<SignedEnvelope>,
) {
    if let Some(env) = fresh_manifest {
        match tuf.load_bootstrap_manifest(&env, now_ms()) {
            Ok(_) => {
                *active_manifest = env;
                if let Err(e) = state_store.save_anti_rollback(tuf.anti_rollback_state()) {
                    warn!(error = %e, "failed to persist refreshed anti-rollback state");
                }
                if let Err(e) =
                    state_store.save_cached_manifest(&encode_base64(&active_manifest.encode_to_vec()))
                {
                    warn!(error = %e, "failed to persist last_known_good_catalog");
                }
            }
            Err(e) => {
                warn!(error = %e, "ignoring invalid/stale popManifestB64 from scheduler assign");
            }
        }
    }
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
    host == "127.0.0.1" || host == "localhost" || host == "::1"
}

async fn probe_single_pop_sample(
    host: &str,
    port: u16,
    use_tls: bool,
    expected_pin: Option<&str>,
    sample_budget: std::time::Duration,
) -> Option<u32> {
    probe_single_pop_sample_with_extra_root(host, port, use_tls, expected_pin, None, sample_budget)
        .await
}

pub async fn probe_single_pop_sample_with_extra_root(
    host: &str,
    port: u16,
    use_tls: bool,
    expected_pin: Option<&str>,
    extra_root_ca_der: Option<&[u8]>,
    sample_budget: std::time::Duration,
) -> Option<u32> {
    use rustls::pki_types::ServerName;

    let bare_host = host.trim_start_matches('[').trim_end_matches(']');
    let url = probe_ws_url(bare_host, port, use_tls);
    tokio::time::timeout(sample_budget, async {
        let addrs: Vec<SocketAddr> = tokio::net::lookup_host((bare_host, port))
            .await
            .ok()?
            .take(4)
            .collect();
        for addr in addrs {
            let Ok(tcp) = tokio::net::TcpStream::connect(addr).await else {
                continue;
            };
            if use_tls {
                let Ok(tls_cfg) =
                    build_tls_client_config_with_extra_root(expected_pin, false, extra_root_ca_der)
                else {
                    return None;
                };
                let connector = tokio_rustls::TlsConnector::from(Arc::new(tls_cfg));
                let Ok(server_name) = ServerName::try_from(bare_host.to_string()) else {
                    return None;
                };
                let Ok(tls) = connector.connect(server_name, tcp).await else {
                    continue;
                };
                let t0 = std::time::Instant::now();
                let Ok((mut ws, _)) = tokio_tungstenite::client_async(url.as_str(), tls).await else {
                    continue;
                };
                let ms = t0.elapsed().as_millis().clamp(1, 10_000) as u32;
                let _ = ws.close(None).await;
                return Some(ms);
            } else {
                let t0 = std::time::Instant::now();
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
    let excluded: HashSet<&str> = exclude_pop_ids.iter().map(String::as_str).collect();
    let total_budget = std::time::Duration::from_millis(timeout_ms.max(300));
    let allow_insecure = std::env::var("HERMES_RELAY_INSECURE_WS_TEST").as_deref() == Ok("1");
    let futures = endpoints
        .iter()
        .filter(|(pop_id, _, _)| !excluded.contains(pop_id.as_str()))
        .map(|(pop_id, host, port)| {
            let pop_id = pop_id.clone();
            let host = host.clone();
            let port = *port;
            let expected_pin = pop_pins.get(&pop_id).cloned();
            async move {
                let is_loopback = is_loopback_probe_host(&host);
                let use_tls = !(is_loopback && port != 443) && !(port != 443 && allow_insecure);
                let deadline = tokio::time::Instant::now() + total_budget;
                let mut samples: Vec<u32> = Vec::with_capacity(3);
                for _ in 0..3 {
                    let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
                    if rem.is_zero() {
                        break;
                    }
                    let sample_budget = rem.min(std::time::Duration::from_millis(1500));
                    if let Some(ms) =
                        probe_single_pop_sample(&host, port, use_tls, expected_pin.as_deref(), sample_budget).await
                    {
                        samples.push(ms);
                    } else {
                        break;
                    }
                }
                let median_ms = median_probe_samples(&samples)?;
                if !is_loopback && median_ms < 3 {
                    warn!(
                        pop_id = %pop_id,
                        rtt_ms = median_ms,
                        "anomalous <3ms WAN WS101 probe RTT; possible proxy interception"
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
    let val = control_plane_http_json(&url, "POST", gateway_token, Some(&body_json)).await?;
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
    Ok((pop_id, ticket, fresh_manifest))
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
