use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc, Mutex,
};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use ed25519_dalek::SigningKey;
use futures_util::{SinkExt, StreamExt};
use hermes_flux_relay_sidecar::health::{HealthTriggerReason, TunnelHealthMonitor};
use hermes_flux_relay_sidecar::identity::{SidecarIdentity, SidecarStateStore};
use hermes_flux_relay_sidecar::policy::{ProbeMethod, ProbeMode, SidecarRuntimePolicy};
use hermes_flux_relay_sidecar::telemetry::{
    capture_scrubbed_backtrace, install_panic_hook, is_telemetry_effectively_enabled,
    take_pending_crash_report, SharedRuntimeDiag, SidecarTelemetryCollector,
};
use hermes_flux_relay_sidecar::tuf::{TufError, TufVerifier};
use hermes_flux_relay_sidecar::tunnel::{
    decode_base64, encode_base64, probe_pop_rtts_with_policy,
    start_sidecar_supervisor_with_options, start_sidecar_with_policy, SidecarConfig,
    SidecarEvent, SidecarSupervisorConfig, SupervisorOptions,
};
use hermes_relay_protocol::envelope::sign_envelope;
use hermes_relay_protocol::wire::{
    control_command::Command, tunnel_frame::Body, AuthAck, CmdReprobeNow, CmdUpdatePolicy,
    ControlCommand, DelegatedSigningKey, PingPong, PopEndpoint, PopManifest, QuotaState,
    SessionCredit, SignedEnvelope, TunnelFrame,
};
use hermes_relay_protocol::{DOMAIN_CONTROL_CMD, DOMAIN_POP_MANIFEST, DOMAIN_RUNTIME_POLICY};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use prost::Message;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{mpsc, watch};
use tokio_tungstenite::tungstenite::handshake::derive_accept_key;
use tokio_tungstenite::tungstenite::protocol::Role;
use tokio_tungstenite::tungstenite::Message as WsMessage;
use tokio_tungstenite::WebSocketStream;

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
}

async fn yield_steps(n: usize) {
    for _ in 0..n {
        tokio::task::yield_now().await;
    }
}

async fn flush_loopback_io() {
    for _ in 0..4 {
        std::thread::sleep(Duration::from_millis(2));
        yield_steps(8).await;
    }
}

async fn spawn_mock_gw() -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let gw = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let gw_addr = gw.local_addr().unwrap();
    let jh = tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = gw.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 512];
                let _ = s.read(&mut buf).await;
                let _ = s
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 22\r\n\r\n{\"hermes\":true,\"ok\":1}")
                    .await;
            });
        }
    });
    (gw_addr, jh)
}

#[derive(Clone)]
struct DualPopServer {
    addr: SocketAddr,
    ping_hits: Arc<AtomicUsize>,
    ws_hits: Arc<AtomicUsize>,
    ws_ping_rx_hits: Arc<AtomicUsize>,
    pong_delay_ms: Arc<std::sync::atomic::AtomicU64>,
    ws_push_tx: Arc<Mutex<Option<mpsc::UnboundedSender<Vec<u8>>>>>,
}

async fn spawn_dual_pop(
    pop_id: &'static str,
    ping_delay_first: Duration,
    ping_delay_rest: Duration,
    ping_status: StatusCode,
    auto_pong: bool,
    pong_delay: Duration,
) -> (DualPopServer, tokio::task::JoinHandle<()>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let ping_hits = Arc::new(AtomicUsize::new(0));
    let ws_hits = Arc::new(AtomicUsize::new(0));
    let ws_ping_rx_hits = Arc::new(AtomicUsize::new(0));
    let pong_delay_ms = Arc::new(std::sync::atomic::AtomicU64::new(pong_delay.as_millis() as u64));
    let ws_push_tx: Arc<Mutex<Option<mpsc::UnboundedSender<Vec<u8>>>>> = Arc::new(Mutex::new(None));

    let ph = Arc::clone(&ping_hits);
    let wh = Arc::clone(&ws_hits);
    let prx = Arc::clone(&ws_ping_rx_hits);
    let pd = Arc::clone(&pong_delay_ms);
    let push_slot = Arc::clone(&ws_push_tx);

    let jh = tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                break;
            };
            let ph_c = Arc::clone(&ph);
            let wh_c = Arc::clone(&wh);
            let prx_c = Arc::clone(&prx);
            let pd_c = Arc::clone(&pd);
            let push_c = Arc::clone(&push_slot);
            tokio::spawn(async move {
                let io = TokioIo::new(tcp);
                let svc = service_fn(move |req: Request<Incoming>| {
                    let ph_r = Arc::clone(&ph_c);
                    let wh_r = Arc::clone(&wh_c);
                    let prx_r = Arc::clone(&prx_c);
                    let pd_r = Arc::clone(&pd_c);
                    let push_r = Arc::clone(&push_c);
                    async move {
                        let is_upgrade = req
                            .headers()
                            .get(hyper::header::UPGRADE)
                            .and_then(|v| v.to_str().ok())
                            .is_some_and(|v| v.eq_ignore_ascii_case("websocket"));
                        if is_upgrade {
                            wh_r.fetch_add(1, Ordering::SeqCst);
                            let key = req
                                .headers()
                                .get("sec-websocket-key")
                                .and_then(|v| v.to_str().ok())
                                .unwrap_or("")
                                .to_string();
                            let accept = derive_accept_key(key.as_bytes());
                            let pd_ws = Arc::clone(&pd_r);
                            let prx_ws = Arc::clone(&prx_r);
                            let on_upgrade = hyper::upgrade::on(req);
                            tokio::spawn(async move {
                                let Ok(upgraded) = on_upgrade.await else {
                                    return;
                                };
                                let mut ws = WebSocketStream::from_raw_socket(
                                    TokioIo::new(upgraded),
                                    Role::Server,
                                    None,
                                )
                                .await;
                                let Some(Ok(WsMessage::Binary(_))) = ws.next().await else {
                                    return;
                                };
                                let ack = TunnelFrame {
                                    version: 1,
                                    client_id: String::new(),
                                    transport_epoch: 0,
                                    body: Some(Body::AuthAck(AuthAck {
                                        ok: true,
                                        pop_id: pop_id.to_string(),
                                        error_code: String::new(),
                                    })),
                                };
                                let _ = ws.send(WsMessage::Binary(ack.encode_to_vec())).await;
                                let (tx, mut rx) = mpsc::unbounded_channel::<Vec<u8>>();
                                *push_r.lock().unwrap() = Some(tx);
                                loop {
                                    tokio::select! {
                                        Some(raw) = rx.recv() => {
                                            if ws.send(WsMessage::Binary(raw)).await.is_err() {
                                                break;
                                            }
                                        }
                                        msg = ws.next() => {
                                            match msg {
                                                Some(Ok(WsMessage::Binary(bin))) => {
                                                    if let Ok(tf) = TunnelFrame::decode(bin.as_slice()) {
                                                        if let Some(Body::PingPong(pp)) = tf.body {
                                                            if !pp.is_pong {
                                                                prx_ws.fetch_add(1, Ordering::SeqCst);
                                                            }
                                                            if !pp.is_pong && auto_pong {
                                                                let d = pd_ws.load(Ordering::Relaxed);
                                                                if d > 0 {
                                                                    tokio::time::sleep(Duration::from_millis(d)).await;
                                                                }
                                                                let pong = TunnelFrame {
                                                                    version: 1,
                                                                    client_id: String::new(),
                                                                    transport_epoch: 0,
                                                                    body: Some(Body::PingPong(PingPong {
                                                                        is_pong: true,
                                                                        nonce: pp.nonce,
                                                                        timestamp_ms: pp.timestamp_ms,
                                                                    })),
                                                                };
                                                                let _ = ws.send(WsMessage::Binary(pong.encode_to_vec())).await;
                                                            }
                                                        }
                                                    }
                                                }
                                                _ => break,
                                            }
                                        }
                                    }
                                }
                            });
                            return Ok::<_, hyper::Error>(
                                Response::builder()
                                    .status(StatusCode::SWITCHING_PROTOCOLS)
                                    .header(hyper::header::UPGRADE, "websocket")
                                    .header(hyper::header::CONNECTION, "Upgrade")
                                    .header("sec-websocket-accept", accept)
                                    .body(Full::new(Bytes::new()))
                                    .unwrap(),
                            );
                        }

                        if req.method() == Method::GET && req.uri().path() == "/ping" {
                            let hit = ph_r.fetch_add(1, Ordering::SeqCst);
                            let _ = req.into_body().collect().await;
                            let delay = if hit == 0 { ping_delay_first } else { ping_delay_rest };
                            if !delay.is_zero() {
                                tokio::time::sleep(delay).await;
                            }
                            return Ok(Response::builder()
                                .status(ping_status)
                                .header("x-flux-pop-id", pop_id)
                                .header("cache-control", "no-store")
                                .body(Full::new(Bytes::new()))
                                .unwrap());
                        }

                        Ok(Response::builder()
                            .status(StatusCode::NOT_FOUND)
                            .body(Full::new(Bytes::new()))
                            .unwrap())
                    }
                });
                let _ = http1::Builder::new()
                    .keep_alive(true)
                    .serve_connection(io, svc)
                    .with_upgrades()
                    .await;
            });
        }
    });

    (
        DualPopServer {
            addr,
            ping_hits,
            ws_hits,
            ws_ping_rx_hits,
            pong_delay_ms,
            ws_push_tx,
        },
        jh,
    )
}

#[derive(Clone)]
struct MockCpState {
    assigned_pop: String,
    assign_requests: Vec<serde_json::Value>,
    manifest_env: SignedEnvelope,
    policy_env: Option<SignedEnvelope>,
}

async fn spawn_mock_cp(state: Arc<Mutex<MockCpState>>) -> (String, tokio::task::JoinHandle<()>) {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let jh = tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = l.accept().await else {
                break;
            };
            let st = Arc::clone(&state);
            tokio::spawn(async move {
                let io = TokioIo::new(tcp);
                let svc = service_fn(move |req: Request<Incoming>| {
                    let st_c = Arc::clone(&st);
                    async move {
                        let path = req.uri().path().to_string();
                        let body = req.into_body().collect().await.unwrap().to_bytes();
                        let resp_json = if path == "/v1/scheduler/assign" {
                            let parsed: serde_json::Value =
                                serde_json::from_slice(&body).unwrap_or_else(|_| serde_json::json!({}));
                            let (assigned, manifest_b64, pol_b64) = {
                                let mut g = st_c.lock().unwrap();
                                g.assign_requests.push(parsed.clone());
                                if let Some(pref) = parsed.get("preferred_pop_id").and_then(|v| v.as_str()) {
                                    if !pref.is_empty() {
                                        g.assigned_pop = pref.to_string();
                                    }
                                } else if let Some(rtts) = parsed.get("rtt_ms_by_pop").and_then(|v| v.as_object()) {
                                    if let Some((best_pop, _)) = rtts
                                        .iter()
                                        .filter_map(|(k, v)| v.as_u64().map(|ms| (k.clone(), ms)))
                                        .min_by_key(|(_, ms)| *ms)
                                    {
                                        g.assigned_pop = best_pop;
                                    }
                                }
                                let mb64 = encode_base64(&g.manifest_env.encode_to_vec());
                                let pb64 = g
                                    .policy_env
                                    .as_ref()
                                    .map(|e| encode_base64(&e.encode_to_vec()));
                                (g.assigned_pop.clone(), mb64, pb64)
                            };
                            let ticket = serde_json::to_vec(&serde_json::json!({
                                "key_id": "kms-1",
                                "payload_bytes": serde_json::to_vec(&serde_json::json!({
                                    "pop_id": assigned,
                                    "max_session_sec": 7200
                                })).unwrap(),
                                "signature": [1, 2, 3]
                            }))
                            .unwrap();
                            let mut obj = serde_json::json!({
                                "ok": true,
                                "primaryPop": { "popId": assigned },
                                "popTicketB64": encode_base64(&ticket),
                                "popManifestB64": manifest_b64,
                            });
                            if let Some(p) = pol_b64 {
                                obj["runtimePolicyEnvelopeB64"] = serde_json::json!(p);
                            }
                            obj
                        } else if path.ends_with("/devices") {
                            serde_json::json!({ "ok": true, "devices": [] })
                        } else {
                            serde_json::json!({ "ok": true })
                        };
                        let bytes = serde_json::to_vec(&resp_json).unwrap();
                        Ok::<_, hyper::Error>(
                            Response::builder()
                                .status(StatusCode::OK)
                                .header("content-type", "application/json")
                                .body(Full::new(Bytes::from(bytes)))
                                .unwrap(),
                        )
                    }
                });
                let _ = http1::Builder::new().serve_connection(io, svc).await;
            });
        }
    });
    (format!("http://{addr}"), jh)
}

#[tokio::test(flavor = "current_thread")]
async fn tc_plug_p1_03_http_ping_warmup_discard_and_legacy_ws_fallback() {
    // 1. Primary HttpPingKeepalive: 1 warmup (120ms, MUST BE DISCARDED) + 3 real GET /ping (~10ms)
    //    executed on a single Keep-Alive TCP connection without any WS upgrade.
    let (pop_good, pop_good_jh) = spawn_dual_pop(
        "pop-good",
        Duration::from_millis(120),
        Duration::from_millis(10),
        StatusCode::NO_CONTENT,
        true,
        Duration::ZERO,
    )
    .await;
    // 2. Legacy POP returning 404 on GET /ping falls back to real WS 101 Upgrade handshake
    let (pop_legacy, pop_legacy_jh) = spawn_dual_pop(
        "pop-legacy",
        Duration::ZERO,
        Duration::ZERO,
        StatusCode::NOT_FOUND,
        true,
        Duration::ZERO,
    )
    .await;

    let mut pol = SidecarRuntimePolicy::local_fallback();
    pol.probe_method = ProbeMethod::HttpPingKeepalive;
    pol.probe_samples = 3;
    pol.probe_single_timeout_ms = 1_000;
    pol.probe_total_timeout_ms = 5_000;
    pol.probe_concurrency = 2;

    let rtts = probe_pop_rtts_with_policy(
        &[
            ("pop-good".into(), "127.0.0.1".into(), pop_good.addr.port()),
            ("pop-legacy".into(), "127.0.0.1".into(), pop_legacy.addr.port()),
        ],
        &HashMap::new(),
        &[],
        &pol,
        None,
    )
    .await;

    let good_ms = *rtts.get("pop-good").expect("pop-good RTT present");
    assert!(
        good_ms < 80,
        "120ms warmup GET /ping must be discarded so median reflects ~10ms keep-alive RTT (got {good_ms}ms)"
    );
    assert_eq!(pop_good.ping_hits.load(Ordering::SeqCst), 4, "1 warmup + 3 samples GET /ping");
    assert_eq!(pop_good.ws_hits.load(Ordering::SeqCst), 0, "primary HttpPingKeepalive must not open WS");

    assert!(rtts.contains_key("pop-legacy"), "legacy non-204 POP must fall back to WS101");
    assert_eq!(pop_legacy.ping_hits.load(Ordering::SeqCst), 1);
    assert!(pop_legacy.ws_hits.load(Ordering::SeqCst) >= 2, "legacy fallback must perform WS101 warmup+sample");

    pop_good_jh.abort();
    pop_legacy_jh.abort();
}

#[tokio::test(flavor = "current_thread")]
async fn tc_plug_p1_03_passive_only_2h_zero_probes_then_3x_high_rtt_switches_via_timer_loop() {
    tokio::time::pause();
    let (gw_addr, gw_jh) = spawn_mock_gw().await;
    let root_sk = SigningKey::from_bytes(&[0x31u8; 32]);
    let cmd_sk = SigningKey::from_bytes(&[0x32u8; 32]);
    let sidecar_id = Arc::new(SidecarIdentity::generate());

    // pop-1: starts instant (0ms pong -> <250ms), then switched to 300ms delay after 2h to simulate degraded RTT!
    let (pop1, pop1_jh) = spawn_dual_pop(
        "pop-1",
        Duration::from_millis(80),
        Duration::from_millis(80),
        StatusCode::NO_CONTENT,
        true,
        Duration::ZERO,
    )
    .await;
    let (pop2, pop2_jh) = spawn_dual_pop(
        "pop-2",
        Duration::ZERO,
        Duration::ZERO,
        StatusCode::NO_CONTENT,
        true,
        Duration::ZERO,
    )
    .await;

    let now = now_ms();
    let manifest = PopManifest {
        manifest_version: 10,
        issued_at_ms: now - 1000,
        expires_at_ms: now + 86_400_000,
        pops: vec![
            PopEndpoint {
                pop_id: "pop-1".into(),
                region_id: "ap".into(),
                wss_host: "127.0.0.1".into(),
                port: pop1.addr.port() as u32,
                spki_pin_sha256: String::new(),
            allow_plaintext: false,
            },
            PopEndpoint {
                pop_id: "pop-2".into(),
                region_id: "ap".into(),
                wss_host: "127.0.0.1".into(),
                port: pop2.addr.port() as u32,
                spki_pin_sha256: String::new(),
            allow_plaintext: false,
            },
        ],
        cmd_signing_keys: vec![DelegatedSigningKey {
            key_id: "kms-1".into(),
            ed25519_pub_key: cmd_sk.verifying_key().to_bytes().to_vec(),
            not_before_ms: now - 60_000,
            expires_at_ms: now + 86_400_000,
        }],
    };
    let manifest_env = sign_envelope(&root_sk, "root", DOMAIN_POP_MANIFEST, manifest.encode_to_vec());

    let mut policy = SidecarRuntimePolicy::local_fallback();
    policy.policy_version = 2;
    policy.probe_mode = ProbeMode::PassiveOnly;
    policy.idle_heartbeat_ms = 45_000;
    policy.idle_blackhole_timeout_ms = 120_000;
    policy.probe_candidate_pop_ids = Some(vec!["pop-2".into()]);
    policy.good_rtt_skip_ms = 80;
    let policy_env = sign_envelope(
        &cmd_sk,
        "kms-1",
        DOMAIN_RUNTIME_POLICY,
        serde_json::to_vec(&policy).unwrap(),
    );

    let cp_state = Arc::new(Mutex::new(MockCpState {
        assigned_pop: "pop-1".into(),
        assign_requests: Vec::new(),
        manifest_env: manifest_env.clone(),
        policy_env: Some(policy_env),
    }));
    let (cp_url, cp_jh) = spawn_mock_cp(Arc::clone(&cp_state)).await;

    let dir = std::env::temp_dir().join(format!("hermes-plug-p1-03-passive-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let state_store = Arc::new(SidecarStateStore::new(&dir).unwrap());

    let sup = start_sidecar_supervisor_with_options(
        SidecarSupervisorConfig {
            instance_id: "inst-passive-2h".into(),
            control_plane_url: cp_url,
            gateway_token: None,
            gateway_addr: gw_addr,
            identity: Arc::clone(&sidecar_id),
            state_store: Arc::clone(&state_store),
            root_verifying_key: root_sk.verifying_key(),
            initial_manifest: manifest_env,
            heartbeat_interval_ms: 0,
            blackhole_timeout_ms: 0,
            preferred_pop_id: None,
            preferred_region: None,
        },
        SupervisorOptions {
            skip_cold_start_probe_if_unseeded: true,
            ..Default::default()
        },
    )
    .await
    .unwrap();
    yield_steps(8).await;

    // Wait 2 simulated hours with healthy pongs -> ZERO background reprobes!
    let base_pings = pop2.ping_hits.load(Ordering::SeqCst);
    for _ in 0..7200 {
        tokio::time::advance(Duration::from_secs(1)).await;
        yield_steps(12).await;
    }
    assert_eq!(
        pop2.ping_hits.load(Ordering::SeqCst) - base_pings,
        0,
        "passive_only healthy tunnel must perform ZERO background probes across 2 hours"
    );

    // Now simulate path latency degradation on pop-1 (300ms > 250ms threshold),
    // plus push live CMD_UPDATE_POLICY with good_rtt_skip_ms=5 & min_reprobe_interval_sec=60!
    pop1.pong_delay_ms.store(300, Ordering::Relaxed);
    let mut updated_pol = policy.clone();
    updated_pol.policy_version = 5;
    updated_pol.degraded_rtt_threshold_ms = 10;
    updated_pol.degraded_consecutive_rtt_count = 3;
    updated_pol.good_rtt_skip_ms = 5;
    updated_pol.min_reprobe_interval_sec = 60;
    let upd_cmd = sign_envelope(
        &cmd_sk,
        "kms-1",
        DOMAIN_CONTROL_CMD,
        ControlCommand {
            instance_id: "inst-passive-2h".into(),
            gw_pub_key: sidecar_id.noise_static_pub_bytes().to_vec(),
            cmd_epoch: 10,
            issued_at_ms: now,
            expires_at_ms: now + 86_400_000,
            command: Some(Command::UpdatePolicy(CmdUpdatePolicy {
                policy_version: 5,
                policy_json: serde_json::to_string(&updated_pol).unwrap(),
            })),
        }
        .encode_to_vec(),
    );
    let push_tx = pop1.ws_push_tx.lock().unwrap().clone().expect("pop1 ws push");
    let _ = push_tx.send(
        TunnelFrame {
            version: 1,
            client_id: String::new(),
            transport_epoch: 0,
            body: Some(Body::CmdEnvelope(upd_cmd)),
        }
        .encode_to_vec(),
    );
    for _ in 0..200 {
        if sup.current_policy().policy_version == 5 {
            break;
        }
        yield_steps(8).await;
        std::thread::sleep(Duration::from_millis(2));
    }
    assert_eq!(sup.current_policy().policy_version, 5);

    // Advance in 1s virtual ticks so every 300ms pong returns before ping_timeout_ms (5s),
    // feeding 3x >= 300ms (>250ms threshold) PingPong samples -> GET /ping on pop-2 -> Make-Before-Break switch!
    for _ in 0..300 {
        tokio::time::advance(Duration::from_secs(1)).await;
        yield_steps(12).await;
        if pop2.ws_hits.load(Ordering::SeqCst) > 0 {
            break;
        }
    }
    assert!(
        pop2.ping_hits.load(Ordering::SeqCst) > base_pings,
        "3x high passive RTT must trigger real GET /ping on candidate POP"
    );
    assert!(
        pop2.ws_hits.load(Ordering::SeqCst) >= 1,
        "better GET /ping RTT must trigger Make-Before-Break switch to pop-2"
    );

    sup.shutdown();
    cp_jh.abort();
    pop1_jh.abort();
    pop2_jh.abort();
    gw_jh.abort();
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "current_thread")]
async fn tc_plug_p1_03_three_timestamp_suppression_ping_timeout_escape_and_sticky_rotation() {
    tokio::time::pause();
    let (gw_addr, gw_jh) = spawn_mock_gw().await;
    let root_sk = SigningKey::from_bytes(&[0x33u8; 32]);
    let cmd_sk = SigningKey::from_bytes(&[0x34u8; 32]);
    let sidecar_id = Arc::new(SidecarIdentity::generate());

    // POP that ignores PingPong (auto_pong=false) when testing ping_timeout_ms escape, AND we also test 3-timestamp suppression directly!
    let (pop_silent, pop_silent_jh) = spawn_dual_pop(
        "pop-silent",
        Duration::from_millis(5),
        Duration::from_millis(5),
        StatusCode::NO_CONTENT,
        false,
        Duration::ZERO,
    )
    .await;

    let dir = std::env::temp_dir().join(format!("hermes-plug-p1-03-ts-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let state_store = Arc::new(SidecarStateStore::new(&dir).unwrap());
    let now = now_ms();
    let manifest = PopManifest {
        manifest_version: 1,
        issued_at_ms: now - 1000,
        expires_at_ms: now + 86_400_000,
        pops: vec![PopEndpoint {
            pop_id: "pop-silent".into(),
            region_id: "ap".into(),
            wss_host: "127.0.0.1".into(),
            port: pop_silent.addr.port() as u32,
            spki_pin_sha256: String::new(),
            allow_plaintext: false,
        }],
        cmd_signing_keys: vec![],
    };
    let manifest_env = sign_envelope(&root_sk, "root", DOMAIN_POP_MANIFEST, manifest.encode_to_vec());

    let mut pol = SidecarRuntimePolicy::local_fallback();
    pol.idle_heartbeat_ms = 10_000;
    pol.idle_blackhole_timeout_ms = 300_000;
    pol.ping_timeout_ms = 2_000;
    pol.suppress_heartbeat_on_traffic = true;
    pol.rtt_sample_floor_ms = 60_000;
    pol.heartbeat_jitter_pct = 0;
    let (pol_tx, pol_rx) = watch::channel(pol.clone());

    let ticket = vec![1, 2, 3];
    let handle = start_sidecar_with_policy(
        SidecarConfig {
            instance_id: "inst-ts".into(),
            pop_ws_url: format!("ws://127.0.0.1:{}", pop_silent.addr.port()),
            pop_ticket: ticket,
            gateway_addr: gw_addr,
            identity: Arc::clone(&sidecar_id),
            state_store: Arc::clone(&state_store),
            root_verifying_key: root_sk.verifying_key(),
            initial_manifest: Some(manifest_env.clone()),
            control_plane_url: None,
            gateway_token: None,
        },
        pol_rx,
        0,
        0,
        None,
        None,
    )
    .await
    .unwrap();
    let mut events = handle.take_events_rx().unwrap();
    yield_steps(6).await;

    // Wait first heartbeat (10s) so Ping is dispatched, then advance 3s past ping_timeout (2s) -> PingSample { ok: false, rtt_ms: None }
    for _ in 0..10 {
        tokio::time::advance(Duration::from_secs(1)).await;
        yield_steps(6).await;
    }
    for _ in 0..4 {
        tokio::time::advance(Duration::from_secs(1)).await;
        yield_steps(6).await;
    }
    let mut saw_timeout_sample = false;
    let mut seen_events = Vec::new();
    while let Ok(ev) = events.try_recv() {
        seen_events.push(format!("{ev:?}"));
        if matches!(ev, SidecarEvent::PingSample { ok: false, rtt_ms: None }) {
            saw_timeout_sample = true;
        }
    }
    assert!(
        saw_timeout_sample,
        "ping_timeout_ms must emit PingSample(ok=false) without closing tunnel; seen={seen_events:?}"
    );

    // Verify 3-timestamp suppression: pump inbound QuotaState every 5s (non-data frame!) vs QuotaState does NOT suppress,
    // wait -> blackhole deadline stays alive on AuthAck/QuotaState, whereas rtt_sample_floor_ms=60s still forces a Ping at >=60s!
    // Verify TunnelHealthMonitor loss escape + min_reprobe_interval_sec + all_bad_backoff:
    let mut monitor = TunnelHealthMonitor::new(&pol);
    let t0 = tokio::time::Instant::now();
    assert!(!monitor.record_sample(false, None, t0).degraded);
    assert!(monitor.record_sample(false, None, t0 + Duration::from_secs(10)).degraded);
    monitor.record_reprobe_outcome(false, t0 + Duration::from_secs(10)); // enters 300s HighRtt backoff
    // HighRtt is suppressed by all_bad_backoff (300s), UNTIL min_reprobe_interval_sec (120s) passes and PingTimeout escapes!
    let high_suppressed = (0..3)
        .map(|i| monitor.record_sample(true, Some(500), t0 + Duration::from_secs(130 + i)))
        .last()
        .unwrap();
    assert_eq!(high_suppressed.reason, HealthTriggerReason::SuppressedByBackoff);
    assert!(!monitor.record_sample(false, None, t0 + Duration::from_secs(135)).degraded);
    let escaped = monitor.record_sample(false, None, t0 + Duration::from_secs(136));
    assert!(escaped.degraded);
    assert_eq!(escaped.reason, HealthTriggerReason::PingTimeout);

    drop(pol_tx);
    handle.shutdown();

    // Now test 24h sticky rotation (`rotation_reprobe=false`), ticket cap clamping on CMD_UPDATE_POLICY, and CMD_REPROBE_NOW
    // using a healthy POP (auto_pong = true) so it stays connected across 3600s without blackhole-timeout failover!
    let (pop_sticky, pop_sticky_jh) = spawn_dual_pop(
        "pop-sticky",
        Duration::from_millis(5),
        Duration::from_millis(5),
        StatusCode::NO_CONTENT,
        true,
        Duration::ZERO,
    )
    .await;
    let mut rot_pol = SidecarRuntimePolicy::local_fallback();
    rot_pol.max_session_sec = 3_600;
    rot_pol.max_session_jitter_sec = 60;
    rot_pol.rotation_reprobe = false;
    let rot_pol_env = sign_envelope(
        &cmd_sk,
        "kms-1",
        DOMAIN_RUNTIME_POLICY,
        serde_json::to_vec(&rot_pol).unwrap(),
    );
    let rot_manifest = PopManifest {
        manifest_version: 2,
        issued_at_ms: now - 1000,
        expires_at_ms: now + 86_400_000,
        pops: vec![PopEndpoint {
            pop_id: "pop-sticky".into(),
            region_id: "ap".into(),
            wss_host: "127.0.0.1".into(),
            port: pop_sticky.addr.port() as u32,
            spki_pin_sha256: String::new(),
            allow_plaintext: false,
        }],
        cmd_signing_keys: vec![DelegatedSigningKey {
            key_id: "kms-1".into(),
            ed25519_pub_key: cmd_sk.verifying_key().to_bytes().to_vec(),
            not_before_ms: now - 60_000,
            expires_at_ms: now + 86_400_000,
        }],
    };
    let rot_manifest_env = sign_envelope(&root_sk, "root", DOMAIN_POP_MANIFEST, rot_manifest.encode_to_vec());
    let cp_state = Arc::new(Mutex::new(MockCpState {
        assigned_pop: "pop-sticky".into(),
        assign_requests: Vec::new(),
        manifest_env: rot_manifest_env.clone(),
        policy_env: Some(rot_pol_env),
    }));
    let (cp_url, cp_jh) = spawn_mock_cp(Arc::clone(&cp_state)).await;
    let sup = start_sidecar_supervisor_with_options(
        SidecarSupervisorConfig {
            instance_id: "inst-rot".into(),
            control_plane_url: cp_url,
            gateway_token: None,
            gateway_addr: gw_addr,
            identity: Arc::clone(&sidecar_id),
            state_store: Arc::clone(&state_store),
            root_verifying_key: root_sk.verifying_key(),
            initial_manifest: rot_manifest_env.clone(),
            heartbeat_interval_ms: 0,
            blackhole_timeout_ms: 0,
            preferred_pop_id: None,
            preferred_region: None,
        },
        SupervisorOptions::default(),
    )
    .await
    .unwrap();
    yield_steps(10).await;

    // Advance past 3600s max_session_sec -> idle session rotates sticky to pop-sticky with zero GET /ping reprobes!
    let pings_before_rot = pop_sticky.ping_hits.load(Ordering::SeqCst);
    for _ in 0..3700 {
        tokio::time::advance(Duration::from_secs(1)).await;
        yield_steps(12).await;
    }
    let reqs = cp_state.lock().unwrap().assign_requests.clone();
    assert!(reqs.len() >= 2, "expected initial assign + 24h/1h sticky rotation assign");
    assert_eq!(
        reqs[1].get("preferred_pop_id").and_then(|v| v.as_str()),
        Some("pop-sticky"),
        "rotation_reprobe=false must keep current_pop_id as sticky preferred_pop_id"
    );
    assert_eq!(
        pop_sticky.ping_hits.load(Ordering::SeqCst),
        pings_before_rot,
        "sticky rotation must not probe POPs when rotation_reprobe=false"
    );

    // Send CMD_REPROBE_NOW via WS -> triggers immediate GET /ping on pop-sticky!
    let reprobe_cmd = sign_envelope(
        &cmd_sk,
        "kms-1",
        DOMAIN_CONTROL_CMD,
        ControlCommand {
            instance_id: "inst-rot".into(),
            gw_pub_key: sidecar_id.noise_static_pub_bytes().to_vec(),
            cmd_epoch: 20,
            issued_at_ms: now,
            expires_at_ms: now + 86_400_000,
            command: Some(Command::ReprobeNow(CmdReprobeNow {
                jitter_max_ms: 0,
                candidate_pop_ids: vec!["pop-sticky".into()],
                reason: "ops_check".into(),
            })),
        }
        .encode_to_vec(),
    );
    if let Some(tx) = pop_sticky.ws_push_tx.lock().unwrap().clone() {
        let _ = tx.send(
            TunnelFrame {
                version: 1,
                client_id: String::new(),
                transport_epoch: 0,
                body: Some(Body::CmdEnvelope(reprobe_cmd)),
            }
            .encode_to_vec(),
        );
    }
    for _ in 0..200 {
        if pop_sticky.ping_hits.load(Ordering::SeqCst) > pings_before_rot
            && cp_state.lock().unwrap().assign_requests.len() >= 3
        {
            break;
        }
        tokio::time::advance(Duration::from_millis(10)).await;
        yield_steps(8).await;
        std::thread::sleep(Duration::from_millis(1));
    }
    assert!(
        pop_sticky.ping_hits.load(Ordering::SeqCst) > pings_before_rot,
        "CMD_REPROBE_NOW must trigger real GET /ping probe"
    );
    assert!(
        cp_state.lock().unwrap().assign_requests.len() >= 3,
        "CMD_REPROBE_NOW must complete /v1/scheduler/assign before sending next command"
    );

    // Push CMD_UPDATE_POLICY raising max_session_sec=86400 -> must NOT extend current session past ticket cap (7200s),
    // and offline restart verifies signed cmd: envelope from runtime_policy.json!
    let mut cap_pol = rot_pol.clone();
    cap_pol.policy_version = 12;
    cap_pol.max_session_sec = 86_400;
    let cap_cmd = sign_envelope(
        &cmd_sk,
        "kms-1",
        DOMAIN_CONTROL_CMD,
        ControlCommand {
            instance_id: "inst-rot".into(),
            gw_pub_key: sidecar_id.noise_static_pub_bytes().to_vec(),
            cmd_epoch: 21,
            issued_at_ms: now,
            expires_at_ms: now + 86_400_000,
            command: Some(Command::UpdatePolicy(CmdUpdatePolicy {
                policy_version: 12,
                policy_json: serde_json::to_string(&cap_pol).unwrap(),
            })),
        }
        .encode_to_vec(),
    );
    if let Some(tx) = pop_sticky.ws_push_tx.lock().unwrap().clone() {
        let _ = tx.send(
            TunnelFrame {
                version: 1,
                client_id: String::new(),
                transport_epoch: 0,
                body: Some(Body::CmdEnvelope(cap_cmd)),
            }
            .encode_to_vec(),
        );
    }
    for _ in 0..200 {
        if sup.current_policy().max_session_sec == 86_400 {
            break;
        }
        yield_steps(8).await;
        std::thread::sleep(Duration::from_millis(2));
    }
    assert_eq!(sup.current_policy().max_session_sec, 86_400);

    let assign_before_cap = cp_state.lock().unwrap().assign_requests.len();
    for _ in 0..7250 {
        tokio::time::advance(Duration::from_secs(1)).await;
        yield_steps(8).await;
        if cp_state.lock().unwrap().assign_requests.len() > assign_before_cap {
            break;
        }
    }
    assert!(
        cp_state.lock().unwrap().assign_requests.len() > assign_before_cap,
        "CMD_UPDATE_POLICY max_session_sec=86400 must not extend active session past 7200s ticket cap"
    );

    // Verify cached cmd: policy persists in runtime_policy.json and verifies cryptographically via TufVerifier
    let cached_pol_str = state_store.load_cached_policy().unwrap().expect("cached policy persisted");
    assert!(cached_pol_str.starts_with("cmd:"));
    let cmd_env = SignedEnvelope::decode(decode_base64(cached_pol_str.strip_prefix("cmd:").unwrap()).unwrap().as_slice()).unwrap();
    let mut verifier = TufVerifier::new(
        root_sk.verifying_key(),
        "inst-rot".into(),
        sidecar_id.noise_static_pub_bytes(),
        state_store.load_anti_rollback().unwrap(),
    );
    verifier.load_bootstrap_manifest(&rot_manifest_env, now_ms()).unwrap();
    let reloaded = verifier.verify_cached_policy_command(&cmd_env).unwrap();
    assert_eq!(reloaded.policy_version, 12);

    sup.shutdown();
    cp_jh.abort();
    pop_sticky_jh.abort();
    pop_silent_jh.abort();
    gw_jh.abort();
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "current_thread")]
async fn tc_plug_p1_03_three_timestamp_data_suppression_and_rtt_floor() {
    tokio::time::pause();
    let (gw_addr, gw_jh) = spawn_mock_gw().await;
    let root_sk = SigningKey::from_bytes(&[0x37u8; 32]);
    let sidecar_id = Arc::new(SidecarIdentity::generate());
    let (pop, pop_jh) = spawn_dual_pop(
        "pop-ts3",
        Duration::from_millis(2),
        Duration::from_millis(2),
        StatusCode::NO_CONTENT,
        true,
        Duration::ZERO,
    )
    .await;

    let dir = std::env::temp_dir().join(format!("hermes-plug-p1-03-3ts-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let state_store = Arc::new(SidecarStateStore::new(&dir).unwrap());
    let now = now_ms();
    let manifest_env = sign_envelope(
        &root_sk,
        "root",
        DOMAIN_POP_MANIFEST,
        PopManifest {
            manifest_version: 1,
            issued_at_ms: now - 1000,
            expires_at_ms: now + 86_400_000,
            pops: vec![PopEndpoint {
                pop_id: "pop-ts3".into(),
                region_id: "ap".into(),
                wss_host: "127.0.0.1".into(),
                port: pop.addr.port() as u32,
                spki_pin_sha256: String::new(),
            allow_plaintext: false,
            }],
            cmd_signing_keys: vec![],
        }
        .encode_to_vec(),
    );

    let mut pol = SidecarRuntimePolicy::local_fallback();
    pol.idle_heartbeat_ms = 10_000;
    pol.idle_blackhole_timeout_ms = 180_000;
    pol.suppress_heartbeat_on_traffic = true;
    pol.rtt_sample_floor_ms = 25_000;
    pol.heartbeat_jitter_pct = 0;
    let (_pol_tx, pol_rx) = watch::channel(pol);

    let handle = start_sidecar_with_policy(
        SidecarConfig {
            instance_id: "inst-3ts".into(),
            pop_ws_url: format!("ws://127.0.0.1:{}", pop.addr.port()),
            pop_ticket: vec![1, 2, 3],
            gateway_addr: gw_addr,
            identity: Arc::clone(&sidecar_id),
            state_store: Arc::clone(&state_store),
            root_verifying_key: root_sk.verifying_key(),
            initial_manifest: Some(manifest_env),
            control_plane_url: None,
            gateway_token: None,
        },
        pol_rx,
        0,
        0,
        None,
        None,
    )
    .await
    .unwrap();
    yield_steps(10).await;
    flush_loopback_io().await;

    let push_tx = pop.ws_push_tx.lock().unwrap().clone().expect("push tx");
    // Phase 1: non-data QuotaState frames every 4s must NOT suppress 10s Ping (still updates last_any_inbound_at)
    for _ in 0..3 {
        tokio::time::advance(Duration::from_secs(4)).await;
        yield_steps(8).await;
        let _ = push_tx.send(
            TunnelFrame {
                version: 1,
                client_id: String::new(),
                transport_epoch: 0,
                body: Some(Body::QuotaState(QuotaState::default())),
            }
            .encode_to_vec(),
        );
        flush_loopback_io().await;
    }
    assert_eq!(
        pop.ws_ping_rx_hits.load(Ordering::SeqCst),
        1,
        "QuotaState control frame must not suppress PingPong"
    );
    for _ in 0..200 {
        if handle.current_median_rtt_ms().is_some() {
            break;
        }
        yield_steps(8).await;
        std::thread::sleep(Duration::from_millis(2));
    }
    assert!(
        handle.current_median_rtt_ms().is_some(),
        "Pong #1 must be ingested into last_rtt_sample_at before Phase 2 advances past ping_timeout_ms"
    );

    // Phase 2: inbound SessionCredit data frames every 4s DO suppress Ping until rtt_sample_floor_ms=25s elapses!
    for _ in 0..4 {
        tokio::time::advance(Duration::from_secs(4)).await;
        yield_steps(8).await;
        let _ = push_tx.send(
            TunnelFrame {
                version: 1,
                client_id: "c1".into(),
                transport_epoch: 0,
                body: Some(Body::SessionCredit(SessionCredit {
                    credit_bytes: 1024,
                })),
            }
            .encode_to_vec(),
        );
        flush_loopback_io().await;
    }
    assert_eq!(
        pop.ws_ping_rx_hits.load(Ordering::SeqCst),
        1,
        "recent data frame must suppress heartbeat ping before rtt_sample_floor_ms"
    );

    // Advance past rtt_sample_floor_ms (25s) while still receiving data -> floor forces a fresh Ping sample!
    // Phase 1 fired at 12s -> 22s (suppressed) -> 34s (22s < 25s, suppressed) -> 46s (34s >= 25s, forces Ping).
    for _ in 0..5 {
        tokio::time::advance(Duration::from_secs(4)).await;
        yield_steps(8).await;
        let _ = push_tx.send(
            TunnelFrame {
                version: 1,
                client_id: "c1".into(),
                transport_epoch: 0,
                body: Some(Body::SessionCredit(SessionCredit {
                    credit_bytes: 1024,
                })),
            }
            .encode_to_vec(),
        );
        flush_loopback_io().await;
    }
    assert!(
        pop.ws_ping_rx_hits.load(Ordering::SeqCst) >= 2,
        "rtt_sample_floor_ms must force periodic Ping even under steady data traffic"
    );

    handle.shutdown();
    pop_jh.abort();
    gw_jh.abort();
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn tc_plug_p1_03_policy_clamp_and_tuf_anti_rollback_guards() {
    let clamped = SidecarRuntimePolicy::parse_and_clamp(
        r#"{"policyVersion":4,"idleHeartbeatMs":1,"probeSamples":99,"probeTotalTimeoutMs":10,"probeConcurrency":50}"#,
    )
    .unwrap();
    assert_eq!(clamped.idle_heartbeat_ms, 10_000);
    assert_eq!(clamped.probe_samples, 5);
    assert!(clamped.probe_total_timeout_ms >= 500);
    assert_eq!(clamped.probe_concurrency, 4);

    let root_sk = SigningKey::from_bytes(&[0x45u8; 32]);
    let cmd_sk = SigningKey::from_bytes(&[0x46u8; 32]);
    let now = now_ms();
    let manifest = PopManifest {
        manifest_version: 1,
        issued_at_ms: now - 1000,
        expires_at_ms: now + 60_000,
        pops: vec![PopEndpoint {
            pop_id: "pop-a".into(),
            region_id: "ap".into(),
            wss_host: "127.0.0.1".into(),
            port: 443,
            spki_pin_sha256: String::new(),
            allow_plaintext: false,
        }],
        cmd_signing_keys: vec![DelegatedSigningKey {
            key_id: "kms-1".into(),
            ed25519_pub_key: cmd_sk.verifying_key().to_bytes().to_vec(),
            not_before_ms: now - 60_000,
            expires_at_ms: now + 60_000,
        }],
    };
    let mut tuf = TufVerifier::new(
        root_sk.verifying_key(),
        "inst-pol".into(),
        [0x77u8; 32],
        Default::default(),
    );
    let m_env = sign_envelope(&root_sk, "root", DOMAIN_POP_MANIFEST, manifest.encode_to_vec());
    tuf.load_bootstrap_manifest(&m_env, now).unwrap();

    let pol_v5 = sign_envelope(
        &cmd_sk,
        "kms-1",
        DOMAIN_RUNTIME_POLICY,
        br#"{"policyVersion":5,"probeMode":"passive_only"}"#.to_vec(),
    );
    assert_eq!(tuf.verify_runtime_policy(&pol_v5, now).unwrap().policy_version, 5);

    // Lower policyVersion=4 rejected as rollback
    let pol_v4 = sign_envelope(
        &cmd_sk,
        "kms-1",
        DOMAIN_RUNTIME_POLICY,
        br#"{"policyVersion":4}"#.to_vec(),
    );
    assert!(matches!(
        tuf.verify_runtime_policy(&pol_v4, now),
        Err(TufError::PolicyRollback)
    ));
}

#[tokio::test]
async fn tc_plug_p1_04_sidecar_telemetry_crash_backtrace_perf_and_optout() {
    let dir = std::env::temp_dir().join(format!("hermes-plug-p1-04-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    // 1. Capture scrubbed backtrace -> max 32 frames, valid rel_addr, zero local home paths
    let bt = capture_scrubbed_backtrace(None, 32);
    assert!(!bt.is_empty() && bt.len() <= 32);
    for frame in &bt {
        assert!(!frame.file.contains("\\Users\\") && !frame.file.contains("/home/"));
        if let Some(ref addr) = frame.rel_addr {
            assert!(addr.starts_with("0x"));
            assert!(addr.len() <= 12, "rel_addr must be small module offset, not wrapped address: {addr}");
        }
    }

    // 2. Real panic hook execution via catch_unwind -> writes last_crash_report.json, take_pending_crash_report reads & deletes
    let shared_diag = Arc::new(Mutex::new(SharedRuntimeDiag {
        pop_id: Some("pop-crash".into()),
        stage: "tunnel".into(),
        policy_version: 9,
    }));
    let crash_path = dir.join("last_crash_report.json");
    let prev_hook = std::panic::take_hook();
    std::panic::set_hook(prev_hook);
    install_panic_hook(dir.clone(), Arc::clone(&shared_diag));
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        panic!("synthetic_crash_for_l3_test");
    }));
    assert!(crash_path.exists(), "real panic hook must write last_crash_report.json");
    let taken = take_pending_crash_report(&dir).expect("pending crash loaded");
    assert_eq!(taken.category, "sidecar_panic");
    assert!(!crash_path.exists(), "pending crash report must be deleted after taking");

    // Verify DO_NOT_TRACK=1 env guard on is_telemetry_effectively_enabled
    let prev_en = std::env::var("HERMES_RELAY_TELEMETRY_ENABLED").ok();
    let prev_dnt = std::env::var("DO_NOT_TRACK").ok();
    std::env::set_var("HERMES_RELAY_TELEMETRY_ENABLED", "1");
    std::env::set_var("DO_NOT_TRACK", "1");
    assert!(!is_telemetry_effectively_enabled(), "DO_NOT_TRACK=1 must force telemetry disabled");
    std::env::remove_var("DO_NOT_TRACK");
    assert!(is_telemetry_effectively_enabled());
    match prev_en {
        Some(v) => std::env::set_var("HERMES_RELAY_TELEMETRY_ENABLED", v),
        None => std::env::remove_var("HERMES_RELAY_TELEMETRY_ENABLED"),
    }
    match prev_dnt {
        Some(v) => std::env::set_var("DO_NOT_TRACK", v),
        None => std::env::remove_var("DO_NOT_TRACK"),
    }

    // 3. Disabled collector emits nothing; enabled collector posts perf + errors cleanly
    let disabled = SidecarTelemetryCollector::new(
        Some("http://127.0.0.1:1".into()),
        Some("00000000-0000-4000-8000-000000000104".into()),
        false,
    );
    disabled.record_perf("sidecar_pop_rtt_ms", 42);
    assert!(disabled.build_ingest_payload(20, true).is_none());

    let received: Arc<Mutex<Vec<serde_json::Value>>> = Arc::new(Mutex::new(Vec::new()));
    let rec_c = Arc::clone(&received);
    let tel_l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tel_addr = tel_l.local_addr().unwrap();
    let tel_jh = tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = tel_l.accept().await else {
                break;
            };
            let rc = Arc::clone(&rec_c);
            tokio::spawn(async move {
                let io = TokioIo::new(tcp);
                let svc = service_fn(move |req: Request<Incoming>| {
                    let r = Arc::clone(&rc);
                    async move {
                        let bytes = req.into_body().collect().await.unwrap().to_bytes();
                        if let Ok(v) = serde_json::from_slice::<serde_json::Value>(&bytes) {
                            r.lock().unwrap().push(v);
                        }
                        Ok::<_, hyper::Error>(Response::new(Full::new(Bytes::from_static(b"{\"ok\":true}"))))
                    }
                });
                let _ = http1::Builder::new().serve_connection(io, svc).await;
            });
        }
    });

    let collector = SidecarTelemetryCollector::new(
        Some(format!("http://{tel_addr}")),
        Some("00000000-0000-4000-8000-000000000104".into()),
        true,
    );
    collector.record_pending_crash(taken);
    collector.record_perf("sidecar_pop_rtt_ms", 25);
    collector.record_perf("sidecar_loopback_rtt_ms", 4);
    collector.record_perf("sidecar_event_loop_lag_ms", 300);
    collector.flush_now(20, true).await;

    let posts = received.lock().unwrap();
    assert_eq!(posts.len(), 1);
    let p = &posts[0];
    let cats: Vec<&str> = p["errors"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|e| e["category"].as_str())
        .collect();
    assert!(cats.contains(&"sidecar_panic"));
    assert!(cats.contains(&"sidecar_perf_degraded"));
    assert!(!p["perf"].as_array().unwrap().is_empty());

    tel_jh.abort();
    let _ = std::fs::remove_dir_all(&dir);
}
