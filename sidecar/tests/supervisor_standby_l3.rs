use std::net::SocketAddr;
use std::sync::{
    atomic::{AtomicBool, AtomicUsize, Ordering},
    Arc, Mutex,
};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use ed25519_dalek::{Signer, SigningKey};
use futures_util::{SinkExt, StreamExt};
use hermes_flux_relay_sidecar::identity::{SidecarIdentity, SidecarStateStore};
use hermes_flux_relay_sidecar::telemetry::{SharedRuntimeDiag, SidecarTelemetryCollector};
use hermes_flux_relay_sidecar::tunnel::{
    encode_base64, start_sidecar_supervisor_with_options, SidecarSupervisorConfig,
    SupervisorOptions,
};
use hermes_relay_protocol::envelope::sign_envelope;
use hermes_relay_protocol::wire::{
    tunnel_frame::Body, AuthAck, DelegatedSigningKey, PopEndpoint, PopManifest, SignedEnvelope,
    TunnelFrame,
};
use hermes_relay_protocol::DOMAIN_POP_MANIFEST;
use prost::Message;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::Notify;
use tokio_tungstenite::tungstenite::Message as WsMessage;

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
}

fn make_manifest(root_sk: &SigningKey, kms_sk: &SigningKey, pop_port: u16) -> SignedEnvelope {
    let manifest = PopManifest {
        manifest_version: 1,
        issued_at_ms: now_ms().saturating_sub(1_000),
        expires_at_ms: now_ms() + 3_600_000,
        pops: vec![PopEndpoint {
            pop_id: "pop-sb-1".into(),
            region_id: "local".into(),
            wss_host: "127.0.0.1".into(),
            port: pop_port as u32,
            spki_pin_sha256: String::new(),
            allow_plaintext: true,
        }],
        cmd_signing_keys: vec![DelegatedSigningKey {
            key_id: "kms-1".into(),
            ed25519_pub_key: kms_sk.verifying_key().to_bytes().to_vec(),
            not_before_ms: now_ms().saturating_sub(1_000),
            expires_at_ms: now_ms() + 3_600_000,
        }],
    };
    let mut payload = Vec::new();
    manifest.encode(&mut payload).unwrap();
    sign_envelope(root_sk, "root", DOMAIN_POP_MANIFEST, payload)
}

async fn spawn_mock_pop(
    reject_quota_once: Arc<AtomicBool>,
    authed_count: Arc<AtomicUsize>,
    authed_notify: Arc<Notify>,
) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let reject_once = Arc::clone(&reject_quota_once);
            let ac = Arc::clone(&authed_count);
            let an = Arc::clone(&authed_notify);
            tokio::spawn(async move {
                let Ok(mut ws) = tokio_tungstenite::accept_async(stream).await else {
                    return;
                };
                if let Some(Ok(WsMessage::Binary(_hello))) = ws.next().await {
                    let reject = reject_once.swap(false, Ordering::SeqCst);
                    let ack = TunnelFrame {
                        version: 1,
                        client_id: String::new(),
                        transport_epoch: 0,
                        body: Some(Body::AuthAck(AuthAck {
                            ok: !reject,
                            error_code: if reject {
                                "QUOTA_MAX_GATEWAYS".into()
                            } else {
                                String::new()
                            },
                            pop_id: "pop-sb-1".into(),
                        })),
                    };
                    let mut buf = Vec::new();
                    ack.encode(&mut buf).unwrap();
                    let _ = ws.send(WsMessage::Binary(buf)).await;
                    if !reject {
                        ac.fetch_add(1, Ordering::SeqCst);
                        an.notify_waiters();
                        while let Some(Ok(msg)) = ws.next().await {
                            if matches!(msg, WsMessage::Close(_)) {
                                break;
                            }
                        }
                    } else {
                        let _ = ws.close(None).await;
                    }
                }
            });
        }
    });
    addr
}

async fn read_http_request(
    s: &mut tokio::net::TcpStream,
    buf: &mut Vec<u8>,
) -> Option<(String, String)> {
    let mut tmp = [0u8; 2048];
    let header_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        let n = s.read(&mut tmp).await.ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&tmp[..n]);
    };
    let head = String::from_utf8_lossy(&buf[..header_end]).to_string();
    let content_len = head
        .lines()
        .find_map(|l| {
            let (k, v) = l.split_once(':')?;
            k.trim()
                .eq_ignore_ascii_case("content-length")
                .then(|| v.trim().parse::<usize>().ok())?
        })
        .unwrap_or(0);
    while buf.len() < header_end + content_len {
        let n = s.read(&mut tmp).await.ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&tmp[..n]);
    }
    let body = String::from_utf8_lossy(&buf[header_end..header_end + content_len]).to_string();
    buf.drain(..header_end + content_len);
    let target = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .unwrap_or("/")
        .to_string();
    Some((target, body))
}

async fn spawn_mock_gateway() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                let _ = s.read(&mut buf).await;
                let body = r#"{"ok":true,"version":"0.1.0","name":"hermes-gateway"}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = s.write_all(resp.as_bytes()).await;
            });
        }
    });
    addr
}

#[tokio::test]
async fn cold_boot_standby_reuses_single_keepalive_socket_and_wakes_immediately() {
    let gw_addr = spawn_mock_gateway().await;
    let root_sk = SigningKey::from_bytes(&[11u8; 32]);
    let kms_sk = SigningKey::from_bytes(&[12u8; 32]);
    let authed_count = Arc::new(AtomicUsize::new(0));
    let authed_notify = Arc::new(Notify::new());
    let pop_addr = spawn_mock_pop(
        Arc::new(AtomicBool::new(false)),
        Arc::clone(&authed_count),
        Arc::clone(&authed_notify),
    )
    .await;
    let manifest = make_manifest(&root_sk, &kms_sk, pop_addr.port());
    let manifest_b64 = encode_base64(&manifest.encode_to_vec());

    let admitted = Arc::new(AtomicBool::new(false));
    let standby_polls = Arc::new(AtomicUsize::new(0));
    let standby_conns = Arc::new(AtomicUsize::new(0));
    let wake_notify = Arc::new(Notify::new());

    let cp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let cp_addr = cp_listener.local_addr().unwrap();

    let admitted_c = Arc::clone(&admitted);
    let polls_c = Arc::clone(&standby_polls);
    let conns_c = Arc::clone(&standby_conns);
    let wake_c = Arc::clone(&wake_notify);
    let mb64_c = manifest_b64.clone();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = cp_listener.accept().await {
            let admitted_c = Arc::clone(&admitted_c);
            let polls_c = Arc::clone(&polls_c);
            let conns_c = Arc::clone(&conns_c);
            let wake_c = Arc::clone(&wake_c);
            let mb64_c = mb64_c.clone();
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut counted_standby_conn = false;
                while let Some((target, _body)) = read_http_request(&mut s, &mut buf).await {
                    if target.starts_with("/v1/scheduler/standby") {
                        if !counted_standby_conn {
                            counted_standby_conn = true;
                            conns_c.fetch_add(1, Ordering::SeqCst);
                        }
                        let n = polls_c.fetch_add(1, Ordering::SeqCst) + 1;
                        if n < 3 {
                            tokio::time::sleep(Duration::from_millis(20)).await;
                            let resp = "HTTP/1.1 204 No Content\r\nConnection: keep-alive\r\nContent-Length: 0\r\n\r\n";
                            if s.write_all(resp.as_bytes()).await.is_err() {
                                break;
                            }
                        } else {
                            if !admitted_c.load(Ordering::SeqCst) {
                                let _ = tokio::time::timeout(Duration::from_secs(2), wake_c.notified()).await;
                            }
                            let body = r#"{"ok":true,"relayEnabled":true}"#;
                            let resp = format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: keep-alive\r\nContent-Length: {}\r\n\r\n{}",
                                body.len(),
                                body
                            );
                            if s.write_all(resp.as_bytes()).await.is_err() {
                                break;
                            }
                        }
                    } else if target.starts_with("/v1/scheduler/assign") {
                        let resp = if !admitted_c.load(Ordering::SeqCst) {
                            let body = r#"{"error":"GATEWAY_RELAY_DISABLED","code":"GATEWAY_RELAY_DISABLED","retryAfterSec":15}"#;
                            format!(
                                "HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                                body.len(),
                                body
                            )
                        } else {
                            let body = serde_json::json!({
                                "primaryPop": { "popId": "pop-sb-1", "wsUrl": format!("ws://127.0.0.1:{}", 0), "regionId": "local" },
                                "popTicketB64": encode_base64(b"tkt-sb-1"),
                                "popManifestB64": mb64_c,
                            })
                            .to_string();
                            format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                                body.len(),
                                body
                            )
                        };
                        let _ = s.write_all(resp.as_bytes()).await;
                    } else {
                        let _ = s.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n").await;
                    }
                }
            });
        }
    });

    let tmp_dir = std::env::temp_dir().join(format!("hermes-standby-ka-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp_dir);
    let state_store = Arc::new(SidecarStateStore::new(&tmp_dir).unwrap());
    let shared_diag = Arc::new(Mutex::new(SharedRuntimeDiag::default()));
    let telemetry = SidecarTelemetryCollector::new(None, None, true);

    let sup = start_sidecar_supervisor_with_options(
        SidecarSupervisorConfig {
            instance_id: "inst_sb_1".into(),
            control_plane_url: format!("http://{cp_addr}"),
            gateway_token: None,
            gateway_addr: gw_addr,
            identity: Arc::new(SidecarIdentity::generate()),
            state_store,
            root_verifying_key: root_sk.verifying_key(),
            initial_manifest: manifest,
            heartbeat_interval_ms: 0,
            blackhole_timeout_ms: 0,
            preferred_pop_id: None,
            preferred_region: None,
        },
        SupervisorOptions {
            telemetry: Some(Arc::clone(&telemetry)),
            shared_diag: Some(Arc::clone(&shared_diag)),
            standby_poll_timeout: Some(Duration::from_secs(5)),
            standby_error_backoff_base_ms: Some(50),
            ..Default::default()
        },
    )
    .await
    .expect("cold-boot standby must return Ok(handle) immediately");

    // Wait until at least 3 standby polls have been sent over the persistent socket
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline && standby_polls.load(Ordering::SeqCst) < 3 {
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    assert!(standby_polls.load(Ordering::SeqCst) >= 3);
    assert_eq!(
        standby_conns.load(Ordering::SeqCst),
        1,
        "standby 204 polls must reuse a single Keep-Alive TCP connection"
    );
    assert_eq!(shared_diag.lock().unwrap().stage, "standby");

    // Flip admitted and wake standby -> authenticates on POP quickly
    let wake_start = Instant::now();
    admitted.store(true, Ordering::SeqCst);
    wake_notify.notify_waiters();
    tokio::time::timeout(Duration::from_secs(2), authed_notify.notified())
        .await
        .expect("sidecar must wake from standby and authenticate on POP");
    assert!(wake_start.elapsed() < Duration::from_secs(1));
    assert_eq!(authed_count.load(Ordering::SeqCst), 1);
    let stage_deadline = Instant::now() + Duration::from_secs(1);
    while Instant::now() < stage_deadline && shared_diag.lock().unwrap().stage != "tunnel" {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(shared_diag.lock().unwrap().stage, "tunnel");

    sup.shutdown();
    let _ = std::fs::remove_dir_all(&tmp_dir);
    let _ = kms_sk.sign(b"unused");
}

#[tokio::test]
async fn standby_auth_ack_quota_passes_reason_and_shutdown_aborts_immediately() {
    let gw_addr = spawn_mock_gateway().await;
    let root_sk = SigningKey::from_bytes(&[21u8; 32]);
    let kms_sk = SigningKey::from_bytes(&[22u8; 32]);
    let authed_count = Arc::new(AtomicUsize::new(0));
    let authed_notify = Arc::new(Notify::new());
    let reject_once = Arc::new(AtomicBool::new(true));
    let pop_addr = spawn_mock_pop(reject_once, Arc::clone(&authed_count), Arc::clone(&authed_notify)).await;
    let manifest = make_manifest(&root_sk, &kms_sk, pop_addr.port());
    let manifest_b64 = encode_base64(&manifest.encode_to_vec());

    let seen_quota_reason = Arc::new(AtomicBool::new(false));
    let sr_c = Arc::clone(&seen_quota_reason);
    let cp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let cp_addr = cp_listener.local_addr().unwrap();
    let mb64_c = manifest_b64.clone();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = cp_listener.accept().await {
            let sr_c = Arc::clone(&sr_c);
            let mb64_c = mb64_c.clone();
            tokio::spawn(async move {
                let mut buf = Vec::new();
                while let Some((target, _body)) = read_http_request(&mut s, &mut buf).await {
                    if target.starts_with("/v1/scheduler/assign") {
                        let body = serde_json::json!({
                            "primaryPop": { "popId": "pop-sb-1", "wsUrl": "ws://127.0.0.1:0", "regionId": "local" },
                            "popTicketB64": encode_base64(b"tkt-sb-2"),
                            "popManifestB64": mb64_c,
                        })
                        .to_string();
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                            body.len(),
                            body
                        );
                        let _ = s.write_all(resp.as_bytes()).await;
                    } else if target.starts_with("/v1/scheduler/standby") {
                        if target.contains("reason=quota_max_gateways") {
                            sr_c.store(true, Ordering::SeqCst);
                        }
                        // Hold long-poll open so shutdown test verifies immediate abort
                        tokio::time::sleep(Duration::from_secs(10)).await;
                    } else {
                        let _ = s.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n").await;
                    }
                }
            });
        }
    });

    let tmp_dir = std::env::temp_dir().join(format!("hermes-standby-ack-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp_dir);
    let state_store = Arc::new(SidecarStateStore::new(&tmp_dir).unwrap());
    let shared_diag = Arc::new(Mutex::new(SharedRuntimeDiag::default()));

    let sup = start_sidecar_supervisor_with_options(
        SidecarSupervisorConfig {
            instance_id: "inst_sb_2".into(),
            control_plane_url: format!("http://{cp_addr}"),
            gateway_token: None,
            gateway_addr: gw_addr,
            identity: Arc::new(SidecarIdentity::generate()),
            state_store,
            root_verifying_key: root_sk.verifying_key(),
            initial_manifest: manifest,
            heartbeat_interval_ms: 0,
            blackhole_timeout_ms: 0,
            preferred_pop_id: None,
            preferred_region: None,
        },
        SupervisorOptions {
            shared_diag: Some(Arc::clone(&shared_diag)),
            standby_poll_timeout: Some(Duration::from_secs(15)),
            standby_error_backoff_base_ms: Some(50),
            ..Default::default()
        },
    )
    .await
    .unwrap();

    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline && !seen_quota_reason.load(Ordering::SeqCst) {
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    assert!(
        seen_quota_reason.load(Ordering::SeqCst),
        "AuthAck(QUOTA_MAX_GATEWAYS) must enter standby and pass reason=quota_max_gateways"
    );
    assert_eq!(shared_diag.lock().unwrap().stage, "standby");

    let sh_start = Instant::now();
    sup.shutdown();
    assert!(sh_start.elapsed() < Duration::from_millis(100));
    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[tokio::test]
async fn standby_legacy_404_falls_back_to_assign_polling() {
    let gw_addr = spawn_mock_gateway().await;
    let root_sk = SigningKey::from_bytes(&[31u8; 32]);
    let kms_sk = SigningKey::from_bytes(&[32u8; 32]);
    let authed_count = Arc::new(AtomicUsize::new(0));
    let authed_notify = Arc::new(Notify::new());
    let pop_addr = spawn_mock_pop(
        Arc::new(AtomicBool::new(false)),
        Arc::clone(&authed_count),
        Arc::clone(&authed_notify),
    )
    .await;
    let manifest = make_manifest(&root_sk, &kms_sk, pop_addr.port());
    let manifest_b64 = encode_base64(&manifest.encode_to_vec());

    let assign_calls = Arc::new(AtomicUsize::new(0));
    let ac_c = Arc::clone(&assign_calls);
    let cp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let cp_addr = cp_listener.local_addr().unwrap();
    let mb64_c = manifest_b64.clone();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = cp_listener.accept().await {
            let ac_c = Arc::clone(&ac_c);
            let mb64_c = mb64_c.clone();
            tokio::spawn(async move {
                let mut buf = Vec::new();
                while let Some((target, _body)) = read_http_request(&mut s, &mut buf).await {
                    if target.starts_with("/v1/scheduler/standby") {
                        let body = r#"{"error":"NOT_FOUND"}"#;
                        let resp = format!(
                            "HTTP/1.1 404 Not Found\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                            body.len(),
                            body
                        );
                        let _ = s.write_all(resp.as_bytes()).await;
                    } else if target.starts_with("/v1/scheduler/assign") {
                        let n = ac_c.fetch_add(1, Ordering::SeqCst) + 1;
                        let resp = if n < 3 {
                            let body = r#"{"error":"GATEWAY_RELAY_DISABLED","code":"GATEWAY_RELAY_DISABLED"}"#;
                            format!(
                                "HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                                body.len(),
                                body
                            )
                        } else {
                            let body = serde_json::json!({
                                "primaryPop": { "popId": "pop-sb-1", "wsUrl": "ws://127.0.0.1:0", "regionId": "local" },
                                "popTicketB64": encode_base64(b"tkt-sb-3"),
                                "popManifestB64": mb64_c,
                            })
                            .to_string();
                            format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                                body.len(),
                                body
                            )
                        };
                        let _ = s.write_all(resp.as_bytes()).await;
                    }
                }
            });
        }
    });

    let tmp_dir = std::env::temp_dir().join(format!("hermes-standby-404-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp_dir);
    let state_store = Arc::new(SidecarStateStore::new(&tmp_dir).unwrap());
    let sup = start_sidecar_supervisor_with_options(
        SidecarSupervisorConfig {
            instance_id: "inst_sb_3".into(),
            control_plane_url: format!("http://{cp_addr}"),
            gateway_token: None,
            gateway_addr: gw_addr,
            identity: Arc::new(SidecarIdentity::generate()),
            state_store,
            root_verifying_key: root_sk.verifying_key(),
            initial_manifest: manifest,
            heartbeat_interval_ms: 0,
            blackhole_timeout_ms: 0,
            preferred_pop_id: None,
            preferred_region: None,
        },
        SupervisorOptions {
            standby_poll_timeout: Some(Duration::from_secs(5)),
            standby_error_backoff_base_ms: Some(25),
            standby_legacy_fallback_base_ms: Some(25),
            ..Default::default()
        },
    )
    .await
    .unwrap();

    tokio::time::timeout(Duration::from_secs(3), authed_notify.notified())
        .await
        .expect("legacy 404 fallback must retry /assign and authenticate once admitted");
    assert!(assign_calls.load(Ordering::SeqCst) >= 3);

    sup.shutdown();
    let _ = std::fs::remove_dir_all(&tmp_dir);
}
