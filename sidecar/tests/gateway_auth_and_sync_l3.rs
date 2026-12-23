use std::collections::HashSet;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ed25519_dalek::SigningKey;
use futures_util::{SinkExt, StreamExt};
use hermes_flux_relay_sidecar::identity::{SidecarIdentity, SidecarStateStore};
use hermes_flux_relay_sidecar::tunnel::{
    encode_base64, start_sidecar, start_sidecar_supervisor, SidecarConfig, SidecarEvent,
    SidecarSupervisorConfig,
};
use hermes_relay_protocol::envelope::sign_envelope;
use hermes_relay_protocol::noise::InitiatorHandshake;
use hermes_relay_protocol::pkce::verify_gw_auth_pop;
use hermes_relay_protocol::prologue::{encode_prologue, PrologueFields};
use hermes_relay_protocol::wire::{
    tunnel_frame::Body, AuthAck, ConnectAck, ConnectReq, NoiseData, PopEndpoint, PopManifest,
    TunnelFrame,
};
use hermes_relay_protocol::{DOMAIN_POP_MANIFEST, PROTOCOL_VERSION};
use prost::Message;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::{mpsc, RwLock};
use tokio_tungstenite::tungstenite::Message as WsMessage;
use x25519_dalek::{PublicKey as X25519Pub, StaticSecret};

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
}

async fn start_minimal_gateway() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                let _ = s.read(&mut buf).await;
                let body = r#"{"status":"ok","auth_required":false,"version":"0.1.7"}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = s.write_all(resp.as_bytes()).await;
            });
        }
    });
    addr
}

type BridgeTx = Arc<RwLock<Option<mpsc::UnboundedSender<Vec<u8>>>>>;

async fn start_pop_bridge() -> (
    SocketAddr,
    BridgeTx,
    Arc<RwLock<Option<mpsc::UnboundedSender<Vec<u8>>>>>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let gw_tx: BridgeTx = Arc::new(RwLock::new(None));
    let client_tx: BridgeTx = Arc::new(RwLock::new(None));
    let gw_tx_c = Arc::clone(&gw_tx);
    let client_tx_c = Arc::clone(&client_tx);

    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let gw_tx_h = Arc::clone(&gw_tx_c);
            let client_tx_h = Arc::clone(&client_tx_c);
            tokio::spawn(async move {
                let Ok(ws) = tokio_tungstenite::accept_async(stream).await else {
                    return;
                };
                let (mut ws_tx, mut ws_rx) = ws.split();
                let first = match ws_rx.next().await {
                    Some(Ok(WsMessage::Binary(b))) => b,
                    _ => return,
                };
                let is_gw = first.windows(9).any(|w| w == b"gw-ticket");
                let ack = TunnelFrame {
                    version: 1,
                    client_id: String::new(),
                    transport_epoch: 0,
                    body: Some(Body::AuthAck(AuthAck {
                        ok: true,
                        pop_id: "pop-mock".into(),
                        error_code: String::new(),
                    })),
                };
                let _ = ws_tx.send(WsMessage::Binary(ack.encode_to_vec())).await;

                let (tx, mut rx) = mpsc::unbounded_channel::<Vec<u8>>();
                if is_gw {
                    *gw_tx_h.write().await = Some(tx);
                } else {
                    *client_tx_h.write().await = Some(tx);
                }
                let writer = tokio::spawn(async move {
                    while let Some(b) = rx.recv().await {
                        if ws_tx.send(WsMessage::Binary(b)).await.is_err() {
                            break;
                        }
                    }
                });
                while let Some(Ok(msg)) = ws_rx.next().await {
                    if let WsMessage::Binary(b) = msg {
                        let peer = if is_gw {
                            client_tx_h.read().await.clone()
                        } else {
                            gw_tx_h.read().await.clone()
                        };
                        if let Some(p) = peer {
                            let _ = p.send(b);
                        }
                    }
                }
                writer.abort();
            });
        }
    });

    (addr, gw_tx, client_tx)
}

async fn read_http_req(sock: &mut tokio::net::TcpStream) -> Option<(String, String, String, Vec<u8>)> {
    let mut buf = Vec::with_capacity(2048);
    let mut tmp = [0u8; 2048];
    let header_end = loop {
        let n = sock.read(&mut tmp).await.ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
    };
    let head = String::from_utf8_lossy(&buf[..header_end]).to_string();
    let mut lines = head.lines();
    let req_line = lines.next()?;
    let mut parts = req_line.split_whitespace();
    let method = parts.next()?.to_string();
    let path = parts.next()?.to_string();
    let mut auth = String::new();
    let mut content_len = 0usize;
    for l in lines {
        if let Some((k, v)) = l.split_once(':') {
            if k.trim().eq_ignore_ascii_case("authorization") {
                auth = v.trim().to_string();
            } else if k.trim().eq_ignore_ascii_case("content-length") {
                content_len = v.trim().parse().unwrap_or(0);
            }
        }
    }
    while buf.len() < header_end + content_len {
        let n = sock.read(&mut tmp).await.ok()?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&tmp[..n]);
    }
    Some((method, path, auth, buf[header_end..].to_vec()))
}

async fn send_connect_req(
    pop_ws_url: &str,
    instance_id: &str,
    client_id: &str,
    client_pub: [u8; 32],
) -> (
    ConnectAck,
    futures_util::stream::SplitSink<
        tokio_tungstenite::WebSocketStream<
            tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
        >,
        WsMessage,
    >,
    futures_util::stream::SplitStream<
        tokio_tungstenite::WebSocketStream<
            tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
        >,
    >,
) {
    let (ws, _) = tokio_tungstenite::connect_async(pop_ws_url).await.unwrap();
    let (mut tx, mut rx) = ws.split();
    tx.send(WsMessage::Binary(b"cli-ticket".to_vec()))
        .await
        .unwrap();
    let _ack = rx.next().await.unwrap().unwrap();
    let frame = TunnelFrame {
        version: 1,
        client_id: client_id.into(),
        transport_epoch: 0,
        body: Some(Body::ConnectReq(ConnectReq {
            instance_id: instance_id.into(),
            client_pub_key: client_pub.to_vec(),
            tunnel_kind: "client_admin".into(),
        })),
    };
    tx.send(WsMessage::Binary(frame.encode_to_vec()))
        .await
        .unwrap();
    let raw = tokio::time::timeout(Duration::from_secs(12), rx.next())
        .await
        .expect("timed out waiting for ConnectAck")
        .unwrap()
        .unwrap();
    let tf = TunnelFrame::decode(raw.into_data().as_slice()).unwrap();
    match tf.body {
        Some(Body::ConnectAck(cack)) => (cack, tx, rx),
        other => panic!("expected ConnectAck, got {other:?}"),
    }
}

fn make_manifest(root_sk: &SigningKey, pop_addr: SocketAddr, pop_id: &str) -> hermes_relay_protocol::wire::SignedEnvelope {
    let now = now_ms();
    let manifest = PopManifest {
        manifest_version: 1,
        issued_at_ms: now - 1000,
        expires_at_ms: now + 3_600_000,
        pops: vec![PopEndpoint {
            pop_id: pop_id.into(),
            region_id: "local".into(),
            wss_host: "127.0.0.1".into(),
            port: pop_addr.port() as u32,
            spki_pin_sha256: String::new(),
            allow_plaintext: false,
        }],
        cmd_signing_keys: vec![],
    };
    sign_envelope(root_sk, "root-1", DOMAIN_POP_MANIFEST, manifest.encode_to_vec())
}

#[tokio::test]
async fn p1_supervisor_auto_mints_gateway_token_on_401_and_shares_across_calls() {
    let gw_addr = start_minimal_gateway().await;
    let (pop_addr, _gw_tx, _cli_tx) = start_pop_bridge().await;
    let root_sk = SigningKey::from_bytes(&[0x41u8; 32]);
    let manifest_env = make_manifest(&root_sk, pop_addr, "pop-auth-1");
    let sidecar_id = Arc::new(SidecarIdentity::generate());
    let expected_id_vk = sidecar_id.identity_signing_key.verifying_key();
    let expected_gw_pub = sidecar_id.noise_static_pub_bytes();
    let instance_id = "inst-p1-mint-1".to_string();
    let inst_c = instance_id.clone();

    let mint_calls = Arc::new(AtomicUsize::new(0));
    let devices_calls_with_fresh = Arc::new(AtomicUsize::new(0));
    let assign_calls_with_fresh = Arc::new(AtomicUsize::new(0));
    let mc = Arc::clone(&mint_calls);
    let dc = Arc::clone(&devices_calls_with_fresh);
    let ac = Arc::clone(&assign_calls_with_fresh);
    let manifest_b64 = encode_base64(&manifest_env.encode_to_vec());

    let cp = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let cp_addr = cp.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = cp.accept().await else {
                break;
            };
            let mc = Arc::clone(&mc);
            let dc = Arc::clone(&dc);
            let ac = Arc::clone(&ac);
            let inst_c = inst_c.clone();
            let manifest_b64 = manifest_b64.clone();
            tokio::spawn(async move {
                let Some((_method, path, auth, body)) = read_http_req(&mut sock).await else {
                    return;
                };
                let (status, resp_body) = if path == "/v1/auth/gateway/token" {
                    let parsed: serde_json::Value = serde_json::from_slice(&body).unwrap();
                    assert_eq!(parsed["instanceId"].as_str(), Some(inst_c.as_str()));
                    let gw_pk = hex::decode(parsed["gwPubKeyHex"].as_str().unwrap()).unwrap();
                    assert_eq!(gw_pk.as_slice(), expected_gw_pub.as_slice());
                    let ts = parsed["timestampMs"].as_u64().unwrap();
                    let nonce = parsed["nonce"].as_str().unwrap();
                    let sig = hex::decode(parsed["signatureHex"].as_str().unwrap()).unwrap();
                    verify_gw_auth_pop(
                        &expected_id_vk,
                        &inst_c,
                        &expected_gw_pub,
                        ts,
                        nonce,
                        &sig,
                    )
                    .expect("PoP signature must verify");
                    mc.fetch_add(1, Ordering::SeqCst);
                    (
                        "200 OK",
                        serde_json::json!({
                            "ok": true,
                            "gatewayToken": "hf_gw_minted_1.sig",
                            "ttlSec": 3600
                        })
                        .to_string(),
                    )
                } else if auth != "Bearer hf_gw_minted_1.sig" {
                    (
                        "401 Unauthorized",
                        r#"{"error":"UNAUTHORIZED"}"#.to_string(),
                    )
                } else if path == "/v1/scheduler/assign" {
                    ac.fetch_add(1, Ordering::SeqCst);
                    (
                        "200 OK",
                        serde_json::json!({
                            "primaryPop": { "popId": "pop-auth-1" },
                            "popTicketB64": encode_base64(b"gw-ticket"),
                            "popManifestB64": manifest_b64,
                        })
                        .to_string(),
                    )
                } else if path.ends_with("/devices") {
                    dc.fetch_add(1, Ordering::SeqCst);
                    ("200 OK", r#"{"devices":[]}"#.to_string())
                } else {
                    ("404 Not Found", r#"{"error":"NOT_FOUND"}"#.to_string())
                };
                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                    resp_body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });

    let tmp_dir = std::env::temp_dir().join(format!("hermes-p1-mint-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp_dir);
    let sup = start_sidecar_supervisor(SidecarSupervisorConfig {
        instance_id,
        control_plane_url: format!("http://{cp_addr}"),
        gateway_token: Some("expired_legacy_session_token".into()),
        gateway_addr: gw_addr,
        identity: Arc::clone(&sidecar_id),
        state_store: Arc::new(SidecarStateStore::new(&tmp_dir).unwrap()),
        root_verifying_key: root_sk.verifying_key(),
        initial_manifest: manifest_env,
        heartbeat_interval_ms: 0,
        blackhole_timeout_ms: 0,
        preferred_pop_id: Some("pop-auth-1".into()),
        preferred_region: None,
    })
    .await
    .unwrap();

    // Give startup sync a moment to finish on the shared minted token
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while devices_calls_with_fresh.load(Ordering::SeqCst) == 0
        && tokio::time::Instant::now() < deadline
    {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    assert_eq!(assign_calls_with_fresh.load(Ordering::SeqCst), 1);
    assert_eq!(devices_calls_with_fresh.load(Ordering::SeqCst), 1);
    assert_eq!(
        mint_calls.load(Ordering::SeqCst),
        1,
        "assign and startup /devices must share the single minted token"
    );
    sup.shutdown();
    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[tokio::test]
async fn p2_connect_req_distinguishes_sync_failed_revoked_unauth_and_recovers_via_pop() {
    let gw_addr = start_minimal_gateway().await;
    let (pop_addr, _gw_tx, _cli_tx) = start_pop_bridge().await;
    let pop_ws_url = format!("ws://{pop_addr}");
    let root_sk = SigningKey::from_bytes(&[0x52u8; 32]);
    let manifest_env = make_manifest(&root_sk, pop_addr, "pop-p2-1");
    let sidecar_id = Arc::new(SidecarIdentity::generate());
    let gw_pub = sidecar_id.noise_static_pub_bytes();
    let instance_id = "inst-p2-attr".to_string();

    let mode = Arc::new(Mutex::new("malformed"));
    let devices_hits = Arc::new(AtomicUsize::new(0));
    let mint_hits = Arc::new(AtomicUsize::new(0));
    let rev_priv = [0xC1u8; 32];
    let rev_pub = X25519Pub::from(&StaticSecret::from(rev_priv)).to_bytes();
    let active_priv = [0xD2u8; 32];
    let active_pub = X25519Pub::from(&StaticSecret::from(active_priv)).to_bytes();
    let unseen_priv = [0xE3u8; 32];
    let unseen_pub = X25519Pub::from(&StaticSecret::from(unseen_priv)).to_bytes();

    let rev_hex = hex::encode(rev_pub);
    let active_hex = hex::encode(active_pub);
    let mode_c = Arc::clone(&mode);
    let hits_c = Arc::clone(&devices_hits);
    let mint_c = Arc::clone(&mint_hits);

    let cp = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let cp_addr = cp.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = cp.accept().await else {
                break;
            };
            let mode_c = Arc::clone(&mode_c);
            let hits_c = Arc::clone(&hits_c);
            let mint_c = Arc::clone(&mint_c);
            let rev_hex = rev_hex.clone();
            let active_hex = active_hex.clone();
            tokio::spawn(async move {
                let Some((_method, path, auth, _body)) = read_http_req(&mut sock).await else {
                    return;
                };
                if path == "/v1/auth/gateway/token" {
                    mint_c.fetch_add(1, Ordering::SeqCst);
                    let body = r#"{"ok":true,"gatewayToken":"hf_gw_p2_fresh.sig","ttlSec":3600}"#;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                    return;
                }
                hits_c.fetch_add(1, Ordering::SeqCst);
                let cur = *mode_c.lock().unwrap();
                if cur == "hang" {
                    tokio::time::sleep(Duration::from_secs(12)).await;
                    return;
                }
                let (status, body) = match cur {
                    "malformed" => ("200 OK", r#"{"ok":true}"#.to_string()),
                    "server_err" => ("500 Internal Server Error", r#"{"error":"DB_DOWN"}"#.to_string()),
                    "revoked" => (
                        "200 OK",
                        serde_json::json!({
                            "devices": [{
                                "clientPubKeyHex": rev_hex,
                                "revokedAtMs": 123456789u64,
                                "revocationEpoch": 2
                            }]
                        })
                        .to_string(),
                    ),
                    "empty" => ("200 OK", r#"{"devices":[]}"#.to_string()),
                    "pop_recover" => {
                        if auth != "Bearer hf_gw_p2_fresh.sig" {
                            ("401 Unauthorized", r#"{"error":"UNAUTHORIZED"}"#.to_string())
                        } else {
                            (
                                "200 OK",
                                serde_json::json!({
                                    "devices": [{
                                        "clientPubKeyHex": active_hex,
                                        "revokedAtMs": serde_json::Value::Null
                                    }]
                                })
                                .to_string(),
                            )
                        }
                    }
                    _ => ("200 OK", r#"{"devices":[]}"#.to_string()),
                };
                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });

    let tmp_dir = std::env::temp_dir().join(format!("hermes-p2-attr-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp_dir);
    let store = Arc::new(SidecarStateStore::new(&tmp_dir).unwrap());
    store.save_authorized_clients(&HashSet::new()).unwrap();

    let handle = start_sidecar(SidecarConfig {
        instance_id: instance_id.clone(),
        pop_ws_url: pop_ws_url.clone(),
        pop_ticket: b"gw-ticket".to_vec(),
        gateway_addr: gw_addr,
        identity: Arc::clone(&sidecar_id),
        state_store: Arc::clone(&store),
        root_verifying_key: root_sk.verifying_key(),
        initial_manifest: Some(manifest_env),
        control_plane_url: Some(format!("http://{cp_addr}")),
        gateway_token: Some("expired_tok".into()),
    })
    .await
    .unwrap();

    let mut events = handle.take_events_rx().unwrap();
    let ev = tokio::time::timeout(Duration::from_secs(3), events.recv())
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(ev, SidecarEvent::Authenticated { .. }));

    // 1. Malformed 200 {} -> DEVICE_SYNC_FAILED (NOT UNAUTHORIZED_CLIENT)
    let (ack1, _, _) = send_connect_req(&pop_ws_url, &instance_id, "cli-1", unseen_pub).await;
    assert!(!ack1.ok);
    assert_eq!(ack1.error_code, "DEVICE_SYNC_FAILED");

    // 2. Cooldown blocks immediate second CP hit while returning DEVICE_SYNC_FAILED
    let hits_before_cd = devices_hits.load(Ordering::SeqCst);
    let (ack2, _, _) = send_connect_req(&pop_ws_url, &instance_id, "cli-2", unseen_pub).await;
    assert!(!ack2.ok);
    assert_eq!(ack2.error_code, "DEVICE_SYNC_FAILED");
    assert_eq!(devices_hits.load(Ordering::SeqCst), hits_before_cd);

    // Wait past 3s failure cooldown
    tokio::time::sleep(Duration::from_millis(3150)).await;

    // 3. 500 error -> DEVICE_SYNC_FAILED
    *mode.lock().unwrap() = "server_err";
    let (ack3, _, _) = send_connect_req(&pop_ws_url, &instance_id, "cli-3", unseen_pub).await;
    assert!(!ack3.ok);
    assert_eq!(ack3.error_code, "DEVICE_SYNC_FAILED");

    tokio::time::sleep(Duration::from_millis(3150)).await;

    // 4. Hang (>10s) -> bounded timeout returning DEVICE_SYNC_FAILED
    *mode.lock().unwrap() = "hang";
    let t0 = tokio::time::Instant::now();
    let (ack4, _, _) = send_connect_req(&pop_ws_url, &instance_id, "cli-4", unseen_pub).await;
    assert!(!ack4.ok);
    assert_eq!(ack4.error_code, "DEVICE_SYNC_FAILED");
    assert!(t0.elapsed() < Duration::from_secs(11));

    tokio::time::sleep(Duration::from_millis(3150)).await;

    // 5. Revoked client returned by /devices -> DEVICE_REVOKED (post-sync re-check!)
    *mode.lock().unwrap() = "revoked";
    let (ack5, _, _) = send_connect_req(&pop_ws_url, &instance_id, "cli-5", rev_pub).await;
    assert!(!ack5.ok);
    assert_eq!(ack5.error_code, "DEVICE_REVOKED");

    // 6. Unseen client with healthy empty /devices -> UNAUTHORIZED_CLIENT
    *mode.lock().unwrap() = "empty";
    let (ack6, _, _) = send_connect_req(&pop_ws_url, &instance_id, "cli-6", unseen_pub).await;
    assert!(!ack6.ok);
    assert_eq!(ack6.error_code, "UNAUTHORIZED_CLIENT");

    // 7. Expired gateway_token -> 401 -> PoP mint -> retry -> accepts client + completes pipelined Noise IK
    *mode.lock().unwrap() = "pop_recover";
    let (ws7, _) = tokio_tungstenite::connect_async(&pop_ws_url).await.unwrap();
    let (mut c_tx, mut c_rx) = ws7.split();
    c_tx.send(WsMessage::Binary(b"cli-ticket".to_vec()))
        .await
        .unwrap();
    let _ack7 = c_rx.next().await.unwrap().unwrap();
    c_tx.send(WsMessage::Binary(
        TunnelFrame {
            version: 1,
            client_id: "cli-7".into(),
            transport_epoch: 0,
            body: Some(Body::ConnectReq(ConnectReq {
                instance_id: instance_id.clone(),
                client_pub_key: active_pub.to_vec(),
                tunnel_kind: "client_admin".into(),
            })),
        }
        .encode_to_vec(),
    ))
    .await
    .unwrap();

    let prologue = encode_prologue(&PrologueFields {
        version: PROTOCOL_VERSION,
        instance_id: &instance_id,
        client_pub_key: active_pub,
        gw_pub_key: gw_pub,
        tunnel_kind: "client_admin",
    })
    .unwrap();
    let mut initiator = InitiatorHandshake::new(active_priv, gw_pub, &prologue, None);
    let msg1 = initiator.write_msg1(b"").unwrap();
    let n1 = TunnelFrame {
        version: 1,
        client_id: "cli-7".into(),
        transport_epoch: 0,
        body: Some(Body::NoiseData(NoiseData { ciphertext: msg1 })),
    };
    c_tx.send(WsMessage::Binary(n1.encode_to_vec()))
        .await
        .unwrap();
    let msg2 = tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let raw_frame = c_rx.next().await.unwrap().unwrap();
            let tf_m2 = TunnelFrame::decode(raw_frame.into_data().as_slice()).unwrap();
            match tf_m2.body {
                Some(Body::ConnectAck(ack)) if !ack.ok => {
                    panic!("expected NoiseData msg2 after PoP refresh, got rejection ConnectAck: {ack:?}");
                }
                Some(Body::ConnectAck(_)) => continue,
                Some(Body::NoiseData(nd)) => break nd.ciphertext,
                other => panic!("expected NoiseData msg2, got {other:?}"),
            }
        }
    })
    .await
    .expect("timed out waiting for NoiseData msg2");
    assert_eq!(mint_hits.load(Ordering::SeqCst), 1);
    let _transport = initiator.read_msg2(&msg2).unwrap();

    handle.shutdown();
    let _ = std::fs::remove_dir_all(&tmp_dir);
}
