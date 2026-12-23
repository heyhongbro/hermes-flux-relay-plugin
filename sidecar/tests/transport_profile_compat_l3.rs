use std::collections::HashSet;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ed25519_dalek::SigningKey;
use futures_util::{SinkExt, StreamExt};
use hermes_flux_relay_sidecar::identity::{SidecarIdentity, SidecarStateStore};
use hermes_flux_relay_sidecar::tunnel::{start_sidecar, SidecarConfig, SidecarEvent};
use hermes_relay_protocol::envelope::sign_envelope;
use hermes_relay_protocol::wire::{
    decode_auth_ack_v2_frame, decode_auth_hello_v2_frame, encode_auth_ack_v2_frame,
    encode_auth_hello_v2_frame, tunnel_frame::Body, AuthAck, PopEndpoint, PopManifest, TunnelFrame,
    MAX_AGENT_VERSION_LEN, TRANSPORT_PROFILE_V1, TRANSPORT_PROFILE_V2,
};
use hermes_relay_protocol::DOMAIN_POP_MANIFEST;
use prost::Message;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_tungstenite::tungstenite::Message as WsMessage;

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
}

struct TempDirGuard(std::path::PathBuf);

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn setup_temp_store(tag: &str) -> (TempDirGuard, Arc<SidecarStateStore>) {
    let dir = std::env::temp_dir().join(format!(
        "hermes-partb-{tag}-{}-{}",
        std::process::id(),
        now_ms()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    let store = Arc::new(SidecarStateStore::new(&dir).unwrap());
    store.save_authorized_clients(&HashSet::new()).unwrap();
    (TempDirGuard(dir), store)
}

fn build_manifest(
    root_sk: &SigningKey,
    pop_id: &str,
    port: u16,
) -> hermes_relay_protocol::wire::SignedEnvelope {
    let now = now_ms();
    let manifest = PopManifest {
        manifest_version: 1,
        issued_at_ms: now - 1000,
        expires_at_ms: now + 60_000,
        pops: vec![PopEndpoint {
            pop_id: pop_id.into(),
            region_id: "local".into(),
            wss_host: "127.0.0.1".into(),
            port: port as u32,
            spki_pin_sha256: String::new(),
            allow_plaintext: false,
        }],
        cmd_signing_keys: vec![],
    };
    sign_envelope(root_sk, "root", DOMAIN_POP_MANIFEST, manifest.encode_to_vec())
}

async fn start_minimal_gateway() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                let _ = stream.read(&mut buf).await;
                let body = br#"{"status":"ok","auth_required":true,"version":"0.1.8"}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
                let _ = stream.write_all(body).await;
                let _ = stream.shutdown().await;
            });
        }
    });
    addr
}

enum MockPopAckMode {
    LegacyV1NoProfile,
    V2Negotiated(u32, String),
    FutureWithUnknownField { profile: u32, agent_version: String },
}

async fn start_mock_pop_for_sidecar(
    pop_id: &'static str,
    mode: MockPopAckMode,
) -> (
    SocketAddr,
    Arc<Mutex<Option<(u32, String)>>>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let seen_hello = Arc::new(Mutex::new(None));
    let seen_hello_bg = Arc::clone(&seen_hello);
    let mode = Arc::new(mode);

    tokio::spawn(async move {
        if let Ok((stream, _)) = listener.accept().await {
            if let Ok(ws) = tokio_tungstenite::accept_async(stream).await {
                let (mut ws_tx, mut ws_rx) = ws.split();
                if let Some(Ok(WsMessage::Binary(raw_hello))) = ws_rx.next().await {
                    let decoded_v2 = decode_auth_hello_v2_frame(&raw_hello).unwrap();
                    *seen_hello_bg.lock().unwrap() =
                        Some((decoded_v2.transport_profile, decoded_v2.agent_version));

                    let ack_bytes = match mode.as_ref() {
                        MockPopAckMode::LegacyV1NoProfile => TunnelFrame {
                            version: 1,
                            client_id: String::new(),
                            transport_epoch: 0,
                            body: Some(Body::AuthAck(AuthAck {
                                ok: true,
                                pop_id: pop_id.into(),
                                error_code: String::new(),
                            })),
                        }
                        .encode_to_vec(),
                        MockPopAckMode::V2Negotiated(profile, ver) => {
                            encode_auth_ack_v2_frame(true, pop_id, "", *profile, ver)
                        }
                        MockPopAckMode::FutureWithUnknownField {
                            profile,
                            agent_version,
                        } => {
                            let mut base = encode_auth_ack_v2_frame(
                                true,
                                pop_id,
                                "",
                                *profile,
                                agent_version,
                            );
                            // Append unknown field tag #99 wire_type 0 (varint = 42)
                            base.extend_from_slice(&[0x98, 0x06, 0x2a]);
                            base
                        }
                    };
                    let _ = ws_tx.send(WsMessage::Binary(ack_bytes)).await;
                    while let Some(Ok(msg)) = ws_rx.next().await {
                        if msg.is_close() {
                            break;
                        }
                    }
                }
            }
        }
    });

    (addr, seen_hello)
}

#[test]
fn part_b_wire_v2_auth_frames_are_decoded_by_legacy_v1_parser() {
    let overlong = format!("sidecar/{}", "a".repeat(200));
    let hello_bytes = encode_auth_hello_v2_frame(b"ticket-123".to_vec(), TRANSPORT_PROFILE_V2, &overlong);

    let legacy_hello = TunnelFrame::decode(hello_bytes.as_slice()).unwrap();
    match legacy_hello.body {
        Some(Body::AuthHello(h)) => assert_eq!(h.pop_ticket, b"ticket-123"),
        other => panic!("expected AuthHello body, got {other:?}"),
    }

    let v2_hello = decode_auth_hello_v2_frame(&hello_bytes).unwrap();
    assert_eq!(v2_hello.pop_ticket, b"ticket-123");
    assert_eq!(v2_hello.transport_profile, TRANSPORT_PROFILE_V2);
    assert!(v2_hello.agent_version.len() <= MAX_AGENT_VERSION_LEN);
    assert!(v2_hello.agent_version.starts_with("sidecar/"));

    let ack_bytes = encode_auth_ack_v2_frame(true, "pop-v2", "", TRANSPORT_PROFILE_V2, "relay-pop/0.1.1");
    let legacy_ack = TunnelFrame::decode(ack_bytes.as_slice()).unwrap();
    match legacy_ack.body {
        Some(Body::AuthAck(a)) => {
            assert!(a.ok);
            assert_eq!(a.pop_id, "pop-v2");
            assert_eq!(a.error_code, "");
        }
        other => panic!("expected AuthAck body, got {other:?}"),
    }

    let v2_ack = decode_auth_ack_v2_frame(&ack_bytes).unwrap();
    assert!(v2_ack.ok);
    assert_eq!(v2_ack.pop_id, "pop-v2");
    assert_eq!(v2_ack.transport_profile, TRANSPORT_PROFILE_V2);
    assert_eq!(v2_ack.agent_version, "relay-pop/0.1.1");
}

#[tokio::test]
async fn part_b_sidecar_negotiates_v1_with_legacy_v1_pop() {
    let root_sk = SigningKey::from_bytes(&[0x31u8; 32]);
    let gw_addr = start_minimal_gateway().await;
    let (pop_addr, seen_hello) =
        start_mock_pop_for_sidecar("pop-legacy-v1", MockPopAckMode::LegacyV1NoProfile).await;
    let (_dir, store) = setup_temp_store("legacy-v1");
    let identity = Arc::new(SidecarIdentity::generate());

    let handle = start_sidecar(SidecarConfig {
        instance_id: "inst-partb-1".into(),
        pop_ws_url: format!("ws://{pop_addr}"),
        pop_ticket: b"ticket-v1".to_vec(),
        gateway_addr: gw_addr,
        identity,
        state_store: store,
        root_verifying_key: root_sk.verifying_key(),
        initial_manifest: Some(build_manifest(&root_sk, "pop-legacy-v1", pop_addr.port())),
        control_plane_url: None,
        gateway_token: None,
    })
    .await
    .unwrap();

    let mut events = handle.take_events_rx().unwrap();
    let authed = tokio::time::timeout(Duration::from_secs(3), async {
        while let Some(ev) = events.recv().await {
            if let SidecarEvent::Authenticated { pop_id } = ev {
                return pop_id;
            }
        }
        panic!("events closed before Authenticated");
    })
    .await
    .unwrap();
    assert_eq!(authed, "pop-legacy-v1");
    assert_eq!(handle.negotiated_transport_profile(), TRANSPORT_PROFILE_V1);
    assert_eq!(handle.pop_agent_version(), None);

    let (hello_profile, hello_ver) = seen_hello.lock().unwrap().clone().expect("seen AuthHello");
    assert_eq!(hello_profile, TRANSPORT_PROFILE_V2);
    assert!(hello_ver.starts_with("sidecar/"));
    assert!(hello_ver.len() <= MAX_AGENT_VERSION_LEN);

    handle.shutdown();
}

#[tokio::test]
async fn part_b_sidecar_negotiates_v2_and_clamps_downgraded_or_future_pop() {
    let cases = [
        (
            "v2",
            MockPopAckMode::V2Negotiated(TRANSPORT_PROFILE_V2, "relay-pop/0.1.1".into()),
            TRANSPORT_PROFILE_V2,
            Some("relay-pop/0.1.1"),
        ),
        (
            "downgraded-v1",
            MockPopAckMode::V2Negotiated(TRANSPORT_PROFILE_V1, "relay-pop/0.1.1".into()),
            TRANSPORT_PROFILE_V1,
            Some("relay-pop/0.1.1"),
        ),
        (
            "future-v99",
            MockPopAckMode::FutureWithUnknownField {
                profile: 99,
                agent_version: format!("relay-pop/{}", "x".repeat(200)),
            },
            TRANSPORT_PROFILE_V2,
            None,
        ),
    ];

    for (tag, mode, expected_profile, expected_exact_ver) in cases {
        let root_sk = SigningKey::from_bytes(&[0x32u8; 32]);
        let gw_addr = start_minimal_gateway().await;
        let (pop_addr, _) = start_mock_pop_for_sidecar("pop-matrix", mode).await;
        let (_dir, store) = setup_temp_store(tag);
        let identity = Arc::new(SidecarIdentity::generate());

        let handle = start_sidecar(SidecarConfig {
            instance_id: format!("inst-{tag}"),
            pop_ws_url: format!("ws://{pop_addr}"),
            pop_ticket: b"ticket-v2".to_vec(),
            gateway_addr: gw_addr,
            identity,
            state_store: store,
            root_verifying_key: root_sk.verifying_key(),
            initial_manifest: Some(build_manifest(&root_sk, "pop-matrix", pop_addr.port())),
            control_plane_url: None,
            gateway_token: None,
        })
        .await
        .unwrap();

        let mut events = handle.take_events_rx().unwrap();
        tokio::time::timeout(Duration::from_secs(3), async {
            while let Some(ev) = events.recv().await {
                if matches!(ev, SidecarEvent::Authenticated { .. }) {
                    return;
                }
            }
            panic!("events closed before Authenticated for {tag}");
        })
        .await
        .unwrap();

        assert_eq!(
            handle.negotiated_transport_profile(),
            expected_profile,
            "unexpected negotiated profile for case {tag}"
        );
        let pop_ver = handle.pop_agent_version();
        if let Some(exact) = expected_exact_ver {
            assert_eq!(pop_ver.as_deref(), Some(exact));
        } else {
            let v = pop_ver.expect("expected clamped pop_agent_version");
            assert!(v.starts_with("relay-pop/"));
            assert!(v.len() <= MAX_AGENT_VERSION_LEN);
        }

        handle.shutdown();
    }
}
