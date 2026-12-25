use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ed25519_dalek::{Signer, SigningKey};
use futures_util::{SinkExt, StreamExt};
use hermes_flux_relay_sidecar::identity::{SidecarIdentity, SidecarStateStore};
use hermes_flux_relay_sidecar::tunnel::{
    decode_base64, encode_base64, probe_single_pop_sample_with_extra_root,
    start_sidecar_supervisor, start_sidecar_supervisor_with_options, start_sidecar_with_extra_root,
    SidecarConfig, SidecarEvent, SidecarSupervisorConfig, SupervisorOptions,
};
use hermes_flux_relay_sidecar::tuf::TufVerifier;
use hermes_relay_protocol::envelope::sign_envelope;
use hermes_relay_protocol::spki::encode_spki_pin_sha256;
use hermes_relay_protocol::wire::{
    control_command::Command, tunnel_frame::Body, AuthAck, CmdForceReconnect, CmdMigratePop,
    ControlCommand, DelegatedSigningKey, PopEndpoint, PopManifest, SignedEnvelope, TunnelFrame,
};
use hermes_relay_protocol::{DOMAIN_CONTROL_CMD, DOMAIN_POP_MANIFEST};
use prost::Message;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use tokio_tungstenite::tungstenite::Message as WsMessage;

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
}

fn der_tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + body.len());
    out.push(tag);
    if body.len() < 128 {
        out.push(body.len() as u8);
    } else if body.len() < 256 {
        out.push(0x81);
        out.push(body.len() as u8);
    } else {
        out.push(0x82);
        out.extend_from_slice(&(body.len() as u16).to_be_bytes());
    }
    out.extend_from_slice(body);
    out
}

fn ed25519_alg_id() -> Vec<u8> {
    der_tlv(0x30, &[0x06, 0x03, 0x2b, 0x65, 0x70])
}

fn ed25519_spki(vk: &ed25519_dalek::VerifyingKey) -> Vec<u8> {
    let mut bit_string_body = Vec::with_capacity(33);
    bit_string_body.push(0x00);
    bit_string_body.extend_from_slice(vk.as_bytes());
    let mut seq_body = ed25519_alg_id();
    seq_body.extend_from_slice(&der_tlv(0x03, &bit_string_body));
    der_tlv(0x30, &seq_body)
}

fn der_cn(name: &str) -> Vec<u8> {
    let oid = vec![0x06, 0x03, 0x55, 0x04, 0x03];
    let val = der_tlv(0x0c, name.as_bytes());
    let atv = der_tlv(0x30, &[oid, val].concat());
    let rdn = der_tlv(0x31, &atv);
    der_tlv(0x30, &rdn)
}

fn der_ext(oid: &[u8], critical: bool, value_der: &[u8]) -> Vec<u8> {
    let mut body = der_tlv(0x06, oid);
    if critical {
        body.extend_from_slice(&[0x01, 0x01, 0xff]);
    }
    body.extend_from_slice(&der_tlv(0x04, value_der));
    der_tlv(0x30, &body)
}

fn build_ed25519_cert_der(
    serial: u8,
    issuer_cn: &str,
    subject_cn: &str,
    subject_vk: &ed25519_dalek::VerifyingKey,
    signer_sk: &SigningKey,
    is_ca: bool,
) -> Vec<u8> {
    let version = der_tlv(0xa0, &[0x02, 0x01, 0x02]);
    let serial_der = vec![0x02, 0x01, serial];
    let alg = ed25519_alg_id();
    let issuer = der_cn(issuer_cn);
    let subject = der_cn(subject_cn);
    let nb = der_tlv(0x17, b"250101000000Z");
    let na = der_tlv(0x17, b"350101000000Z");
    let validity = der_tlv(0x30, &[nb, na].concat());
    let spki = ed25519_spki(subject_vk);

    let mut exts = Vec::new();
    if is_ca {
        exts.extend_from_slice(&der_ext(&[0x55, 0x1d, 0x13], true, &[0x30, 0x03, 0x01, 0x01, 0xff]));
        exts.extend_from_slice(&der_ext(&[0x55, 0x1d, 0x0f], true, &[0x03, 0x02, 0x01, 0x06]));
    } else {
        exts.extend_from_slice(&der_ext(&[0x55, 0x1d, 0x13], true, &[0x30, 0x00]));
        exts.extend_from_slice(&der_ext(&[0x55, 0x1d, 0x0f], true, &[0x03, 0x02, 0x07, 0x80]));
        let eku = der_tlv(0x30, &[0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01]);
        exts.extend_from_slice(&der_ext(&[0x55, 0x1d, 0x25], false, &eku));
        let san = der_tlv(
            0x30,
            &[
                der_tlv(0x82, b"localhost"),
                vec![0x87, 0x04, 127, 0, 0, 1],
            ]
            .concat(),
        );
        exts.extend_from_slice(&der_ext(&[0x55, 0x1d, 0x11], false, &san));
    }
    let ext_seq = der_tlv(0xa3, &der_tlv(0x30, &exts));

    let tbs = der_tlv(
        0x30,
        &[version, serial_der, alg.clone(), issuer, validity, subject, spki, ext_seq].concat(),
    );
    let sig = signer_sk.sign(&tbs);
    let mut sig_bits = Vec::with_capacity(65);
    sig_bits.push(0x00);
    sig_bits.extend_from_slice(&sig.to_bytes());
    der_tlv(0x30, &[tbs, alg, der_tlv(0x03, &sig_bits)].concat())
}

fn generate_test_ca_and_leaf() -> (Vec<u8>, Vec<u8>, Vec<u8>, String) {
    let ca_sk = SigningKey::from_bytes(&[0x81u8; 32]);
    let leaf_seed = [0x82u8; 32];
    let leaf_sk = SigningKey::from_bytes(&leaf_seed);
    let ca_der = build_ed25519_cert_der(1, "FluxTestCA", "FluxTestCA", &ca_sk.verifying_key(), &ca_sk, true);
    let leaf_der = build_ed25519_cert_der(2, "FluxTestCA", "localhost", &leaf_sk.verifying_key(), &ca_sk, false);
    let mut pkcs8 = hex::decode("302e020100300506032b657004220420").unwrap();
    pkcs8.extend_from_slice(&leaf_seed);
    let pin = encode_spki_pin_sha256(&leaf_der).unwrap();
    (ca_der, leaf_der, pkcs8, pin)
}

async fn start_minimal_gw_status_server() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                let _ = s.read(&mut buf).await;
                let body = br#"{"status":"ok","auth_required":true,"version":"0.1.7"}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = s.write_all(resp.as_bytes()).await;
                let _ = s.write_all(body).await;
                let _ = s.shutdown().await;
            });
        }
    });
    addr
}

#[tokio::test]
async fn l3_live_wss_tls_webpki_and_spki_pinning_on_tunnel_and_rtt_probe() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let (ca_der, leaf_der, leaf_pkcs8, leaf_pin) = generate_test_ca_and_leaf();
    let wrong_pin = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=";

    let server_cfg = rustls::ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![CertificateDer::from(leaf_der), CertificateDer::from(ca_der.clone())],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_pkcs8)),
        )
        .unwrap();
    let acceptor = TlsAcceptor::from(Arc::new(server_cfg));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tls_port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                break;
            };
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let Ok(ws) = tokio_tungstenite::accept_async(tls).await else {
                    return;
                };
                let (mut tx, mut rx) = ws.split();
                if let Some(Ok(WsMessage::Binary(_))) = rx.next().await {
                    let _ = tx
                        .send(WsMessage::Binary(
                            TunnelFrame {
                                version: 1,
                                client_id: String::new(),
                                transport_epoch: 0,
                                body: Some(Body::AuthAck(AuthAck {
                                    ok: true,
                                    pop_id: "pop-tls-1".into(),
                                    error_code: String::new(),
                                })),
                            }
                            .encode_to_vec(),
                        ))
                        .await;
                    let _ = tokio::time::sleep(Duration::from_millis(200)).await;
                }
            });
        }
    });

    let gw_addr = start_minimal_gw_status_server().await;
    let wss_url = format!("wss://127.0.0.1:{tls_port}");
    let root_sk = SigningKey::from_bytes(&[0x91u8; 32]);
    let now = now_ms();

    let make_manifest = |pin: &str| {
        let m = PopManifest {
            manifest_version: 1,
            issued_at_ms: now - 1000,
            expires_at_ms: now + 60_000,
            pops: vec![PopEndpoint {
                pop_id: "pop-tls-1".into(),
                region_id: "local".into(),
                wss_host: "127.0.0.1".into(),
                port: tls_port as u32,
                spki_pin_sha256: pin.into(),
                allow_plaintext: false,
            }],
            cmd_signing_keys: vec![],
        };
        sign_envelope(&root_sk, "root", DOMAIN_POP_MANIFEST, m.encode_to_vec())
    };

    // 1. Live RTT probe: pass with extra CA + matching pin; fail with wrong pin; fail without extra CA
    let ok_rtt = probe_single_pop_sample_with_extra_root(
        "127.0.0.1",
        tls_port,
        true,
        Some(&leaf_pin),
        Some(&ca_der),
        Duration::from_secs(2),
    )
    .await;
    assert!(ok_rtt.is_some(), "expected TLS+SPKI RTT probe to succeed");

    let bad_pin_rtt = probe_single_pop_sample_with_extra_root(
        "127.0.0.1",
        tls_port,
        true,
        Some(wrong_pin),
        Some(&ca_der),
        Duration::from_secs(2),
    )
    .await;
    assert!(bad_pin_rtt.is_none(), "expected SPKI mismatch RTT probe to fail");

    let no_ca_rtt = probe_single_pop_sample_with_extra_root(
        "127.0.0.1",
        tls_port,
        true,
        Some(&leaf_pin),
        None,
        Duration::from_secs(2),
    )
    .await;
    assert!(no_ca_rtt.is_none(), "expected untrusted CA RTT probe to fail WebPKI");

    // 2. Live start_sidecar over wss:// with WebPKI + SPKI pinning
    let tmp_base = std::env::temp_dir().join(format!("hermes-tls-l3-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp_base);
    let sidecar_id = Arc::new(SidecarIdentity::generate());

    // 2a. Valid pin + trusted test CA -> Authenticated
    let store_ok = Arc::new(SidecarStateStore::new(tmp_base.join("ok")).unwrap());
    let handle_ok = start_sidecar_with_extra_root(
        SidecarConfig {
            instance_id: "inst-tls-l3".into(),
            pop_ws_url: wss_url.clone(),
            pop_ticket: b"tls-ticket".to_vec(),
            gateway_addr: gw_addr,
            identity: Arc::clone(&sidecar_id),
            state_store: store_ok,
            root_verifying_key: root_sk.verifying_key(),
            initial_manifest: Some(make_manifest(&leaf_pin)),
            control_plane_url: None,
            gateway_token: None,
        },
        Some(ca_der.clone()),
    )
    .await
    .expect("wss start_sidecar with valid CA+SPKI must succeed");
    let mut ev_ok = handle_ok.take_events_rx().unwrap();
    match tokio::time::timeout(Duration::from_secs(3), ev_ok.recv())
        .await
        .unwrap()
        .unwrap()
    {
        SidecarEvent::Authenticated { pop_id } => assert_eq!(pop_id, "pop-tls-1"),
        other => panic!("expected Authenticated, got {other:?}"),
    }
    handle_ok.shutdown();

    // 2b. Wrong SPKI pin -> rejected
    let store_bad_pin = Arc::new(SidecarStateStore::new(tmp_base.join("badpin")).unwrap());
    let res_bad_pin = start_sidecar_with_extra_root(
        SidecarConfig {
            instance_id: "inst-tls-l3".into(),
            pop_ws_url: wss_url.clone(),
            pop_ticket: b"tls-ticket".to_vec(),
            gateway_addr: gw_addr,
            identity: Arc::clone(&sidecar_id),
            state_store: store_bad_pin,
            root_verifying_key: root_sk.verifying_key(),
            initial_manifest: Some(make_manifest(wrong_pin)),
            control_plane_url: None,
            gateway_token: None,
        },
        Some(ca_der),
    )
    .await;
    assert!(res_bad_pin.is_err(), "wss start_sidecar with wrong SPKI pin must fail");

    // 2c. Valid SPKI pin but missing CA root -> WebPKI rejects
    let store_no_ca = Arc::new(SidecarStateStore::new(tmp_base.join("noca")).unwrap());
    let res_no_ca = start_sidecar_with_extra_root(
        SidecarConfig {
            instance_id: "inst-tls-l3".into(),
            pop_ws_url: wss_url,
            pop_ticket: b"tls-ticket".to_vec(),
            gateway_addr: gw_addr,
            identity: sidecar_id,
            state_store: store_no_ca,
            root_verifying_key: root_sk.verifying_key(),
            initial_manifest: Some(make_manifest(&leaf_pin)),
            control_plane_url: None,
            gateway_token: None,
        },
        None,
    )
    .await;
    assert!(res_no_ca.is_err(), "wss start_sidecar without trusted CA must fail WebPKI");

    let _ = std::fs::remove_dir_all(&tmp_base);
}

async fn spawn_p1_mock_gw() -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let jh = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                let _ = sock.read(&mut buf).await;
                let body = r#"{"ok":true,"auth_required":true,"version":"0.24.0","install_id":"gw-p1-sup"}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });
    (addr, jh)
}

async fn spawn_p1_mock_cp(
    primary_pop_id: Arc<std::sync::Mutex<String>>,
    manifest_env: SignedEnvelope,
) -> (
    String,
    Arc<std::sync::atomic::AtomicUsize>,
    tokio::sync::oneshot::Sender<()>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let assign_hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let hits_clone = Arc::clone(&assign_hits);
    let manifest_b64 = encode_base64(&manifest_env.encode_to_vec());
    let (stop_tx, mut stop_rx) = tokio::sync::oneshot::channel::<()>();

    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut stop_rx => break,
                accepted = listener.accept() => {
                    let Ok((mut sock, _)) = accepted else { break; };
                    let pop_id = primary_pop_id.lock().unwrap().clone();
                    let m_b64 = manifest_b64.clone();
                    let hits = Arc::clone(&hits_clone);
                    tokio::spawn(async move {
                        let mut buf = [0u8; 4096];
                        let n = sock.read(&mut buf).await.unwrap_or(0);
                        let req_str = String::from_utf8_lossy(&buf[..n]);
                        let first_line = req_str.lines().next().unwrap_or("");
                        let json_body = if first_line.contains("/v1/scheduler/assign") {
                            hits.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                            serde_json::json!({
                                "primaryPop": { "popId": pop_id },
                                "popTicketB64": encode_base64(b"p1-ticket"),
                                "popManifestB64": m_b64,
                            })
                            .to_string()
                        } else if first_line.contains("/devices") {
                            serde_json::json!({ "devices": [] }).to_string()
                        } else if first_line.contains("/v1/pops/manifest") {
                            serde_json::json!({ "popManifestB64": m_b64 }).to_string()
                        } else {
                            serde_json::json!({ "ok": true }).to_string()
                        };
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            json_body.len(),
                            json_body
                        );
                        let _ = sock.write_all(resp.as_bytes()).await;
                    });
                }
            }
        }
    });
    (format!("http://{addr}"), assign_hits, stop_tx)
}

#[tokio::test]
async fn tc_plug_p1_01_terminal_close_codes_stop_supervisor_loop() {
    use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;
    use tokio_tungstenite::tungstenite::protocol::CloseFrame;

    let (gw_addr, gw_jh) = spawn_p1_mock_gw().await;
    let root_sk = SigningKey::from_bytes(&[0x61u8; 32]);
    let sidecar_id = Arc::new(SidecarIdentity::generate());

    for (idx, code) in [4009u16, 4003u16, 4010u16, 1011u16].iter().enumerate() {
        let code_val = *code;
        let pop_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let pop_port = pop_listener.local_addr().unwrap().port();
        let pop_id = format!("pop-term-{code_val}");
        let pop_id_srv = pop_id.clone();

        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = pop_listener.accept().await else {
                    break;
                };
                let pid = pop_id_srv.clone();
                tokio::spawn(async move {
                    let Ok(mut ws) = tokio_tungstenite::accept_async(stream).await else {
                        return;
                    };
                    if let Some(Ok(WsMessage::Binary(_))) = ws.next().await {
                        let ack = TunnelFrame {
                            version: 1,
                            client_id: String::new(),
                            transport_epoch: 0,
                            body: Some(Body::AuthAck(AuthAck {
                                ok: true,
                                pop_id: pid,
                                error_code: String::new(),
                            })),
                        };
                        let _ = ws.send(WsMessage::Binary(ack.encode_to_vec())).await;
                        tokio::time::sleep(Duration::from_millis(60)).await;
                        let _ = ws
                            .send(WsMessage::Close(Some(CloseFrame {
                                code: CloseCode::from(code_val),
                                reason: "P1_TEST_CLOSE".into(),
                            })))
                            .await;
                    }
                });
            }
        });

        let manifest = PopManifest {
            manifest_version: 1,
            issued_at_ms: now_ms() - 1000,
            expires_at_ms: now_ms() + 600_000,
            pops: vec![PopEndpoint {
                pop_id: pop_id.clone(),
                region_id: "local".into(),
                wss_host: "127.0.0.1".into(),
                port: pop_port as u32,
                spki_pin_sha256: String::new(),
            allow_plaintext: false,
            }],
            cmd_signing_keys: vec![],
        };
        let manifest_env =
            sign_envelope(&root_sk, "root", DOMAIN_POP_MANIFEST, manifest.encode_to_vec());
        let (cp_url, assign_hits, stop_cp) = spawn_p1_mock_cp(
            Arc::new(std::sync::Mutex::new(pop_id)),
            manifest_env.clone(),
        )
        .await;

        let dir = std::env::temp_dir().join(format!(
            "hermes-plug-p1-01-{}-{idx}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let state_store = Arc::new(SidecarStateStore::new(&dir).unwrap());
        let sup = start_sidecar_supervisor(SidecarSupervisorConfig {
            instance_id: format!("inst-p1-term-{code_val}"),
            control_plane_url: cp_url,
            gateway_token: Some("tok".into()),
            gateway_addr: gw_addr,
            identity: Arc::clone(&sidecar_id),
            state_store,
            root_verifying_key: root_sk.verifying_key(),
            initial_manifest: manifest_env,
            heartbeat_interval_ms: 0,
            blackhole_timeout_ms: 0,
            preferred_pop_id: None,
            preferred_region: None,
        })
        .await
        .unwrap();

        if code_val == 1011 {
            tokio::time::sleep(Duration::from_millis(900)).await;
            assert!(
                assign_hits.load(std::sync::atomic::Ordering::SeqCst) >= 2,
                "transient close 1011 must continue failover assign retries"
            );
        } else {
            tokio::time::sleep(Duration::from_millis(1000)).await;
            assert_eq!(
                assign_hits.load(std::sync::atomic::Ordering::SeqCst),
                1,
                "terminal close {code_val} must stop supervisor without extra /v1/scheduler/assign"
            );
        }
        sup.shutdown();
        let _ = stop_cp.send(());
        let _ = std::fs::remove_dir_all(&dir);
    }

    gw_jh.abort();
}

#[tokio::test]
async fn tc_plug_p1_02_signed_migrate_force_reconnect_and_cmd_epoch_persistence() {
    let (gw_addr, gw_jh) = spawn_p1_mock_gw().await;
    let root_sk = SigningKey::from_bytes(&[0x62u8; 32]);
    let cmd_sk = SigningKey::from_bytes(&[0x63u8; 32]);
    let sidecar_id = Arc::new(SidecarIdentity::generate());
    let instance_id = "inst-p1-cmd-epoch";

    let pop1_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let pop1_port = pop1_listener.local_addr().unwrap().port();
    let pop2_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let pop2_port = pop2_listener.local_addr().unwrap().port();

    let (pop1_tx_slot, mut pop1_ws_notify) =
        tokio::sync::mpsc::unbounded_channel::<tokio::sync::mpsc::UnboundedSender<Vec<u8>>>();
    let pop2_conns = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let pop2_conns_srv = Arc::clone(&pop2_conns);

    tokio::spawn(async move {
        while let Ok((stream, _)) = pop1_listener.accept().await {
            let slot = pop1_tx_slot.clone();
            tokio::spawn(async move {
                let Ok(mut ws) = tokio_tungstenite::accept_async(stream).await else {
                    return;
                };
                if let Some(Ok(WsMessage::Binary(_))) = ws.next().await {
                    let ack = TunnelFrame {
                        version: 1,
                        client_id: String::new(),
                        transport_epoch: 0,
                        body: Some(Body::AuthAck(AuthAck {
                            ok: true,
                            pop_id: "pop-p1-1".into(),
                            error_code: String::new(),
                        })),
                    };
                    let _ = ws.send(WsMessage::Binary(ack.encode_to_vec())).await;
                    let (out_tx, mut out_rx) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();
                    let _ = slot.send(out_tx);
                    loop {
                        tokio::select! {
                            Some(bytes) = out_rx.recv() => {
                                if ws.send(WsMessage::Binary(bytes)).await.is_err() {
                                    break;
                                }
                            }
                            in_msg = ws.next() => {
                                match in_msg {
                                    Some(Ok(WsMessage::Binary(_))) | Some(Ok(WsMessage::Ping(_))) => {}
                                    _ => break,
                                }
                            }
                        }
                    }
                }
            });
        }
    });

    tokio::spawn(async move {
        while let Ok((stream, _)) = pop2_listener.accept().await {
            let cnt = Arc::clone(&pop2_conns_srv);
            tokio::spawn(async move {
                let Ok(mut ws) = tokio_tungstenite::accept_async(stream).await else {
                    return;
                };
                if let Some(Ok(WsMessage::Binary(_))) = ws.next().await {
                    cnt.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    let ack = TunnelFrame {
                        version: 1,
                        client_id: String::new(),
                        transport_epoch: 0,
                        body: Some(Body::AuthAck(AuthAck {
                            ok: true,
                            pop_id: "pop-p1-2".into(),
                            error_code: String::new(),
                        })),
                    };
                    let _ = ws.send(WsMessage::Binary(ack.encode_to_vec())).await;
                    while let Some(Ok(_)) = ws.next().await {}
                }
            });
        }
    });

    let manifest = PopManifest {
        manifest_version: 1,
        issued_at_ms: now_ms() - 1000,
        expires_at_ms: now_ms() + 600_000,
        pops: vec![
            PopEndpoint {
                pop_id: "pop-p1-1".into(),
                region_id: "local".into(),
                wss_host: "127.0.0.1".into(),
                port: pop1_port as u32,
                spki_pin_sha256: String::new(),
            allow_plaintext: false,
            },
            PopEndpoint {
                pop_id: "pop-p1-2".into(),
                region_id: "local".into(),
                wss_host: "127.0.0.1".into(),
                port: pop2_port as u32,
                spki_pin_sha256: String::new(),
            allow_plaintext: false,
            },
        ],
        cmd_signing_keys: vec![DelegatedSigningKey {
            key_id: "kms-1".into(),
            ed25519_pub_key: cmd_sk.verifying_key().to_bytes().to_vec(),
            not_before_ms: now_ms() - 1000,
            expires_at_ms: now_ms() + 600_000,
        }],
    };
    let manifest_env =
        sign_envelope(&root_sk, "root", DOMAIN_POP_MANIFEST, manifest.encode_to_vec());
    let assigned_pop = Arc::new(std::sync::Mutex::new("pop-p1-1".to_string()));
    let (cp_url, assign_hits, stop_cp) =
        spawn_p1_mock_cp(Arc::clone(&assigned_pop), manifest_env.clone()).await;

    let dir = std::env::temp_dir().join(format!("hermes-plug-p1-02-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let state_store = Arc::new(SidecarStateStore::new(&dir).unwrap());

    let sup1 = start_sidecar_supervisor(SidecarSupervisorConfig {
        instance_id: instance_id.into(),
        control_plane_url: cp_url.clone(),
        gateway_token: Some("tok".into()),
        gateway_addr: gw_addr,
        identity: Arc::clone(&sidecar_id),
        state_store: Arc::clone(&state_store),
        root_verifying_key: root_sk.verifying_key(),
        initial_manifest: manifest_env.clone(),
        heartbeat_interval_ms: 0,
        blackhole_timeout_ms: 0,
        preferred_pop_id: None,
        preferred_region: None,
    })
    .await
    .unwrap();

    let push_to_pop1 = pop1_ws_notify.recv().await.unwrap();
    let make_cmd_frame = |cmd_epoch: u64, command: Command| {
        let now = now_ms();
        let env = sign_envelope(
            &cmd_sk,
            "kms-1",
            DOMAIN_CONTROL_CMD,
            ControlCommand {
                instance_id: instance_id.into(),
                gw_pub_key: sidecar_id.noise_static_pub_bytes().to_vec(),
                cmd_epoch,
                issued_at_ms: now - 500,
                expires_at_ms: now + 60_000,
                command: Some(command),
            }
            .encode_to_vec(),
        );
        TunnelFrame {
            version: 1,
            client_id: String::new(),
            transport_epoch: 0,
            body: Some(Body::CmdEnvelope(env)),
        }
        .encode_to_vec()
    };

    // 1. ForceReconnect (cmd_epoch=5) keeps assigned_pop on pop-p1-1 after extra assign
    let _ = push_to_pop1.send(make_cmd_frame(
        5,
        Command::ForceReconnect(CmdForceReconnect {
            jitter_max_ms: 0,
            reason: "rebalance_probe".into(),
        }),
    ));
    let push_after_fr = tokio::time::timeout(Duration::from_secs(4), pop1_ws_notify.recv())
        .await
        .unwrap()
        .unwrap();
    assert!(assign_hits.load(std::sync::atomic::Ordering::SeqCst) >= 2);
    assert_eq!(state_store.load_anti_rollback().unwrap().last_applied_cmd_epoch, 5);

    // 2. MigratePop (cmd_epoch=6) switches Make-Before-Break to pop-p1-2
    *assigned_pop.lock().unwrap() = "pop-p1-2".into();
    let _ = push_after_fr.send(make_cmd_frame(
        6,
        Command::MigratePop(CmdMigratePop {
            target_pop_id: "pop-p1-2".into(),
            deadline_sec: 0,
            jitter_max_ms: 0,
            reason: "drain".into(),
        }),
    ));
    let deadline = tokio::time::Instant::now() + Duration::from_secs(4);
    while pop2_conns.load(std::sync::atomic::Ordering::SeqCst) == 0
        && tokio::time::Instant::now() < deadline
    {
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(pop2_conns.load(std::sync::atomic::Ordering::SeqCst) >= 1);
    assert_eq!(state_store.load_anti_rollback().unwrap().last_applied_cmd_epoch, 6);
    sup1.shutdown();
    drop(stop_cp);

    // 3. Restart supervisor against SAME state_store -> replayed cmd_epoch=6 rejected, cmd_epoch=7 accepted
    *assigned_pop.lock().unwrap() = "pop-p1-1".into();
    let (cp_url2, assign_hits2, stop_cp2) =
        spawn_p1_mock_cp(Arc::clone(&assigned_pop), manifest_env.clone()).await;
    let sup2 = start_sidecar_supervisor(SidecarSupervisorConfig {
        instance_id: instance_id.into(),
        control_plane_url: cp_url2,
        gateway_token: Some("tok".into()),
        gateway_addr: gw_addr,
        identity: Arc::clone(&sidecar_id),
        state_store: Arc::clone(&state_store),
        root_verifying_key: root_sk.verifying_key(),
        initial_manifest: manifest_env,
        heartbeat_interval_ms: 0,
        blackhole_timeout_ms: 0,
        preferred_pop_id: None,
        preferred_region: None,
    })
    .await
    .unwrap();

    let push_restarted = pop1_ws_notify.recv().await.unwrap();
    let pop2_before = pop2_conns.load(std::sync::atomic::Ordering::SeqCst);
    let _ = push_restarted.send(make_cmd_frame(
        6,
        Command::MigratePop(CmdMigratePop {
            target_pop_id: "pop-p1-2".into(),
            deadline_sec: 0,
            jitter_max_ms: 0,
            reason: "replay".into(),
        }),
    ));
    tokio::time::sleep(Duration::from_millis(250)).await;
    assert_eq!(
        pop2_conns.load(std::sync::atomic::Ordering::SeqCst),
        pop2_before,
        "replayed cmd_epoch=6 across restart must be rejected"
    );
    assert_eq!(state_store.load_anti_rollback().unwrap().last_applied_cmd_epoch, 6);

    *assigned_pop.lock().unwrap() = "pop-p1-2".into();
    let _ = push_restarted.send(make_cmd_frame(
        7,
        Command::MigratePop(CmdMigratePop {
            target_pop_id: "pop-p1-2".into(),
            deadline_sec: 0,
            jitter_max_ms: 0,
            reason: "fresh".into(),
        }),
    ));
    let deadline2 = tokio::time::Instant::now() + Duration::from_secs(4);
    while pop2_conns.load(std::sync::atomic::Ordering::SeqCst) == pop2_before
        && tokio::time::Instant::now() < deadline2
    {
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(pop2_conns.load(std::sync::atomic::Ordering::SeqCst) > pop2_before);
    assert_eq!(state_store.load_anti_rollback().unwrap().last_applied_cmd_epoch, 7);
    assert!(assign_hits2.load(std::sync::atomic::Ordering::SeqCst) >= 2);

    sup2.shutdown();
    let _ = stop_cp2.send(());
    let _ = std::fs::remove_dir_all(&dir);
    gw_jh.abort();
}

#[tokio::test]
async fn tc_sw_p1_02_sidecar_offline_catalog_and_cp_outage_isolation() {
    let (gw_addr, gw_jh) = spawn_p1_mock_gw().await;
    let root_sk = SigningKey::from_bytes(&[0x64u8; 32]);
    let sidecar_id = Arc::new(SidecarIdentity::generate());

    let pop_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let pop_port = pop_listener.local_addr().unwrap().port();
    let ping_count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let ping_srv = Arc::clone(&ping_count);

    tokio::spawn(async move {
        while let Ok((stream, _)) = pop_listener.accept().await {
            let pings = Arc::clone(&ping_srv);
            tokio::spawn(async move {
                let Ok(mut ws) = tokio_tungstenite::accept_async(stream).await else {
                    return;
                };
                if let Some(Ok(WsMessage::Binary(_))) = ws.next().await {
                    let ack = TunnelFrame {
                        version: 1,
                        client_id: String::new(),
                        transport_epoch: 0,
                        body: Some(Body::AuthAck(AuthAck {
                            ok: true,
                            pop_id: "pop-offline-1".into(),
                            error_code: String::new(),
                        })),
                    };
                    let _ = ws.send(WsMessage::Binary(ack.encode_to_vec())).await;
                    while let Some(Ok(msg)) = ws.next().await {
                        if let WsMessage::Binary(b) = msg {
                            if let Ok(tf) = TunnelFrame::decode(b.as_slice()) {
                                if let Some(Body::PingPong(mut pp)) = tf.body {
                                    pings.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                                    pp.is_pong = true;
                                    let pong = TunnelFrame {
                                        version: 1,
                                        client_id: String::new(),
                                        transport_epoch: 0,
                                        body: Some(Body::PingPong(pp)),
                                    };
                                    let _ = ws.send(WsMessage::Binary(pong.encode_to_vec())).await;
                                }
                            }
                        }
                    }
                }
            });
        }
    });

    let manifest = PopManifest {
        manifest_version: 2,
        issued_at_ms: now_ms() - 1000,
        expires_at_ms: now_ms() + 600_000,
        pops: vec![PopEndpoint {
            pop_id: "pop-offline-1".into(),
            region_id: "local".into(),
            wss_host: "127.0.0.1".into(),
            port: pop_port as u32,
            spki_pin_sha256: String::new(),
            allow_plaintext: false,
        }],
        cmd_signing_keys: vec![],
    };
    let manifest_env =
        sign_envelope(&root_sk, "root", DOMAIN_POP_MANIFEST, manifest.encode_to_vec());
    let (cp_url, _hits, stop_cp) = spawn_p1_mock_cp(
        Arc::new(std::sync::Mutex::new("pop-offline-1".into())),
        manifest_env.clone(),
    )
    .await;

    let dir = std::env::temp_dir().join(format!("hermes-sw-p1-02-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let state_store = Arc::new(SidecarStateStore::new(&dir).unwrap());
    let sup = start_sidecar_supervisor(SidecarSupervisorConfig {
        instance_id: "inst-sw-p1-02".into(),
        control_plane_url: cp_url,
        gateway_token: Some("tok".into()),
        gateway_addr: gw_addr,
        identity: Arc::clone(&sidecar_id),
        state_store: Arc::clone(&state_store),
        root_verifying_key: root_sk.verifying_key(),
        initial_manifest: manifest_env,
        heartbeat_interval_ms: 80,
        blackhole_timeout_ms: 500,
        preferred_pop_id: None,
        preferred_region: None,
    })
    .await
    .unwrap();

    // Shutdown Control Plane while tunnel is running -> dataplane PingPong stays healthy AND offline catalog verifies
    let _ = stop_cp.send(());
    tokio::time::sleep(Duration::from_millis(350)).await;
    assert!(
        ping_count.load(std::sync::atomic::Ordering::SeqCst) >= 1,
        "active POP tunnel must stay healthy when Control Plane is down"
    );

    let cached_b64 = state_store
        .load_cached_manifest()
        .unwrap()
        .expect("last_known_good_catalog.json must be persisted");
    let cached_raw = decode_base64(&cached_b64).unwrap();
    let cached_env = SignedEnvelope::decode(cached_raw.as_slice()).unwrap();
    let mut offline_tuf = TufVerifier::new(
        root_sk.verifying_key(),
        "inst-sw-p1-02".into(),
        sidecar_id.noise_static_pub_bytes(),
        state_store.load_anti_rollback().unwrap(),
    );
    let verified = offline_tuf.load_bootstrap_manifest(&cached_env, now_ms()).unwrap();
    assert_eq!(verified.manifest_version, 2);
    assert_eq!(offline_tuf.resolve_pop_ws_url("pop-offline-1").unwrap(), format!("ws://127.0.0.1:{pop_port}"));

    sup.shutdown();
    let _ = std::fs::remove_dir_all(&dir);
    gw_jh.abort();
}

#[tokio::test]
async fn supervisor_reports_terminal_stop_on_ws_4009_session_displaced() {
    use tokio_tungstenite::tungstenite::protocol::{frame::coding::CloseCode, CloseFrame};

    let gw_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let gw_addr = gw_listener.local_addr().unwrap();
    let gw_jh = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = gw_listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                let _ = stream.read(&mut buf).await;
                let body = r#"{"overall":"ok","install_id":"gw-4009"}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            });
        }
    });

    let pop_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let pop_port = pop_listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((stream, _)) = pop_listener.accept().await {
            tokio::spawn(async move {
                let Ok(mut ws) = tokio_tungstenite::accept_async(stream).await else {
                    return;
                };
                if let Some(Ok(WsMessage::Binary(_))) = ws.next().await {
                    let ack = TunnelFrame {
                        version: 1,
                        client_id: String::new(),
                        transport_epoch: 0,
                        body: Some(Body::AuthAck(AuthAck {
                            ok: true,
                            pop_id: "pop-4009-1".into(),
                            error_code: String::new(),
                        })),
                    };
                    let _ = ws.send(WsMessage::Binary(ack.encode_to_vec())).await;
                    tokio::time::sleep(Duration::from_millis(40)).await;
                    let _ = ws
                        .send(WsMessage::Close(Some(CloseFrame {
                            code: CloseCode::Library(4009),
                            reason: "SESSION_DISPLACED".into(),
                        })))
                        .await;
                }
            });
        }
    });

    let root_sk = SigningKey::from_bytes(&[71u8; 32]);
    let sidecar_id = Arc::new(SidecarIdentity::generate());
    let manifest = PopManifest {
        manifest_version: 2,
        issued_at_ms: now_ms() - 1000,
        expires_at_ms: now_ms() + 600_000,
        pops: vec![PopEndpoint {
            pop_id: "pop-4009-1".into(),
            region_id: "local".into(),
            wss_host: "127.0.0.1".into(),
            port: pop_port as u32,
            spki_pin_sha256: String::new(),
            allow_plaintext: false,
        }],
        cmd_signing_keys: vec![],
    };
    let manifest_env =
        sign_envelope(&root_sk, "root", DOMAIN_POP_MANIFEST, manifest.encode_to_vec());
    let (cp_url, _hits, stop_cp) = spawn_p1_mock_cp(
        Arc::new(std::sync::Mutex::new("pop-4009-1".into())),
        manifest_env.clone(),
    )
    .await;

    let dir = std::env::temp_dir().join(format!("hermes-4009-stop-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let state_store = Arc::new(SidecarStateStore::new(&dir).unwrap());
    let sup = start_sidecar_supervisor(SidecarSupervisorConfig {
        instance_id: "inst-4009-stop".into(),
        control_plane_url: cp_url,
        gateway_token: Some("tok".into()),
        gateway_addr: gw_addr,
        identity: Arc::clone(&sidecar_id),
        state_store,
        root_verifying_key: root_sk.verifying_key(),
        initial_manifest: manifest_env,
        heartbeat_interval_ms: 0,
        blackhole_timeout_ms: 0,
        preferred_pop_id: None,
        preferred_region: None,
    })
    .await
    .unwrap();

    let reason = tokio::time::timeout(Duration::from_secs(4), sup.wait_terminal_stop())
        .await
        .expect("supervisor should emit terminal stop within 4s")
        .expect("terminal stop reason must be Some");
    assert!(
        reason.contains("4009") && reason.contains("SESSION_DISPLACED"),
        "unexpected terminal stop reason: {reason}"
    );

    sup.shutdown();
    drop(stop_cp);
    let _ = std::fs::remove_dir_all(&dir);
    gw_jh.abort();
}

#[tokio::test]
async fn sidecar_binary_exits_on_stdin_eof_when_enabled() {
    use std::process::Stdio;

    let gw_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let gw_addr = gw_listener.local_addr().unwrap();
    let gw_jh = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = gw_listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                let _ = stream.read(&mut buf).await;
                let body = r#"{"overall":"ok","install_id":"gw-stdin-eof"}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            });
        }
    });

    let pop_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let pop_port = pop_listener.local_addr().unwrap().port();
    let pop_jh = tokio::spawn(async move {
        while let Ok((stream, _)) = pop_listener.accept().await {
            tokio::spawn(async move {
                let Ok(mut ws) = tokio_tungstenite::accept_async(stream).await else {
                    return;
                };
                if let Some(Ok(WsMessage::Binary(_))) = ws.next().await {
                    let ack = TunnelFrame {
                        version: 1,
                        client_id: String::new(),
                        transport_epoch: 0,
                        body: Some(Body::AuthAck(AuthAck {
                            ok: true,
                            pop_id: "pop-eof-1".into(),
                            error_code: String::new(),
                        })),
                    };
                    let _ = ws.send(WsMessage::Binary(ack.encode_to_vec())).await;
                    while let Some(Ok(_)) = ws.next().await {}
                }
            });
        }
    });

    let root_sk = SigningKey::from_bytes(&[73u8; 32]);
    let dir = std::env::temp_dir().join(format!("hermes-stdin-eof-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    let mut cmd = tokio::process::Command::new(env!("CARGO_BIN_EXE_hermes-flux-relay-sidecar"));
    cmd.stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .env("HERMES_RELAY_INSTANCE_ID", "inst-stdin-eof")
        .env("HERMES_GATEWAY_ADDR", gw_addr.to_string())
        .env("HERMES_RELAY_STATE_DIR", &dir)
        .env("HERMES_RELAY_ROOT_VK_HEX", hex::encode(root_sk.verifying_key().to_bytes()))
        .env("HERMES_RELAY_POP_WS_URL", format!("ws://127.0.0.1:{pop_port}"))
        .env("HERMES_RELAY_POP_TICKET_HEX", "01020304")
        .env("HERMES_RELAY_WATCH_STDIN_EOF", "1");

    let mut child = cmd.spawn().expect("spawn sidecar binary");
    // Give child time to enter wait_shutdown_signal
    tokio::time::sleep(Duration::from_millis(250)).await;
    assert!(child.try_wait().unwrap().is_none(), "sidecar should still be running while stdin is open");

    // Close stdin pipe (simulates parent crash/SIGKILL) -> sidecar must exit promptly
    drop(child.stdin.take());
    let status = tokio::time::timeout(Duration::from_secs(3), child.wait())
        .await
        .expect("sidecar binary must exit promptly on stdin EOF")
        .expect("wait child");
    assert!(status.success(), "expected clean exit on stdin EOF, got {status}");

    let _ = std::fs::remove_dir_all(&dir);
    pop_jh.abort();
    gw_jh.abort();
}

async fn spawn_dynamic_manifest_mock_cp(
    primary_pop_id: Arc<std::sync::Mutex<String>>,
    manifest_env: Arc<std::sync::Mutex<SignedEnvelope>>,
) -> (String, Arc<std::sync::atomic::AtomicUsize>, tokio::sync::oneshot::Sender<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let manifest_hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let manifest_hits_srv = Arc::clone(&manifest_hits);
    let (stop_tx, mut stop_rx) = tokio::sync::oneshot::channel::<()>();

    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut stop_rx => break,
                accepted = listener.accept() => {
                    let Ok((mut sock, _)) = accepted else { break; };
                    let pop_id = primary_pop_id.lock().unwrap().clone();
                    let m_b64 = encode_base64(&manifest_env.lock().unwrap().encode_to_vec());
                    let m_hits = Arc::clone(&manifest_hits_srv);
                    tokio::spawn(async move {
                        let mut buf = [0u8; 4096];
                        let n = sock.read(&mut buf).await.unwrap_or(0);
                        let req_str = String::from_utf8_lossy(&buf[..n]);
                        let first_line = req_str.lines().next().unwrap_or("");
                        let json_body = if first_line.contains("/v1/scheduler/assign") {
                            serde_json::json!({
                                "primaryPop": { "popId": pop_id },
                                "popTicketB64": encode_base64(b"dyn-ticket"),
                                "popManifestB64": m_b64,
                            })
                            .to_string()
                        } else if first_line.contains("/devices") {
                            serde_json::json!({ "devices": [] }).to_string()
                        } else if first_line.contains("/v1/pops/manifest") {
                            m_hits.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                            serde_json::json!({ "popManifestB64": m_b64 }).to_string()
                        } else {
                            serde_json::json!({ "ok": true }).to_string()
                        };
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            json_body.len(),
                            json_body
                        );
                        let _ = sock.write_all(resp.as_bytes()).await;
                    });
                }
            }
        }
    });
    (format!("http://{addr}"), manifest_hits, stop_tx)
}

fn build_signed_manifest_env(
    root_sk: &SigningKey,
    cmd_sk: &SigningKey,
    manifest_version: u64,
    pops: Vec<PopEndpoint>,
) -> SignedEnvelope {
    let now = now_ms();
    let manifest = PopManifest {
        manifest_version,
        issued_at_ms: now - 1000,
        expires_at_ms: now + 600_000,
        pops,
        cmd_signing_keys: vec![DelegatedSigningKey {
            key_id: "kms-1".into(),
            ed25519_pub_key: cmd_sk.verifying_key().to_bytes().to_vec(),
            not_before_ms: now - 1000,
            expires_at_ms: now + 600_000,
        }],
    };
    sign_envelope(root_sk, "root", DOMAIN_POP_MANIFEST, manifest.encode_to_vec())
}

#[tokio::test]
async fn tc_manifest_refresh_on_untrusted_migrate_pop() {
    let (gw_addr, gw_jh) = spawn_p1_mock_gw().await;
    let root_sk = SigningKey::from_bytes(&[0x71u8; 32]);
    let cmd_sk = SigningKey::from_bytes(&[0x72u8; 32]);
    let sidecar_id = Arc::new(SidecarIdentity::generate());
    let instance_id = "inst-mf-refresh-1";

    let pop1_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let pop1_port = pop1_listener.local_addr().unwrap().port();
    let pop2_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let pop2_port = pop2_listener.local_addr().unwrap().port();

    let (pop1_ws_tx, mut pop1_ws_rx) = tokio::sync::mpsc::unbounded_channel::<tokio::sync::mpsc::UnboundedSender<Vec<u8>>>();
    tokio::spawn(async move {
        while let Ok((stream, _)) = pop1_listener.accept().await {
            let notify = pop1_ws_tx.clone();
            tokio::spawn(async move {
                let Ok(mut ws) = tokio_tungstenite::accept_async(stream).await else { return; };
                if let Some(Ok(WsMessage::Binary(_))) = ws.next().await {
                    let ack = TunnelFrame {
                        version: 1,
                        client_id: String::new(),
                        transport_epoch: 0,
                        body: Some(Body::AuthAck(AuthAck { ok: true, pop_id: "pop-1".into(), error_code: String::new() })),
                    };
                    let _ = ws.send(WsMessage::Binary(ack.encode_to_vec())).await;
                    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();
                    let _ = notify.send(tx);
                    loop {
                        tokio::select! {
                            out = rx.recv() => match out {
                                Some(b) => { if ws.send(WsMessage::Binary(b)).await.is_err() { break; } }
                                None => break,
                            },
                            inc = ws.next() => match inc {
                                Some(Ok(WsMessage::Binary(_))) | Some(Ok(WsMessage::Ping(_))) => {}
                                _ => break,
                            }
                        }
                    }
                }
            });
        }
    });

    let pop2_conns = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let pop2_conns_srv = Arc::clone(&pop2_conns);
    let (pop2_ws_tx, mut pop2_ws_rx) = tokio::sync::mpsc::unbounded_channel::<tokio::sync::mpsc::UnboundedSender<Vec<u8>>>();
    tokio::spawn(async move {
        while let Ok((stream, _)) = pop2_listener.accept().await {
            let cnt = Arc::clone(&pop2_conns_srv);
            let notify = pop2_ws_tx.clone();
            tokio::spawn(async move {
                let Ok(mut ws) = tokio_tungstenite::accept_async(stream).await else { return; };
                if let Some(Ok(WsMessage::Binary(_))) = ws.next().await {
                    cnt.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    let ack = TunnelFrame {
                        version: 1,
                        client_id: String::new(),
                        transport_epoch: 0,
                        body: Some(Body::AuthAck(AuthAck { ok: true, pop_id: "pop-2".into(), error_code: String::new() })),
                    };
                    let _ = ws.send(WsMessage::Binary(ack.encode_to_vec())).await;
                    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();
                    let _ = notify.send(tx);
                    loop {
                        tokio::select! {
                            out = rx.recv() => match out {
                                Some(b) => { if ws.send(WsMessage::Binary(b)).await.is_err() { break; } }
                                None => break,
                            },
                            inc = ws.next() => match inc {
                                Some(Ok(WsMessage::Binary(_))) | Some(Ok(WsMessage::Ping(_))) => {}
                                _ => break,
                            }
                        }
                    }
                }
            });
        }
    });

    let pop1_ep = PopEndpoint {
        pop_id: "pop-1".into(),
        region_id: "cn-east".into(),
        wss_host: "127.0.0.1".into(),
        port: pop1_port as u32,
        spki_pin_sha256: String::new(),
        allow_plaintext: false,
    };
    let pop2_ep = PopEndpoint {
        pop_id: "pop-2".into(),
        region_id: "cn-east".into(),
        wss_host: "127.0.0.1".into(),
        port: pop2_port as u32,
        spki_pin_sha256: String::new(),
        allow_plaintext: true,
    };
    let env_v10 = build_signed_manifest_env(&root_sk, &cmd_sk, 10, vec![pop1_ep.clone()]);
    let env_v11 = build_signed_manifest_env(&root_sk, &cmd_sk, 11, vec![pop1_ep, pop2_ep]);

    let assigned_pop = Arc::new(std::sync::Mutex::new("pop-1".to_string()));
    let served_manifest = Arc::new(std::sync::Mutex::new(env_v10.clone()));
    let (cp_url, _manifest_hits, stop_cp) = spawn_dynamic_manifest_mock_cp(Arc::clone(&assigned_pop), Arc::clone(&served_manifest)).await;

    let dir = std::env::temp_dir().join(format!("hermes-mf-refresh-1-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let state_store = Arc::new(SidecarStateStore::new(&dir).unwrap());

    let sup = start_sidecar_supervisor(SidecarSupervisorConfig {
        instance_id: instance_id.into(),
        control_plane_url: cp_url,
        gateway_token: Some("tok".into()),
        gateway_addr: gw_addr,
        identity: Arc::clone(&sidecar_id),
        state_store: Arc::clone(&state_store),
        root_verifying_key: root_sk.verifying_key(),
        initial_manifest: env_v10,
        heartbeat_interval_ms: 0,
        blackhole_timeout_ms: 0,
        preferred_pop_id: None,
        preferred_region: None,
    })
    .await
    .unwrap();

    let push_to_pop1 = tokio::time::timeout(Duration::from_secs(4), pop1_ws_rx.recv()).await.unwrap().unwrap();

    // Update CP manifest to v11 (adds pop-2) and push single CMD_MIGRATE_POP -> pop-2
    *served_manifest.lock().unwrap() = env_v11;
    *assigned_pop.lock().unwrap() = "pop-2".into();
    let now = now_ms();
    let cmd_frame = |epoch: u64| {
        let env = sign_envelope(
            &cmd_sk,
            "kms-1",
            DOMAIN_CONTROL_CMD,
            ControlCommand {
                instance_id: instance_id.into(),
                gw_pub_key: sidecar_id.noise_static_pub_bytes().to_vec(),
                cmd_epoch: epoch,
                issued_at_ms: now - 500,
                expires_at_ms: now + 60_000,
                command: Some(Command::MigratePop(CmdMigratePop {
                    target_pop_id: "pop-2".into(),
                    deadline_sec: 0,
                    jitter_max_ms: 0,
                    reason: "admin_manual_migrate".into(),
                })),
            }
            .encode_to_vec(),
        );
        TunnelFrame {
            version: 1,
            client_id: String::new(),
            transport_epoch: 0,
            body: Some(Body::CmdEnvelope(env)),
        }
        .encode_to_vec()
    };
    let _ = push_to_pop1.send(cmd_frame(10));

    let deadline = tokio::time::Instant::now() + Duration::from_secs(4);
    while pop2_conns.load(std::sync::atomic::Ordering::SeqCst) == 0 && tokio::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(40)).await;
    }
    assert_eq!(pop2_conns.load(std::sync::atomic::Ordering::SeqCst), 1, "expected 1-shot migration to pop-2 after auto manifest refresh");
    let ar = state_store.load_anti_rollback().unwrap();
    assert_eq!(ar.manifest_version, 11);
    assert_eq!(ar.last_applied_cmd_epoch, 10);

    // Replayed cmd_epoch=10 sent on the ACTIVE pop-2 socket must NOT trigger a second migration
    let push_to_pop2 = tokio::time::timeout(Duration::from_secs(4), pop2_ws_rx.recv()).await.unwrap().unwrap();
    push_to_pop2.send(cmd_frame(10)).expect("send replay on active pop-2 socket");
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert_eq!(pop2_conns.load(std::sync::atomic::Ordering::SeqCst), 1);

    sup.shutdown();
    let _ = stop_cp.send(());
    let _ = std::fs::remove_dir_all(&dir);
    gw_jh.abort();
}

#[tokio::test]
async fn tc_manifest_refresh_rejects_unlisted_or_forged_migrate_pop() {
    let (gw_addr, gw_jh) = spawn_p1_mock_gw().await;
    let root_sk = SigningKey::from_bytes(&[0x73u8; 32]);
    let forged_root_sk = SigningKey::from_bytes(&[0x74u8; 32]);
    let cmd_sk = SigningKey::from_bytes(&[0x75u8; 32]);
    let sidecar_id = Arc::new(SidecarIdentity::generate());
    let instance_id = "inst-mf-reject-1";

    let pop1_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let pop1_port = pop1_listener.local_addr().unwrap().port();
    let (pop1_ws_tx, mut pop1_ws_rx) = tokio::sync::mpsc::unbounded_channel::<tokio::sync::mpsc::UnboundedSender<Vec<u8>>>();
    tokio::spawn(async move {
        while let Ok((stream, _)) = pop1_listener.accept().await {
            let notify = pop1_ws_tx.clone();
            tokio::spawn(async move {
                let Ok(mut ws) = tokio_tungstenite::accept_async(stream).await else { return; };
                if let Some(Ok(WsMessage::Binary(_))) = ws.next().await {
                    let ack = TunnelFrame {
                        version: 1,
                        client_id: String::new(),
                        transport_epoch: 0,
                        body: Some(Body::AuthAck(AuthAck { ok: true, pop_id: "pop-1".into(), error_code: String::new() })),
                    };
                    let _ = ws.send(WsMessage::Binary(ack.encode_to_vec())).await;
                    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();
                    let _ = notify.send(tx);
                    loop {
                        tokio::select! {
                            out = rx.recv() => match out {
                                Some(b) => { if ws.send(WsMessage::Binary(b)).await.is_err() { break; } }
                                None => break,
                            },
                            inc = ws.next() => match inc {
                                Some(Ok(WsMessage::Binary(_))) | Some(Ok(WsMessage::Ping(_))) => {}
                                _ => break,
                            }
                        }
                    }
                }
            });
        }
    });

    let pop1_ep = PopEndpoint {
        pop_id: "pop-1".into(),
        region_id: "cn-east".into(),
        wss_host: "127.0.0.1".into(),
        port: pop1_port as u32,
        spki_pin_sha256: String::new(),
        allow_plaintext: false,
    };
    let evil_ep = PopEndpoint {
        pop_id: "pop-evil".into(),
        region_id: "cn-east".into(),
        wss_host: "127.0.0.1".into(),
        port: 19999,
        spki_pin_sha256: String::new(),
        allow_plaintext: true,
    };
    let env_v10 = build_signed_manifest_env(&root_sk, &cmd_sk, 10, vec![pop1_ep.clone()]);
    let env_v11_still_missing = build_signed_manifest_env(&root_sk, &cmd_sk, 11, vec![pop1_ep.clone()]);
    let env_v12_forged = build_signed_manifest_env(&forged_root_sk, &cmd_sk, 12, vec![pop1_ep, evil_ep]);

    let assigned_pop = Arc::new(std::sync::Mutex::new("pop-1".to_string()));
    let served_manifest = Arc::new(std::sync::Mutex::new(env_v10.clone()));
    let (cp_url, manifest_hits, stop_cp) = spawn_dynamic_manifest_mock_cp(assigned_pop, Arc::clone(&served_manifest)).await;

    let dir = std::env::temp_dir().join(format!("hermes-mf-reject-1-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let state_store = Arc::new(SidecarStateStore::new(&dir).unwrap());

    let sup = start_sidecar_supervisor_with_options(
        SidecarSupervisorConfig {
            instance_id: instance_id.into(),
            control_plane_url: cp_url,
            gateway_token: Some("tok".into()),
            gateway_addr: gw_addr,
            identity: Arc::clone(&sidecar_id),
            state_store: Arc::clone(&state_store),
            root_verifying_key: root_sk.verifying_key(),
            initial_manifest: env_v10,
            heartbeat_interval_ms: 0,
            blackhole_timeout_ms: 0,
            preferred_pop_id: None,
            preferred_region: None,
        },
        SupervisorOptions {
            manifest_refresh_interval: Some(Duration::from_secs(60)),
            unknown_pop_refresh_cooldown: Some(Duration::ZERO),
            ..Default::default()
        },
    )
    .await
    .unwrap();

    let push_to_pop1 = tokio::time::timeout(Duration::from_secs(4), pop1_ws_rx.recv()).await.unwrap().unwrap();
    let send_evil_migrate = |epoch: u64| {
        let now = now_ms();
        let env = sign_envelope(
            &cmd_sk,
            "kms-1",
            DOMAIN_CONTROL_CMD,
            ControlCommand {
                instance_id: instance_id.into(),
                gw_pub_key: sidecar_id.noise_static_pub_bytes().to_vec(),
                cmd_epoch: epoch,
                issued_at_ms: now - 500,
                expires_at_ms: now + 60_000,
                command: Some(Command::MigratePop(CmdMigratePop {
                    target_pop_id: "pop-evil".into(),
                    deadline_sec: 0,
                    jitter_max_ms: 0,
                    reason: "evil".into(),
                })),
            }
            .encode_to_vec(),
        );
        let _ = push_to_pop1.send(
            TunnelFrame {
                version: 1,
                client_id: String::new(),
                transport_epoch: 0,
                body: Some(Body::CmdEnvelope(env)),
            }
            .encode_to_vec(),
        );
    };

    // Case A: valid v11 manifest still lacks pop-evil -> manifest upgrades to 11, command rejected
    *served_manifest.lock().unwrap() = env_v11_still_missing;
    send_evil_migrate(11);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while state_store.load_anti_rollback().unwrap().manifest_version < 11 && tokio::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(40)).await;
    }
    assert_eq!(state_store.load_anti_rollback().unwrap().manifest_version, 11);
    assert_eq!(state_store.load_anti_rollback().unwrap().last_applied_cmd_epoch, 0);

    // Case B: forged v12 manifest with wrong root key containing pop-evil -> wait until fetch actually happened, then assert fail-closed
    let hits_before_forged = manifest_hits.load(std::sync::atomic::Ordering::SeqCst);
    *served_manifest.lock().unwrap() = env_v12_forged;
    send_evil_migrate(12);
    let deadline_forged = tokio::time::Instant::now() + Duration::from_secs(3);
    while manifest_hits.load(std::sync::atomic::Ordering::SeqCst) <= hits_before_forged
        && tokio::time::Instant::now() < deadline_forged
    {
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
    assert!(manifest_hits.load(std::sync::atomic::Ordering::SeqCst) > hits_before_forged);
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(state_store.load_anti_rollback().unwrap().manifest_version, 11);
    assert_eq!(state_store.load_anti_rollback().unwrap().last_applied_cmd_epoch, 0);

    sup.shutdown();
    let _ = stop_cp.send(());
    let _ = std::fs::remove_dir_all(&dir);
    gw_jh.abort();
}

#[tokio::test]
async fn tc_periodic_manifest_refresh_updates_catalog_while_connected() {
    let (gw_addr, gw_jh) = spawn_p1_mock_gw().await;
    let root_sk = SigningKey::from_bytes(&[0x76u8; 32]);
    let cmd_sk = SigningKey::from_bytes(&[0x77u8; 32]);
    let sidecar_id = Arc::new(SidecarIdentity::generate());

    let pop1_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let pop1_port = pop1_listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((stream, _)) = pop1_listener.accept().await {
            tokio::spawn(async move {
                let Ok(mut ws) = tokio_tungstenite::accept_async(stream).await else { return; };
                if let Some(Ok(WsMessage::Binary(_))) = ws.next().await {
                    let ack = TunnelFrame {
                        version: 1,
                        client_id: String::new(),
                        transport_epoch: 0,
                        body: Some(Body::AuthAck(AuthAck { ok: true, pop_id: "pop-1".into(), error_code: String::new() })),
                    };
                    let _ = ws.send(WsMessage::Binary(ack.encode_to_vec())).await;
                    while let Some(Ok(_)) = ws.next().await {}
                }
            });
        }
    });

    let pop1_ep = PopEndpoint {
        pop_id: "pop-1".into(),
        region_id: "cn-east".into(),
        wss_host: "127.0.0.1".into(),
        port: pop1_port as u32,
        spki_pin_sha256: String::new(),
        allow_plaintext: false,
    };
    let pop2_ep = PopEndpoint {
        pop_id: "pop-2".into(),
        region_id: "cn-east".into(),
        wss_host: "127.0.0.1".into(),
        port: 19998,
        spki_pin_sha256: String::new(),
        allow_plaintext: true,
    };
    let env_v10 = build_signed_manifest_env(&root_sk, &cmd_sk, 10, vec![pop1_ep.clone()]);
    let env_v12 = build_signed_manifest_env(&root_sk, &cmd_sk, 12, vec![pop1_ep, pop2_ep]);

    let assigned_pop = Arc::new(std::sync::Mutex::new("pop-1".to_string()));
    let served_manifest = Arc::new(std::sync::Mutex::new(env_v10.clone()));
    let (cp_url, _manifest_hits, stop_cp) = spawn_dynamic_manifest_mock_cp(assigned_pop, Arc::clone(&served_manifest)).await;

    let dir = std::env::temp_dir().join(format!("hermes-mf-periodic-1-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let state_store = Arc::new(SidecarStateStore::new(&dir).unwrap());

    let sup = start_sidecar_supervisor_with_options(
        SidecarSupervisorConfig {
            instance_id: "inst-mf-periodic-1".into(),
            control_plane_url: cp_url,
            gateway_token: Some("tok".into()),
            gateway_addr: gw_addr,
            identity: Arc::clone(&sidecar_id),
            state_store: Arc::clone(&state_store),
            root_verifying_key: root_sk.verifying_key(),
            initial_manifest: env_v10,
            heartbeat_interval_ms: 0,
            blackhole_timeout_ms: 0,
            preferred_pop_id: None,
            preferred_region: None,
        },
        SupervisorOptions {
            manifest_refresh_interval: Some(Duration::from_millis(80)),
            ..Default::default()
        },
    )
    .await
    .unwrap();

    let env_v12_b64 = encode_base64(&env_v12.encode_to_vec());
    *served_manifest.lock().unwrap() = env_v12;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while state_store.load_anti_rollback().unwrap().manifest_version < 12 && tokio::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
    assert_eq!(state_store.load_anti_rollback().unwrap().manifest_version, 12);
    assert_eq!(state_store.load_cached_manifest().unwrap().as_deref(), Some(env_v12_b64.as_str()));

    sup.shutdown();
    let _ = stop_cp.send(());
    let _ = std::fs::remove_dir_all(&dir);
    gw_jh.abort();
}
