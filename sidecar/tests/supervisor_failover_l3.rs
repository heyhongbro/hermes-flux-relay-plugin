use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ed25519_dalek::{Signer, SigningKey};
use futures_util::{SinkExt, StreamExt};
use hermes_flux_relay_sidecar::identity::{SidecarIdentity, SidecarStateStore};
use hermes_flux_relay_sidecar::tunnel::{
    probe_single_pop_sample_with_extra_root, start_sidecar_with_extra_root, SidecarConfig,
    SidecarEvent,
};
use hermes_relay_protocol::envelope::sign_envelope;
use hermes_relay_protocol::spki::encode_spki_pin_sha256;
use hermes_relay_protocol::wire::{tunnel_frame::Body, AuthAck, PopEndpoint, PopManifest, TunnelFrame};
use hermes_relay_protocol::DOMAIN_POP_MANIFEST;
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
