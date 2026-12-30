use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use ed25519_dalek::SigningKey;
use hermes_flux_relay_sidecar::guard::{
    probe_hermes_gateway_status, validate_http_request_path, validate_loopback_target,
    validate_ws_path, CookieJarMap,
};
use hermes_flux_relay_sidecar::identity::AntiRollbackState;
use hermes_flux_relay_sidecar::tuf::TufVerifier;
use hermes_relay_protocol::envelope::sign_envelope;
use hermes_relay_protocol::wire::{
    control_command::Command, CmdMigratePop, ControlCommand, DelegatedSigningKey, PopEndpoint,
    PopManifest,
};
use hermes_relay_protocol::{DOMAIN_CONTROL_CMD, DOMAIN_POP_MANIFEST};
use prost::Message;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

#[test]
fn l2_loopback_ssrf_and_path_allowlist_guards() {
    assert!(validate_loopback_target(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 18789)).is_ok());
    assert!(validate_loopback_target(SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 18789)).is_ok());

    for bad_ip in [
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)),
        IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)),
    ] {
        assert!(validate_loopback_target(SocketAddr::new(bad_ip, 80)).is_err());
    }

    // Exact allowlist passes
    assert!(validate_http_request_path("POST", "/auth/password-login").is_ok());
    assert!(validate_http_request_path("GET", "/api/status").is_ok());
    assert!(validate_http_request_path("POST", "/api/auth/ws-ticket").is_ok());
    assert!(validate_http_request_path("POST", "/api/gateway/restart").is_ok());
    assert!(validate_http_request_path("GET", "/api/actions/gateway-restart/status").is_ok());
    assert!(validate_http_request_path("GET", "/api/fs/download").is_ok());
    assert!(validate_http_request_path("GET", "/api/plugins/hermes-flux-relay/status").is_ok());
    assert!(validate_ws_path("/api/ws").is_ok());

    // Traversal, smuggling, wrong methods, and /auth/* wildcard blocked
    for (method, path) in [
        ("GET", "/auth/password-login"),
        ("POST", "/auth/other"),
        ("GET", "/auth/oauth/callback"),
        ("POST", "/api/gateway/../restart"),
        ("GET", "/api/ws"), // must use WS_TUNNEL, not HTTP_REQ
        ("GET", "/api/../etc/passwd"),
        ("GET", "/api/%2e%2e/secret"),
        ("GET", "/api/%2E%2E/secret"),
        ("GET", "/api/%2fetc/passwd"),
        ("GET", "/api/%5csecret"),
        ("GET", "/api/foo\\bar"),
        ("GET", "//evil.com/api/status"),
        ("GET", "/api//status"),
        ("POST", "/api//status"),
        ("GET", "/api//ws"),
        ("GET", "/api/%77s"),
        ("POST", "/api/statu%73"),
        ("GET", "/api/auth/ws-ticke%74"),
        ("GET", "/api/ws/"),
        ("GET", "/api/WS"),
        ("TRACE", "/api/status"),
        ("TRACE", "/api/sessions"),
        ("GET", "/api/foo;bar"),
        ("GET", "/api/%252e%252e/secret"),
        ("GET", "/etc/passwd"),
        ("GET", "/api/status?x=1"),
        ("POST", "/api/plugins/hermes-flux-relay/enroll"),
        ("POST", "/api/plugins/hermes-flux-relay/enroll/"),
        ("POST", "/api/plugins/hermes-flux-relay/ENROLL"),
        ("GET", "/api/plugins/hermes-flux-relay/enroll"),
        ("POST", "/api/plugins/hermes-flux-relay/enroll/sub"),
    ] {
        assert!(
            validate_http_request_path(method, path).is_err(),
            "expected {method} {path} to be rejected"
        );
    }

    assert!(validate_ws_path("/api/other").is_err());
    assert!(validate_ws_path("/api/../ws").is_err());
}

#[tokio::test]
async fn l2_probe_rejects_non_gateway_html_response() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.unwrap();
        let mut buf = [0u8; 512];
        let _ = sock.read(&mut buf).await;
        let _ = sock
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 13\r\n\r\n<html></html>")
            .await;
    });
    assert!(probe_hermes_gateway_status(addr).await.is_err());
}

#[test]
fn l2_cookie_jar_isolated_by_noise_remote_static() {
    let jars = CookieJarMap::default();
    let client_a = [0xAAu8; 32];
    let client_b = [0xBBu8; 32];

    jars.update_from_set_cookie(&client_a, "hermes_sid=secret_a; HttpOnly; Path=/");
    assert_eq!(jars.cookie_header_for(&client_a).as_deref(), Some("hermes_sid=secret_a"));
    assert_eq!(jars.cookie_header_for(&client_b), None);

    jars.evict(&client_a);
    assert_eq!(jars.cookie_header_for(&client_a), None);
}

#[test]
fn l2_tuf_rejects_forged_replayed_and_untrusted_pop_commands() {
    let root_sk = SigningKey::from_bytes(&[0x11u8; 32]);
    let cmd_sk = SigningKey::from_bytes(&[0x22u8; 32]);
    let rogue_sk = SigningKey::from_bytes(&[0x33u8; 32]);
    let gw_pub = [0x44u8; 32];
    let now = 1_700_000_000_000u64;

    let mut tuf = TufVerifier::new(
        root_sk.verifying_key(),
        "inst_1".into(),
        gw_pub,
        AntiRollbackState::default(),
    );

    let manifest = PopManifest {
        manifest_version: 2,
        issued_at_ms: now - 1000,
        expires_at_ms: now + 60_000,
        pops: vec![PopEndpoint {
            pop_id: "pop-hk-1".into(),
            region_id: "cn-hk".into(),
            wss_host: "hk1.relay.example".into(),
            port: 443,
            spki_pin_sha256: String::new(),
            allow_plaintext: false,
        }],
        cmd_signing_keys: vec![DelegatedSigningKey {
            key_id: "kms-1".into(),
            ed25519_pub_key: cmd_sk.verifying_key().to_bytes().to_vec(),
            not_before_ms: now - 1000,
            expires_at_ms: now + 60_000,
        }],
    };

    // Forged manifest with rogue key fails
    let forged_manifest = sign_envelope(&rogue_sk, "root", DOMAIN_POP_MANIFEST, manifest.encode_to_vec());
    assert!(tuf.apply_manifest(&forged_manifest, now).is_err());

    // Valid manifest succeeds
    let valid_manifest = sign_envelope(&root_sk, "root", DOMAIN_POP_MANIFEST, manifest.encode_to_vec());
    tuf.apply_manifest(&valid_manifest, now).unwrap();
    assert_eq!(
        tuf.resolve_pop_ws_url("pop-hk-1").as_deref(),
        Some("wss://hk1.relay.example:443")
    );
    assert_eq!(tuf.resolve_pop_ws_url("evil-pop-99"), None);

    // Rollback manifest version 2 -> 2 rejected
    assert!(tuf.apply_manifest(&valid_manifest, now).is_err());

    // Untrusted POP outside PopManifest rejected
    let bad_pop_cmd = ControlCommand {
        instance_id: "inst_1".into(),
        gw_pub_key: gw_pub.to_vec(),
        cmd_epoch: 1,
        issued_at_ms: now,
        expires_at_ms: now + 30_000,
        command: Some(Command::MigratePop(CmdMigratePop {
            target_pop_id: "evil-pop-99".into(),
            deadline_sec: 30,
            jitter_max_ms: 0,
            reason: "hijack".into(),
        })),
    };
    let bad_env = sign_envelope(&cmd_sk, "kms-1", DOMAIN_CONTROL_CMD, bad_pop_cmd.encode_to_vec());
    assert!(tuf.verify_command(&bad_env, now).is_err());

    // Valid migrate command succeeds
    let good_cmd = ControlCommand {
        instance_id: "inst_1".into(),
        gw_pub_key: gw_pub.to_vec(),
        cmd_epoch: 5,
        issued_at_ms: now,
        expires_at_ms: now + 30_000,
        command: Some(Command::MigratePop(CmdMigratePop {
            target_pop_id: "pop-hk-1".into(),
            deadline_sec: 30,
            jitter_max_ms: 0,
            reason: "drain".into(),
        })),
    };
    let good_env = sign_envelope(&cmd_sk, "kms-1", DOMAIN_CONTROL_CMD, good_cmd.encode_to_vec());
    assert!(tuf.verify_command(&good_env, now).is_ok());

    // Replay same cmd_epoch=5 fails
    assert!(tuf.verify_command(&good_env, now).is_err());
}

#[test]
fn l2_offline_revocation_sync_and_root_key_pinning() {
    use std::collections::HashSet;
    use hermes_flux_relay_sidecar::identity::SidecarStateStore;
    use hermes_flux_relay_sidecar::tunnel::{apply_cp_device_list, verify_or_pin_root_vk};

    let tmp_dir = std::env::temp_dir().join(format!("hermes-l2-sec-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp_dir);
    let store = SidecarStateStore::new(&tmp_dir).unwrap();

    // 1. Offline revocation sync prunes previously authorized key and persists revocation
    let pk_a = [0xAAu8; 32];
    let pk_b = [0xBBu8; 32];
    let mut authorized = HashSet::from([pk_a, pk_b]);
    store.save_authorized_clients(&authorized).unwrap();
    let mut revoked_hex = HashSet::new();

    let cp_list = vec![
        serde_json::json!({
            "clientPubKeyHex": hex::encode(pk_a),
            "revokedAtMs": 1700000001000u64,
            "revocationEpoch": 7
        }),
        serde_json::json!({
            "clientPubKeyHex": hex::encode(pk_b),
            "revokedAtMs": serde_json::Value::Null
        }),
    ];
    let newly_revoked = apply_cp_device_list(&cp_list, &store, &mut authorized, &mut revoked_hex).unwrap();
    assert_eq!(newly_revoked, vec![pk_a]);
    assert!(!authorized.contains(&pk_a), "revoked device must be pruned");
    assert!(authorized.contains(&pk_b));
    assert!(revoked_hex.contains(&hex::encode(pk_a)));
    assert!(!store.load_authorized_clients().unwrap().contains(&pk_a));
    assert!(store.load_revoked_devices().unwrap().iter().any(|r| r.client_pub_key_hex == hex::encode(pk_a)));

    // 2. Root key pinning rejects key swap
    let root_a = SigningKey::from_bytes(&[0x11u8; 32]).verifying_key();
    let root_b = SigningKey::from_bytes(&[0x22u8; 32]).verifying_key();
    let mut ar = AntiRollbackState::default();
    verify_or_pin_root_vk(&mut ar, &root_a).unwrap();
    assert_eq!(ar.pinned_root_vk_hex.as_deref(), Some(hex::encode(root_a.to_bytes()).as_str()));
    assert!(verify_or_pin_root_vk(&mut ar, &root_b).is_err(), "root key swap must be rejected");

    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[test]
fn apply_cp_device_list_prunes_keys_absent_from_cp_active_list_and_returns_them_for_eviction() {
    use std::collections::HashSet;
    use hermes_flux_relay_sidecar::identity::SidecarStateStore;
    use hermes_flux_relay_sidecar::tunnel::apply_cp_device_list;

    let tmp_dir = std::env::temp_dir().join(format!("hermes-l2-prune-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp_dir);
    let store = SidecarStateStore::new(&tmp_dir).unwrap();

    let pk_a = [0x11u8; 32];
    let pk_b = [0x22u8; 32];
    let mut authorized = HashSet::from([pk_a, pk_b]);
    store.save_authorized_clients(&authorized).unwrap();
    let mut revoked_hex = HashSet::new();

    // Control plane returns only pk_a as active; pk_b disappeared (e.g., rotated/removed).
    let cp_list = vec![serde_json::json!({
        "clientPubKeyHex": hex::encode(pk_a),
        "revokedAtMs": serde_json::Value::Null
    })];
    let evicted = apply_cp_device_list(&cp_list, &store, &mut authorized, &mut revoked_hex).unwrap();
    assert!(
        evicted.contains(&pk_b),
        "pk_b absent from CP active list must be returned for session/cookie eviction"
    );
    assert!(authorized.contains(&pk_a));
    assert!(!authorized.contains(&pk_b), "pk_b must be pruned from in-memory authorized set");
    let persisted = store.load_authorized_clients().unwrap();
    assert!(persisted.contains(&pk_a));
    assert!(!persisted.contains(&pk_b), "pk_b must be pruned from persisted authorized_devices.json");

    let _ = std::fs::remove_dir_all(&tmp_dir);
}

fn encode_base64_for_test(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
        out.push(if chunk.len() > 1 { TABLE[((n >> 6) & 0x3f) as usize] as char } else { '=' });
        out.push(if chunk.len() > 2 { TABLE[(n & 0x3f) as usize] as char } else { '=' });
    }
    out
}

#[tokio::test]
async fn test_scheduler_assign_bearer_and_manifest_refresh() {
    use hermes_flux_relay_sidecar::tunnel::request_pop_assignment;

    let root_sk = SigningKey::from_bytes(&[0x31u8; 32]);
    let root_vk = root_sk.verifying_key();
    let now = 1_700_000_000_000u64;

    // 1. Simulate expired / stale bootstrap manifest from before DNS cutover
    let stale_manifest = PopManifest {
        manifest_version: 1,
        issued_at_ms: now - 7_200_000,
        expires_at_ms: now - 1_000,
        pops: vec![PopEndpoint {
            pop_id: "pop-cn-1".into(),
            region_id: "cn-east".into(),
            wss_host: "81.68.249.159".into(),
            port: 8443,
            spki_pin_sha256: String::new(),
            allow_plaintext: false,
        }],
        cmd_signing_keys: vec![],
    };
    let stale_env = sign_envelope(&root_sk, "root-1", DOMAIN_POP_MANIFEST, stale_manifest.encode_to_vec());

    let mut tuf = TufVerifier::new(root_vk, "inst-test".into(), [9u8; 32], AntiRollbackState::default());
    assert!(tuf.load_bootstrap_manifest(&stale_env, now).is_err(), "expired bootstrap manifest must error");

    // 2. Fresh manifest returned inside /v1/scheduler/assign
    let fresh_manifest = PopManifest {
        manifest_version: 2,
        issued_at_ms: now,
        expires_at_ms: now + 3_600_000,
        pops: vec![PopEndpoint {
            pop_id: "pop-cn-1".into(),
            region_id: "cn-east".into(),
            wss_host: "cn1.relay.hermesflux.com".into(),
            port: 443,
            spki_pin_sha256: String::new(),
            allow_plaintext: false,
        }],
        cmd_signing_keys: vec![DelegatedSigningKey {
            key_id: "kms-1".into(),
            ed25519_pub_key: root_vk.to_bytes().to_vec(),
            not_before_ms: now - 1000,
            expires_at_ms: now + 3_600_000,
        }],
    };
    let fresh_env = sign_envelope(&root_sk, "root-1", DOMAIN_POP_MANIFEST, fresh_manifest.encode_to_vec());
    let fresh_manifest_b64 = encode_base64_for_test(&fresh_env.encode_to_vec());
    let ticket_b64 = encode_base64_for_test(b"pop-ticket-1");

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv_handle = tokio::spawn(async move {
        for _ in 0..3 {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = Vec::new();
            let mut tmp = [0u8; 2048];
            let header_end;
            loop {
                let n = sock.read(&mut tmp).await.unwrap();
                assert!(n > 0);
                buf.extend_from_slice(&tmp[..n]);
                if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    header_end = pos + 4;
                    break;
                }
            }
            let head_str = String::from_utf8_lossy(&buf[..header_end]).to_string();
            let content_len = head_str
                .lines()
                .find_map(|l| {
                    let (k, v) = l.split_once(':')?;
                    if k.trim().eq_ignore_ascii_case("content-length") {
                        v.trim().parse::<usize>().ok()
                    } else {
                        None
                    }
                })
                .unwrap_or(0);
            while buf.len() < header_end + content_len {
                let n = sock.read(&mut tmp).await.unwrap();
                if n == 0 {
                    break;
                }
                buf.extend_from_slice(&tmp[..n]);
            }

            let authorized = head_str
                .lines()
                .any(|l| l.eq_ignore_ascii_case("authorization: Bearer gw_tok_valid"));
            let (status_line, body) = if !authorized {
                ("401 Unauthorized", r#"{"error":"UNAUTHORIZED"}"#.to_string())
            } else {
                (
                    "200 OK",
                    serde_json::json!({
                        "primaryPop": { "popId": "pop-cn-1", "regionId": "cn-east", "wsUrl": "wss://cn1.relay.hermesflux.com" },
                        "popTicketB64": ticket_b64,
                        "popManifestB64": fresh_manifest_b64,
                    })
                    .to_string(),
                )
            };
            let resp = format!(
                "HTTP/1.1 {status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            sock.write_all(resp.as_bytes()).await.unwrap();
        }
    });

    let cp_url = format!("http://{addr}");
    // Missing token -> HTTP 401 surfaced
    let err_missing = request_pop_assignment(&cp_url, "inst-test", None, None, &[])
        .await
        .unwrap_err()
        .to_string();
    assert!(err_missing.contains("HTTP 401"), "expected HTTP 401 error, got: {err_missing}");

    // Wrong token -> HTTP 401 surfaced
    let err_wrong = request_pop_assignment(&cp_url, "inst-test", Some("wrong_tok"), None, &[])
        .await
        .unwrap_err()
        .to_string();
    assert!(err_wrong.contains("HTTP 401"), "expected HTTP 401 error, got: {err_wrong}");

    // Valid token -> 200 OK, decodes popManifestB64, updates TUF endpoints to cn1.relay.hermesflux.com:443
    let (pop_id, ticket, maybe_env) =
        request_pop_assignment(&cp_url, "inst-test", Some("gw_tok_valid"), None, &[])
            .await
            .unwrap();
    assert_eq!(pop_id, "pop-cn-1");
    assert_eq!(ticket, b"pop-ticket-1");
    let refreshed_env = maybe_env.expect("expected decoded popManifestB64 envelope");
    tuf.load_bootstrap_manifest(&refreshed_env, now).unwrap();
    assert_eq!(
        tuf.resolve_pop_ws_url("pop-cn-1").as_deref(),
        Some("wss://cn1.relay.hermesflux.com:443")
    );

    // Forged manifest with wrong key must still be rejected
    let forged_sk = SigningKey::from_bytes(&[0x99u8; 32]);
    let forged_env = sign_envelope(&forged_sk, "root-1", DOMAIN_POP_MANIFEST, fresh_manifest.encode_to_vec());
    assert!(tuf.load_bootstrap_manifest(&forged_env, now).is_err());

    srv_handle.await.unwrap();
}

#[tokio::test]
async fn l2_probe_pop_rtts_and_assign_sends_rtt_vector() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let live_pop = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let live_port = live_pop.local_addr().unwrap().port();
    let dead_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dead_port = dead_listener.local_addr().unwrap().port();
    drop(dead_listener);

    let accept_task = tokio::spawn(async move {
        for _ in 0..3 {
            if let Ok((stream, _)) = live_pop.accept().await {
                tokio::spawn(async move {
                    if let Ok(mut ws) = tokio_tungstenite::accept_async(stream).await {
                        let _ = futures_util::StreamExt::next(&mut ws).await;
                    }
                });
            }
        }
    });

    let rtts = hermes_flux_relay_sidecar::tunnel::probe_pop_rtts(
        &[
            ("pop-live".to_string(), "127.0.0.1".to_string(), live_port),
            ("pop-dead".to_string(), "127.0.0.1".to_string(), dead_port),
            ("pop-excl".to_string(), "127.0.0.1".to_string(), live_port),
        ],
        &["pop-excl".to_string()],
        1800,
    )
    .await;
    drop(accept_task);

    assert!(rtts.contains_key("pop-live"), "expected live POP RTT");
    assert!(!rtts.contains_key("pop-dead"), "closed port must be omitted");
    assert!(!rtts.contains_key("pop-excl"), "excluded POP must be omitted");

    // Verify warm-up drop + median + hysteresis math
    assert_eq!(
        hermes_flux_relay_sidecar::tunnel::median_probe_samples(&[900, 70, 80]),
        Some(80)
    );
    assert!(hermes_flux_relay_sidecar::tunnel::should_migrate_by_hysteresis(500, 80));
    assert!(!hermes_flux_relay_sidecar::tunnel::should_migrate_by_hysteresis(100, 75));
    assert!(!hermes_flux_relay_sidecar::tunnel::should_migrate_by_hysteresis(80, 40));

    let cp = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let cp_addr = cp.local_addr().unwrap();
    let srv = tokio::spawn(async move {
        let (mut sock, _) = cp.accept().await.unwrap();
        let mut buf = vec![0u8; 4096];
        let n = sock.read(&mut buf).await.unwrap();
        let req = String::from_utf8_lossy(&buf[..n]);
        assert!(req.contains("\"rtt_ms_by_pop\""), "missing rtt_ms_by_pop: {req}");
        assert!(req.contains("\"pop-live\""), "missing pop-live RTT entry: {req}");
        let body = serde_json::json!({
            "primaryPop": {"popId": "pop-live"},
            "popTicketB64": "cG9wLXRpY2tldC0x"
        })
        .to_string();
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        sock.write_all(resp.as_bytes()).await.unwrap();
    });

    let (pop_id, _, _) = hermes_flux_relay_sidecar::tunnel::request_pop_assignment_with_rtt(
        &format!("http://{cp_addr}"),
        "inst-rtt",
        Some("tok"),
        None,
        &[],
        Some(&rtts),
    )
    .await
    .unwrap();
    assert_eq!(pop_id, "pop-live");
    srv.await.unwrap();
}

#[test]
fn l2_tuf_resolves_ip_non_443_as_ws_while_keeping_443_wss() {
    let root_sk = SigningKey::from_bytes(&[0x31u8; 32]);
    let gw_pub = [0x44u8; 32];
    let now = 1_700_000_000_000u64;

    let mut tuf = TufVerifier::new(
        root_sk.verifying_key(),
        "inst_mixed".into(),
        gw_pub,
        AntiRollbackState::default(),
    );
    let manifest = PopManifest {
        manifest_version: 1,
        issued_at_ms: now - 1000,
        expires_at_ms: now + 60_000,
        pops: vec![
            PopEndpoint {
                pop_id: "pop-us-1".into(),
                region_id: "us-west".into(),
                wss_host: "us1.relay.hermesflux.com".into(),
                port: 443,
                spki_pin_sha256: String::new(),
                allow_plaintext: false,
            },
            PopEndpoint {
                pop_id: "pop-cn-1".into(),
                region_id: "cn-east".into(),
                wss_host: "203.0.113.10".into(),
                port: 14443,
                spki_pin_sha256: String::new(),
                allow_plaintext: false,
            },
            PopEndpoint {
                pop_id: "pop-local-1".into(),
                region_id: "local".into(),
                wss_host: "127.0.0.1".into(),
                port: 14443,
                spki_pin_sha256: String::new(),
                allow_plaintext: false,
            },
        ],
        cmd_signing_keys: vec![],
    };
    let env = sign_envelope(&root_sk, "root-1", DOMAIN_POP_MANIFEST, manifest.encode_to_vec());
    tuf.apply_manifest(&env, now).unwrap();

    // Non-loopback endpoints ALWAYS use wss://, even if HERMES_RELAY_INSECURE_WS_TEST=1 is set.
    // Only loopback non-443 endpoints may use plaintext ws:// for local tests.
    std::env::remove_var("HERMES_RELAY_INSECURE_WS_TEST");
    assert_eq!(
        tuf.resolve_pop_ws_url("pop-us-1").as_deref(),
        Some("wss://us1.relay.hermesflux.com:443")
    );
    assert_eq!(
        tuf.resolve_pop_ws_url("pop-cn-1").as_deref(),
        Some("wss://203.0.113.10:14443")
    );
    assert_eq!(
        tuf.resolve_pop_ws_url("pop-local-1").as_deref(),
        Some("ws://127.0.0.1:14443")
    );

    std::env::set_var("HERMES_RELAY_INSECURE_WS_TEST", "1");
    assert_eq!(
        tuf.resolve_pop_ws_url("pop-us-1").as_deref(),
        Some("wss://us1.relay.hermesflux.com:443")
    );
    assert_eq!(
        tuf.resolve_pop_ws_url("pop-cn-1").as_deref(),
        Some("wss://203.0.113.10:14443")
    );
    assert_eq!(
        tuf.resolve_pop_ws_url("pop-local-1").as_deref(),
        Some("ws://127.0.0.1:14443")
    );
    std::env::remove_var("HERMES_RELAY_INSECURE_WS_TEST");
}

#[test]
fn l2_tuf_retains_region_and_spki_pin_and_rejects_expired_manifest() {
    let root_sk = SigningKey::from_bytes(&[0x39u8; 32]);
    let gw_pub = [0x48u8; 32];
    let now = 1_700_000_000_000u64;

    let mut tuf = TufVerifier::new(
        root_sk.verifying_key(),
        "inst_region_pin".into(),
        gw_pub,
        AntiRollbackState::default(),
    );
    let manifest = PopManifest {
        manifest_version: 3,
        issued_at_ms: now - 1000,
        expires_at_ms: now + 60_000,
        pops: vec![
            PopEndpoint {
                pop_id: "pop-us-1".into(),
                region_id: "us-west".into(),
                wss_host: "us1.relay.hermesflux.com".into(),
                port: 443,
                spki_pin_sha256: "pin-us-1".into(),
                allow_plaintext: false,
            },
            PopEndpoint {
                pop_id: "pop-cn-1".into(),
                region_id: "cn-east".into(),
                wss_host: "cn1.relay.hermesflux.com".into(),
                port: 443,
                spki_pin_sha256: "pin-cn-1".into(),
                allow_plaintext: false,
            },
        ],
        cmd_signing_keys: vec![],
    };
    let env = sign_envelope(&root_sk, "root-1", DOMAIN_POP_MANIFEST, manifest.encode_to_vec());
    tuf.apply_manifest(&env, now).unwrap();

    assert_eq!(tuf.pop_region("pop-us-1"), Some("us-west"));
    assert_eq!(tuf.pop_region("pop-cn-1"), Some("cn-east"));
    assert_eq!(tuf.pop_pin("pop-us-1"), Some("pin-us-1"));
    assert_eq!(tuf.pop_pin("pop-cn-1"), Some("pin-cn-1"));
    assert_eq!(tuf.pop_region("pop-unknown"), None);

    let expired = PopManifest {
        manifest_version: 4,
        issued_at_ms: now - 10_000,
        expires_at_ms: now - 1,
        pops: vec![],
        cmd_signing_keys: vec![],
    };
    let expired_env = sign_envelope(&root_sk, "root-1", DOMAIN_POP_MANIFEST, expired.encode_to_vec());
    assert!(tuf.apply_manifest(&expired_env, now).is_err());
}

#[test]
fn l2_hysteresis_and_warmup_sample_median_boundaries() {
    use hermes_flux_relay_sidecar::tunnel::{median_probe_samples, should_migrate_by_hysteresis};

    assert_eq!(median_probe_samples(&[]), None);
    assert_eq!(median_probe_samples(&[42]), Some(42));
    assert_eq!(median_probe_samples(&[900, 120, 60]), Some(120));
    assert_eq!(median_probe_samples(&[800, 50, 90, 70]), Some(70));

    // Hysteresis: must improve by >= 50ms AND be <= 65% of current RTT
    assert!(should_migrate_by_hysteresis(200, 130));
    assert!(!should_migrate_by_hysteresis(200, 131));
    assert!(should_migrate_by_hysteresis(100, 50));
    assert!(!should_migrate_by_hysteresis(100, 51));
    assert!(!should_migrate_by_hysteresis(60, 15));
}

#[tokio::test]
async fn l2_request_pop_assignment_with_hints_forwards_preferred_and_region() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let cp = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let cp_addr = cp.local_addr().unwrap();
    let srv = tokio::spawn(async move {
        let (mut sock, _) = cp.accept().await.unwrap();
        let mut buf = vec![0u8; 4096];
        let n = sock.read(&mut buf).await.unwrap();
        let req = String::from_utf8_lossy(&buf[..n]);
        assert!(req.contains("\"preferred_pop_id\":\"pop-cn-1\""), "req missing preferred_pop_id: {req}");
        assert!(req.contains("\"region_hint\":\"cn\""), "req missing region_hint: {req}");
        assert!(req.contains("\"pop-us-1\""), "req missing exclude_pop_ids entry: {req}");
        let body = serde_json::json!({
            "primaryPop": {"popId": "pop-cn-1"},
            "popTicketB64": "cG9wLXRpY2tldC0x"
        })
        .to_string();
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        sock.write_all(resp.as_bytes()).await.unwrap();
    });

    let mut rtts = std::collections::HashMap::new();
    rtts.insert("pop-cn-1".to_string(), 62u32);
    let (pop_id, _, _) = hermes_flux_relay_sidecar::tunnel::request_pop_assignment_with_hints(
        &format!("http://{cp_addr}"),
        "inst-hints",
        Some("tok"),
        Some("pop-cn-1"),
        Some("cn"),
        &["pop-us-1".to_string()],
        Some(&rtts),
    )
    .await
    .unwrap();
    assert_eq!(pop_id, "pop-cn-1");
    srv.await.unwrap();
}

#[tokio::test]
async fn l2_heartbeat_pingpong_tracks_rolling_median_rtt() {
    use std::sync::Arc;
    use futures_util::{SinkExt, StreamExt};
    use hermes_flux_relay_sidecar::identity::{SidecarIdentity, SidecarStateStore};
    use hermes_flux_relay_sidecar::tunnel::{start_sidecar_with_heartbeat, SidecarConfig};
    use hermes_relay_protocol::wire::{tunnel_frame::Body, AuthAck, PingPong, TunnelFrame};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio_tungstenite::tungstenite::Message as WsMessage;

    let gw_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let gw_addr = gw_listener.local_addr().unwrap();
    let gw_task = tokio::spawn(async move {
        if let Ok((mut sock, _)) = gw_listener.accept().await {
            let mut buf = [0u8; 1024];
            let _ = sock.read(&mut buf).await;
            let body = r#"{"overall":"ok","install_id":"gw_hb_l2"}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = sock.write_all(resp.as_bytes()).await;
        }
    });

    let pop_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let pop_addr = pop_listener.local_addr().unwrap();
    let pop_task = tokio::spawn(async move {
        let (stream, _) = pop_listener.accept().await.unwrap();
        let ws = tokio_tungstenite::accept_async(stream).await.unwrap();
        let (mut tx, mut rx) = ws.split();

        if let Some(Ok(WsMessage::Binary(bin))) = rx.next().await {
            let frame = TunnelFrame::decode(bin.as_slice()).unwrap();
            assert!(matches!(frame.body, Some(Body::AuthHello(_))));
            let ack = TunnelFrame {
                version: 1,
                client_id: String::new(),
                transport_epoch: 0,
                body: Some(Body::AuthAck(AuthAck {
                    ok: true,
                    pop_id: "pop-hb-1".into(),
                    error_code: String::new(),
                })),
            };
            tx.send(WsMessage::Binary(ack.encode_to_vec())).await.unwrap();
        }

        let mut pongs_sent = 0u8;
        while let Some(Ok(WsMessage::Binary(bin))) = rx.next().await {
            let Ok(frame) = TunnelFrame::decode(bin.as_slice()) else {
                continue;
            };
            if let Some(Body::PingPong(pp)) = frame.body {
                if !pp.is_pong {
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
                    if tx.send(WsMessage::Binary(pong.encode_to_vec())).await.is_err() {
                        break;
                    }
                    pongs_sent += 1;
                    if pongs_sent >= 3 {
                        break;
                    }
                }
            }
        }
    });

    let tmp_dir = std::env::temp_dir().join(format!("hermes-l2-hb-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp_dir);
    let root_sk = SigningKey::from_bytes(&[0x51u8; 32]);
    let cfg = SidecarConfig {
        instance_id: "inst_hb_l2".into(),
        pop_ws_url: format!("ws://{pop_addr}/"),
        pop_ticket: b"ticket-hb".to_vec(),
        gateway_addr: gw_addr,
        identity: Arc::new(SidecarIdentity::generate()),
        state_store: Arc::new(SidecarStateStore::new(&tmp_dir).unwrap()),
        root_verifying_key: root_sk.verifying_key(),
        initial_manifest: None,
        control_plane_url: None,
        gateway_token: None,
    };

    let handle = start_sidecar_with_heartbeat(cfg, 30, 3000).await.unwrap();
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(3);
    while tokio::time::Instant::now() < deadline {
        if handle.is_ready() && handle.current_median_rtt_ms().is_some() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(15)).await;
    }

    assert!(handle.is_ready(), "sidecar should authenticate via AuthAck");
    let rtt = handle.current_median_rtt_ms().expect("heartbeat pong should populate rolling median RTT");
    assert!((1..=5000).contains(&rtt), "unexpected RTT sample: {rtt}");

    handle.shutdown();
    let _ = gw_task.await;
    let _ = pop_task.await;
    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[test]
fn l2_adaptive_heartbeat_jitter_and_spki_pin_builders() {
    use hermes_flux_relay_sidecar::identity::{AntiRollbackState, SidecarIdentity};
    use hermes_flux_relay_sidecar::tunnel::{
        build_tls_client_config, effective_heartbeat_timings, is_tunnel_active,
        migration_jitter_delay_ms, next_jittered_backoff_ms, next_jittered_max_session_secs,
        probe_ws_url, verify_spki_pin_against_der, ACTIVE_BLACKHOLE_TIMEOUT_MS,
        ACTIVE_HEARTBEAT_MS, DEFAULT_IDLE_BLACKHOLE_TIMEOUT_MS, DEFAULT_IDLE_HEARTBEAT_MS,
    };
    use hermes_flux_relay_sidecar::tuf::TufVerifier;
    use hermes_relay_protocol::spki::encode_spki_pin_sha256;
    use hermes_relay_protocol::wire::{PopEndpoint, PopManifest};
    use hermes_relay_protocol::DOMAIN_POP_MANIFEST;

    assert_eq!(
        effective_heartbeat_timings(DEFAULT_IDLE_HEARTBEAT_MS, DEFAULT_IDLE_BLACKHOLE_TIMEOUT_MS, false),
        (10_000, 30_000)
    );
    assert_eq!(
        effective_heartbeat_timings(DEFAULT_IDLE_HEARTBEAT_MS, DEFAULT_IDLE_BLACKHOLE_TIMEOUT_MS, true),
        (ACTIVE_HEARTBEAT_MS, ACTIVE_BLACKHOLE_TIMEOUT_MS)
    );
    assert_eq!(effective_heartbeat_timings(200, 1000, true), (200, 1000));
    assert_eq!(effective_heartbeat_timings(0, 0, true), (0, 0));

    assert!(!is_tunnel_active(false, 0, 1_700_000_000_000));
    assert!(is_tunnel_active(true, 0, 1_700_000_000_000));
    assert!(is_tunnel_active(false, 1_700_000_000_000, 1_700_000_029_999));
    assert!(!is_tunnel_active(false, 1_700_000_000_000, 1_700_000_030_000));

    assert_eq!(probe_ws_url("::1", 443, true), "wss://[::1]:443/");
    assert_eq!(probe_ws_url("::1", 9443, false), "ws://[::1]:9443/");
    assert_eq!(probe_ws_url("[::1]", 443, true), "wss://[::1]:443/");
    assert_eq!(probe_ws_url("pop.example.com", 443, true), "wss://pop.example.com:443/");

    assert_eq!(migration_jitter_delay_ms(0, 25), 0);
    for _ in 0..20 {
        assert!(migration_jitter_delay_ms(10_000, 10) <= 5_000);
        assert!(migration_jitter_delay_ms(1_500, 0) <= 1_500);
        let b0 = next_jittered_backoff_ms(0);
        assert!((750..=1250).contains(&b0));
        let sess = next_jittered_max_session_secs();
        assert!((79_200..=86_340).contains(&sess));
    }

    assert!(build_tls_client_config(Some("not-valid-b64-pin"), false).is_err());
    let valid_pin = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
    assert!(build_tls_client_config(Some(valid_pin), false).is_ok());

    fn der(tag: u8, body: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        if body.len() < 128 {
            out.push(body.len() as u8);
        } else {
            out.push(0x82);
            out.extend_from_slice(&(body.len() as u16).to_be_bytes());
        }
        out.extend_from_slice(body);
        out
    }
    let spki = der(0x30, &[0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x05, 0x00, 1, 2, 3, 4]);
    let mut tbs = Vec::new();
    tbs.extend_from_slice(&der(0xA0, &[0x02, 0x01, 0x02]));
    tbs.extend_from_slice(&[0x02, 0x01, 0x01]);
    tbs.extend_from_slice(&der(0x30, &[]));
    tbs.extend_from_slice(&der(0x30, &[]));
    tbs.extend_from_slice(&der(0x30, &[]));
    tbs.extend_from_slice(&der(0x30, &[]));
    tbs.extend_from_slice(&spki);
    let cert = der(0x30, &der(0x30, &tbs));
    let real_pin = encode_spki_pin_sha256(&cert).unwrap();
    assert_eq!(verify_spki_pin_against_der(&cert, &real_pin), Ok(()));
    assert_eq!(verify_spki_pin_against_der(&cert, valid_pin), Err("SPKI_PIN_MISMATCH"));
    assert_eq!(verify_spki_pin_against_der(&[0x05, 0x00], &real_pin), Err("BAD_CERT_SPKI"));

    let root_sk = SigningKey::from_bytes(&[0x44u8; 32]);
    let mut tuf = TufVerifier::new(
        root_sk.verifying_key(),
        "inst_ipv6".into(),
        SidecarIdentity::generate().noise_static_pub_bytes(),
        AntiRollbackState::default(),
    );
    let now = 1_700_000_000_000u64;
    let m = PopManifest {
        manifest_version: 1,
        issued_at_ms: now - 1000,
        expires_at_ms: now + 60_000,
        pops: vec![PopEndpoint {
            pop_id: "pop-v6-443".into(),
            region_id: "cn-east".into(),
            wss_host: "::1".into(),
            port: 443,
            spki_pin_sha256: real_pin.clone(),
            allow_plaintext: false,
        }],
        cmd_signing_keys: vec![],
    };
    let env = sign_envelope(&root_sk, "root-1", DOMAIN_POP_MANIFEST, m.encode_to_vec());
    tuf.apply_manifest(&env, now).unwrap();
    assert_eq!(tuf.resolve_pop_ws_url("pop-v6-443").as_deref(), Some("wss://[::1]:443"));
    assert_eq!(tuf.pop_pin_for_ws_url("wss://[::1]:443"), Some(real_pin.as_str()));
}

#[tokio::test]
async fn l2_failover_authack_failure_triggers_backoff_without_busy_spin() {
    use std::sync::Arc;

    use ed25519_dalek::SigningKey;
    use futures_util::{SinkExt, StreamExt};
    use hermes_flux_relay_sidecar::identity::{SidecarIdentity, SidecarStateStore};
    use hermes_flux_relay_sidecar::tunnel::{start_sidecar_supervisor, SidecarSupervisorConfig};
    use hermes_relay_protocol::wire::{tunnel_frame::Body, AuthAck, PopEndpoint, PopManifest, TunnelFrame};
    use hermes_relay_protocol::DOMAIN_POP_MANIFEST;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio_tungstenite::tungstenite::Message as WsMessage;

    let gw = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let gw_addr = gw.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = gw.accept().await else { break };
            tokio::spawn(async move {
                let mut buf = [0u8; 512];
                let _ = s.read(&mut buf).await;
                let b = "{\"auth_required\":false}";
                let _ = s.write_all(format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{b}", b.len()).as_bytes()).await;
            });
        }
    });

    let pop = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let pop_addr = pop.local_addr().unwrap();
    let attempts = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let attempts_srv = Arc::clone(&attempts);
    tokio::spawn(async move {
        while let Ok((stream, _)) = pop.accept().await {
            let attempts_conn = Arc::clone(&attempts_srv);
            tokio::spawn(async move {
                let Ok(ws) = tokio_tungstenite::accept_async(stream).await else { return };
                let (mut tx, mut rx) = ws.split();
                // Only count actual authenticated tunnel handshakes (ignore 1-RTT RTT probes that close before AuthHello).
                if let Some(Ok(WsMessage::Binary(_))) = rx.next().await {
                    let cnt = attempts_conn.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
                    let ok = cnt >= 3;
                    let ack = TunnelFrame {
                        version: 1,
                        client_id: String::new(),
                        transport_epoch: 0,
                        body: Some(Body::AuthAck(AuthAck {
                            ok,
                            pop_id: "pop-retry".into(),
                            error_code: if ok { String::new() } else { "AUTH_FAILED".into() },
                        })),
                    };
                    let _ = tx.send(WsMessage::Binary(ack.encode_to_vec())).await;
                    if ok {
                        while rx.next().await.is_some() {}
                    }
                }
            });
        }
    });

    let cp = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let cp_addr = cp.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = cp.accept().await {
            let mut buf = [0u8; 2048];
            let _ = s.read(&mut buf).await;
            let body = serde_json::json!({
                "primaryPop": {"popId": "pop-retry"},
                "popTicketB64": "dGlja2V0"
            })
            .to_string();
            let _ = s.write_all(
                format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).as_bytes(),
            ).await;
        }
    });

    let root_sk = SigningKey::from_bytes(&[0x66u8; 32]);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;
    let m = PopManifest {
        manifest_version: 1,
        issued_at_ms: now - 1000,
        expires_at_ms: now + 3_600_000,
        pops: vec![PopEndpoint {
            pop_id: "pop-retry".into(),
            region_id: "cn-east".into(),
            wss_host: pop_addr.ip().to_string(),
            port: pop_addr.port() as u32,
            spki_pin_sha256: String::new(),
            allow_plaintext: false,
        }],
        cmd_signing_keys: vec![],
    };
    let manifest_env = sign_envelope(&root_sk, "root-1", DOMAIN_POP_MANIFEST, m.encode_to_vec());
    let tmp_dir = std::env::temp_dir().join(format!("hermes-l2-backoff-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp_dir);
    let t_start = std::time::Instant::now();
    let sup = start_sidecar_supervisor(SidecarSupervisorConfig {
        instance_id: "inst_backoff".into(),
        control_plane_url: format!("http://{cp_addr}"),
        gateway_token: None,
        gateway_addr: gw_addr,
        identity: Arc::new(SidecarIdentity::generate()),
        state_store: Arc::new(SidecarStateStore::new(&tmp_dir).unwrap()),
        root_verifying_key: root_sk.verifying_key(),
        initial_manifest: manifest_env,
        heartbeat_interval_ms: 200,
        blackhole_timeout_ms: 1000,
        preferred_pop_id: None,
        preferred_region: None,
    })
    .await
    .unwrap();

    for _ in 0..80 {
        if attempts.load(std::sync::atomic::Ordering::SeqCst) >= 3 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    let elapsed = t_start.elapsed();
    assert!(attempts.load(std::sync::atomic::Ordering::SeqCst) >= 3);
    assert!(elapsed >= std::time::Duration::from_millis(700), "AuthAck failover failure must back off >= 700ms, elapsed {elapsed:?}");
    sup.shutdown();
    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[tokio::test]
async fn l2_probe_ipv6_loopback_pop_and_spoofed_connect_req_stays_idle() {
    use std::collections::HashMap;
    use std::sync::Arc;

    use ed25519_dalek::SigningKey;
    use futures_util::{SinkExt, StreamExt};
    use hermes_flux_relay_sidecar::identity::{SidecarIdentity, SidecarStateStore};
    use hermes_flux_relay_sidecar::tunnel::{
        probe_pop_rtts_with_pins, start_sidecar_with_heartbeat, SidecarConfig,
        DEFAULT_IDLE_BLACKHOLE_TIMEOUT_MS, DEFAULT_IDLE_HEARTBEAT_MS,
    };
    use hermes_relay_protocol::wire::{
        tunnel_frame::Body, AuthAck, ConnectReq, TunnelFrame,
    };
    use tokio_tungstenite::tungstenite::Message as WsMessage;

    // 1. Live IPv6 WS101 probe test (binds [::1]:0 when host IPv6 loopback is enabled)
    if let Ok(v6_pop) = tokio::net::TcpListener::bind("[::1]:0").await {
        let v6_port = v6_pop.local_addr().unwrap().port();
        let v6_srv = tokio::spawn(async move {
            while let Ok((stream, _)) = v6_pop.accept().await {
                tokio::spawn(async move {
                    if let Ok(mut ws) = tokio_tungstenite::accept_async(stream).await {
                        while let Some(Ok(_)) = ws.next().await {}
                    }
                });
            }
        });
        let rtts = probe_pop_rtts_with_pins(
            &[("pop-v6".into(), "::1".into(), v6_port)],
            &HashMap::new(),
            &[],
            2000,
        )
        .await;
        assert!(rtts.contains_key("pop-v6"), "IPv6 [::1] WS101 probe must succeed and measure RTT");
        v6_srv.abort();
    }

    // 2. Spoofed/unauthorized ConnectReq must return ConnectAck(ok=false) and NOT pin 3s active heartbeats
    let gw = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let gw_addr = gw.local_addr().unwrap();
    let gw_task = tokio::spawn(async move {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        loop {
            let Ok((mut s, _)) = gw.accept().await else { break };
            tokio::spawn(async move {
                let mut buf = [0u8; 512];
                let _ = s.read(&mut buf).await;
                let b = "{\"auth_required\":false}";
                let _ = s
                    .write_all(
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{b}",
                            b.len()
                        )
                        .as_bytes(),
                    )
                    .await;
            });
        }
    });

    let pop = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let pop_addr = pop.local_addr().unwrap();
    let pop_task = tokio::spawn(async move {
        let (stream, _) = pop.accept().await.unwrap();
        let ws = tokio_tungstenite::accept_async(stream).await.unwrap();
        let (mut tx, mut rx) = ws.split();
        let first = rx.next().await.unwrap().unwrap();
        let WsMessage::Binary(_) = first else { panic!("expected AuthHello"); };
        tx.send(WsMessage::Binary(
            TunnelFrame {
                version: 1,
                client_id: String::new(),
                transport_epoch: 0,
                body: Some(Body::AuthAck(AuthAck {
                    ok: true,
                    pop_id: "pop-idle-test".into(),
                    error_code: String::new(),
                })),
            }
            .encode_to_vec(),
        ))
        .await
        .unwrap();

        // Send unauthenticated ConnectReq -> sidecar must reject and NOT flip to 3s active heartbeats
        tx.send(WsMessage::Binary(
            TunnelFrame {
                version: 1,
                client_id: "spoof-cli-1".into(),
                transport_epoch: 0,
                body: Some(Body::ConnectReq(ConnectReq {
                    instance_id: "inst_spoof_hb".into(),
                    client_pub_key: vec![0x99; 32],
                    tunnel_kind: "client_admin".into(),
                })),
            }
            .encode_to_vec(),
        ))
        .await
        .unwrap();

        let mut got_reject = false;
        let mut got_early_ping = false;
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_millis(3600);
        loop {
            let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
            if rem.is_zero() {
                break;
            }
            match tokio::time::timeout(rem, rx.next()).await {
                Ok(Some(Ok(WsMessage::Binary(raw)))) => {
                    let tf = TunnelFrame::decode(raw.as_slice()).unwrap();
                    match tf.body {
                        Some(Body::ConnectAck(ack)) if !ack.ok => got_reject = true,
                        Some(Body::PingPong(pp)) if !pp.is_pong => got_early_ping = true,
                        _ => {}
                    }
                }
                _ => break,
            }
        }
        (got_reject, got_early_ping)
    });

    let root_sk = SigningKey::from_bytes(&[0x67u8; 32]);
    let tmp_dir = std::env::temp_dir().join(format!("hermes-l2-spoof-hb-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp_dir);
    let handle = start_sidecar_with_heartbeat(
        SidecarConfig {
            instance_id: "inst_spoof_hb".into(),
            pop_ws_url: format!("ws://{pop_addr}"),
            pop_ticket: b"ticket".to_vec(),
            gateway_addr: gw_addr,
            identity: Arc::new(SidecarIdentity::generate()),
            state_store: Arc::new(SidecarStateStore::new(&tmp_dir).unwrap()),
            root_verifying_key: root_sk.verifying_key(),
            initial_manifest: None,
            control_plane_url: None,
            gateway_token: None,
        },
        DEFAULT_IDLE_HEARTBEAT_MS,
        DEFAULT_IDLE_BLACKHOLE_TIMEOUT_MS,
    )
    .await
    .unwrap();

    let (got_reject, got_early_ping) = tokio::time::timeout(std::time::Duration::from_secs(6), pop_task)
        .await
        .unwrap()
        .unwrap();
    assert!(got_reject, "spoofed ConnectReq must receive ConnectAck(ok=false)");
    assert!(!got_early_ping, "spoofed ConnectReq must not trigger 3s active heartbeats");

    handle.shutdown();
    gw_task.abort();
    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[test]
fn tc_plug_p2_02_root_keyring_rotation_and_manifest_expiry_rollback_rejection() {
    use hermes_flux_relay_sidecar::tuf::TufError;
    use hermes_flux_relay_sidecar::tunnel::verify_or_pin_root_vk_with_keyring;

    let root_v1_sk = SigningKey::from_bytes(&[0x71u8; 32]);
    let root_v2_sk = SigningKey::from_bytes(&[0x72u8; 32]);
    let rogue_sk = SigningKey::from_bytes(&[0x73u8; 32]);
    let root_v1_vk = root_v1_sk.verifying_key();
    let root_v2_vk = root_v2_sk.verifying_key();
    let rogue_vk = rogue_sk.verifying_key();
    let now = 1_700_000_000_000u64;

    let mut ar = AntiRollbackState::default();
    verify_or_pin_root_vk_with_keyring(&mut ar, &root_v1_vk, &[root_v1_vk, root_v2_vk]).unwrap();
    assert_eq!(
        ar.pinned_root_vk_hex.as_deref(),
        Some(hex::encode(root_v1_vk.to_bytes()).as_str())
    );
    // Unapproved rogue root swap is still rejected even with an explicit keyring
    assert!(verify_or_pin_root_vk_with_keyring(&mut ar, &rogue_vk, &[root_v1_vk, root_v2_vk]).is_err());
    // Approved root_v2 in offline Root Keyring rotates the pin cleanly
    verify_or_pin_root_vk_with_keyring(&mut ar, &root_v2_vk, &[root_v1_vk, root_v2_vk]).unwrap();
    assert_eq!(
        ar.pinned_root_vk_hex.as_deref(),
        Some(hex::encode(root_v2_vk.to_bytes()).as_str())
    );

    let mut tuf = TufVerifier::new(
        root_v1_vk,
        "inst-p2-keyring".into(),
        [0x88u8; 32],
        AntiRollbackState::default(),
    )
    .with_root_keyring(vec![root_v2_vk]);

    let make_manifest = |version: u64, expires_at_ms: u64, sk: &SigningKey, kid: &str| {
        let m = PopManifest {
            manifest_version: version,
            issued_at_ms: now - 10_000,
            expires_at_ms,
            pops: vec![PopEndpoint {
                pop_id: format!("pop-v{version}"),
                region_id: "cn-east".into(),
                wss_host: "pop.relay.hermesflux.com".into(),
                port: 443,
                spki_pin_sha256: String::new(),
                allow_plaintext: false,
            }],
            cmd_signing_keys: vec![],
        };
        sign_envelope(sk, kid, DOMAIN_POP_MANIFEST, m.encode_to_vec())
    };

    // v1 accepted under root_v1
    tuf.apply_manifest(&make_manifest(1, now + 60_000, &root_v1_sk, "root-v1"), now)
        .unwrap();
    assert!(tuf.has_pop("pop-v1"));

    // v2 signed by rogue root rejected
    assert!(matches!(
        tuf.apply_manifest(&make_manifest(2, now + 60_000, &rogue_sk, "rogue"), now),
        Err(TufError::InvalidSignature)
    ));

    // v2 signed by rotated root_v2 in keyring accepted
    tuf.apply_manifest(&make_manifest(2, now + 60_000, &root_v2_sk, "root-v2"), now)
        .unwrap();
    assert!(tuf.has_pop("pop-v2"));

    // Equal or older manifest version rejected as rollback
    assert!(matches!(
        tuf.apply_manifest(&make_manifest(2, now + 60_000, &root_v2_sk, "root-v2"), now),
        Err(TufError::ManifestRollback)
    ));
    assert!(matches!(
        tuf.apply_manifest(&make_manifest(1, now + 60_000, &root_v1_sk, "root-v1"), now),
        Err(TufError::ManifestRollback)
    ));

    // Expired manifest rejected even with valid version increment & keyring signature
    assert!(matches!(
        tuf.apply_manifest(&make_manifest(3, now - 1, &root_v2_sk, "root-v2"), now),
        Err(TufError::ManifestExpired)
    ));
}

#[test]
fn l2_tuf_allow_plaintext_per_pop_and_anti_downgrade() {
    let root_sk = SigningKey::from_bytes(&[0x71u8; 32]);
    let gw_pub = [0x72u8; 32];
    let now = 1_700_000_000_000u64;

    let mut tuf = TufVerifier::new(
        root_sk.verifying_key(),
        "inst_plaintext".into(),
        gw_pub,
        AntiRollbackState::default(),
    );
    let manifest = PopManifest {
        manifest_version: 1,
        issued_at_ms: now - 1000,
        expires_at_ms: now + 60_000,
        pops: vec![
            PopEndpoint {
                pop_id: "pop-us-1".into(),
                region_id: "us-west".into(),
                wss_host: "us1.relay.hermesflux.com".into(),
                port: 443,
                spki_pin_sha256: String::new(),
                allow_plaintext: false,
            },
            PopEndpoint {
                pop_id: "pop-cn-plain-1".into(),
                region_id: "cn-east".into(),
                wss_host: "203.0.113.10".into(),
                port: 14443,
                spki_pin_sha256: String::new(),
                allow_plaintext: true,
            },
            PopEndpoint {
                pop_id: "pop-cn-tls-1".into(),
                region_id: "cn-east".into(),
                wss_host: "203.0.113.11".into(),
                port: 14443,
                spki_pin_sha256: String::new(),
                allow_plaintext: false,
            },
            PopEndpoint {
                pop_id: "pop-conflict-pin".into(),
                region_id: "cn-east".into(),
                wss_host: "203.0.113.12".into(),
                port: 14443,
                spki_pin_sha256: "pin-1".into(),
                allow_plaintext: true,
            },
            PopEndpoint {
                pop_id: "pop-conflict-443".into(),
                region_id: "cn-east".into(),
                wss_host: "203.0.113.13".into(),
                port: 443,
                spki_pin_sha256: String::new(),
                allow_plaintext: true,
            },
        ],
        cmd_signing_keys: vec![],
    };
    let env = sign_envelope(&root_sk, "root-1", DOMAIN_POP_MANIFEST, manifest.encode_to_vec());
    tuf.apply_manifest(&env, now).unwrap();

    std::env::remove_var("HERMES_RELAY_INSECURE_WS_TEST");
    assert_eq!(
        tuf.resolve_pop_ws_url("pop-us-1").as_deref(),
        Some("wss://us1.relay.hermesflux.com:443")
    );
    assert_eq!(
        tuf.resolve_pop_ws_url("pop-cn-plain-1").as_deref(),
        Some("ws://203.0.113.10:14443")
    );
    assert_eq!(
        tuf.resolve_pop_ws_url("pop-cn-tls-1").as_deref(),
        Some("wss://203.0.113.11:14443")
    );
    assert_eq!(
        tuf.resolve_pop_ws_url("pop-conflict-pin").as_deref(),
        Some("wss://203.0.113.12:14443")
    );
    assert_eq!(
        tuf.resolve_pop_ws_url("pop-conflict-443").as_deref(),
        Some("wss://203.0.113.13:443")
    );
    assert!(tuf.pop_allows_plaintext("pop-cn-plain-1"));
    assert!(!tuf.pop_allows_plaintext("pop-cn-tls-1"));
    assert!(!tuf.pop_allows_plaintext("pop-conflict-pin"));
    assert!(!tuf.pop_allows_plaintext("pop-conflict-443"));
    assert!(tuf.ws_url_allows_plaintext("ws://203.0.113.10:14443"));
    assert!(!tuf.ws_url_allows_plaintext("ws://203.0.113.11:14443"));
    assert_eq!(tuf.pop_pin_for_ws_url("ws://203.0.113.12:14443"), None);
    assert_eq!(
        tuf.pop_pin_for_ws_url("wss://203.0.113.12:14443"),
        Some("pin-1")
    );
}

#[tokio::test]
async fn l2_probe_pop_rtts_with_policy_and_plaintext_allows_authorized_plaintext_and_blocks_pinned() {
    use std::collections::{HashMap, HashSet};
    use hermes_flux_relay_sidecar::policy::SidecarRuntimePolicy;
    use hermes_flux_relay_sidecar::tunnel::probe_pop_rtts_with_policy_and_plaintext;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let srv = tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                loop {
                    let Ok(n) = s.read(&mut buf).await else { break };
                    if n == 0 {
                        break;
                    }
                    let _ = s
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: keep-alive\r\n\r\nok")
                        .await;
                }
            });
        }
    });

    let mut plaintext_pops = HashSet::new();
    plaintext_pops.insert("pop-plain".to_string());
    plaintext_pops.insert("pop-pinned".to_string());
    let mut pins = HashMap::new();
    pins.insert("pop-pinned".to_string(), "AAAA".to_string());

    let mut policy = SidecarRuntimePolicy::local_fallback();
    policy.probe_total_timeout_ms = 2000;
    policy.probe_single_timeout_ms = 800;
    policy.probe_samples = 2;

    let rtts = probe_pop_rtts_with_policy_and_plaintext(
        &[
            ("pop-plain".into(), "127.0.0.1".into(), port),
            ("pop-pinned".into(), "127.0.0.1".into(), port),
        ],
        &pins,
        &plaintext_pops,
        &[],
        &policy,
        None,
    )
    .await;
    srv.abort();
    assert!(rtts.contains_key("pop-plain"), "authorized plaintext POP probe should succeed");
    assert!(!rtts.contains_key("pop-pinned"), "pinned POP must fail-closed to TLS even if in plaintext_pops");
}

#[tokio::test]
async fn l2_direct_start_sidecar_rejects_unauthorized_non_loopback_ws() {
    use std::sync::Arc;
    use hermes_flux_relay_sidecar::identity::{SidecarIdentity, SidecarStateStore};
    use hermes_flux_relay_sidecar::tunnel::{
        start_sidecar_with_heartbeat, SidecarConfig, DEFAULT_IDLE_BLACKHOLE_TIMEOUT_MS,
        DEFAULT_IDLE_HEARTBEAT_MS,
    };
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    std::env::remove_var("HERMES_RELAY_INSECURE_WS_TEST");
    let gw = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let gw_addr = gw.local_addr().unwrap();
    let gw_task = tokio::spawn(async move {
        while let Ok((mut s, _)) = gw.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 512];
                let _ = s.read(&mut buf).await;
                let b = "{\"auth_required\":false}";
                let _ = s
                    .write_all(
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{b}",
                            b.len()
                        )
                        .as_bytes(),
                    )
                    .await;
            });
        }
    });

    let root_sk = SigningKey::from_bytes(&[0x73u8; 32]);
    let now = now_ms_test();
    let manifest = PopManifest {
        manifest_version: 1,
        issued_at_ms: now - 1000,
        expires_at_ms: now + 60_000,
        pops: vec![PopEndpoint {
            pop_id: "pop-cn-tls-1".into(),
            region_id: "cn-east".into(),
            wss_host: "203.0.113.11".into(),
            port: 14443,
            spki_pin_sha256: String::new(),
            allow_plaintext: false,
        }],
        cmd_signing_keys: vec![],
    };
    let env = sign_envelope(&root_sk, "root-1", DOMAIN_POP_MANIFEST, manifest.encode_to_vec());
    let tmp = std::env::temp_dir().join(format!("hermes-plaintext-reject-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    let store = Arc::new(SidecarStateStore::new(&tmp).unwrap());
    let identity = Arc::new(SidecarIdentity::generate());
    let cfg = SidecarConfig {
        instance_id: "inst_plain_reject".into(),
        gateway_addr: gw_addr,
        pop_ws_url: "ws://203.0.113.11:14443".into(),
        pop_ticket: vec![1, 2, 3],
        identity,
        root_verifying_key: root_sk.verifying_key(),
        initial_manifest: Some(env),
        state_store: store,
        control_plane_url: None,
        gateway_token: None,
    };
    let res = start_sidecar_with_heartbeat(
        cfg,
        DEFAULT_IDLE_HEARTBEAT_MS,
        DEFAULT_IDLE_BLACKHOLE_TIMEOUT_MS,
    )
    .await;
    gw_task.abort();
    let _ = std::fs::remove_dir_all(&tmp);
    let err = match res {
        Ok(h) => {
            h.shutdown();
            panic!("unauthorized non-loopback ws:// must be rejected before dialing");
        }
        Err(e) => e,
    };
    assert!(
        err.to_string().contains("not authorized"),
        "unexpected error: {err}"
    );
}

fn now_ms_test() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
}

#[tokio::test]
async fn l2_network_hardening_rejects_non_loopback_plaintext_http_ws_redirects_and_oversized_body() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use hermes_flux_relay_sidecar::identity::{SidecarIdentity, SidecarStateStore};
    use hermes_flux_relay_sidecar::tunnel::{request_pop_assignment, start_sidecar, SidecarConfig};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    // 1. Non-loopback plaintext http:// control plane MUST be rejected immediately (never dial or leak Bearer)
    let err = request_pop_assignment(
        "http://203.0.113.10:8080",
        "inst_hardening",
        Some("secret_gw_token"),
        None,
        &[],
    )
    .await
    .expect_err("non-loopback http:// control plane must be rejected");
    assert!(
        err.to_string().to_ascii_lowercase().contains("https"),
        "expected HTTPS enforcement error, got: {err}"
    );

    // 2. Non-loopback plaintext ws:// POP URL MUST be rejected immediately before connecting
    let root_sk = SigningKey::from_bytes(&[0x55u8; 32]);
    let tmp_dir = std::env::temp_dir().join(format!(
        "hermes_sidecar_ws_guard_{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&tmp_dir);
    let state_store = Arc::new(SidecarStateStore::new(&tmp_dir).unwrap());
    let ws_err = start_sidecar(SidecarConfig {
        instance_id: "inst_ws_guard".into(),
        pop_ws_url: "ws://203.0.113.10:14443".into(),
        pop_ticket: vec![1, 2, 3],
        gateway_addr: "127.0.0.1:9119".parse().unwrap(),
        identity: Arc::new(SidecarIdentity::generate()),
        state_store,
        root_verifying_key: root_sk.verifying_key(),
        initial_manifest: None,
        control_plane_url: None,
        gateway_token: None,
    })
    .await
    .err()
    .expect("non-loopback ws:// POP URL must be rejected");
    let _ = std::fs::remove_dir_all(&tmp_dir);
    assert!(
        ws_err.to_string().to_ascii_lowercase().contains("wss"),
        "expected WSS enforcement error, got: {ws_err}"
    );

    // 3. Control plane 307 redirect MUST be refused and never forward Authorization to redirect target
    let trap_hits = Arc::new(AtomicUsize::new(0));
    let trap_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let trap_addr = trap_listener.local_addr().unwrap();
    let trap_hits_c = Arc::clone(&trap_hits);
    let trap_task = tokio::spawn(async move {
        if let Ok((mut s, _)) = trap_listener.accept().await {
            trap_hits_c.fetch_add(1, Ordering::SeqCst);
            let mut buf = [0u8; 512];
            let _ = s.read(&mut buf).await;
            let _ = s
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}")
                .await;
        }
    });

    let redir_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let redir_addr = redir_listener.local_addr().unwrap();
    let redir_task = tokio::spawn(async move {
        if let Ok((mut s, _)) = redir_listener.accept().await {
            let mut buf = [0u8; 1024];
            let _ = s.read(&mut buf).await;
            let resp = format!(
                "HTTP/1.1 307 Temporary Redirect\r\nLocation: http://{trap_addr}/steal\r\nContent-Length: 0\r\n\r\n"
            );
            let _ = s.write_all(resp.as_bytes()).await;
        }
    });

    let redir_err = request_pop_assignment(
        &format!("http://{redir_addr}"),
        "inst_redir",
        Some("secret_gw_token"),
        None,
        &[],
    )
    .await
    .expect_err("307 redirect from control plane must fail");
    assert!(redir_err.to_string().contains("307"), "got: {redir_err}");
    assert_eq!(trap_hits.load(Ordering::SeqCst), 0, "redirect target must receive 0 requests");
    redir_task.abort();
    trap_task.abort();

    // 4. Oversized control-plane HTTP response (> 2 MiB) MUST fail with size bound error
    let big_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let big_addr = big_listener.local_addr().unwrap();
    let big_task = tokio::spawn(async move {
        if let Ok((mut s, _)) = big_listener.accept().await {
            let mut buf = [0u8; 1024];
            let _ = s.read(&mut buf).await;
            let payload_len = 3 * 1024 * 1024;
            let header = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {payload_len}\r\n\r\n"
            );
            let _ = s.write_all(header.as_bytes()).await;
            let chunk = vec![b' '; 65536];
            for _ in 0..(payload_len / chunk.len()) {
                if s.write_all(&chunk).await.is_err() {
                    break;
                }
            }
        }
    });

    let big_err = request_pop_assignment(
        &format!("http://{big_addr}"),
        "inst_oversized",
        Some("secret_gw_token"),
        None,
        &[],
    )
    .await
    .expect_err("oversized control-plane response body must be rejected");
    let big_msg = big_err.to_string().to_ascii_lowercase();
    assert!(
        big_msg.contains("length limit") || big_msg.contains("limit") || big_msg.contains("large"),
        "expected size-limit error, got: {big_err}"
    );
    big_task.abort();

    // 5. SPKI pin lookup must NOT be bypassed by uppercase host, trailing query, or case-variant scheme
    let mut tuf = TufVerifier::new(
        root_sk.verifying_key(),
        "inst_spki_norm".into(),
        [0x66u8; 32],
        AntiRollbackState::default(),
    );
    let now = 1_700_000_000_000u64;
    let m = PopManifest {
        manifest_version: 1,
        issued_at_ms: now - 1000,
        expires_at_ms: now + 60_000,
        pops: vec![PopEndpoint {
            pop_id: "pop-us-1".into(),
            region_id: "us-west".into(),
            wss_host: "us1.relay.hermesflux.com".into(),
            port: 443,
            spki_pin_sha256: "pin-strict-us1".into(),
            allow_plaintext: false,
        }],
        cmd_signing_keys: vec![],
    };
    let env = sign_envelope(&root_sk, "root-1", DOMAIN_POP_MANIFEST, m.encode_to_vec());
    tuf.apply_manifest(&env, now).unwrap();
    assert_eq!(
        tuf.pop_pin_for_ws_url("WSS://US1.RELAY.HERMESFLUX.COM:443?x=1"),
        Some("pin-strict-us1")
    );
    assert_eq!(
        tuf.pop_pin_for_ws_url("wss://us1.relay.hermesflux.com?foo=bar"),
        Some("pin-strict-us1")
    );

    // 6. Plaintext non-loopback probe helper fails closed immediately
    assert_eq!(
        hermes_flux_relay_sidecar::tunnel::probe_single_pop_sample_with_extra_root(
            "203.0.113.10",
            14443,
            false,
            None,
            None,
            std::time::Duration::from_millis(200),
        )
        .await,
        None
    );
}

#[test]
fn rs_1c_01_parser_and_validator_canonical_loopback_and_nonzero_port() {
    // Parser rejects malformed / out-of-range port strings and hostnames
    for bad_raw in [
        "127.0.0.1:65536",
        "[::1]:65536",
        "127.0.0.1:abc",
        "localhost:9119",
        "",
    ] {
        assert!(
            bad_raw.parse::<SocketAddr>().is_err(),
            "expected SocketAddr parser to reject {bad_raw:?}"
        );
    }

    // Validator accepts exact canonical loopback (127.0.0.1 / ::1) with ports 1..=65535
    for good in [
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 1),
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 18712),
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 65535),
        SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 1),
        SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 65535),
    ] {
        assert!(
            validate_loopback_target(good).is_ok(),
            "expected canonical loopback target {good} to be accepted"
        );
    }

    // Validator rejects port 0, non-canonical 127.x.y.z, wildcards, and non-loopback IPs
    for bad in [
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 0),
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2)), 9119),
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 1, 2, 3)), 9119),
        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 9119),
        SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 9119),
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), 80),
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)), 80),
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)), 80),
    ] {
        assert!(
            validate_loopback_target(bad).is_err(),
            "expected {bad} to be rejected by validate_loopback_target"
        );
    }
}

#[test]
fn rs_1c_02_stage_1a_1b_routes_allowed() {
    for (method, path) in [
        ("GET", "/api/fs/default-cwd"),
        ("GET", "/api/fs/list"),
        ("GET", "/api/fs/read-text"),
        ("POST", "/api/fs/write-text"),
        ("POST", "/api/fs/rename"),
        ("GET", "/api/fs/stat"),
        ("GET", "/api/fs/read-data-url"),
        ("GET", "/api/fs/download"),
        ("GET", "/api/fs/git-root"),
        ("GET", "/api/memory/pending"),
        ("POST", "/api/memory/pending/deadbeef/approve"),
        ("POST", "/api/memory/pending/deadbeef/discard"),
        ("POST", "/api/memory/pending/all/discard"),
        ("GET", "/api/learning/graph"),
        ("GET", "/api/learning/node"),
        ("PUT", "/api/learning/node"),
        ("DELETE", "/api/learning/node"),
        ("GET", "/api/skills"),
        ("PUT", "/api/skills/toggle"),
        ("PUT", "/api/skills/lock"),
        ("GET", "/api/skills/hub/search"),
        ("GET", "/api/model/options"),
        ("POST", "/api/model/set"),
        ("PUT", "/api/cron/jobs/j1"),
        ("POST", "/api/cron/jobs/j1/trigger"),
        ("GET", "/api/cron/jobs/paused/550e8400-e29b-41d4-a716-446655440000"),
        ("POST", "/api/cron/jobs/paused/550e8400-e29b-41d4-a716-446655440000"),
        ("POST", "/api/gateway/restart"),
        ("GET", "/api/actions/gateway-restart/status"),
        ("POST", "/api/chat/file-upload"),
        ("POST", "/api/files/ticket"),
        ("GET", "/api/files/stream"),
    ] {
        assert!(
            validate_http_request_path(method, path).is_ok(),
            "expected {method} {path} to be allowed"
        );
    }
}

#[test]
fn rs_1c_03_forbidden_paths_and_ws_blocks() {
    use hermes_flux_relay_sidecar::guard::GuardError;

    for (method, path) in [
        ("GET", "/api/fs/../secret"),
        ("GET", "/api/memory/%2e%2e/pending"),
        ("GET", "/api/skills/%2fetc"),
        ("POST", "/api/plugins/hermes-flux-relay/enroll"),
        ("POST", "/api/plugins/hermes-flux-relay/enroll/sub"),
        ("GET", "/auth/native/authorize"),
        ("POST", "/auth/native/token"),
        ("POST", "/auth/logout"),
    ] {
        assert!(
            matches!(
                validate_http_request_path(method, path),
                Err(GuardError::ForbiddenPath(_))
            ),
            "expected GuardError::ForbiddenPath for {method} {path}"
        );
    }

    for ws_path in ["/api/plugins/kanban/events", "/api/audio/voice-live"] {
        assert!(
            matches!(validate_ws_path(ws_path), Err(GuardError::ForbiddenPath(_))),
            "expected GuardError::ForbiddenPath for WS {ws_path}"
        );
    }
}

#[tokio::test]
async fn rs_1c_04_probe_hermes_gateway_status_boundaries() {
    async fn serve_once(raw_response: Vec<u8>) -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            if let Ok((mut sock, _)) = listener.accept().await {
                let mut req_buf = [0u8; 1024];
                let _ = sock.read(&mut req_buf).await;
                let _ = sock.write_all(&raw_response).await;
                let _ = sock.shutdown().await;
            }
        });
        addr
    }

    // 1. v0.22.5 response with install_id
    let body_a = br#"{"auth_required":false,"version":"0.22.5","install_id":"abcd1234efgh5678"}"#;
    let addr_a = serve_once(
        format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
            body_a.len(),
            std::str::from_utf8(body_a).unwrap()
        )
        .into_bytes(),
    )
    .await;
    let info_a = probe_hermes_gateway_status(addr_a).await.unwrap();
    assert!(!info_a.auth_required);
    assert_eq!(info_a.version.as_deref(), Some("0.22.5"));
    assert_eq!(info_a.install_id.as_deref(), Some("abcd1234efgh5678"));

    // 2. Gated v1.0.7/v1.1.2 response omitting install_id
    let body_bc = br#"{"auth_required":true,"version":"1.1.2"}"#;
    let addr_bc = serve_once(
        format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
            body_bc.len(),
            std::str::from_utf8(body_bc).unwrap()
        )
        .into_bytes(),
    )
    .await;
    let info_bc = probe_hermes_gateway_status(addr_bc).await.unwrap();
    assert!(info_bc.auth_required);
    assert_eq!(info_bc.install_id, None);

    // 3. Exact 262_143 B & 262_144 B pass; 262_145 B rejected
    let prefix = r#"{"auth_required":true,"pad":""#;
    let suffix = r#""}"#;
    for (target_len, expect_ok) in [(262_143usize, true), (262_144usize, true), (262_145usize, false)] {
        let pad_len = target_len - prefix.len() - suffix.len();
        let mut body = Vec::with_capacity(target_len);
        body.extend_from_slice(prefix.as_bytes());
        body.resize(prefix.len() + pad_len, b'a');
        body.extend_from_slice(suffix.as_bytes());
        assert_eq!(body.len(), target_len);
        let mut resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
            body.len()
        )
        .into_bytes();
        resp.extend_from_slice(&body);
        let addr = serve_once(resp).await;
        let res = probe_hermes_gateway_status(addr).await;
        assert_eq!(
            res.is_ok(),
            expect_ok,
            "unexpected probe result for {target_len} bytes: {res:?}"
        );
    }

    // 4. HTML, non-object JSON array, HTTP 302, HTTP 500 rejected
    for raw in [
        b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 13\r\n\r\n<html></html>".to_vec(),
        b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 5\r\n\r\n[1,2]".to_vec(),
        b"HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:9999/\r\nContent-Length: 0\r\n\r\n".to_vec(),
        b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 2\r\n\r\n{}".to_vec(),
    ] {
        let addr = serve_once(raw).await;
        assert!(probe_hermes_gateway_status(addr).await.is_err());
    }

    // 5. Timeout (server accepts but never writes) -> Err
    let slow_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let slow_addr = slow_listener.local_addr().unwrap();
    let slow_task = tokio::spawn(async move {
        if let Ok((_sock, _)) = slow_listener.accept().await {
            tokio::time::sleep(std::time::Duration::from_secs(10)).await;
        }
    });
    assert!(probe_hermes_gateway_status(slow_addr).await.is_err());
    slow_task.abort();
}
