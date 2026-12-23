use std::fs;
use std::path::PathBuf;

use ed25519_dalek::VerifyingKey;
use hermes_relay_protocol::{
    envelope::{sign_envelope, verify_and_decode, verify_envelope_raw},
    noise::{derive_v2_epoch_subkey, rekey_aesgcm_256, InitiatorHandshake, ResponderHandshake},
    pkce::{build_gw_auth_pop_message, compute_code_challenge, sign_gw_auth_pop, verify_gw_auth_pop, verify_pkce_pop},
    prologue::{encode_prologue, PrologueFields},
    wire::{
        decode_length_prefixed, encode_length_prefixed, substream_frame, tunnel_frame,
        ClientDisconnect, CmdMigratePop, CmdReprobeNow, CmdUpdatePolicy, ControlCommand,
        DelegatedSigningKey, HttpReqHead, PingPong, PopEndpoint, PopManifest, SignedEnvelope,
        SubstreamFrame, TunnelFrame,
    },
    DOMAIN_CONTROL_CMD, DOMAIN_GW_AUTH, DOMAIN_POP_MANIFEST, DOMAIN_RUNTIME_POLICY,
    MAX_NOISE_PLAINTEXT_LEN, WS_CLOSE_AUTH_FAILED, WS_CLOSE_CREDIT_VIOLATION,
    WS_CLOSE_DEVICE_REVOKED, WS_CLOSE_SESSION_DISPLACED,
};
use prost::Message;
use serde::Deserialize;

#[derive(Deserialize)]
struct Vectors {
    prologue_canonical: PrologueVec,
    noise_ik_full: NoiseIkVec,
    v2_subkey_hkdf: V2SubkeyVec,
    signed_envelope_ed25519: SignedEnvVec,
    pkce_and_pop: PkceVec,
    gw_auth_pop: GwAuthPopVec,
    client_disconnect_wire: ClientDisconnectVec,
    pop_endpoint_plaintext_wire: PopEndpointPlaintextVec,
}

#[derive(Deserialize)]
struct PopEndpointPlaintextVec {
    pop_id: String,
    region_id: String,
    wss_host: String,
    port: u32,
    spki_pin_sha256: String,
    allow_plaintext: bool,
    encoded_hex: String,
}

#[derive(Deserialize)]
struct GwAuthPopVec {
    domain_sep_hex: String,
    instance_id: String,
    gw_pub_key_hex: String,
    gw_identity_pub_hex: String,
    timestamp_ms: u64,
    nonce: String,
    message_hex: String,
    signature_hex: String,
}

#[derive(Deserialize)]
struct PrologueVec {
    version: String,
    instance_id: String,
    client_pub_key_hex: String,
    gw_pub_key_hex: String,
    tunnel_kind: String,
    encoded_hex: String,
}

#[derive(Deserialize)]
struct TransportCase {
    nonce: u64,
    plaintext_hex: String,
    ciphertext_hex: String,
}

#[derive(Deserialize)]
struct RekeyCase {
    k_rekeyed_hex: String,
    nonce_after_rekey: u64,
    plaintext_hex: String,
    ciphertext_hex: String,
}

#[derive(Deserialize)]
struct NoiseIkVec {
    s_i_priv_hex: String,
    s_i_pub_hex: String,
    e_i_priv_hex: String,
    s_r_priv_hex: String,
    s_r_pub_hex: String,
    e_r_priv_hex: String,
    msg1_hex: String,
    msg2_hex: String,
    handshake_hash_hex: String,
    cs_i2r_key_hex: String,
    cs_r2i_key_hex: String,
    transport_i2r: Vec<TransportCase>,
    rekey_i2r: RekeyCase,
    transport_r2i_0: TransportCase,
}

#[derive(Deserialize)]
struct V2Case {
    transport_epoch: u64,
    subkey_hex: String,
}

#[derive(Deserialize)]
struct V2SubkeyVec {
    session_key_hex: String,
    cases: Vec<V2Case>,
}

#[derive(Deserialize)]
struct SignedEntry {
    payload_hex: String,
    signature_hex: String,
}

#[derive(Deserialize)]
struct SignedEnvVec {
    ed25519_pub_hex: String,
    pop_manifest: SignedEntry,
    control_command: SignedEntry,
}

#[derive(Deserialize)]
struct PkceVec {
    verifier: String,
    gw_pub_key_hex: String,
    instance_id: String,
    code_challenge: String,
    gw_identity_pub_hex: String,
    pop_signature_hex: String,
}

#[derive(Deserialize)]
struct ClientDisconnectVec {
    client_id: String,
    close_code: u32,
    reason: String,
    inner_hex: String,
    tunnel_frame_hex: String,
}

fn hex32(s: &str) -> [u8; 32] {
    hex::decode(s).unwrap().try_into().unwrap()
}

fn load_vectors() -> Vectors {
    let mut path = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    path.push("..");
    path.push("test-vectors");
    path.push("vectors-v0.1.0.json");
    let raw = fs::read_to_string(path).unwrap();
    serde_json::from_str(&raw).unwrap()
}

#[test]
fn l1_golden_vectors_and_negative_guards() {
    let v = load_vectors();

    // 1. Canonical prologue
    let p = &v.prologue_canonical;
    let encoded_p = encode_prologue(&PrologueFields {
        version: &p.version,
        instance_id: &p.instance_id,
        client_pub_key: hex32(&p.client_pub_key_hex),
        gw_pub_key: hex32(&p.gw_pub_key_hex),
        tunnel_kind: &p.tunnel_kind,
    })
    .unwrap();
    assert_eq!(hex::encode(&encoded_p), p.encoded_hex);

    // Negative: invalid tunnel_kind
    assert!(encode_prologue(&PrologueFields {
        version: &p.version,
        instance_id: &p.instance_id,
        client_pub_key: hex32(&p.client_pub_key_hex),
        gw_pub_key: hex32(&p.gw_pub_key_hex),
        tunnel_kind: "evil_kind",
    })
    .is_err());

    // 2. Noise_IK 1-RTT Handshake (Initiator + Responder)
    let nk = &v.noise_ik_full;
    let mut init = InitiatorHandshake::new(
        hex32(&nk.s_i_priv_hex),
        hex32(&nk.s_r_pub_hex),
        &encoded_p,
        Some(hex32(&nk.e_i_priv_hex)),
    );
    // Negative: non-empty Msg 1 forbidden in V1
    assert!(init.write_msg1(b"0rtt-rpc").is_err());

    let msg1 = init.write_msg1(b"").unwrap();
    assert_eq!(hex::encode(&msg1), nk.msg1_hex);

    let mut resp = ResponderHandshake::new(
        hex32(&nk.s_r_priv_hex),
        &encoded_p,
        Some(hex32(&nk.e_r_priv_hex)),
    );
    let remote_static = resp.read_msg1(&msg1).unwrap();
    assert_eq!(hex::encode(remote_static), nk.s_i_pub_hex);

    let (msg2, mut resp_tx) = resp.write_msg2(b"").unwrap();
    assert_eq!(hex::encode(&msg2), nk.msg2_hex);

    let mut init_tx = init.read_msg2(&msg2).unwrap();
    assert_eq!(hex::encode(init_tx.handshake_hash), nk.handshake_hash_hex);
    assert_eq!(hex::encode(resp_tx.handshake_hash), nk.handshake_hash_hex);
    assert_eq!(hex::encode(init_tx.send.key()), nk.cs_i2r_key_hex);
    assert_eq!(hex::encode(init_tx.recv.key()), nk.cs_r2i_key_hex);

    // Tampered prologue fails Msg 1
    let mut bad_p = encoded_p.clone();
    bad_p[0] ^= 0xff;
    let mut bad_resp = ResponderHandshake::new(hex32(&nk.s_r_priv_hex), &bad_p, None);
    assert!(bad_resp.read_msg1(&msg1).is_err());

    // 3. Transport encryption at n=0, 1, 2^32-1, 2^32
    for case in &nk.transport_i2r {
        init_tx.send.set_nonce_for_test(case.nonce);
        resp_tx.recv.set_nonce_for_test(case.nonce);
        let pt = hex::decode(&case.plaintext_hex).unwrap();
        let ct = init_tx.send.encrypt_with_ad(b"", &pt).unwrap();
        assert_eq!(hex::encode(&ct), case.ciphertext_hex);
        let dec = resp_tx.recv.decrypt_with_ad(b"", &ct).unwrap();
        assert_eq!(dec, pt);
    }

    // Negative: > 65,519B plaintext rejected
    let oversized = vec![0u8; MAX_NOISE_PLAINTEXT_LEN + 1];
    assert!(init_tx.send.encrypt_with_ad(b"", &oversized).is_err());

    // 4. Deterministic Rekey without resetting nonce
    let rk = &nk.rekey_i2r;
    assert_eq!(
        hex::encode(rekey_aesgcm_256(&hex32(&nk.cs_i2r_key_hex)).unwrap()),
        rk.k_rekeyed_hex
    );
    init_tx.send.set_nonce_for_test(rk.nonce_after_rekey);
    init_tx.send.rekey().unwrap();
    assert_eq!(init_tx.send.nonce(), rk.nonce_after_rekey);
    let ct_rk = init_tx
        .send
        .encrypt_with_ad(b"", &hex::decode(&rk.plaintext_hex).unwrap())
        .unwrap();
    assert_eq!(hex::encode(&ct_rk), rk.ciphertext_hex);

    // 5. Responder -> Initiator transport
    let r2i = &nk.transport_r2i_0;
    let ct_r2i = resp_tx
        .send
        .encrypt_with_ad(b"", &hex::decode(&r2i.plaintext_hex).unwrap())
        .unwrap();
    assert_eq!(hex::encode(&ct_r2i), r2i.ciphertext_hex);
    let dec_r2i = init_tx.recv.decrypt_with_ad(b"", &ct_r2i).unwrap();
    assert_eq!(hex::encode(dec_r2i), r2i.plaintext_hex);

    // 6. V2 Subkey HKDF
    let sk = hex32(&v.v2_subkey_hkdf.session_key_hex);
    for c in &v.v2_subkey_hkdf.cases {
        assert_eq!(
            hex::encode(derive_v2_epoch_subkey(&sk, c.transport_epoch)),
            c.subkey_hex
        );
    }

    // 7. SignedEnvelope Ed25519 verify-before-decode + tamper fail
    let se = &v.signed_envelope_ed25519;
    let vk = VerifyingKey::from_bytes(&hex32(&se.ed25519_pub_hex)).unwrap();
    for (entry, dom) in [
        (&se.pop_manifest, DOMAIN_POP_MANIFEST),
        (&se.control_command, DOMAIN_CONTROL_CMD),
    ] {
        let env = SignedEnvelope {
            key_id: "k1".into(),
            payload_bytes: hex::decode(&entry.payload_hex).unwrap(),
            signature: hex::decode(&entry.signature_hex).unwrap(),
        };
        verify_envelope_raw(&vk, dom, &env).unwrap();
        let mut tampered = env.clone();
        tampered.payload_bytes[0] ^= 0x01;
        assert!(verify_envelope_raw(&vk, dom, &tampered).is_err());
    }

    // Also test full Protobuf SignedEnvelope sign -> verify_and_decode
    let signing_key = ed25519_dalek::SigningKey::from_bytes(&[0x42u8; 32]);
    let manifest = PopManifest {
        manifest_version: 1,
        issued_at_ms: 1_700_000_000_000,
        expires_at_ms: 1_800_000_000_000,
        pops: vec![],
        cmd_signing_keys: vec![],
    };
    let env = sign_envelope(&signing_key, "root-1", DOMAIN_POP_MANIFEST, manifest.encode_to_vec());
    let decoded: PopManifest =
        verify_and_decode(&signing_key.verifying_key(), DOMAIN_POP_MANIFEST, &env).unwrap();
    assert_eq!(decoded, manifest);
    assert!(verify_and_decode::<ControlCommand>(
        &signing_key.verifying_key(),
        DOMAIN_CONTROL_CMD,
        &env
    )
    .is_err());

    // 8. PKCE & PoP
    let pk = &v.pkce_and_pop;
    let ch = compute_code_challenge(&pk.verifier, &hex32(&pk.gw_pub_key_hex)).unwrap();
    assert_eq!(ch, pk.code_challenge);
    let gw_vk = VerifyingKey::from_bytes(&hex32(&pk.gw_identity_pub_hex)).unwrap();
    verify_pkce_pop(
        &gw_vk,
        &pk.instance_id,
        &hex32(&pk.gw_pub_key_hex),
        &pk.code_challenge,
        &hex::decode(&pk.pop_signature_hex).unwrap(),
    )
    .unwrap();

    // 8b. GatewayAuthPop canonical message, golden vector, empty-field & tamper rejection
    let ga = &v.gw_auth_pop;
    assert_eq!(hex::encode(DOMAIN_GW_AUTH), ga.domain_sep_hex);
    let ga_gw_pub = hex32(&ga.gw_pub_key_hex);
    let ga_msg = build_gw_auth_pop_message(&ga.instance_id, &ga_gw_pub, ga.timestamp_ms, &ga.nonce).unwrap();
    assert_eq!(hex::encode(&ga_msg), ga.message_hex);
    let ga_vk = VerifyingKey::from_bytes(&hex32(&ga.gw_identity_pub_hex)).unwrap();
    let ga_sig = hex::decode(&ga.signature_hex).unwrap();
    verify_gw_auth_pop(&ga_vk, &ga.instance_id, &ga_gw_pub, ga.timestamp_ms, &ga.nonce, &ga_sig).unwrap();
    let ed_sk = ed25519_dalek::SigningKey::from_bytes(&hex32("909192939495969798999a9b9c9d9e9fa0a1a2a3a4a5a6a7a8a9aaabacadaeaf"));
    assert_eq!(
        hex::encode(sign_gw_auth_pop(&ed_sk, &ga.instance_id, &ga_gw_pub, ga.timestamp_ms, &ga.nonce).unwrap()),
        ga.signature_hex
    );
    assert!(build_gw_auth_pop_message("", &ga_gw_pub, ga.timestamp_ms, &ga.nonce).is_err());
    assert!(build_gw_auth_pop_message(&ga.instance_id, &ga_gw_pub, ga.timestamp_ms, "").is_err());
    assert!(verify_gw_auth_pop(&ga_vk, &ga.instance_id, &ga_gw_pub, ga.timestamp_ms + 1, &ga.nonce, &ga_sig).is_err());
    assert!(verify_gw_auth_pop(&ga_vk, &ga.instance_id, &ga_gw_pub, ga.timestamp_ms, "other_nonce_1234", &ga_sig).is_err());
    assert!(verify_gw_auth_pop(&ga_vk, "inst_other", &ga_gw_pub, ga.timestamp_ms, &ga.nonce, &ga_sig).is_err());
    let mut bad_gw = ga_gw_pub;
    bad_gw[0] ^= 0x01;
    assert!(verify_gw_auth_pop(&ga_vk, &ga.instance_id, &bad_gw, ga.timestamp_ms, &ga.nonce, &ga_sig).is_err());

    // 9. Wire proto roundtrip
    let tf = TunnelFrame {
        version: 1,
        client_id: "cli_1".into(),
        transport_epoch: 0,
        body: Some(tunnel_frame::Body::PingPong(hermes_relay_protocol::wire::PingPong {
            is_pong: false,
            nonce: 99,
            timestamp_ms: 123456,
        })),
    };
    assert_eq!(TunnelFrame::decode(tf.encode_to_vec().as_slice()).unwrap(), tf);

    // 9b. ClientDisconnect (tag 19 -> 2-byte varint 0x9a 0x01) golden vector & N-1 unknown tag ignore
    let cd_vec = &v.client_disconnect_wire;
    let cd_msg = ClientDisconnect {
        close_code: cd_vec.close_code,
        reason: cd_vec.reason.clone(),
    };
    assert_eq!(hex::encode(cd_msg.encode_to_vec()), cd_vec.inner_hex);
    let cd_tf = TunnelFrame {
        version: 1,
        client_id: cd_vec.client_id.clone(),
        transport_epoch: 0,
        body: Some(tunnel_frame::Body::ClientDisconnect(cd_msg)),
    };
    let cd_tf_bytes = cd_tf.encode_to_vec();
    assert_eq!(hex::encode(&cd_tf_bytes), cd_vec.tunnel_frame_hex);
    assert_eq!(TunnelFrame::decode(cd_tf_bytes.as_slice()).unwrap(), cd_tf);

    // Simulate an N-1 Sidecar receiving a future unknown TunnelFrame.body tag (tag 29 -> 0xea 0x01)
    let mut future_frame_bytes = TunnelFrame {
        version: 1,
        client_id: "cli_future".into(),
        transport_epoch: 0,
        body: None,
    }
    .encode_to_vec();
    future_frame_bytes.extend_from_slice(&[0xea, 0x01, 0x02, 0x08, 0x01]);
    let decoded_future = TunnelFrame::decode(future_frame_bytes.as_slice()).unwrap();
    assert_eq!(decoded_future.client_id, "cli_future");
    assert_eq!(decoded_future.body, None);

    let sf = SubstreamFrame {
        payload: Some(substream_frame::Payload::HttpReqHead(HttpReqHead {
            method: "GET".into(),
            path: "/api/status".into(),
            query: "".into(),
            headers: vec![],
            has_body: false,
        })),
    };
    let framed = encode_length_prefixed(&sf).unwrap();
    assert_eq!(decode_length_prefixed::<SubstreamFrame>(&framed).unwrap(), sf);
}

#[test]
fn l1_pop_manifest_region_pin_pingpong_and_close_codes_parity() {
    let close_codes = [
        WS_CLOSE_AUTH_FAILED,
        WS_CLOSE_DEVICE_REVOKED,
        WS_CLOSE_SESSION_DISPLACED,
        WS_CLOSE_CREDIT_VIOLATION,
    ];
    for (idx, &code) in close_codes.iter().enumerate() {
        assert!((4000..=4999).contains(&code), "close code {code} must be in 4000..=4999");
        assert!(
            close_codes[idx + 1..].iter().all(|&other| other != code),
            "duplicate WS close code {code}"
        );
    }

    let ping = PingPong {
        is_pong: true,
        nonce: 42,
        timestamp_ms: 1_700_000_000_000,
    };
    let ping_bytes = ping.encode_to_vec();
    assert_eq!(
        hex::encode(&ping_bytes),
        "0801102a1880d095ffbc31",
        "canonical proto3 wire encoding mismatch for PingPong"
    );
    assert_eq!(PingPong::decode(ping_bytes.as_slice()).unwrap(), ping);

    let endpoint = PopEndpoint {
        pop_id: "pop-cn-1".into(),
        region_id: "cn-east".into(),
        wss_host: "cn1.relay.hermesflux.com".into(),
        port: 443,
        spki_pin_sha256: "pin-cn-1".into(),
        allow_plaintext: false,
    };
    assert!(
        !endpoint.encode_to_vec().windows(2).any(|w| w == [0x30, 0x01]),
        "allow_plaintext=false must omit field 6"
    );
    let plain_vec = &load_vectors().pop_endpoint_plaintext_wire;
    let plain_ep = PopEndpoint {
        pop_id: plain_vec.pop_id.clone(),
        region_id: plain_vec.region_id.clone(),
        wss_host: plain_vec.wss_host.clone(),
        port: plain_vec.port,
        spki_pin_sha256: plain_vec.spki_pin_sha256.clone(),
        allow_plaintext: plain_vec.allow_plaintext,
    };
    let plain_bytes = plain_ep.encode_to_vec();
    assert_eq!(hex::encode(&plain_bytes), plain_vec.encoded_hex);
    assert!(plain_bytes.ends_with(&[0x30, 0x01]));
    assert_eq!(PopEndpoint::decode(plain_bytes.as_slice()).unwrap(), plain_ep);
    let manifest_sk = ed25519_dalek::SigningKey::from_bytes(&[0x55u8; 32]);
    let manifest = PopManifest {
        manifest_version: 7,
        issued_at_ms: 1_700_000_000_000,
        expires_at_ms: 1_800_000_000_000,
        pops: vec![endpoint.clone()],
        cmd_signing_keys: vec![DelegatedSigningKey {
            key_id: "kms-1".into(),
            ed25519_pub_key: vec![0x66u8; 32],
            not_before_ms: 1_699_000_000_000,
            expires_at_ms: 1_850_000_000_000,
        }],
    };
    let manifest_env = sign_envelope(
        &manifest_sk,
        "root-1",
        DOMAIN_POP_MANIFEST,
        manifest.encode_to_vec(),
    );
    let decoded_manifest: PopManifest =
        verify_and_decode(&manifest_sk.verifying_key(), DOMAIN_POP_MANIFEST, &manifest_env).unwrap();
    assert_eq!(decoded_manifest.pops, vec![endpoint]);

    let cmd = ControlCommand {
        instance_id: "inst_cn".into(),
        gw_pub_key: vec![0x77u8; 32],
        cmd_epoch: 9,
        issued_at_ms: 1_700_000_000_000,
        expires_at_ms: 1_700_000_060_000,
        command: Some(command_type_alias(CmdMigratePop {
            target_pop_id: "pop-cn-1".into(),
            deadline_sec: 15,
            jitter_max_ms: 8500,
            reason: "rebalance".into(),
        })),
    };
    let encoded_cmd = cmd.encode_to_vec();
    assert_eq!(ControlCommand::decode(encoded_cmd.as_slice()).unwrap(), cmd);

    let policy_cmd = ControlCommand {
        instance_id: "inst_cn".into(),
        gw_pub_key: vec![0x77u8; 32],
        cmd_epoch: 10,
        issued_at_ms: 1_700_000_001_000,
        expires_at_ms: 1_700_000_061_000,
        command: Some(hermes_relay_protocol::wire::control_command::Command::UpdatePolicy(
            CmdUpdatePolicy {
                policy_version: 3,
                policy_json: r#"{"probeMode":"passive_only"}"#.into(),
            },
        )),
    };
    let encoded_policy_cmd = policy_cmd.encode_to_vec();
    assert_eq!(
        ControlCommand::decode(encoded_policy_cmd.as_slice()).unwrap(),
        policy_cmd
    );

    let reprobe_cmd = ControlCommand {
        instance_id: "inst_cn".into(),
        gw_pub_key: vec![0x77u8; 32],
        cmd_epoch: 11,
        issued_at_ms: 1_700_000_002_000,
        expires_at_ms: 1_700_000_062_000,
        command: Some(hermes_relay_protocol::wire::control_command::Command::ReprobeNow(
            CmdReprobeNow {
                jitter_max_ms: 2500,
                candidate_pop_ids: vec!["pop-cn-1".into(), "pop-cn-2".into()],
                reason: "canary_pop_online".into(),
            },
        )),
    };
    let encoded_reprobe_cmd = reprobe_cmd.encode_to_vec();
    assert_eq!(
        ControlCommand::decode(encoded_reprobe_cmd.as_slice()).unwrap(),
        reprobe_cmd
    );

    let policy_env = sign_envelope(
        &manifest_sk,
        "kms-1",
        DOMAIN_RUNTIME_POLICY,
        br#"{"policyVersion":3}"#.to_vec(),
    );
    verify_envelope_raw(
        &manifest_sk.verifying_key(),
        DOMAIN_RUNTIME_POLICY,
        &policy_env,
    )
    .unwrap();
    assert_eq!(policy_env.payload_bytes, br#"{"policyVersion":3}"#);
}

fn command_type_alias(cmd: CmdMigratePop) -> hermes_relay_protocol::wire::control_command::Command {
    hermes_relay_protocol::wire::control_command::Command::MigratePop(cmd)
}
