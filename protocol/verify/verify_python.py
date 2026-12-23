#!/usr/bin/env python3
"""Python L1 golden test vector verifier for Hermes Flux Relay v0.1.0."""

from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import ed25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from generate_vectors import (
    CONTROL_CMD_DOMAIN,
    PKCE_DOMAIN,
    PKCE_POP_DOMAIN,
    GW_AUTH_DOMAIN,
    POP_MANIFEST_DOMAIN,
    PROTOCOL_NAME,
    V2_SUBKEY_INFO,
    b64u,
    encode_prologue,
    hkdf2,
    hmac_sha256,
    noise_nonce,
    noise_rekey,
    u16_be,
    u64_be,
    x25519_dh,
    x25519_pub,
)


def main() -> int:
    vec_path = Path(__file__).resolve().parent.parent / "test-vectors" / "vectors-v0.1.0.json"
    v = json.loads(vec_path.read_text(encoding="utf-8"))

    # 1. Prologue canonicalization + tamper check
    p = v["prologue_canonical"]
    enc_p = encode_prologue(
        p["version"],
        p["instance_id"],
        bytes.fromhex(p["client_pub_key_hex"]),
        bytes.fromhex(p["gw_pub_key_hex"]),
        p["tunnel_kind"],
    )
    assert enc_p.hex() == p["encoded_hex"]
    assert encode_prologue("1", "inst_a", bytes.fromhex(p["client_pub_key_hex"]), bytes.fromhex(p["gw_pub_key_hex"]), "b") != enc_p

    # 2. Noise_IK Responder full verification
    nk = v["noise_ik_full"]
    s_r_priv = bytes.fromhex(nk["s_r_priv_hex"])
    e_r_priv = bytes.fromhex(nk["e_r_priv_hex"])
    s_r_pub = x25519_pub(s_r_priv)
    assert s_r_pub.hex() == nk["s_r_pub_hex"]

    h = PROTOCOL_NAME + b"\x00" * (32 - len(PROTOCOL_NAME))
    ck = h
    h = hashlib.sha256(h + enc_p).digest()
    h = hashlib.sha256(h + s_r_pub).digest()

    msg1 = bytes.fromhex(nk["msg1_hex"])
    re, enc_s, enc_p1 = msg1[:32], msg1[32:80], msg1[80:96]
    h = hashlib.sha256(h + re).digest()
    ck, k = hkdf2(ck, x25519_dh(s_r_priv, re))
    rs = AESGCM(k).decrypt(noise_nonce(0), enc_s, h)
    assert rs.hex() == nk["s_i_pub_hex"]
    h = hashlib.sha256(h + enc_s).digest()
    ck, k = hkdf2(ck, x25519_dh(s_r_priv, rs))
    pt1 = AESGCM(k).decrypt(noise_nonce(0), enc_p1, h)
    assert pt1 == b""
    h = hashlib.sha256(h + enc_p1).digest()

    msg2 = bytes.fromhex(nk["msg2_hex"])
    e_r_pub, enc_p2 = msg2[:32], msg2[32:48]
    assert e_r_pub == x25519_pub(e_r_priv)
    h = hashlib.sha256(h + e_r_pub).digest()
    ck, k = hkdf2(ck, x25519_dh(e_r_priv, re))
    ck, k = hkdf2(ck, x25519_dh(e_r_priv, rs))
    pt2 = AESGCM(k).decrypt(noise_nonce(0), enc_p2, h)
    assert pt2 == b""
    h = hashlib.sha256(h + enc_p2).digest()
    assert h.hex() == nk["handshake_hash_hex"]

    cs_i2r, cs_r2i = hkdf2(ck, b"")
    assert cs_i2r.hex() == nk["cs_i2r_key_hex"]
    assert cs_r2i.hex() == nk["cs_r2i_key_hex"]

    for item in nk["transport_i2r"]:
        dec = AESGCM(cs_i2r).decrypt(noise_nonce(item["nonce"]), bytes.fromhex(item["ciphertext_hex"]), b"")
        assert dec.hex() == item["plaintext_hex"]

    rk = nk["rekey_i2r"]
    k_rekeyed = noise_rekey(cs_i2r)
    assert k_rekeyed.hex() == rk["k_rekeyed_hex"]
    dec_rk = AESGCM(k_rekeyed).decrypt(
        noise_nonce(rk["nonce_after_rekey"]), bytes.fromhex(rk["ciphertext_hex"]), b""
    )
    assert dec_rk.hex() == rk["plaintext_hex"]

    r2i = nk["transport_r2i_0"]
    assert AESGCM(cs_r2i).decrypt(noise_nonce(r2i["nonce"]), bytes.fromhex(r2i["ciphertext_hex"]), b"").hex() == r2i["plaintext_hex"]

    # 3. V2 Subkey HKDF
    sub = v["v2_subkey_hkdf"]
    sk = bytes.fromhex(sub["session_key_hex"])
    for c in sub["cases"]:
        salt = c["transport_epoch"].to_bytes(8, "big")
        prk = hmac_sha256(salt, sk)
        derived = hmac_sha256(prk, V2_SUBKEY_INFO + b"\x01")
        assert derived.hex() == c["subkey_hex"]

    # 3b. Proto3 canonical wire parity for PingPong & PopEndpoint
    def encode_varint(val: int) -> bytes:
        out = bytearray()
        while val >= 0x80:
            out.append((val & 0x7F) | 0x80)
            val >>= 7
        out.append(val)
        return bytes(out)

    ping_bytes = (
        encode_varint((1 << 3) | 0) + encode_varint(1)
        + encode_varint((2 << 3) | 0) + encode_varint(42)
        + encode_varint((3 << 3) | 0) + encode_varint(1700000000000)
    )
    assert ping_bytes.hex() == "0801102a1880d095ffbc31", f"unexpected PingPong wire: {ping_bytes.hex()}"

    ep_bytes = b"".join([
        encode_varint((1 << 3) | 2) + encode_varint(8) + b"pop-cn-1",
        encode_varint((2 << 3) | 2) + encode_varint(7) + b"cn-east",
        encode_varint((3 << 3) | 2) + encode_varint(24) + b"cn1.relay.hermesflux.com",
        encode_varint((4 << 3) | 0) + encode_varint(443),
        encode_varint((5 << 3) | 2) + encode_varint(8) + b"pin-cn-1",
    ])
    assert b"cn-east" in ep_bytes and b"pin-cn-1" in ep_bytes
    assert b"\x30\x01" not in ep_bytes

    plain_ep = v["pop_endpoint_plaintext_wire"]
    plain_ep_bytes = b"".join([
        encode_varint((1 << 3) | 2) + encode_varint(len(plain_ep["pop_id"])) + plain_ep["pop_id"].encode("utf-8"),
        encode_varint((2 << 3) | 2) + encode_varint(len(plain_ep["region_id"])) + plain_ep["region_id"].encode("utf-8"),
        encode_varint((3 << 3) | 2) + encode_varint(len(plain_ep["wss_host"])) + plain_ep["wss_host"].encode("utf-8"),
        encode_varint((4 << 3) | 0) + encode_varint(plain_ep["port"]),
        encode_varint((6 << 3) | 0) + encode_varint(1 if plain_ep["allow_plaintext"] else 0),
    ])
    assert plain_ep_bytes.hex() == plain_ep["encoded_hex"]
    assert plain_ep_bytes.endswith(b"\x30\x01")

    cd = v["client_disconnect_wire"]
    cd_inner = (
        encode_varint((1 << 3) | 0) + encode_varint(cd["close_code"])
        + encode_varint((2 << 3) | 2)
        + encode_varint(len(cd["reason"].encode("utf-8")))
        + cd["reason"].encode("utf-8")
    )
    assert cd_inner.hex() == cd["inner_hex"]
    cd_tag = encode_varint((19 << 3) | 2)
    assert cd_tag.hex() == "9a01", f"tag 19 must be 2-byte varint 9a01, got {cd_tag.hex()}"
    cd_tf = (
        encode_varint((1 << 3) | 0) + encode_varint(1)
        + encode_varint((2 << 3) | 2)
        + encode_varint(len(cd["client_id"].encode("utf-8")))
        + cd["client_id"].encode("utf-8")
        + cd_tag
        + encode_varint(len(cd_inner))
        + cd_inner
    )
    assert cd_tf.hex() == cd["tunnel_frame_hex"]

    # 4. SignedEnvelope Ed25519 + tamper fail
    se = v["signed_envelope_ed25519"]
    pub = ed25519.Ed25519PublicKey.from_public_bytes(bytes.fromhex(se["ed25519_pub_hex"]))
    for key, dom in [("pop_manifest", POP_MANIFEST_DOMAIN), ("control_command", CONTROL_CMD_DOMAIN)]:
        entry = se[key]
        assert dom.hex() == entry["domain_sep_hex"]
        payload = bytes.fromhex(entry["payload_hex"])
        sig = bytes.fromhex(entry["signature_hex"])
        pub.verify(sig, dom + payload)
        tampered = bytes([payload[0] ^ 0x01]) + payload[1:]
        try:
            pub.verify(sig, dom + tampered)
            raise AssertionError("tampered payload must fail Ed25519 verify")
        except InvalidSignature:
            pass

    # 5. PKCE & PoP
    pk = v["pkce_and_pop"]
    vb = pk["verifier"].encode("utf-8")
    gw_pub = bytes.fromhex(pk["gw_pub_key_hex"])
    ch = b64u(hashlib.sha256(PKCE_DOMAIN + u16_be(len(vb)) + vb + u16_be(32) + gw_pub).digest())
    assert ch == pk["code_challenge"]
    gw_id_pub = ed25519.Ed25519PublicKey.from_public_bytes(bytes.fromhex(pk["gw_identity_pub_hex"]))
    gw_id_pub.verify(bytes.fromhex(pk["pop_signature_hex"]), bytes.fromhex(pk["pop_message_hex"]))

    # 6. Gateway Auth PoP + tamper rejections
    ga = v["gw_auth_pop"]
    assert GW_AUTH_DOMAIN.hex() == ga["domain_sep_hex"]
    def build_ga_msg(inst: str, gw_pk: bytes, ts_ms: int, nonce: str) -> bytes:
        ib = inst.encode("utf-8")
        nb = nonce.encode("utf-8")
        return GW_AUTH_DOMAIN + u16_be(len(ib)) + ib + u16_be(32) + gw_pk + u64_be(ts_ms) + u16_be(len(nb)) + nb

    ga_gw_pk = bytes.fromhex(ga["gw_pub_key_hex"])
    ga_msg = build_ga_msg(ga["instance_id"], ga_gw_pk, ga["timestamp_ms"], ga["nonce"])
    assert ga_msg.hex() == ga["message_hex"]
    ga_pub = ed25519.Ed25519PublicKey.from_public_bytes(bytes.fromhex(ga["gw_identity_pub_hex"]))
    ga_sig = bytes.fromhex(ga["signature_hex"])
    ga_pub.verify(ga_sig, ga_msg)
    bad_msgs = [
        build_ga_msg(ga["instance_id"], ga_gw_pk, ga["timestamp_ms"], ga["nonce"] + "x"),
        build_ga_msg(ga["instance_id"], ga_gw_pk, ga["timestamp_ms"] + 1, ga["nonce"]),
        build_ga_msg(ga["instance_id"], bytes([ga_gw_pk[0] ^ 1]) + ga_gw_pk[1:], ga["timestamp_ms"], ga["nonce"]),
        build_ga_msg(ga["instance_id"] + "_other", ga_gw_pk, ga["timestamp_ms"], ga["nonce"]),
    ]
    for bm in bad_msgs:
        try:
            ga_pub.verify(ga_sig, bm)
            raise AssertionError("tampered gw_auth_pop must fail Ed25519 verify")
        except InvalidSignature:
            pass

    print("Python L1 golden vector verification: ALL PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main())
