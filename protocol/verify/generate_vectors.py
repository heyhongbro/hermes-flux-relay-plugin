#!/usr/bin/env python3
"""Deterministic golden test vector generator for Hermes Flux Relay v0.1.0."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import struct
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

PROTOCOL_NAME = b"Noise_IK_25519_AESGCM_SHA256"
PROLOGUE_DOMAIN = b"hermes-flux-noise-ik-v1\x00"
POP_MANIFEST_DOMAIN = b"hermes-flux-pop-manifest-v1\x00"
CONTROL_CMD_DOMAIN = b"hermes-flux-cmd-v1\x00"
PKCE_DOMAIN = b"hermes-flux-pkce-v1\x00"
PKCE_POP_DOMAIN = b"hermes-flux-pkce-pop-v1\x00"
GW_AUTH_DOMAIN = b"hermes-flux-gw-auth-v1\x00"
V2_SUBKEY_INFO = b"hermes-flux-v2-subkey"


def u16_be(n: int) -> bytes:
    return struct.pack(">H", n)


def u64_be(n: int) -> bytes:
    return struct.pack(">Q", n)


def encode_varint(val: int) -> bytes:
    out = bytearray()
    while val >= 0x80:
        out.append((val & 0x7F) | 0x80)
        val >>= 7
    out.append(val)
    return bytes(out)


def encode_proto_uint(field_num: int, val: int) -> bytes:
    if val == 0:
        return b""
    return encode_varint((field_num << 3) | 0) + encode_varint(val)


def encode_proto_bytes(field_num: int, raw: bytes) -> bytes:
    if not raw:
        return b""
    return encode_varint((field_num << 3) | 2) + encode_varint(len(raw)) + raw


def encode_proto_str(field_num: int, text: str) -> bytes:
    if not text:
        return b""
    return encode_proto_bytes(field_num, text.encode("utf-8"))


def encode_prologue(
    version: str,
    instance_id: str,
    client_pub_key: bytes,
    gw_pub_key: bytes,
    tunnel_kind: str,
) -> bytes:
    assert len(client_pub_key) == 32
    assert len(gw_pub_key) == 32
    v = version.encode("utf-8")
    inst = instance_id.encode("utf-8")
    tk = tunnel_kind.encode("utf-8")
    return (
        PROLOGUE_DOMAIN
        + u16_be(len(v))
        + v
        + u16_be(len(inst))
        + inst
        + u16_be(32)
        + client_pub_key
        + u16_be(32)
        + gw_pub_key
        + u16_be(len(tk))
        + tk
    )


def hmac_sha256(key: bytes, data: bytes) -> bytes:
    return hmac.new(key, data, hashlib.sha256).digest()


def hkdf2(chaining_key: bytes, input_key_material: bytes) -> tuple[bytes, bytes]:
    temp_key = hmac_sha256(chaining_key, input_key_material)
    out1 = hmac_sha256(temp_key, b"\x01")
    out2 = hmac_sha256(temp_key, out1 + b"\x02")
    return out1, out2


def noise_nonce(n: int) -> bytes:
    return b"\x00\x00\x00\x00" + struct.pack(">Q", n)


def aesgcm_encrypt(key: bytes, n: int, ad: bytes, pt: bytes) -> bytes:
    return AESGCM(key).encrypt(noise_nonce(n), pt, ad)


def noise_rekey(key: bytes) -> bytes:
    nonce = b"\x00\x00\x00\x00" + b"\xff" * 8
    return AESGCM(key).encrypt(nonce, b"\x00" * 32, b"")[:32]


def x25519_pub(priv_bytes: bytes) -> bytes:
    priv = x25519.X25519PrivateKey.from_private_bytes(priv_bytes)
    return priv.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )


def x25519_dh(priv_bytes: bytes, pub_bytes: bytes) -> bytes:
    priv = x25519.X25519PrivateKey.from_private_bytes(priv_bytes)
    pub = x25519.X25519PublicKey.from_public_bytes(pub_bytes)
    return priv.exchange(pub)


def b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def main() -> None:
    # Deterministic seeds for X25519 keys
    s_i_priv = bytes.fromhex(
        "101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f"
    )
    e_i_priv = bytes.fromhex(
        "303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f"
    )
    s_r_priv = bytes.fromhex(
        "505152535455565758595a5b5c5d5e5f606162636465666768696a6b6c6d6e6f"
    )
    e_r_priv = bytes.fromhex(
        "707172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f"
    )

    s_i_pub = x25519_pub(s_i_priv)
    e_i_pub = x25519_pub(e_i_priv)
    s_r_pub = x25519_pub(s_r_priv)
    e_r_pub = x25519_pub(e_r_priv)

    version = "1"
    instance_id = "inst_01hf9a2b3c4d5e6f7g8h"
    tunnel_kind = "client_admin"
    prologue = encode_prologue(version, instance_id, s_i_pub, s_r_pub, tunnel_kind)

    # Noise_IK InitializeSymmetric
    h = PROTOCOL_NAME + b"\x00" * (32 - len(PROTOCOL_NAME))
    ck = h

    def mix_hash(data: bytes) -> None:
        nonlocal h
        h = hashlib.sha256(h + data).digest()

    mix_hash(prologue)
    mix_hash(s_r_pub)  # pre-message <- s

    # Msg 1: -> e, es, s, ss (0-byte payload)
    mix_hash(e_i_pub)
    ck, k = hkdf2(ck, x25519_dh(e_i_priv, s_r_pub))
    enc_s = aesgcm_encrypt(k, 0, h, s_i_pub)
    mix_hash(enc_s)
    ck, k = hkdf2(ck, x25519_dh(s_i_priv, s_r_pub))
    enc_p1 = aesgcm_encrypt(k, 0, h, b"")
    mix_hash(enc_p1)
    msg1 = e_i_pub + enc_s + enc_p1
    assert len(msg1) == 96

    # Msg 2: <- e, ee, se (0-byte payload)
    mix_hash(e_r_pub)
    ck, k = hkdf2(ck, x25519_dh(e_r_priv, e_i_pub))
    ck, k = hkdf2(ck, x25519_dh(e_r_priv, s_i_pub))
    enc_p2 = aesgcm_encrypt(k, 0, h, b"")
    mix_hash(enc_p2)
    msg2 = e_r_pub + enc_p2
    assert len(msg2) == 48

    cs_i2r_key, cs_r2i_key = hkdf2(ck, b"")

    pt0 = b"hello-hermes-relay"
    ct0 = aesgcm_encrypt(cs_i2r_key, 0, b"", pt0)

    pt1 = bytes(i % 251 for i in range(4096))
    ct1 = aesgcm_encrypt(cs_i2r_key, 1, b"", pt1)

    n_u32_max = 0xFFFFFFFF
    pt_u32_max = b"boundary-2^32-minus-1"
    ct_u32_max = aesgcm_encrypt(cs_i2r_key, n_u32_max, b"", pt_u32_max)

    n_u32_wrap = 0x100000000
    pt_u32_wrap = b"boundary-2^32-carry"
    ct_u32_wrap = aesgcm_encrypt(cs_i2r_key, n_u32_wrap, b"", pt_u32_wrap)

    k_rekeyed = noise_rekey(cs_i2r_key)
    n_after_rekey = 0x100000001
    pt_after_rekey = b"post-rekey-monotonic-nonce"
    ct_after_rekey = aesgcm_encrypt(k_rekeyed, n_after_rekey, b"", pt_after_rekey)

    pt_r2i = b"ack-from-gateway-sidecar"
    ct_r2i = aesgcm_encrypt(cs_r2i_key, 0, b"", pt_r2i)

    # V2 subkey derivation via HKDF-SHA256
    def derive_v2_subkey(session_key: bytes, epoch: int) -> bytes:
        salt = struct.pack(">Q", epoch)
        prk = hmac_sha256(salt, session_key)
        return hmac_sha256(prk, V2_SUBKEY_INFO + b"\x01")

    subkey_ep1 = derive_v2_subkey(cs_i2r_key, 1)
    subkey_ep_hi = derive_v2_subkey(cs_i2r_key, 0x100000007)

    # Ed25519 SignedEnvelope & PKCE PoP
    ed_seed = bytes.fromhex(
        "909192939495969798999a9b9c9d9e9fa0a1a2a3a4a5a6a7a8a9aaabacadaeaf"
    )
    ed_priv = ed25519.Ed25519PrivateKey.from_private_bytes(ed_seed)
    ed_pub = ed_priv.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )

    manifest_payload = bytes.fromhex("080110e8b38fa8c23418c0f0c2b5c234")
    manifest_sig = ed_priv.sign(POP_MANIFEST_DOMAIN + manifest_payload)

    cmd_payload = bytes.fromhex("0a14696e73745f3031686639613262336334643565361807")
    cmd_sig = ed_priv.sign(CONTROL_CMD_DOMAIN + cmd_payload)

    verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
    verifier_bytes = verifier.encode("utf-8")
    pkce_input = (
        PKCE_DOMAIN
        + u16_be(len(verifier_bytes))
        + verifier_bytes
        + u16_be(32)
        + s_r_pub
    )
    code_challenge = b64u(hashlib.sha256(pkce_input).digest())
    inst_bytes = instance_id.encode("utf-8")
    ch_bytes = code_challenge.encode("utf-8")
    pop_msg = (
        PKCE_POP_DOMAIN
        + u16_be(len(inst_bytes))
        + inst_bytes
        + u16_be(32)
        + s_r_pub
        + u16_be(len(ch_bytes))
        + ch_bytes
    )
    pop_sig = ed_priv.sign(pop_msg)

    gw_auth_ts_ms = 1760000000123
    gw_auth_nonce = "gw_nonce_0123456789abcdef"
    gw_auth_nonce_bytes = gw_auth_nonce.encode("utf-8")
    gw_auth_msg = (
        GW_AUTH_DOMAIN
        + u16_be(len(inst_bytes))
        + inst_bytes
        + u16_be(32)
        + s_r_pub
        + u64_be(gw_auth_ts_ms)
        + u16_be(len(gw_auth_nonce_bytes))
        + gw_auth_nonce_bytes
    )
    gw_auth_sig = ed_priv.sign(gw_auth_msg)

    cd_client_id = "cli_1"
    cd_close_code = 1000
    cd_reason = "CLIENT_DISCONNECTED"
    cd_inner = encode_proto_uint(1, cd_close_code) + encode_proto_str(2, cd_reason)
    cd_frame = (
        encode_proto_uint(1, 1)
        + encode_proto_str(2, cd_client_id)
        + encode_varint((19 << 3) | 2)
        + encode_varint(len(cd_inner))
        + cd_inner
    )

    vectors = {
        "spec_version": "0.1.0",
        "prologue_canonical": {
            "version": version,
            "instance_id": instance_id,
            "client_pub_key_hex": s_i_pub.hex(),
            "gw_pub_key_hex": s_r_pub.hex(),
            "tunnel_kind": tunnel_kind,
            "encoded_hex": prologue.hex(),
        },
        "noise_ik_full": {
            "s_i_priv_hex": s_i_priv.hex(),
            "s_i_pub_hex": s_i_pub.hex(),
            "e_i_priv_hex": e_i_priv.hex(),
            "e_i_pub_hex": e_i_pub.hex(),
            "s_r_priv_hex": s_r_priv.hex(),
            "s_r_pub_hex": s_r_pub.hex(),
            "e_r_priv_hex": e_r_priv.hex(),
            "e_r_pub_hex": e_r_pub.hex(),
            "msg1_hex": msg1.hex(),
            "msg2_hex": msg2.hex(),
            "handshake_hash_hex": h.hex(),
            "cs_i2r_key_hex": cs_i2r_key.hex(),
            "cs_r2i_key_hex": cs_r2i_key.hex(),
            "transport_i2r": [
                {"nonce": 0, "plaintext_hex": pt0.hex(), "ciphertext_hex": ct0.hex()},
                {"nonce": 1, "plaintext_hex": pt1.hex(), "ciphertext_hex": ct1.hex()},
                {
                    "nonce": n_u32_max,
                    "plaintext_hex": pt_u32_max.hex(),
                    "ciphertext_hex": ct_u32_max.hex(),
                },
                {
                    "nonce": n_u32_wrap,
                    "plaintext_hex": pt_u32_wrap.hex(),
                    "ciphertext_hex": ct_u32_wrap.hex(),
                },
            ],
            "rekey_i2r": {
                "k_rekeyed_hex": k_rekeyed.hex(),
                "nonce_after_rekey": n_after_rekey,
                "plaintext_hex": pt_after_rekey.hex(),
                "ciphertext_hex": ct_after_rekey.hex(),
            },
            "transport_r2i_0": {
                "nonce": 0,
                "plaintext_hex": pt_r2i.hex(),
                "ciphertext_hex": ct_r2i.hex(),
            },
        },
        "v2_subkey_hkdf": {
            "session_key_hex": cs_i2r_key.hex(),
            "cases": [
                {"transport_epoch": 1, "subkey_hex": subkey_ep1.hex()},
                {"transport_epoch": 0x100000007, "subkey_hex": subkey_ep_hi.hex()},
            ],
        },
        "signed_envelope_ed25519": {
            "ed25519_seed_hex": ed_seed.hex(),
            "ed25519_pub_hex": ed_pub.hex(),
            "pop_manifest": {
                "domain_sep_hex": POP_MANIFEST_DOMAIN.hex(),
                "payload_hex": manifest_payload.hex(),
                "signature_hex": manifest_sig.hex(),
            },
            "control_command": {
                "domain_sep_hex": CONTROL_CMD_DOMAIN.hex(),
                "payload_hex": cmd_payload.hex(),
                "signature_hex": cmd_sig.hex(),
            },
        },
        "pkce_and_pop": {
            "verifier": verifier,
            "gw_pub_key_hex": s_r_pub.hex(),
            "instance_id": instance_id,
            "code_challenge": code_challenge,
            "gw_identity_pub_hex": ed_pub.hex(),
            "pop_message_hex": pop_msg.hex(),
            "pop_signature_hex": pop_sig.hex(),
        },
        "gw_auth_pop": {
            "domain_sep_hex": GW_AUTH_DOMAIN.hex(),
            "instance_id": instance_id,
            "gw_pub_key_hex": s_r_pub.hex(),
            "gw_identity_pub_hex": ed_pub.hex(),
            "timestamp_ms": gw_auth_ts_ms,
            "nonce": gw_auth_nonce,
            "message_hex": gw_auth_msg.hex(),
            "signature_hex": gw_auth_sig.hex(),
        },
        "client_disconnect_wire": {
            "client_id": cd_client_id,
            "close_code": cd_close_code,
            "reason": cd_reason,
            "inner_hex": cd_inner.hex(),
            "tunnel_frame_hex": cd_frame.hex(),
        },
    }

    out_path = Path(__file__).resolve().parent.parent / "test-vectors" / "vectors-v0.1.0.json"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(vectors, indent=2) + "\n", encoding="utf-8")
    print(f"Generated {out_path}")


if __name__ == "__main__":
    main()
