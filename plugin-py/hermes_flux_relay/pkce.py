"""Canonical PKCE challenge and Gateway Ed25519 Proof-of-Possession helpers."""

from __future__ import annotations

import base64
import hashlib
import struct

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

DOMAIN_PKCE_CHALLENGE = b"hermes-flux-pkce-v1\x00"
DOMAIN_PKCE_POP = b"hermes-flux-pkce-pop-v1\x00"


def compute_canonical_pkce_challenge(verifier: str, gw_pub_key: bytes) -> str:
    if len(gw_pub_key) != 32:
        raise ValueError("gw_pub_key must be 32 bytes")
    vb = verifier.encode("utf-8")
    digest = hashlib.sha256(
        DOMAIN_PKCE_CHALLENGE
        + struct.pack(">H", len(vb))
        + vb
        + struct.pack(">H", 32)
        + gw_pub_key
    ).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


def build_pkce_pop_message(instance_id: str, gw_pub_key: bytes, challenge: str) -> bytes:
    if len(gw_pub_key) != 32:
        raise ValueError("gw_pub_key must be 32 bytes")
    inst = instance_id.encode("utf-8")
    ch = challenge.encode("utf-8")
    return (
        DOMAIN_PKCE_POP
        + struct.pack(">H", len(inst))
        + inst
        + struct.pack(">H", 32)
        + gw_pub_key
        + struct.pack(">H", len(ch))
        + ch
    )


def sign_gateway_pop(
    ed25519_priv_seed: bytes,
    instance_id: str,
    gw_pub_key: bytes,
    challenge: str,
) -> bytes:
    if len(ed25519_priv_seed) != 32:
        raise ValueError("ed25519_priv_seed must be 32 bytes")
    sk = Ed25519PrivateKey.from_private_bytes(ed25519_priv_seed)
    msg = build_pkce_pop_message(instance_id, gw_pub_key, challenge)
    return sk.sign(msg)
