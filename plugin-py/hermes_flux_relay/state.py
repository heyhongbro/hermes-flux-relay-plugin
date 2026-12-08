"""Persistent gateway identity, control-plane config, and Sidecar env builder."""

from __future__ import annotations

import json
import os
import secrets
import socket
from pathlib import Path
from typing import Any, Dict, Optional

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

DEFAULT_CONTROL_PLANE_URL = "https://cloud.hermesflux.com"


def default_state_dir() -> Path:
    override = os.environ.get("HERMES_RELAY_STATE_DIR", "").strip()
    if override:
        return Path(override)
    return Path.home() / ".hermes-flux-relay"


def config_path(state_dir: Path) -> Path:
    return state_dir / "config.json"


def load_config(state_dir: Path) -> Dict[str, Any]:
    path = config_path(state_dir)
    if not path.exists():
        return {}
    raw = json.loads(path.read_text(encoding="utf-8"))
    return raw if isinstance(raw, dict) else {}


def save_config(state_dir: Path, data: Dict[str, Any]) -> Path:
    state_dir.mkdir(parents=True, exist_ok=True)
    if os.name != "nt":
        try:
            os.chmod(state_dir, 0o700)
        except OSError:
            pass
    target = config_path(state_dir)
    tmp = state_dir / "config.json.tmp"
    tmp.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    if os.name != "nt":
        try:
            os.chmod(tmp, 0o600)
        except OSError:
            pass
    tmp.replace(target)
    return target


def derive_public_keys(ed25519_seed_hex: str, x25519_seed_hex: str) -> Dict[str, str]:
    ed_priv = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(ed25519_seed_hex))
    x_priv = X25519PrivateKey.from_private_bytes(bytes.fromhex(x25519_seed_hex))
    ed_pub = ed_priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    x_pub = x_priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    return {
        "gw_identity_pub_key_hex": ed_pub.hex(),
        "gw_pub_key_hex": x_pub.hex(),
    }


def ensure_gateway_identity(
    state_dir: Path,
    *,
    instance_id: Optional[str] = None,
    hostname: Optional[str] = None,
) -> Dict[str, Any]:
    cfg = load_config(state_dir)
    changed = False

    if instance_id:
        if cfg.get("instance_id") != instance_id:
            cfg["instance_id"] = instance_id
            changed = True
    elif not cfg.get("instance_id"):
        cfg["instance_id"] = f"inst_{secrets.token_hex(6)}"
        changed = True

    if not cfg.get("ed25519_seed_hex"):
        cfg["ed25519_seed_hex"] = secrets.token_bytes(32).hex()
        changed = True

    if not cfg.get("x25519_seed_hex"):
        cfg["x25519_seed_hex"] = secrets.token_bytes(32).hex()
        changed = True

    if hostname:
        if cfg.get("hostname") != hostname:
            cfg["hostname"] = hostname
            changed = True
    elif not cfg.get("hostname"):
        cfg["hostname"] = socket.gethostname() or "hermes-gateway"
        changed = True

    pubs = derive_public_keys(cfg["ed25519_seed_hex"], cfg["x25519_seed_hex"])
    if cfg.get("gw_identity_pub_key_hex") != pubs["gw_identity_pub_key_hex"]:
        cfg["gw_identity_pub_key_hex"] = pubs["gw_identity_pub_key_hex"]
        changed = True
    if cfg.get("gw_pub_key_hex") != pubs["gw_pub_key_hex"]:
        cfg["gw_pub_key_hex"] = pubs["gw_pub_key_hex"]
        changed = True

    if changed:
        save_config(state_dir, cfg)
    return cfg


def build_sidecar_env(
    cfg: Dict[str, Any],
    *,
    gateway_addr: str = "127.0.0.1:18789",
    state_dir: Optional[Path] = None,
    insecure_ws_test: bool = False,
) -> Dict[str, str]:
    required = [
        "instance_id",
        "control_plane_url",
        "pop_manifest_b64",
        "root_pub_key_hex",
        "ed25519_seed_hex",
        "x25519_seed_hex",
    ]
    missing = [k for k in required if not cfg.get(k)]
    if missing:
        raise ValueError(
            f"Relay gateway not enrolled yet (missing {', '.join(missing)}). Run `hermes-flux-relay login` or `hermes-flux-relay up` first."
        )

    env: Dict[str, str] = {
        "HERMES_RELAY_INSTANCE_ID": str(cfg["instance_id"]),
        "HERMES_RELAY_CONTROL_PLANE_URL": str(cfg["control_plane_url"]),
        "HERMES_RELAY_POP_MANIFEST_B64": str(cfg["pop_manifest_b64"]),
        "HERMES_RELAY_ROOT_VK_HEX": str(cfg["root_pub_key_hex"]),
        "HERMES_RELAY_ED25519_SEED_HEX": str(cfg["ed25519_seed_hex"]),
        "HERMES_RELAY_X25519_SEED_HEX": str(cfg["x25519_seed_hex"]),
        "HERMES_GATEWAY_ADDR": str(gateway_addr),
    }
    if state_dir is not None:
        env["HERMES_RELAY_STATE_DIR"] = str(state_dir)
    if cfg.get("session_token"):
        env["HERMES_RELAY_GATEWAY_TOKEN"] = str(cfg["session_token"])
    if insecure_ws_test:
        env["HERMES_RELAY_INSECURE_WS_TEST"] = "1"
    return env
