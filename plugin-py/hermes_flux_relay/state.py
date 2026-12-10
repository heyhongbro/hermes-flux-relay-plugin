"""Persistent gateway identity, control-plane config, and Sidecar env builder."""

from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import secrets
import socket
import urllib.request
from pathlib import Path
from typing import Any, Callable, Dict, Optional

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

PLUGIN_VERSION = "0.1.4"
DEFAULT_CONTROL_PLANE_URL = "https://cloud.hermesflux.com"
DEFAULT_GATEWAY_ADDR = "127.0.0.1:9119"
_INVALID_INSTALL_IDS = frozenset({"unknown", "default", "none", "null"})


def default_gateway_addr() -> str:
    override = os.environ.get("HERMES_GATEWAY_ADDR", "").strip()
    if override:
        return override
    return DEFAULT_GATEWAY_ADDR


def validate_loopback_gateway_addr(addr: str) -> str:
    raw = addr.strip()
    if not raw:
        raise ValueError("Gateway address cannot be empty")
    if raw.startswith("["):
        end = raw.find("]:")
        if end == -1:
            raise ValueError(f"Invalid IPv6 gateway address (expected [::1]:port): {addr}")
        host = raw[1:end]
        port_str = raw[end + 2 :]
    else:
        if raw.count(":") != 1:
            raise ValueError(f"Invalid gateway address (expected host:port): {addr}")
        host, port_str = raw.rsplit(":", 1)

    try:
        ip = ipaddress.ip_address(host)
    except ValueError as exc:
        raise ValueError(f"Gateway host must be a loopback IP (127.0.0.1 or ::1): {addr}") from exc
    if not ip.is_loopback:
        raise ValueError(f"Non-loopback gateway target rejected: {addr}")

    try:
        port = int(port_str)
    except ValueError as exc:
        raise ValueError(f"Invalid gateway port: {addr}") from exc
    if not (1 <= port <= 65535):
        raise ValueError(f"Gateway port out of range (1..65535): {addr}")
    return raw


def default_state_dir() -> Path:
    override = os.environ.get("HERMES_RELAY_STATE_DIR", "").strip()
    if override:
        return Path(override)
    legacy_dir = Path.home() / ".hermes-flux-relay"
    hermes_home_env = os.environ.get("HERMES_HOME", "").strip()
    hermes_dir = Path(hermes_home_env) if hermes_home_env else (Path.home() / ".hermes")
    hermes_relay_dir = hermes_dir / "relay"

    # Prevent split-brain between systemd ($HERMES_HOME/relay) and interactive SSH CLI
    if hermes_home_env:
        if config_path(hermes_relay_dir).exists() or not config_path(legacy_dir).exists():
            return hermes_relay_dir
        return legacy_dir
    if config_path(hermes_relay_dir).exists():
        return hermes_relay_dir
    if config_path(legacy_dir).exists():
        return legacy_dir
    if hermes_dir.is_dir():
        return hermes_relay_dir
    return legacy_dir


def probe_gateway_install_id(gateway_addr: str) -> Optional[str]:
    validated = validate_loopback_gateway_addr(gateway_addr)
    req = urllib.request.Request(
        f"http://{validated}/api/status",
        headers={"Accept": "application/json", "User-Agent": f"hermes-flux-relay-cli/{PLUGIN_VERSION}"},
        method="GET",
    )
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(req, timeout=1.0) as resp:  # noqa: S310
            payload = json.loads(resp.read().decode("utf-8"))
    except Exception:  # noqa: BLE001
        return None
    raw_id = payload.get("install_id") if isinstance(payload, dict) else None
    if not isinstance(raw_id, str):
        return None
    norm = raw_id.strip()
    if len(norm) < 8 or len(norm) > 128 or norm.lower() in _INVALID_INSTALL_IDS:
        return None
    return norm


def derive_stable_instance_id(install_id: str, gw_pub_key_hex: str) -> str:
    digest = hashlib.sha256(f"hermes-flux-relay:v1:{install_id}:{gw_pub_key_hex.lower()}".encode("utf-8")).hexdigest()
    return f"inst_{digest[:12]}"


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
    gateway_addr: Optional[str] = None,
    probe_fn: Optional[Callable[[str], Optional[str]]] = None,
) -> Dict[str, Any]:
    cfg = load_config(state_dir)
    changed = False

    if not cfg.get("ed25519_seed_hex"):
        cfg["ed25519_seed_hex"] = secrets.token_bytes(32).hex()
        changed = True

    if not cfg.get("x25519_seed_hex"):
        cfg["x25519_seed_hex"] = secrets.token_bytes(32).hex()
        changed = True

    pubs = derive_public_keys(cfg["ed25519_seed_hex"], cfg["x25519_seed_hex"])
    if cfg.get("gw_identity_pub_key_hex") != pubs["gw_identity_pub_key_hex"]:
        cfg["gw_identity_pub_key_hex"] = pubs["gw_identity_pub_key_hex"]
        changed = True
    if cfg.get("gw_pub_key_hex") != pubs["gw_pub_key_hex"]:
        cfg["gw_pub_key_hex"] = pubs["gw_pub_key_hex"]
        changed = True

    if instance_id:
        if cfg.get("instance_id") != instance_id:
            cfg["instance_id"] = instance_id
            changed = True
    elif not cfg.get("instance_id"):
        install_id = (probe_fn or probe_gateway_install_id)(gateway_addr) if gateway_addr else None
        if install_id:
            cfg["gateway_install_id"] = install_id
            cfg["instance_id"] = derive_stable_instance_id(install_id, pubs["gw_pub_key_hex"])
        else:
            cfg["instance_id"] = f"inst_{secrets.token_hex(6)}"
        changed = True

    if hostname:
        if cfg.get("hostname") != hostname:
            cfg["hostname"] = hostname
            changed = True
    elif not cfg.get("hostname"):
        cfg["hostname"] = socket.gethostname() or "hermes-gateway"
        changed = True

    if changed:
        save_config(state_dir, cfg)
    return cfg


def build_sidecar_env(
    cfg: Dict[str, Any],
    *,
    gateway_addr: Optional[str] = None,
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

    resolved_gateway_addr = validate_loopback_gateway_addr(
        str(
            gateway_addr
            or os.environ.get("HERMES_GATEWAY_ADDR", "").strip()
            or cfg.get("gateway_addr")
            or DEFAULT_GATEWAY_ADDR
        )
    )

    env: Dict[str, str] = {
        "HERMES_RELAY_INSTANCE_ID": str(cfg["instance_id"]),
        "HERMES_RELAY_CONTROL_PLANE_URL": str(cfg["control_plane_url"]),
        "HERMES_RELAY_POP_MANIFEST_B64": str(cfg["pop_manifest_b64"]),
        "HERMES_RELAY_ROOT_VK_HEX": str(cfg["root_pub_key_hex"]),
        "HERMES_RELAY_ED25519_SEED_HEX": str(cfg["ed25519_seed_hex"]),
        "HERMES_RELAY_X25519_SEED_HEX": str(cfg["x25519_seed_hex"]),
        "HERMES_GATEWAY_ADDR": resolved_gateway_addr,
    }
    if state_dir is not None:
        env["HERMES_RELAY_STATE_DIR"] = str(state_dir)
    if cfg.get("session_token"):
        env["HERMES_RELAY_GATEWAY_TOKEN"] = str(cfg["session_token"])
    if insecure_ws_test:
        env["HERMES_RELAY_INSECURE_WS_TEST"] = "1"
    return env
