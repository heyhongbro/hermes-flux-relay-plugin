"""Shared enrollment, status, root-key pinning, and local unbind helpers."""

from __future__ import annotations

import json
import os
import re
import urllib.request
from pathlib import Path
from typing import Any, Callable, Dict, Optional

from .state import (
    DEFAULT_CONTROL_PLANE_URL,
    PLUGIN_VERSION,
    config_file_lock,
    default_state_dir,
    ensure_gateway_identity,
    is_recorded_sidecar_running,
    load_config,
    read_anti_rollback_root_vk_hex,
    read_local_install_id,
    read_sidecar_pid_record,
    save_config,
)

_SECRET_PATTERN = re.compile(r"(hf_pre_[A-Za-z0-9_\-]+|Bearer\s+[A-Za-z0-9._\-]+)", re.IGNORECASE)
_HEX64_PATTERN = re.compile(r"[0-9a-f]{64}")


class EnrollmentError(RuntimeError):
    """Structured enrollment failure safe to surface over HTTP or CLI."""

    def __init__(
        self,
        message: str,
        *,
        code: str = "ENROLL_FAILED",
        status_code: int = 400,
        instance_id: Optional[str] = None,
    ) -> None:
        super().__init__(redact_enrollment_secrets(message))
        self.code = code
        self.status_code = status_code
        self.instance_id = instance_id


def redact_enrollment_secrets(text: str) -> str:
    return _SECRET_PATTERN.sub("[REDACTED]", text)


def is_config_enrolled(cfg: Dict[str, Any]) -> bool:
    return bool(cfg.get("pop_manifest_b64") and cfg.get("instance_id"))


def locked_control_plane_url() -> str:
    return (
        os.environ.get("HERMES_RELAY_CONTROL_PLANE_URL", "").strip()
        or os.environ.get("HERMES_RELAY_CONTROL_PLANE", "").strip()
        or DEFAULT_CONTROL_PLANE_URL
    ).rstrip("/")


def verify_and_pin_root_key(
    ident_obj: Dict[str, Any],
    returned_raw: Any,
    *,
    state_dir: Optional[Path] = None,
) -> None:
    if not isinstance(returned_raw, str):
        raise ValueError("Invalid rootPubKeyHex from control plane")
    returned_norm = returned_raw.strip().lower()
    if not _HEX64_PATTERN.fullmatch(returned_norm):
        raise ValueError("Invalid rootPubKeyHex from control plane")
    pinned_env = os.environ.get("HERMES_RELAY_PINNED_ROOT_VK_HEX", "").strip().lower()
    if pinned_env and returned_norm != pinned_env:
        raise ValueError("TUF root public key mismatch against pinned key")
    existing_root = str(ident_obj.get("root_pub_key_hex") or "").strip().lower()
    if existing_root and existing_root != returned_norm:
        raise ValueError("TUF root public key mismatch (possible MITM)")
    if state_dir is not None:
        anti_rollback_root = read_anti_rollback_root_vk_hex(state_dir)
        if anti_rollback_root and anti_rollback_root != returned_norm:
            raise ValueError("TUF root public key mismatch against anti_rollback.json")
    ident_obj["root_pub_key_hex"] = returned_norm


def _default_http_json(
    url: str,
    *,
    method: str = "POST",
    body: Optional[Dict[str, Any]] = None,
    timeout_sec: int = 15,
) -> Any:
    data = json.dumps(body).encode("utf-8") if body is not None else None
    headers = {
        "Accept": "application/json",
        "User-Agent": f"hermes-flux-relay-plugin/{PLUGIN_VERSION}",
    }
    if data is not None:
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    with urllib.request.urlopen(req, timeout=timeout_sec) as resp:  # noqa: S310
        return json.loads(resp.read().decode("utf-8"))


def validate_pre_auth_key(raw: Any) -> str:
    if not isinstance(raw, str):
        raise EnrollmentError("Missing pre_auth_key", code="INVALID_KEY", status_code=400)
    key = raw.strip()
    if not key or len(key) > 512 or any(ch.isspace() for ch in key):
        raise EnrollmentError("Invalid pre_auth_key format", code="INVALID_KEY", status_code=400)
    return key


def get_enrollment_status(state_dir: Optional[Path] = None) -> Dict[str, Any]:
    target_dir = Path(state_dir) if state_dir is not None else default_state_dir()
    cfg = load_config(target_dir)
    enrolled = is_config_enrolled(cfg)
    pid_rec = read_sidecar_pid_record(target_dir)
    out: Dict[str, Any] = {
        "installed": True,
        "enrolled": enrolled,
        "pluginVersion": PLUGIN_VERSION,
        "sidecarRunning": is_recorded_sidecar_running(pid_rec),
    }
    if enrolled and cfg.get("instance_id"):
        out["instanceId"] = str(cfg["instance_id"])
    local_install_id = cfg.get("gateway_install_id") or read_local_install_id(saved_cfg=cfg)
    if local_install_id:
        out["installId"] = str(local_install_id)
    return out


def enroll_with_pre_auth_key(
    pre_auth_key_raw: Any,
    *,
    state_dir: Optional[Path] = None,
    control_plane_url: Optional[str] = None,
    gateway_addr: Optional[str] = None,
    reject_if_enrolled: bool = True,
    allow_loopback_http_probe: bool = False,
    http_json: Optional[Callable[..., Any]] = None,
) -> Dict[str, Any]:
    """Perform fast, locked enrollment exchange without downloading or spawning sidecar."""
    pre_auth_key = validate_pre_auth_key(pre_auth_key_raw)
    target_dir = Path(state_dir) if state_dir is not None else default_state_dir()
    base = (control_plane_url or locked_control_plane_url()).rstrip("/")
    caller = http_json or _default_http_json

    with config_file_lock(target_dir):
        saved_cfg = load_config(target_dir)
        if reject_if_enrolled and is_config_enrolled(saved_cfg):
            raise EnrollmentError(
                "ALREADY_ENROLLED",
                code="ALREADY_ENROLLED",
                status_code=409,
                instance_id=str(saved_cfg.get("instance_id") or "") or None,
            )

        effective_addr = (
            str(gateway_addr).strip()
            if gateway_addr and str(gateway_addr).strip()
            else str(saved_cfg.get("gateway_addr") or "").strip()
            or os.environ.get("HERMES_GATEWAY_ADDR", "").strip()
            or None
        )
        ident = ensure_gateway_identity(
            target_dir,
            gateway_addr=effective_addr,
            probe_fn=(None if allow_loopback_http_probe else (lambda _addr: None)),
        )
        instance_id = str(ident["instance_id"])
        gw_pub_hex = str(ident["gw_pub_key_hex"])
        gw_id_hex = str(ident["gw_identity_pub_key_hex"])
        local_install_id = ident.get("gateway_install_id") or read_local_install_id(saved_cfg=ident)

        ex_body: Dict[str, Any] = {
            "pre_auth_key": pre_auth_key,
            "instance_id": instance_id,
            "gw_pub_key_hex": gw_pub_hex,
            "gw_identity_pub_key_hex": gw_id_hex,
            "hostname": ident.get("hostname"),
        }
        if local_install_id:
            ex_body["install_id"] = local_install_id

        try:
            resp = caller(
                f"{base}/v1/auth/pre-auth-keys/exchange",
                method="POST",
                body=ex_body,
            )
        except EnrollmentError:
            raise
        except Exception as exc:  # noqa: BLE001
            raise EnrollmentError(
                f"Control plane exchange failed: {redact_enrollment_secrets(str(exc))}",
                code="EXCHANGE_FAILED",
                status_code=502,
            ) from None

        if not isinstance(resp, dict) or not (resp.get("popManifestB64") and resp.get("rootPubKeyHex")):
            raise EnrollmentError(
                "Control plane did not return signed enrollment manifest",
                code="EXCHANGE_INVALID",
                status_code=502,
            )

        canonical_id = str(resp.get("instanceId") or instance_id).strip()
        try:
            verify_and_pin_root_key(ident, resp.get("rootPubKeyHex"), state_dir=target_dir)
        except ValueError as exc:
            raise EnrollmentError(str(exc), code="ROOT_KEY_MISMATCH", status_code=502) from None

        ident["instance_id"] = canonical_id
        if local_install_id:
            ident["gateway_install_id"] = local_install_id
        ident["control_plane_url"] = base
        if effective_addr:
            ident["gateway_addr"] = effective_addr
        ident["pop_manifest_b64"] = resp["popManifestB64"]
        if resp.get("sessionToken"):
            ident["session_token"] = resp["sessionToken"]
        if resp.get("gatewayToken"):
            ident["gateway_token"] = resp["gatewayToken"]
        # Never persist the one-time pre_auth_key on disk.
        ident.pop("pre_auth_key", None)
        save_config(target_dir, ident)

    out: Dict[str, Any] = {
        "ok": True,
        "instanceId": canonical_id,
        "sidecarStarting": True,
    }
    if local_install_id:
        out["installId"] = str(local_install_id)
    if resp.get("keyEpoch") is not None:
        out["keyEpoch"] = resp.get("keyEpoch")
    return out


def unbind_local_enrollment(state_dir: Optional[Path] = None) -> Dict[str, Any]:
    """Clear local cloud enrollment while preserving hardware keys and root-key anti-rollback pin."""
    target_dir = Path(state_dir) if state_dir is not None else default_state_dir()
    with config_file_lock(target_dir):
        cfg = load_config(target_dir)
        had_enrollment = is_config_enrolled(cfg)
        prev_id = str(cfg.get("instance_id") or "") or None
        for key in ("instance_id", "pop_manifest_b64", "session_token", "gateway_token", "pre_auth_key"):
            cfg.pop(key, None)
        if cfg:
            save_config(target_dir, cfg)
    return {
        "ok": True,
        "unbound": had_enrollment,
        "previousInstanceId": prev_id,
        "stateDir": str(target_dir),
    }
