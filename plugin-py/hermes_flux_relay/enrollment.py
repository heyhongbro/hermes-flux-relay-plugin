"""Shared enrollment, status, root-key pinning, and local unbind helpers."""

from __future__ import annotations

import json
import os
import re
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Callable, Dict, Optional, Sequence

from .plugin_install import find_installed_plugin_dir
from .state import (
    DEFAULT_CONTROL_PLANE_URL,
    MAX_CONTROL_PLANE_JSON_BYTES,
    PLUGIN_VERSION,
    _UNSPECIFIED,
    GatewayIdentityError,
    config_file_lock,
    default_state_dir,
    enroll_file_lock,
    ensure_gateway_identity,
    is_recorded_sidecar_running,
    load_config,
    read_anti_rollback_root_vk_hex,
    read_bounded,
    read_sidecar_pid_record,
    resolve_hermes_home_dir,
    resolve_readonly_local_install_id,
    save_config,
    terminate_existing_sidecar,
    urlopen_no_redirect,
)

_YAML_TOP_LEVEL_NAME_RE = re.compile(r'^name\s*:\s*["\']?([^"\'\s#]+)["\']?\s*(?:#.*)?$')
_YAML_TOP_LEVEL_VERSION_RE = re.compile(r'^version\s*:\s*["\']?([^"\'\s#]+)["\']?\s*(?:#.*)?$')

_SECRET_PATTERN = re.compile(r"(hf_pre_[A-Za-z0-9_\-]+|Bearer\s+[A-Za-z0-9._\-]+)", re.IGNORECASE)
_HEX64_PATTERN = re.compile(r"[0-9a-f]{64}")
_INSTANCE_SCOPED_SIDECAR_FILES = (
    "authorized_devices.json",
    "revoked_devices.json",
    "runtime_policy.json",
)


def reset_instance_scoped_sidecar_state(state_dir: Path) -> None:
    """Clear instance-scoped sidecar caches and reset cmd epoch while preserving root pins."""
    for filename in _INSTANCE_SCOPED_SIDECAR_FILES:
        target = state_dir / filename
        try:
            target.unlink(missing_ok=True)
        except OSError:
            pass

    ar_path = state_dir / "anti_rollback.json"
    if not ar_path.is_file():
        return
    try:
        raw = json.loads(ar_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return
    if not isinstance(raw, dict):
        return
    if raw.get("last_applied_cmd_epoch") == 0:
        return
    raw["last_applied_cmd_epoch"] = 0
    tmp = state_dir / f"anti_rollback.json.{os.getpid()}.tmp"
    try:
        tmp.write_text(json.dumps(raw, indent=2) + "\n", encoding="utf-8")
        if os.name != "nt":
            try:
                os.chmod(tmp, 0o600)
            except OSError:
                pass
        tmp.replace(ar_path)
    finally:
        if tmp.exists():
            try:
                tmp.unlink(missing_ok=True)
            except OSError:
                pass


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
    with urlopen_no_redirect(req, timeout=timeout_sec) as resp:  # noqa: S310
        return json.loads(read_bounded(resp, MAX_CONTROL_PLANE_JSON_BYTES).decode("utf-8"))


def validate_pre_auth_key(raw: Any) -> str:
    if not isinstance(raw, str):
        raise EnrollmentError("Missing pre_auth_key", code="INVALID_KEY", status_code=400)
    key = raw.strip()
    if not key or len(key) > 512 or any(ch.isspace() for ch in key):
        raise EnrollmentError("Invalid pre_auth_key format", code="INVALID_KEY", status_code=400)
    return key


def _parse_plugin_yaml_version(manifest_path: Path) -> Optional[str]:
    if not manifest_path.is_file():
        return None
    try:
        content = manifest_path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return None
    declared_name: Optional[str] = None
    declared_version: Optional[str] = None
    for line in content.splitlines():
        if declared_name is None:
            name_match = _YAML_TOP_LEVEL_NAME_RE.match(line)
            if name_match:
                declared_name = name_match.group(1).strip()
        if declared_version is None:
            ver_match = _YAML_TOP_LEVEL_VERSION_RE.match(line)
            if ver_match:
                declared_version = ver_match.group(1).strip()
    if declared_name is not None and declared_name != "hermes-flux-relay":
        return None
    return declared_version or None


def read_installed_plugin_version(
    state_dir: Optional[Path] = None,
    *,
    _manifest_candidates: Optional[Sequence[Path]] = None,
) -> str:
    """Read live top-level version from on-disk plugin.yaml, falling back to PLUGIN_VERSION."""
    if _manifest_candidates is not None:
        candidates = list(_manifest_candidates)
    else:
        candidates: list[Path] = []
        seen: set[str] = set()

        def _add(path: Path) -> None:
            key = str(path)
            if key not in seen:
                seen.add(key)
                candidates.append(path)

        target_dir = Path(state_dir) if state_dir is not None else default_state_dir()
        found_near_state = find_installed_plugin_dir(target_dir.parent)
        if found_near_state is not None:
            _add(found_near_state / "plugin.yaml")
        _add(target_dir.parent / "plugins" / "hermes-flux-relay" / "plugin.yaml")

        if state_dir is None:
            hermes_home = resolve_hermes_home_dir()
            found_home = find_installed_plugin_dir(hermes_home)
            if found_home is not None:
                _add(found_home / "plugin.yaml")
            _add(hermes_home / "plugins" / "hermes-flux-relay" / "plugin.yaml")

        pkg_dir = Path(__file__).resolve().parent
        if pkg_dir.parent.name == "plugin-py":
            _add(pkg_dir.parent.parent / "plugin.yaml")
        _add(pkg_dir.parent / "plugin.yaml")
        _add(pkg_dir / "plugin.yaml")

    for candidate in candidates:
        version = _parse_plugin_yaml_version(candidate)
        if version:
            return version
    return PLUGIN_VERSION


def get_enrollment_status(
    state_dir: Optional[Path] = None,
    *,
    hermes_home: Any = _UNSPECIFIED,
    env: Optional[Dict[str, str]] = None,
    active_host_bound: bool = False,
) -> Dict[str, Any]:
    target_dir = Path(state_dir) if state_dir is not None else default_state_dir()
    cfg = load_config(target_dir)
    enrolled = is_config_enrolled(cfg)
    pid_rec = read_sidecar_pid_record(target_dir)
    out: Dict[str, Any] = {
        "installed": True,
        "enrolled": enrolled,
        "pluginVersion": read_installed_plugin_version(state_dir),
        "sidecarRunning": is_recorded_sidecar_running(pid_rec),
    }
    if enrolled and cfg.get("instance_id"):
        out["instanceId"] = str(cfg["instance_id"])
    if enrolled and isinstance(cfg.get("relay_enabled"), bool):
        out["relayEnabled"] = cfg["relay_enabled"]
    if enrolled and isinstance(cfg.get("relay_quota"), dict):
        out["relayQuota"] = cfg["relay_quota"]
    local_install_id = resolve_readonly_local_install_id(
        cfg,
        hermes_home=hermes_home,
        env=env,
        active_host_bound=active_host_bound,
    )
    if local_install_id:
        out["installId"] = str(local_install_id)
    return out


def enroll_with_pre_auth_key(
    pre_auth_key_raw: Any,
    *,
    state_dir: Optional[Path] = None,
    control_plane_url: Optional[str] = None,
    gateway_addr: Optional[str] = None,
    instance_id: Optional[str] = None,
    hermes_home: Any = _UNSPECIFIED,
    env: Optional[Dict[str, str]] = None,
    active_host_bound: bool = False,
    reject_if_enrolled: bool = True,
    allow_loopback_http_probe: bool = False,
    discovery_method: Optional[str] = None,
    probe_status_fn: Optional[Callable[[str], Optional[Dict[str, Any]]]] = None,
    http_json: Optional[Callable[..., Any]] = None,
) -> Dict[str, Any]:
    """Perform fast, locked enrollment exchange without downloading or spawning sidecar."""
    pre_auth_key = validate_pre_auth_key(pre_auth_key_raw)
    target_dir = Path(state_dir) if state_dir is not None else default_state_dir()
    base = (control_plane_url or locked_control_plane_url()).rstrip("/")
    caller = http_json or _default_http_json

    with enroll_file_lock(target_dir):
        with config_file_lock(target_dir):
            saved_cfg = load_config(target_dir)
            was_enrolled = is_config_enrolled(saved_cfg)
            prev_instance_id = str(saved_cfg.get("instance_id") or "").strip() or None
            if reject_if_enrolled and was_enrolled:
                raise EnrollmentError(
                    "ALREADY_ENROLLED",
                    code="ALREADY_ENROLLED",
                    status_code=409,
                    instance_id=prev_instance_id,
                )

            env_map = os.environ if env is None else env
            effective_addr = (
                str(gateway_addr).strip()
                if gateway_addr and str(gateway_addr).strip()
                else str(saved_cfg.get("gateway_addr") or "").strip()
                or str(env_map.get("HERMES_GATEWAY_ADDR") or "").strip()
                or None
            )
            eff_method = discovery_method
            if eff_method is None and effective_addr:
                eff_method = "explicit" if (gateway_addr and str(gateway_addr).strip()) else "env"
            try:
                ident = ensure_gateway_identity(
                    target_dir,
                    instance_id=instance_id,
                    gateway_addr=effective_addr,
                    probe_status_fn=probe_status_fn,
                    allow_loopback_http_probe=allow_loopback_http_probe,
                    discovery_method=eff_method,
                    hermes_home=hermes_home,
                    env=env,
                    active_host_bound=active_host_bound,
                )
            except GatewayIdentityError as exc:
                raise EnrollmentError(
                    str(exc),
                    code=exc.code,
                    status_code=exc.status_code,
                ) from None
            eff_instance_id = str(ident["instance_id"])
            gw_pub_hex = str(ident["gw_pub_key_hex"])
            gw_id_hex = str(ident["gw_identity_pub_key_hex"])
            local_install_id = ident.get("gateway_install_id")

        ex_body: Dict[str, Any] = {
            "pre_auth_key": pre_auth_key,
            "instance_id": eff_instance_id,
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
        except urllib.error.HTTPError as exc:
            err_code = "EXCHANGE_FAILED"
            err_msg = f"Control plane exchange failed: HTTP {exc.code}"
            try:
                raw_err = exc.read().decode("utf-8", errors="ignore")
                parsed_err = json.loads(raw_err) if raw_err else None
                if isinstance(parsed_err, dict):
                    cp_code = str(parsed_err.get("error") or parsed_err.get("code") or "").strip()
                    cp_detail = str(parsed_err.get("detail") or cp_code).strip()
                    if cp_code:
                        err_code = cp_code
                    if cp_detail:
                        err_msg = f"Control plane exchange failed: {cp_detail}"
            except Exception:  # noqa: BLE001
                pass
            finally:
                try:
                    exc.close()
                except Exception:  # noqa: BLE001
                    pass
            raise EnrollmentError(
                redact_enrollment_secrets(err_msg),
                code=err_code,
                status_code=502,
            ) from None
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

        canonical_id = str(resp.get("instanceId") or eff_instance_id).strip()
        try:
            verify_and_pin_root_key(ident, resp.get("rootPubKeyHex"), state_dir=target_dir)
        except ValueError as exc:
            raise EnrollmentError(str(exc), code="ROOT_KEY_MISMATCH", status_code=502) from None

        rebound = bool(resp.get("reboundFromPreviousOwner")) or bool(
            was_enrolled and prev_instance_id and canonical_id != prev_instance_id
        )

        with config_file_lock(target_dir):
            latest_cfg = load_config(target_dir)
            if reject_if_enrolled and is_config_enrolled(latest_cfg):
                raise EnrollmentError(
                    "ALREADY_ENROLLED",
                    code="ALREADY_ENROLLED",
                    status_code=409,
                    instance_id=str(latest_cfg.get("instance_id") or "") or None,
                )
            if rebound:
                # Terminate old sidecar BEFORE saving the new config.json so watcher cannot
                # spawn the new sidecar only for us to kill it milliseconds later.
                terminate_existing_sidecar(target_dir)
                reset_instance_scoped_sidecar_state(target_dir)

            ident["instance_id"] = canonical_id
            if local_install_id:
                ident["gateway_install_id"] = local_install_id
            ident["control_plane_url"] = base
            if effective_addr:
                ident["gateway_addr"] = effective_addr
            ident["pop_manifest_b64"] = resp["popManifestB64"]
            # Always clear stale credentials before writing new enrollment tokens.
            ident.pop("session_token", None)
            ident.pop("gateway_token", None)
            ident.pop("pre_auth_key", None)
            if resp.get("sessionToken"):
                ident["session_token"] = resp["sessionToken"]
            if resp.get("gatewayToken"):
                ident["gateway_token"] = resp["gatewayToken"]
            relay_enabled = resp.get("relayEnabled") if isinstance(resp.get("relayEnabled"), bool) else True
            relay_quota = resp.get("relayQuota") if isinstance(resp.get("relayQuota"), dict) else None
            ident["relay_enabled"] = relay_enabled
            if relay_quota is not None:
                ident["relay_quota"] = relay_quota
            else:
                ident.pop("relay_quota", None)
            save_config(target_dir, ident)

    out: Dict[str, Any] = {
        "ok": True,
        "instanceId": canonical_id,
        "sidecarStarting": True,
        "rebound": rebound,
        "relayEnabled": relay_enabled,
    }
    if relay_quota is not None:
        out["relayQuota"] = relay_quota
    if rebound and prev_instance_id:
        out["previousInstanceId"] = prev_instance_id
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
        if had_enrollment:
            terminate_existing_sidecar(target_dir)
            reset_instance_scoped_sidecar_state(target_dir)
        for key in (
            "instance_id",
            "pop_manifest_b64",
            "session_token",
            "gateway_token",
            "pre_auth_key",
            "relay_enabled",
            "relay_quota",
        ):
            cfg.pop(key, None)
        if cfg:
            save_config(target_dir, cfg)
    return {
        "ok": True,
        "unbound": had_enrollment,
        "previousInstanceId": prev_id,
        "stateDir": str(target_dir),
    }
