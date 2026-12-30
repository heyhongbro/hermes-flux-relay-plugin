"""Standalone and plugin CLI (`hermes-flux-relay`) with secret-safe enrollment."""

from __future__ import annotations

import argparse
import http.server
import json
import os
import re
import secrets
import signal
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import webbrowser
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, TextIO

from .bootstrap import detect_platform_triple, resolve_sidecar_binary, sidecar_asset_name
from .enrollment import unbind_local_enrollment, verify_and_pin_root_key
from .isolation import inspect_plugins_isolation
from .pkce import compute_canonical_pkce_challenge, sign_gateway_auth_pop, sign_gateway_pop
from .plugin_install import (
    PLUGIN_DIR_NAME,
    find_all_installed_plugin_dirs,
    find_installed_plugin_dir,
    install_plugin_dir,
    resolve_hermes_home,
    uninstall_plugin_dir,
)
from . import state as _state_mod
from .state import (
    DEFAULT_CONTROL_PLANE_URL,
    DEFAULT_GATEWAY_ADDR,
    MAX_CONTROL_PLANE_JSON_BYTES,
    PLUGIN_VERSION,
    GatewayDiscoveryError,
    GatewayDiscoveryResult,
    build_sidecar_env,
    build_sidecar_process_env,
    clear_sidecar_pid_record,
    config_path,
    default_state_dir,
    discover_gateway_addr,
    discover_gateway_with_evidence,
    ensure_gateway_identity,
    is_recorded_sidecar_running,
    load_config,
    probe_gateway_install_id,
    probe_gateway_status_typed,
    read_bounded,
    read_local_install_id,
    read_sidecar_pid_record,
    resolve_bound_hermes_home,
    revalidate_discovered_gateway,
    save_config,
    terminate_existing_sidecar,
    urlopen_no_redirect,
    validate_loopback_gateway_addr,
    write_sidecar_pid_record,
)

_SECRET_PATTERN = re.compile(r"(hf_(?:pre|gw)_[A-Za-z0-9_.-]+|Bearer\s+[A-Za-z0-9._-]+)")


def _terminate_sidecar_proc(proc: Any, wait_timeout: float = 5.0) -> None:
    poll_fn = getattr(proc, "poll", None)
    if callable(poll_fn) and poll_fn() is not None:
        return
    try:
        proc.terminate()
    except OSError:
        return
    try:
        proc.wait(timeout=wait_timeout)
    except subprocess.TimeoutExpired:
        kill_fn = getattr(proc, "kill", None)
        if callable(kill_fn):
            try:
                kill_fn()
            except OSError:
                return
            try:
                proc.wait(timeout=2.0)
            except subprocess.TimeoutExpired:
                pass


def _wait_sidecar_with_signals(proc: Any) -> int:
    terminated_signal: Dict[str, Optional[int]] = {"code": None}
    prev_handlers: Dict[int, Any] = {}
    is_main = threading.current_thread() is threading.main_thread()

    def _on_signal(signum: int, _frame: Any) -> None:
        if terminated_signal["code"] is None:
            terminated_signal["code"] = signum
        _terminate_sidecar_proc(proc)

    if is_main:
        for sig_name in ("SIGTERM", "SIGINT"):
            sig = getattr(signal, sig_name, None)
            if sig is not None:
                try:
                    prev_handlers[int(sig)] = signal.getsignal(sig)
                    signal.signal(sig, _on_signal)
                except (OSError, RuntimeError, ValueError):
                    pass

    try:
        while True:
            if terminated_signal["code"] is not None:
                _terminate_sidecar_proc(proc)
                return 0
            try:
                rc = proc.wait(timeout=0.25)
                if terminated_signal["code"] is not None:
                    return 0
                return int(rc or 0)
            except subprocess.TimeoutExpired:
                continue
    except KeyboardInterrupt:
        _terminate_sidecar_proc(proc)
        return 0
    finally:
        if is_main:
            for sig_val, prev in prev_handlers.items():
                try:
                    signal.signal(sig_val, prev)
                except (OSError, RuntimeError, ValueError):
                    pass


def _cli_discover_gateway(
    *,
    explicit_addr: Optional[str] = None,
    hermes_home: Optional[str | Path] = None,
    saved_cfg: Optional[Dict[str, Any]] = None,
) -> GatewayDiscoveryResult:
    if discover_gateway_addr is not _state_mod.discover_gateway_addr:
        addr = discover_gateway_addr(
            explicit_addr=explicit_addr,
            saved_cfg=saved_cfg,
        )
        return GatewayDiscoveryResult(addr=addr, method="explicit")
    return discover_gateway_with_evidence(
        explicit_addr=explicit_addr,
        hermes_home=hermes_home,
        saved_cfg=saved_cfg,
    )


def redact_secrets(text: str) -> str:
    return _SECRET_PATTERN.sub("[REDACTED]", text)


def read_auth_key_safe(
    *,
    auth_key_stdin: bool,
    auth_key_file: Optional[str],
    stdin: TextIO = sys.stdin,
) -> str:
    if auth_key_stdin:
        key = stdin.read().strip()
        if not key:
            raise ValueError("Empty pre-auth key on stdin")
        return key
    if auth_key_file:
        p = Path(auth_key_file)
        key = p.read_text(encoding="utf-8").strip()
        # Immediately unlink single-use key file so secret does not linger on disk
        p.unlink(missing_ok=True)
        if not key:
            raise ValueError("Empty pre-auth key file")
        return key
    raise ValueError("Must provide --auth-key-stdin or --auth-key-file (raw CLI arg forbidden)")


def _http_json(
    url: str,
    method: str = "GET",
    body: Optional[Dict[str, Any]] = None,
    headers: Optional[Dict[str, str]] = None,
) -> Any:
    data = json.dumps(body).encode("utf-8") if body is not None else None
    req_headers = {
        "Accept": "application/json",
        "User-Agent": f"hermes-flux-relay-cli/{PLUGIN_VERSION}",
    }
    if data is not None:
        req_headers["Content-Type"] = "application/json"
    if headers:
        req_headers.update(headers)
    req = urllib.request.Request(url, data=data, headers=req_headers, method=method)
    with urlopen_no_redirect(req, timeout=15) as resp:  # noqa: S310
        return json.loads(read_bounded(resp, MAX_CONTROL_PLANE_JSON_BYTES).decode("utf-8"))


def _verify_and_pin_root_key(
    ident_obj: Dict[str, Any],
    returned_raw: Any,
    *,
    state_dir: Optional[Path] = None,
) -> None:
    verify_and_pin_root_key(ident_obj, returned_raw, state_dir=state_dir)


def _call_http_json(
    http_json: Callable[..., Any],
    url: str,
    *,
    method: str = "GET",
    body: Optional[Dict[str, Any]] = None,
    headers: Optional[Dict[str, str]] = None,
) -> Any:
    if headers:
        try:
            return http_json(url, method=method, body=body, headers=headers)
        except TypeError:
            pass
    return http_json(url, method=method, body=body)


def _start_loopback_callback_server() -> tuple[http.server.HTTPServer, Dict[str, Optional[str]], threading.Event]:
    result: Dict[str, Optional[str]] = {"code": None, "state": None, "error": None}
    done = threading.Event()

    class CallbackHandler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            parsed = urllib.parse.urlparse(self.path)
            if parsed.path != "/cb":
                self.send_response(404)
                self.end_headers()
                return
            qs = urllib.parse.parse_qs(parsed.query)
            result["code"] = (qs.get("code") or [None])[0]
            result["state"] = (qs.get("state") or [None])[0]
            result["error"] = (qs.get("error") or [None])[0]
            body = (
                "<!doctype html><html><body style='font-family:sans-serif;padding:32px;'>"
                "<h2>Hermes Flux Relay Authorized</h2>"
                "<p>You can close this tab and return to your terminal.</p>"
                "</body></html>"
            ).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            done.set()

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

    server = http.server.HTTPServer(("127.0.0.1", 0), CallbackHandler)
    return server, result, done


def _default_control_plane_url() -> str:
    return (
        os.environ.get("HERMES_RELAY_CONTROL_PLANE_URL", "").strip()
        or os.environ.get("HERMES_RELAY_CONTROL_PLANE", "").strip()
        or DEFAULT_CONTROL_PLANE_URL
    )


class _ExplicitControlPlaneAction(argparse.Action):
    def __call__(
        self,
        parser: argparse.ArgumentParser,
        namespace: argparse.Namespace,
        values: Any,
        option_string: Optional[str] = None,
    ) -> None:
        setattr(namespace, self.dest, values)
        setattr(namespace, "_control_plane_explicit", True)


def _mint_gateway_token_if_capable(
    http_json: Callable[..., Any],
    cmd_base: str,
    cfg: Dict[str, Any],
    instance_id: str,
) -> Optional[str]:
    if (
        cfg.get("instance_id") != instance_id
        or not cfg.get("ed25519_seed_hex")
        or not cfg.get("gw_pub_key_hex")
    ):
        return None
    timestamp_ms = int(time.time() * 1000)
    nonce = secrets.token_hex(16)
    gw_pub_hex = str(cfg["gw_pub_key_hex"]).strip().lower()
    sig = sign_gateway_auth_pop(
        bytes.fromhex(str(cfg["ed25519_seed_hex"])),
        instance_id,
        bytes.fromhex(gw_pub_hex),
        timestamp_ms,
        nonce,
    )
    mint_resp = _call_http_json(
        http_json,
        f"{cmd_base}/v1/auth/gateway/token",
        method="POST",
        body={
            "instanceId": instance_id,
            "gwPubKeyHex": gw_pub_hex,
            "timestampMs": timestamp_ms,
            "nonce": nonce,
            "signatureHex": sig.hex(),
        },
    )
    if isinstance(mint_resp, dict):
        tok = str(mint_resp.get("gatewayToken") or "").strip()
        if tok:
            return tok
    return None


def _call_with_gateway_token_retry(
    http_json: Callable[..., Any],
    cmd_base: str,
    cfg: Dict[str, Any],
    instance_id: str,
    url: str,
    *,
    method: str,
    body: Any = None,
) -> Any:
    tok = str(cfg.get("gateway_token") or cfg.get("session_token") or "").strip() or None
    if not tok:
        try:
            minted = _mint_gateway_token_if_capable(http_json, cmd_base, cfg, instance_id)
            if minted:
                tok = minted
        except urllib.error.HTTPError as exc:
            if exc.code != 404:
                raise
    headers = {"Authorization": f"Bearer {tok}"} if tok else None
    try:
        return _call_http_json(http_json, url, method=method, body=body, headers=headers)
    except urllib.error.HTTPError as orig_exc:
        if orig_exc.code != 401:
            raise
        try:
            fresh_tok = _mint_gateway_token_if_capable(http_json, cmd_base, cfg, instance_id)
        except urllib.error.HTTPError:
            raise orig_exc from None
        if not fresh_tok or fresh_tok == tok:
            raise
        return _call_http_json(
            http_json,
            url,
            method=method,
            body=body,
            headers={"Authorization": f"Bearer {fresh_tok}"},
        )


def configure_cli_parser(
    parser: argparse.ArgumentParser,
    *,
    subcommand_dest: str = "command",
    required: bool = True,
) -> argparse.ArgumentParser:
    parser.add_argument(
        "--control-plane",
        default=_default_control_plane_url(),
        action=_ExplicitControlPlaneAction,
    )
    parser.add_argument("--state-dir", default=None)
    sub = parser.add_subparsers(dest=subcommand_dest, required=required)

    p_login = sub.add_parser("login", help="Start PKCE device pairing")
    p_login.add_argument("--instance-id", default=None)
    p_login.add_argument("--gw-pub-key-hex", default=None)
    p_login.add_argument("--redirect-uri", default=None)
    p_login.add_argument("--hostname", default=None)
    p_login.add_argument(
        "--gateway-addr",
        default=None,
        help="Local Hermes Gateway loopback address (auto-discovered via /api/status + install_id when omitted)",
    )
    p_login.add_argument("--no-browser", action="store_true")
    p_login.add_argument("--no-wait", action="store_true")
    p_login.add_argument("--timeout", type=int, default=300)

    p_up = sub.add_parser("up", help="Enroll headless node via pre-auth key")
    p_up.add_argument("--instance-id", default=None)
    p_up.add_argument("--gw-pub-key-hex", default=None)
    p_up.add_argument("--gw-identity-pub-key-hex", default=None)
    p_up.add_argument("--hostname", default=None)
    p_up.add_argument("--auth-key-stdin", action="store_true")
    p_up.add_argument("--auth-key-file", default=None)
    p_up.add_argument(
        "--gateway-addr",
        default=None,
        help="Local Hermes Gateway loopback address (auto-discovered via /api/status + install_id when omitted)",
    )
    p_up.add_argument(
        "--start",
        action="store_true",
        help="Immediately start the E2EE Sidecar in the background after enrollment",
    )
    p_up.add_argument(
        "--no-install-plugin",
        action="store_true",
        help="Skip automatic Hermes directory plugin registration under $HERMES_HOME/plugins",
    )
    p_up.add_argument("--sidecar-bin", default=None)
    p_up.add_argument("--insecure-ws-test", action="store_true")
    p_up.add_argument("--preferred-pop", default=None)
    p_up.add_argument("--preferred-region", default=None)

    p_inst = sub.add_parser("install-plugin", help="Install Hermes Gateway directory plugin shell")
    p_inst.add_argument("--hermes-home", default=None)
    p_inst.add_argument("--no-enable", action="store_true")

    p_uninst = sub.add_parser("uninstall-plugin", help="Remove Hermes Gateway directory plugin shell")
    p_uninst.add_argument("--hermes-home", default=None)
    p_uninst.add_argument("--no-disable", action="store_true")

    p_serve = sub.add_parser("serve", help="Run the E2EE Sidecar daemon using saved enrollment")
    p_serve.add_argument(
        "--gateway-addr",
        default=None,
        help="Local Hermes Gateway loopback address (auto-discovered via /api/status + install_id when omitted)",
    )
    p_serve.add_argument("--sidecar-bin", default=None)
    p_serve.add_argument("--insecure-ws-test", action="store_true")
    p_serve.add_argument("--preferred-pop", default=None)
    p_serve.add_argument("--preferred-region", default=None)

    p_status = sub.add_parser("status", help="Show local relay platform & binary status")
    p_status.add_argument("--hermes-home", default=None)

    p_doc = sub.add_parser("doctor", help="Run read-only diagnostics for isolation, gateway discovery, and state")
    p_doc.add_argument("--hermes-home", default=None)
    p_doc.add_argument("--gateway-addr", default=None)

    p_dev = sub.add_parser("devices", help="List authorized devices")
    p_dev.add_argument("--instance-id", default=None)

    sub.add_parser("unbind", help="Clear local cloud enrollment while preserving root-key pin")

    p_rev = sub.add_parser("revoke", help="Revoke an authorized device")
    p_rev.add_argument("--instance-id", default=None)
    p_rev.add_argument("--device-id", required=True)
    return parser


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="hermes-flux-relay", description="Hermes Flux Relay CLI")
    return configure_cli_parser(parser, subcommand_dest="command", required=True)


def setup_hermes_cli_parser(subparser: argparse.ArgumentParser) -> argparse.ArgumentParser:
    configure_cli_parser(subparser, subcommand_dest="relay_command", required=False)
    subparser.set_defaults(_relay_parser=subparser)
    return subparser


def _dispatch_args(
    args: argparse.Namespace,
    *,
    stdin: Optional[TextIO] = None,
    stdout: Optional[TextIO] = None,
    http_json: Callable[..., Any] = _http_json,
    popen_fn: Optional[Callable[..., Any]] = None,
) -> int:
    in_stream = sys.stdin if stdin is None else stdin
    out_stream = sys.stdout if stdout is None else stdout
    if hasattr(args, "relay_command") or getattr(args, "_relay_parser", None) is not None:
        command = getattr(args, "relay_command", None)
    else:
        command = getattr(args, "command", None)
    if not command:
        relay_parser = getattr(args, "_relay_parser", None)
        if relay_parser is not None:
            relay_parser.print_help(out_stream)
        return 0

    control_plane_raw = getattr(args, "control_plane", None) or _default_control_plane_url()
    base = str(control_plane_raw).rstrip("/")
    state_dir_raw = getattr(args, "state_dir", None)
    state_dir = Path(state_dir_raw) if state_dir_raw else default_state_dir()

    if command == "status":
        triple = detect_platform_triple()
        cfg = load_config(state_dir)
        status_home = resolve_hermes_home(getattr(args, "hermes_home", None))
        iso = inspect_plugins_isolation(hermes_home=status_home)
        all_plugin_dirs = find_all_installed_plugin_dirs(status_home)
        detected_plugin_dir = find_installed_plugin_dir(status_home)
        plugin_dir = detected_plugin_dir or (status_home / "plugins" / PLUGIN_DIR_NAME)
        duplicate_dirs = [str(p) for p in all_plugin_dirs] if len(all_plugin_dirs) > 1 else []
        pid_rec = read_sidecar_pid_record(state_dir)
        detected_addr: Optional[str] = None
        try:
            detected_addr = discover_gateway_addr(hermes_home=status_home, saved_cfg=cfg)
        except (GatewayDiscoveryError, ValueError):
            detected_addr = None
        status_payload: Dict[str, Any] = {
            "version": PLUGIN_VERSION,
            "platform": triple,
            "asset": sidecar_asset_name(triple),
            "stateDir": str(state_dir),
            "packagePath": str(Path(__file__).resolve().parent),
            "pluginDir": str(plugin_dir),
            "pluginInstalled": detected_plugin_dir is not None,
            "duplicatePluginDirs": duplicate_dirs,
            "pluginsIsolation": iso["configuredMode"],
            "pluginsIsolationSupported": bool(iso["supported"]),
            "runtimeHosted": bool(iso["runtimeHosted"]),
            "sidecarPid": pid_rec["pid"] if pid_rec else None,
            "sidecarRunning": is_recorded_sidecar_running(pid_rec),
            "configured": bool(cfg.get("pop_manifest_b64") and cfg.get("instance_id")),
            "instanceId": cfg.get("instance_id"),
            "relayEnabled": cfg["relay_enabled"] if isinstance(cfg.get("relay_enabled"), bool) else None,
            "relayQuota": cfg.get("relay_quota") if isinstance(cfg.get("relay_quota"), dict) else None,
            "controlPlaneUrl": cfg.get("control_plane_url") or base,
            "gwPubKeyHex": cfg.get("gw_pub_key_hex"),
            "detectedGatewayAddr": detected_addr,
        }
        if not iso["supported"] and iso.get("warning"):
            status_payload["pluginsIsolationWarning"] = iso["warning"]
        out_stream.write(redact_secrets(json.dumps(status_payload)) + "\n")
        return 0

    if command == "doctor":
        doc_home = resolve_hermes_home(getattr(args, "hermes_home", None))
        iso = inspect_plugins_isolation(hermes_home=doc_home)
        warnings: List[str] = []
        errors: List[str] = []

        # 1. plugins_isolation (blocking)
        iso_ok = bool(iso["supported"])
        if not iso_ok:
            errors.append(redact_secrets(str(iso.get("warning") or "Unsupported plugins.isolation mode.")))
        elif iso.get("warning"):
            warnings.append(redact_secrets(str(iso["warning"])))
        iso_check: Dict[str, Any] = {
            "ok": iso_ok,
            "blocking": True,
            "configuredMode": iso["configuredMode"],
            "supported": bool(iso["supported"]),
            "runtimeHosted": bool(iso["runtimeHosted"]),
            "configPath": iso["configPath"],
            "reason": iso["reason"],
        }

        # 2. local_state (blocking ONLY on corrupt config.json)
        cfg_file = config_path(state_dir)
        cfg_valid = True
        cfg_obj: Dict[str, Any] = {}
        cfg_detail: Optional[str] = None
        if cfg_file.exists():
            try:
                parsed_cfg = json.loads(cfg_file.read_text(encoding="utf-8"))
                if not isinstance(parsed_cfg, dict):
                    cfg_valid = False
                    cfg_detail = "config.json must contain a JSON object"
                else:
                    cfg_obj = parsed_cfg
            except (OSError, ValueError) as exc:
                cfg_valid = False
                cfg_detail = redact_secrets(str(exc))
        if not cfg_valid:
            errors.append(f"Corrupt local config.json at {cfg_file}: {cfg_detail}")
        enrolled = bool(cfg_obj.get("pop_manifest_b64") and cfg_obj.get("instance_id")) if cfg_valid else False
        if cfg_valid and not enrolled:
            warnings.append("Relay is not enrolled yet; run `hermes relay login` or `hermes relay up --auth-key-stdin`.")
        pid_rec = read_sidecar_pid_record(state_dir)
        sidecar_running = is_recorded_sidecar_running(pid_rec)
        sidecar_stale_pid = bool(pid_rec is not None and not sidecar_running)
        if sidecar_stale_pid:
            warnings.append(f"Stale sidecar.pid detected (pid={pid_rec['pid'] if pid_rec else None}).")
        local_state_check: Dict[str, Any] = {
            "ok": cfg_valid,
            "blocking": True,
            "stateDir": str(state_dir),
            "configValid": cfg_valid,
            "enrolled": enrolled,
            "sidecarPid": pid_rec["pid"] if pid_rec else None,
            "sidecarRunning": sidecar_running,
            "sidecarStalePid": sidecar_stale_pid,
            "detail": cfg_detail,
        }

        # 3. gateway_discovery (blocking)
        explicit_gw = getattr(args, "gateway_addr", None)
        env_gw = os.environ.get("HERMES_GATEWAY_ADDR", "").strip()
        diag_target: Optional[str] = None
        diag_source: Optional[str] = None
        if explicit_gw is not None:
            diag_target = str(explicit_gw)
            diag_source = "explicit"
        elif env_gw:
            diag_target = env_gw
            diag_source = "env"

        gw_check: Dict[str, Any]
        if diag_target is not None:
            try:
                validated_gw = validate_loopback_gateway_addr(diag_target)
            except ValueError as exc:
                detail_msg = redact_secrets(str(exc))
                errors.append(detail_msg)
                gw_check = {
                    "ok": False,
                    "blocking": True,
                    "gatewayAddr": None,
                    "discoveryMethod": diag_source,
                    "authRequired": None,
                    "installIdPresent": False,
                    "reachable": False,
                    "code": "INVALID_GATEWAY_ADDR",
                    "detail": detail_msg,
                }
            else:
                probe_res = probe_gateway_status_typed(validated_gw)
                if probe_res.status == "ok":
                    gw_check = {
                        "ok": True,
                        "blocking": True,
                        "gatewayAddr": validated_gw,
                        "discoveryMethod": diag_source,
                        "authRequired": probe_res.auth_required,
                        "installIdPresent": probe_res.install_id_state == "valid",
                        "reachable": True,
                        "code": None,
                        "detail": None,
                    }
                else:
                    detail_msg = (
                        f"Configured {diag_source} gateway {validated_gw} is unreachable or returned invalid /api/status "
                        "(check Hermes Gateway or HERMES_GATEWAY_ADDR)."
                    )
                    errors.append(detail_msg)
                    gw_check = {
                        "ok": False,
                        "blocking": True,
                        "gatewayAddr": validated_gw,
                        "discoveryMethod": diag_source,
                        "authRequired": None,
                        "installIdPresent": False,
                        "reachable": False,
                        "code": "GATEWAY_UNREACHABLE",
                        "detail": detail_msg,
                    }
        else:
            try:
                disc = discover_gateway_with_evidence(
                    hermes_home=doc_home,
                    saved_cfg=cfg_obj if cfg_valid else None,
                )
                gw_check = {
                    "ok": True,
                    "blocking": True,
                    "gatewayAddr": disc.addr,
                    "discoveryMethod": disc.method,
                    "authRequired": disc.auth_required,
                    "installIdPresent": bool(disc.install_id),
                    "reachable": True,
                    "code": None,
                    "detail": None,
                }
            except (GatewayDiscoveryError, ValueError) as exc:
                detail_msg = redact_secrets(str(exc))
                errors.append(detail_msg)
                gw_check = {
                    "ok": False,
                    "blocking": True,
                    "gatewayAddr": None,
                    "discoveryMethod": None,
                    "authRequired": None,
                    "installIdPresent": False,
                    "reachable": False,
                    "code": getattr(exc, "code", "GATEWAY_DISCOVERY_FAILED"),
                    "detail": detail_msg,
                }

        # 4. plugin_install (non-blocking warning, scoped to --hermes-home)
        all_plugin_dirs = find_all_installed_plugin_dirs(doc_home)
        detected_plugin_dir = find_installed_plugin_dir(doc_home)
        plugin_dir = detected_plugin_dir or (doc_home / "plugins" / PLUGIN_DIR_NAME)
        duplicate_dirs = [str(p) for p in all_plugin_dirs] if len(all_plugin_dirs) > 1 else []
        if detected_plugin_dir is None:
            warnings.append(f"Directory plugin not installed under {doc_home / 'plugins'}.")
        if duplicate_dirs:
            warnings.append(f"Multiple plugin directories declare hermes-flux-relay: {', '.join(duplicate_dirs)}")
        plugin_install_check: Dict[str, Any] = {
            "ok": detected_plugin_dir is not None and not duplicate_dirs,
            "blocking": False,
            "pluginDir": str(plugin_dir),
            "installed": detected_plugin_dir is not None,
            "duplicatePluginDirs": duplicate_dirs,
        }

        checks = {
            "plugins_isolation": iso_check,
            "gateway_discovery": gw_check,
            "plugin_install": plugin_install_check,
            "local_state": local_state_check,
        }
        overall_ok = all(chk["ok"] for chk in checks.values() if chk["blocking"])
        doc_payload = {
            "ok": overall_ok,
            "version": PLUGIN_VERSION,
            "stateDir": str(state_dir),
            "hermesHome": str(doc_home),
            "packagePath": str(Path(__file__).resolve().parent),
            "pluginsIsolation": iso["configuredMode"],
            "pluginsIsolationSupported": bool(iso["supported"]),
            "runtimeHosted": bool(iso["runtimeHosted"]),
            "checks": checks,
            "warnings": warnings,
            "errors": errors,
        }
        out_stream.write(redact_secrets(json.dumps(doc_payload)) + "\n")
        return 0 if overall_ok else 1

    if command == "install-plugin":
        inst_home = resolve_hermes_home(args.hermes_home)
        iso = inspect_plugins_isolation(hermes_home=inst_home)
        res = install_plugin_dir(
            hermes_home=args.hermes_home,
            enable=not args.no_enable,
        )
        res["pluginsIsolation"] = iso["configuredMode"]
        if not iso["supported"] and iso.get("warning"):
            res["pluginsIsolationWarning"] = iso["warning"]
            sys.stderr.write(f"Warning: {redact_secrets(str(iso['warning']))}\n")
        out_stream.write(redact_secrets(json.dumps(res)) + "\n")
        return 0

    if command == "uninstall-plugin":
        res = uninstall_plugin_dir(
            hermes_home=args.hermes_home,
            disable=not args.no_disable,
            state_dir=(
                Path(state_dir_raw)
                if state_dir_raw
                else (state_dir if not args.hermes_home else None)
            ),
        )
        out_stream.write(redact_secrets(json.dumps(res)) + "\n")
        return 0

    if command == "unbind":
        res = unbind_local_enrollment(state_dir)
        out_stream.write(redact_secrets(json.dumps(res)) + "\n")
        return 0

    if command == "login":
        saved_cfg = load_config(state_dir)
        bound_home = resolve_bound_hermes_home()
        disc = _cli_discover_gateway(
            explicit_addr=args.gateway_addr,
            saved_cfg=saved_cfg,
        )
        gateway_addr = disc.addr
        ident = ensure_gateway_identity(
            state_dir,
            instance_id=args.instance_id,
            hostname=args.hostname,
            gateway_addr=gateway_addr,
            discovery_method=disc.method,
            discovery_result=disc,
            hermes_home=bound_home,
        )
        instance_id = args.instance_id or ident["instance_id"]
        gw_pub_hex = args.gw_pub_key_hex or ident["gw_pub_key_hex"]
        verifier = secrets.token_urlsafe(32)
        challenge = compute_canonical_pkce_challenge(verifier, bytes.fromhex(gw_pub_hex))
        state_tok = secrets.token_urlsafe(12)

        if args.no_wait or args.redirect_uri:
            redirect_uri = args.redirect_uri or "http://127.0.0.1:4321/cb"
            resp = _call_http_json(
                http_json,
                f"{base}/v1/oauth/authorize",
                method="POST",
                body={
                    "client_id": "hermes-flux-relay-cli",
                    "redirect_uri": redirect_uri,
                    "code_challenge": challenge,
                    "state": state_tok,
                    "instance_id": instance_id,
                    "gw_pub_key_hex": gw_pub_hex,
                    "hostname": ident.get("hostname"),
                },
            )
            verify_url = resp.get("verifyUrl") or ""
            full_url = f"{base}{verify_url}" if str(verify_url).startswith("/") else verify_url
            out_stream.write(
                json.dumps(
                    {
                        "verifyUrl": verify_url,
                        "fullVerifyUrl": full_url,
                        "requestId": resp.get("requestId"),
                    }
                )
                + "\n"
            )
            return 0

        cb_server, cb_res, cb_done = _start_loopback_callback_server()
        cb_port = cb_server.server_address[1]
        redirect_uri = f"http://127.0.0.1:{cb_port}/cb"
        srv_thread = threading.Thread(target=cb_server.serve_forever, daemon=True)
        srv_thread.start()
        try:
            resp = _call_http_json(
                http_json,
                f"{base}/v1/oauth/authorize",
                method="POST",
                body={
                    "client_id": "hermes-flux-relay-cli",
                    "redirect_uri": redirect_uri,
                    "code_challenge": challenge,
                    "state": state_tok,
                    "instance_id": instance_id,
                    "gw_pub_key_hex": gw_pub_hex,
                    "hostname": ident.get("hostname"),
                },
            )
            verify_url = resp.get("verifyUrl") or ""
            full_url = f"{base}{verify_url}" if str(verify_url).startswith("/") else verify_url
            sys.stderr.write(f"Open this URL in your browser to authorize Gateway {instance_id}:\n{full_url}\n")
            sys.stderr.flush()
            if not args.no_browser:
                try:
                    webbrowser.open(full_url)
                except Exception:  # noqa: BLE001
                    pass

            if not cb_done.wait(timeout=args.timeout):
                raise TimeoutError(f"Timed out waiting for browser authorization callback ({args.timeout}s)")
            if cb_res.get("error"):
                raise RuntimeError(f"Authorization failed: {cb_res['error']}")
            if cb_res.get("state") != state_tok or not cb_res.get("code"):
                raise ValueError("Invalid OAuth callback state or missing code")

            pop_sig = sign_gateway_pop(
                bytes.fromhex(ident["ed25519_seed_hex"]),
                instance_id,
                bytes.fromhex(gw_pub_hex),
                challenge,
            )
            local_install_id = ident.get("gateway_install_id")
            tok_body: Dict[str, Any] = {
                "code": cb_res["code"],
                "code_verifier": verifier,
                "redirect_uri": redirect_uri,
                "instance_id": instance_id,
                "gw_pub_key_hex": gw_pub_hex,
                "gw_identity_pub_key_hex": ident["gw_identity_pub_key_hex"],
                "pop_signature_hex": pop_sig.hex(),
            }
            if local_install_id:
                tok_body["install_id"] = local_install_id
            tok_resp = _call_http_json(
                http_json,
                f"{base}/v1/oauth/token",
                method="POST",
                body=tok_body,
            )
            _verify_and_pin_root_key(ident, tok_resp.get("rootPubKeyHex"), state_dir=state_dir)
            if not revalidate_discovered_gateway(disc):
                raise GatewayDiscoveryError(
                    f"Discovered gateway {gateway_addr} ownership changed before enrollment commit.",
                    code="DISCOVERY_REVALIDATION_FAILED",
                )
            canonical_id = str(tok_resp.get("instanceId") or instance_id).strip()
            ident["instance_id"] = canonical_id
            if local_install_id:
                ident["gateway_install_id"] = local_install_id
            ident["control_plane_url"] = base
            ident["gateway_addr"] = gateway_addr
            ident["pop_manifest_b64"] = tok_resp["popManifestB64"]
            if tok_resp.get("sessionToken"):
                ident["session_token"] = tok_resp["sessionToken"]
            if tok_resp.get("gatewayToken"):
                ident["gateway_token"] = tok_resp["gatewayToken"]
            tok_relay_enabled = tok_resp.get("relayEnabled") if isinstance(tok_resp.get("relayEnabled"), bool) else True
            tok_relay_quota = tok_resp.get("relayQuota") if isinstance(tok_resp.get("relayQuota"), dict) else None
            ident["relay_enabled"] = tok_relay_enabled
            if tok_relay_quota is not None:
                ident["relay_quota"] = tok_relay_quota
            else:
                ident.pop("relay_quota", None)
            save_config(state_dir, ident)
            login_out: Dict[str, Any] = {
                "ok": bool(tok_resp.get("ok")),
                "instanceId": canonical_id,
                "controlPlaneUrl": base,
                "gatewayAddr": gateway_addr,
                "stateDir": str(state_dir),
                "relayEnabled": tok_relay_enabled,
            }
            if tok_relay_quota is not None:
                login_out["relayQuota"] = tok_relay_quota
            out_stream.write(redact_secrets(json.dumps(login_out)) + "\n")
            if tok_relay_enabled is False:
                sys.stderr.write(
                    "Note: Cloud Relay gateway slots are full; this gateway is bound and waiting on standby. "
                    "You can enable Cloud Relay access anytime in Hermes Flux Settings -> Gateways.\n"
                )
            return 0
        finally:
            cb_server.shutdown()
            cb_server.server_close()

    if command == "up":
        saved_cfg = load_config(state_dir)
        up_home = resolve_hermes_home()
        iso = inspect_plugins_isolation(hermes_home=up_home)
        if not iso["supported"] and iso.get("warning"):
            sys.stderr.write(f"Warning: {redact_secrets(str(iso['warning']))}\n")
        bound_home = resolve_bound_hermes_home()
        disc = _cli_discover_gateway(
            explicit_addr=args.gateway_addr,
            saved_cfg=saved_cfg,
        )
        gateway_addr = disc.addr
        pre_auth_key = read_auth_key_safe(
            auth_key_stdin=args.auth_key_stdin,
            auth_key_file=args.auth_key_file,
            stdin=in_stream,
        )
        ident = ensure_gateway_identity(
            state_dir,
            instance_id=args.instance_id,
            hostname=args.hostname,
            gateway_addr=gateway_addr,
            discovery_method=disc.method,
            discovery_result=disc,
            hermes_home=bound_home,
        )
        instance_id = args.instance_id or ident["instance_id"]
        gw_pub_hex = args.gw_pub_key_hex or ident["gw_pub_key_hex"]
        gw_id_hex = args.gw_identity_pub_key_hex or ident["gw_identity_pub_key_hex"]
        local_install_id = ident.get("gateway_install_id")
        ex_body: Dict[str, Any] = {
            "pre_auth_key": pre_auth_key,
            "instance_id": instance_id,
            "gw_pub_key_hex": gw_pub_hex,
            "gw_identity_pub_key_hex": gw_id_hex,
            "hostname": ident.get("hostname"),
        }
        if local_install_id:
            ex_body["install_id"] = local_install_id
        resp = _call_http_json(
            http_json,
            f"{base}/v1/auth/pre-auth-keys/exchange",
            method="POST",
            body=ex_body,
        )
        canonical_id = str(resp.get("instanceId") or instance_id).strip()
        if resp.get("popManifestB64") and resp.get("rootPubKeyHex"):
            _verify_and_pin_root_key(ident, resp.get("rootPubKeyHex"), state_dir=state_dir)
            if not revalidate_discovered_gateway(disc):
                raise GatewayDiscoveryError(
                    f"Discovered gateway {gateway_addr} ownership changed before enrollment commit.",
                    code="DISCOVERY_REVALIDATION_FAILED",
                )
            ident["instance_id"] = canonical_id
            if local_install_id:
                ident["gateway_install_id"] = local_install_id
            ident["control_plane_url"] = base
            ident["gateway_addr"] = gateway_addr
            ident["pop_manifest_b64"] = resp["popManifestB64"]
            if resp.get("sessionToken"):
                ident["session_token"] = resp["sessionToken"]
            if resp.get("gatewayToken"):
                ident["gateway_token"] = resp["gatewayToken"]
            up_relay_enabled = resp.get("relayEnabled") if isinstance(resp.get("relayEnabled"), bool) else True
            up_relay_quota = resp.get("relayQuota") if isinstance(resp.get("relayQuota"), dict) else None
            ident["relay_enabled"] = up_relay_enabled
            if up_relay_quota is not None:
                ident["relay_quota"] = up_relay_quota
            else:
                ident.pop("relay_quota", None)
            save_config(state_dir, ident)
        else:
            up_relay_enabled = resp.get("relayEnabled") if isinstance(resp.get("relayEnabled"), bool) else True
            up_relay_quota = resp.get("relayQuota") if isinstance(resp.get("relayQuota"), dict) else None

        out_payload: Dict[str, Any] = {
            "ok": resp.get("ok"),
            "instanceId": canonical_id,
            "gatewayAddr": gateway_addr,
            "stateDir": str(state_dir),
            "readyForServe": bool(resp.get("ok") or (resp.get("popManifestB64") and resp.get("rootPubKeyHex"))),
            "relayEnabled": up_relay_enabled,
            "pluginsIsolation": iso["configuredMode"],
        }
        if not iso["supported"] and iso.get("warning"):
            out_payload["pluginsIsolationWarning"] = iso["warning"]
        if up_relay_quota is not None:
            out_payload["relayQuota"] = up_relay_quota
        if up_relay_enabled is False:
            sys.stderr.write(
                "Note: Cloud Relay gateway slots are full; this gateway is bound and waiting on standby. "
                "You can enable Cloud Relay access anytime in Hermes Flux Settings -> Gateways.\n"
            )
        if local_install_id:
            out_payload["installId"] = local_install_id
        if resp.get("keyEpoch") is not None:
            out_payload["keyEpoch"] = resp.get("keyEpoch")
        if not args.no_install_plugin:
            hermes_home = resolve_hermes_home()
            if hermes_home.is_dir():
                try:
                    existing_plugin_dir = find_installed_plugin_dir(hermes_home)
                    if hasattr(args, "relay_command") and existing_plugin_dir is not None:
                        out_payload["pluginInstalled"] = True
                        out_payload["pluginDir"] = str(existing_plugin_dir)
                        out_payload["pluginEnabled"] = True
                        out_payload["preservedExisting"] = True
                    else:
                        plugin_res = install_plugin_dir(
                            hermes_home=hermes_home,
                            enable=True,
                            preserve_existing=True,
                        )
                        out_payload["pluginInstalled"] = True
                        out_payload["pluginDir"] = plugin_res["pluginDir"]
                        out_payload["pluginEnabled"] = bool(plugin_res.get("pluginEnabled"))
                        if plugin_res.get("preservedExisting"):
                            out_payload["preservedExisting"] = True
                except Exception as exc:  # noqa: BLE001
                    out_payload["pluginInstalled"] = False
                    out_payload["pluginError"] = redact_secrets(str(exc))
        if args.start:
            cfg = load_config(state_dir)
            if getattr(args, "preferred_pop", None):
                cfg["preferred_pop"] = str(args.preferred_pop).strip()
            if getattr(args, "preferred_region", None):
                cfg["preferred_region"] = str(args.preferred_region).strip()
            watched_manifest: Optional[Path] = None
            if not args.no_install_plugin and out_payload.get("pluginDir"):
                candidate = Path(str(out_payload["pluginDir"])) / "plugin.yaml"
                if candidate.exists():
                    watched_manifest = candidate
            env = build_sidecar_process_env(
                build_sidecar_env(
                    cfg,
                    gateway_addr=gateway_addr,
                    state_dir=state_dir,
                    insecure_ws_test=bool(args.insecure_ws_test),
                ),
                watch_plugin_manifest=watched_manifest,
            )
            bin_path = resolve_sidecar_binary(explicit_path=args.sidecar_bin)
            if not revalidate_discovered_gateway(disc):
                raise GatewayDiscoveryError(
                    f"Discovered gateway {gateway_addr} ownership changed before sidecar launch.",
                    code="DISCOVERY_REVALIDATION_FAILED",
                )
            terminate_existing_sidecar(state_dir)
            proc = (popen_fn or subprocess.Popen)([str(bin_path)], env=env)
            out_payload["started"] = True
            raw_pid = getattr(proc, "pid", None)
            if isinstance(raw_pid, int) and not isinstance(raw_pid, bool) and raw_pid > 0:
                out_payload["pid"] = raw_pid
                try:
                    write_sidecar_pid_record(
                        state_dir,
                        pid=raw_pid,
                        bin_path=bin_path,
                        instance_id=env.get("HERMES_RELAY_INSTANCE_ID"),
                    )
                except OSError:
                    pass
            elif raw_pid is not None:
                out_payload["pid"] = raw_pid

        out_stream.write(redact_secrets(json.dumps(out_payload)) + "\n")
        return 0

    if command == "serve":
        cfg = load_config(state_dir)
        if getattr(args, "preferred_pop", None):
            cfg["preferred_pop"] = str(args.preferred_pop).strip()
        if getattr(args, "preferred_region", None):
            cfg["preferred_region"] = str(args.preferred_region).strip()
        # Validate enrollment before probing local gateway ports
        build_sidecar_env(
            cfg,
            gateway_addr=validate_loopback_gateway_addr(args.gateway_addr) if args.gateway_addr else DEFAULT_GATEWAY_ADDR,
            state_dir=state_dir,
            insecure_ws_test=bool(args.insecure_ws_test),
        )
        disc = _cli_discover_gateway(
            explicit_addr=args.gateway_addr,
            saved_cfg=cfg,
        )
        gateway_addr = disc.addr
        sidecar_env = build_sidecar_env(
            cfg,
            gateway_addr=gateway_addr,
            state_dir=state_dir,
            insecure_ws_test=bool(args.insecure_ws_test),
        )
        env = build_sidecar_process_env(sidecar_env)
        bin_path = resolve_sidecar_binary(explicit_path=args.sidecar_bin)
        if not revalidate_discovered_gateway(disc):
            raise GatewayDiscoveryError(
                f"Discovered gateway {gateway_addr} ownership changed before sidecar launch.",
                code="DISCOVERY_REVALIDATION_FAILED",
            )
        terminate_existing_sidecar(state_dir)
        popen = popen_fn or subprocess.Popen
        env_with_stdin = build_sidecar_process_env(sidecar_env, watch_stdin_eof=True)
        try:
            proc = popen([str(bin_path)], env=env_with_stdin, stdin=subprocess.PIPE)
        except TypeError:
            proc = popen([str(bin_path)], env=env)
        raw_pid = getattr(proc, "pid", None)
        proc_pid = raw_pid if isinstance(raw_pid, int) and not isinstance(raw_pid, bool) and raw_pid > 0 else None
        if proc_pid is not None:
            try:
                write_sidecar_pid_record(
                    state_dir,
                    pid=proc_pid,
                    bin_path=bin_path,
                    instance_id=env.get("HERMES_RELAY_INSTANCE_ID"),
                )
            except OSError:
                pass
        try:
            return _wait_sidecar_with_signals(proc)
        finally:
            stdin_pipe = getattr(proc, "stdin", None)
            if stdin_pipe is not None and hasattr(stdin_pipe, "close"):
                try:
                    stdin_pipe.close()
                except OSError:
                    pass
            if proc_pid is not None:
                clear_sidecar_pid_record(state_dir, expected_pid=proc_pid)

    if command == "devices":
        cfg = load_config(state_dir)
        instance_id = args.instance_id or cfg.get("instance_id")
        if not instance_id:
            raise ValueError("Missing --instance-id (and no enrolled instance in config.json)")
        explicit_cp = getattr(args, "control_plane", None) if getattr(args, "_control_plane_explicit", False) else None
        cmd_base = str(explicit_cp or cfg.get("control_plane_url") or base).rstrip("/")
        resp = _call_with_gateway_token_retry(
            http_json,
            cmd_base,
            cfg,
            str(instance_id),
            f"{cmd_base}/v1/instances/{instance_id}/devices",
            method="GET",
        )
        out_stream.write(json.dumps(resp) + "\n")
        return 0

    if command == "revoke":
        cfg = load_config(state_dir)
        instance_id = args.instance_id or cfg.get("instance_id")
        if not instance_id:
            raise ValueError("Missing --instance-id (and no enrolled instance in config.json)")
        explicit_cp = getattr(args, "control_plane", None) if getattr(args, "_control_plane_explicit", False) else None
        cmd_base = str(explicit_cp or cfg.get("control_plane_url") or base).rstrip("/")
        resp = _call_with_gateway_token_retry(
            http_json,
            cmd_base,
            cfg,
            str(instance_id),
            f"{cmd_base}/v1/instances/{instance_id}/devices/{args.device_id}/revoke",
            method="POST",
            body={},
        )
        out_stream.write(json.dumps(resp) + "\n")
        return 0

    return 1


def run_cli(
    argv: Optional[List[str]] = None,
    *,
    stdin: Optional[TextIO] = None,
    stdout: Optional[TextIO] = None,
    http_json: Callable[..., Any] = _http_json,
    popen_fn: Optional[Callable[..., Any]] = None,
) -> int:
    args = build_parser().parse_args(argv)
    return _dispatch_args(
        args,
        stdin=stdin,
        stdout=stdout,
        http_json=http_json,
        popen_fn=popen_fn,
    )


def _run_safely(fn: Callable[[], int]) -> int:
    try:
        return fn()
    except KeyboardInterrupt:
        return 130
    except (ValueError, RuntimeError, FileNotFoundError, urllib.error.URLError, OSError) as exc:
        if os.environ.get("HERMES_RELAY_DEBUG") == "1":
            raise
        sys.stderr.write(f"Error: {redact_secrets(str(exc))}\n")
        return 1


def handle_hermes_cli_args(
    args: argparse.Namespace,
    *,
    stdin: Optional[TextIO] = None,
    stdout: Optional[TextIO] = None,
    http_json: Callable[..., Any] = _http_json,
    popen_fn: Optional[Callable[..., Any]] = None,
) -> int:
    return _run_safely(
        lambda: _dispatch_args(
            args,
            stdin=stdin,
            stdout=stdout,
            http_json=http_json,
            popen_fn=popen_fn,
        )
    )


def main(argv: Optional[List[str]] = None) -> int:
    return _run_safely(lambda: run_cli(argv))


if __name__ == "__main__":
    raise SystemExit(main())
