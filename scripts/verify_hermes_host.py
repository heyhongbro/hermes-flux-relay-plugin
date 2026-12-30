#!/usr/bin/env python3
"""Deep end-to-end host & real-sidecar verifier for hermes-flux-relay.

Intended to run both inside the official ``nousresearch/hermes-agent`` Docker
container (with ``--require-hermes-host``) and standalone on developer machines.
Uses only Python 3.11+ stdlib + ``cryptography``.
"""

from __future__ import annotations

import argparse
import asyncio
import base64
import hashlib
import http.server
import importlib
import importlib.util
import json
import os
import secrets
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import types
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

POP_MANIFEST_DOMAIN = b"hermes-flux-pop-manifest-v1\x00"
WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
SAMPLE_DEV_PUBKEY_HEX = "aa" * 32


def _encode_varint(value: int) -> bytes:
    out = bytearray()
    v = value & 0xFFFFFFFFFFFFFFFF
    while True:
        byte = v & 0x7F
        v >>= 7
        if v:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            break
    return bytes(out)


def _pb_varint(field_num: int, value: int) -> bytes:
    return _encode_varint((field_num << 3) | 0) + _encode_varint(value)


def _pb_bytes(field_num: int, data: bytes) -> bytes:
    return _encode_varint((field_num << 3) | 2) + _encode_varint(len(data)) + data


def _pb_str(field_num: int, text: str) -> bytes:
    return _pb_bytes(field_num, text.encode("utf-8"))


def build_signed_pop_manifest(
    root_sk: Ed25519PrivateKey,
    *,
    pop_id: str,
    host: str,
    port: int,
    manifest_version: int = 1,
) -> str:
    now_ms = int(time.time() * 1000)
    endpoint = (
        _pb_str(1, pop_id)
        + _pb_str(2, "local")
        + _pb_str(3, host)
        + _pb_varint(4, port)
    )
    manifest = (
        _pb_varint(1, manifest_version)
        + _pb_varint(2, now_ms)
        + _pb_varint(3, now_ms + 3_600_000)
        + _pb_bytes(4, endpoint)
    )
    sig = root_sk.sign(POP_MANIFEST_DOMAIN + manifest)
    envelope = _pb_str(1, "root-v1") + _pb_bytes(2, manifest) + _pb_bytes(3, sig)
    return base64.b64encode(envelope).decode("ascii")


def build_auth_ack_frame(pop_id: str) -> bytes:
    ack = _pb_varint(1, 1) + _pb_str(2, pop_id)
    return _pb_varint(1, 1) + _pb_bytes(11, ack)


def build_pong_frame(nonce: int = 1) -> bytes:
    pong = _pb_varint(1, 1) + _pb_varint(2, nonce) + _pb_varint(3, int(time.time() * 1000))
    return _pb_varint(1, 1) + _pb_bytes(18, pong)


def _ws_encode_server_frame(opcode: int, payload: bytes) -> bytes:
    header = bytearray([0x80 | (opcode & 0x0F)])
    n = len(payload)
    if n < 126:
        header.append(n)
    elif n < 65536:
        header.append(126)
        header.extend(struct.pack("!H", n))
    else:
        header.append(127)
        header.extend(struct.pack("!Q", n))
    return bytes(header) + payload


def _recv_exact(conn: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = conn.recv(n - len(buf))
        if not chunk:
            raise EOFError("unexpected EOF on WebSocket stream")
        buf.extend(chunk)
    return bytes(buf)


def _ws_read_frame(conn: socket.socket) -> tuple[int, bytes]:
    b1, b2 = _recv_exact(conn, 2)
    opcode = b1 & 0x0F
    masked = bool(b2 & 0x80)
    length = b2 & 0x7F
    if length == 126:
        (length,) = struct.unpack("!H", _recv_exact(conn, 2))
    elif length == 127:
        (length,) = struct.unpack("!Q", _recv_exact(conn, 8))
    mask = _recv_exact(conn, 4) if masked else b""
    payload = bytearray(_recv_exact(conn, length))
    if masked:
        for i in range(length):
            payload[i] ^= mask[i % 4]
    return opcode, bytes(payload)


class MockWsPopServer:
    """Minimal RFC 6455 PoP server validating AuthHello ticket and replying AuthAck/Pong."""

    def __init__(self, pop_id: str, expected_ticket: bytes) -> None:
        self.pop_id = pop_id
        self.expected_ticket = expected_ticket
        self.auth_hello_count = 0
        self.lock = threading.Lock()
        self.conns: List[socket.socket] = []
        self._stop = threading.Event()
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind(("127.0.0.1", 0))
        self._sock.listen(16)
        self._sock.settimeout(0.2)
        self.port: int = int(self._sock.getsockname()[1])
        self._thread = threading.Thread(target=self._accept_loop, name="mock-ws-pop", daemon=True)
        self._thread.start()

    def _accept_loop(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _ = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            with self.lock:
                self.conns.append(conn)
            threading.Thread(target=self._handle_conn, args=(conn,), daemon=True).start()

    def _handle_conn(self, conn: socket.socket) -> None:
        try:
            conn.settimeout(10.0)
            req_buf = bytearray()
            while b"\r\n\r\n" not in req_buf:
                chunk = conn.recv(4096)
                if not chunk:
                    # Probe connections (e.g. RTT TCP connect check) close cleanly with 0 bytes.
                    return
                req_buf.extend(chunk)
                if len(req_buf) > 16384:
                    return
            header_text = req_buf.split(b"\r\n\r\n", 1)[0].decode("latin-1")
            ws_key: Optional[str] = None
            for line in header_text.split("\r\n")[1:]:
                if ":" in line:
                    k, v = line.split(":", 1)
                    if k.strip().lower() == "sec-websocket-key":
                        ws_key = v.strip()
            if not ws_key:
                return
            accept_raw = hashlib.sha1((ws_key + WS_GUID).encode("ascii")).digest()
            accept_b64 = base64.b64encode(accept_raw).decode("ascii")
            handshake = (
                "HTTP/1.1 101 Switching Protocols\r\n"
                "Upgrade: websocket\r\n"
                "Connection: Upgrade\r\n"
                f"Sec-WebSocket-Accept: {accept_b64}\r\n\r\n"
            ).encode("ascii")
            conn.sendall(handshake)

            seen_auth = False
            while not self._stop.is_set():
                opcode, payload = _ws_read_frame(conn)
                if opcode == 0x8:  # Close
                    break
                if opcode == 0x9:  # Ping
                    conn.sendall(_ws_encode_server_frame(0xA, payload))
                    continue
                if opcode != 0x2:
                    continue
                if not seen_auth:
                    if self.expected_ticket not in payload:
                        raise AssertionError("AuthHello frame missing expected pop_ticket")
                    seen_auth = True
                    with self.lock:
                        self.auth_hello_count += 1
                    conn.sendall(_ws_encode_server_frame(0x2, build_auth_ack_frame(self.pop_id)))
                else:
                    conn.sendall(_ws_encode_server_frame(0x2, build_pong_frame()))
        except (EOFError, OSError):
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def close(self) -> None:
        self._stop.set()
        try:
            self._sock.close()
        except OSError:
            pass
        with self.lock:
            for c in self.conns:
                try:
                    c.close()
                except OSError:
                    pass
            self.conns.clear()


class FixtureState:
    def __init__(self, pop_port: int, pop_ticket: bytes) -> None:
        self.install_id = "gw_host_verify_001"
        self.canonical_instance_id = "inst_host_verify_001"
        self.pre_auth_key = f"hf_pre_{secrets.token_hex(8)}"
        self.session_token = f"sess_{secrets.token_hex(8)}"
        self.pop_id = "pop-local-1"
        self.pop_ticket = pop_ticket
        self.root_sk = Ed25519PrivateKey.generate()
        self.root_vk_hex = (
            self.root_sk.public_key()
            .public_bytes(Encoding.Raw, PublicFormat.Raw)
            .hex()
        )
        self.pop_manifest_b64 = build_signed_pop_manifest(
            self.root_sk,
            pop_id=self.pop_id,
            host="127.0.0.1",
            port=pop_port,
        )
        self.gw_status_probes = 0
        self.exchange_calls: List[Dict[str, Any]] = []
        self.assign_calls: List[Dict[str, Any]] = []
        self.revoked_devices: List[str] = []


def _start_fixtures(pop_port: int, pop_ticket: bytes) -> tuple[http.server.ThreadingHTTPServer, str, http.server.ThreadingHTTPServer, str, FixtureState]:
    state = FixtureState(pop_port, pop_ticket)

    class GatewayHandler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            if self.path == "/api/status":
                state.gw_status_probes += 1
                body = json.dumps(
                    {
                        "overall": "ok",
                        "version": "0.24.0",
                        "install_id": state.install_id,
                        "gateway_running": True,
                    }
                ).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            self.send_response(404)
            self.end_headers()

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002, ARG002
            return

    class ControlPlaneHandler(http.server.BaseHTTPRequestHandler):
        def _send_json(self, code: int, obj: Dict[str, Any]) -> None:
            raw = json.dumps(obj).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def _require_bearer(self) -> bool:
            auth = self.headers.get("Authorization", "")
            if auth != f"Bearer {state.session_token}":
                self._send_json(401, {"error": "unauthorized"})
                return False
            return True

        def do_GET(self) -> None:  # noqa: N802
            if self.path == f"/v1/instances/{state.canonical_instance_id}/devices":
                if not self._require_bearer():
                    return
                self._send_json(
                    200,
                    {
                        "devices": [
                            {
                                "deviceId": "dev_smoke_1",
                                "clientPubKeyHex": SAMPLE_DEV_PUBKEY_HEX,
                                "revoked": "dev_smoke_1" in state.revoked_devices,
                            }
                        ]
                    },
                )
                return
            self._send_json(404, {"error": "not_found"})

        def do_POST(self) -> None:  # noqa: N802
            n = int(self.headers.get("Content-Length", "0") or "0")
            raw = self.rfile.read(n).decode("utf-8")
            body = json.loads(raw) if raw else {}

            if self.path == "/v1/auth/pre-auth-keys/exchange":
                if body.get("pre_auth_key") != state.pre_auth_key:
                    self._send_json(403, {"error": "invalid_pre_auth_key"})
                    return
                if body.get("install_id") != state.install_id:
                    self._send_json(400, {"error": "install_id_mismatch"})
                    return
                state.exchange_calls.append(body)
                self._send_json(
                    200,
                    {
                        "ok": True,
                        "instanceId": state.canonical_instance_id,
                        "installId": state.install_id,
                        "rootPubKeyHex": state.root_vk_hex,
                        "popManifestB64": state.pop_manifest_b64,
                        "sessionToken": state.session_token,
                        "keyEpoch": 1,
                    },
                )
                return

            if self.path == "/v1/scheduler/assign":
                if not self._require_bearer():
                    return
                state.assign_calls.append(body)
                self._send_json(
                    200,
                    {
                        "ok": True,
                        "primaryPop": {"popId": state.pop_id},
                        "popTicketB64": base64.b64encode(state.pop_ticket).decode("ascii"),
                        "popManifestB64": state.pop_manifest_b64,
                    },
                )
                return

            revoke_prefix = f"/v1/instances/{state.canonical_instance_id}/devices/"
            if self.path.startswith(revoke_prefix) and self.path.endswith("/revoke"):
                if not self._require_bearer():
                    return
                dev_id = self.path[len(revoke_prefix) : -len("/revoke")]
                state.revoked_devices.append(dev_id)
                self._send_json(200, {"ok": True, "deviceId": dev_id, "revoked": True})
                return

            self._send_json(404, {"error": "not_found"})

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002, ARG002
            return

    gw_srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), GatewayHandler)
    gw_srv.daemon_threads = True
    threading.Thread(target=gw_srv.serve_forever, daemon=True).start()
    gw_addr = f"127.0.0.1:{gw_srv.server_address[1]}"

    cp_srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), ControlPlaneHandler)
    cp_srv.daemon_threads = True
    threading.Thread(target=cp_srv.serve_forever, daemon=True).start()
    cp_addr = f"127.0.0.1:{cp_srv.server_address[1]}"

    return gw_srv, gw_addr, cp_srv, cp_addr, state


def _wait_until(predicate: Callable[[], Any], *, timeout: float, label: str) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return
        time.sleep(0.05)
    raise TimeoutError(f"Timed out after {timeout}s waiting for {label}")


def _run_cmd(
    cmd: List[str],
    *,
    env: Dict[str, str],
    input_text: Optional[str] = None,
) -> subprocess.CompletedProcess[str]:
    res = subprocess.run(
        cmd,
        env=env,
        input=input_text,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=300,
    )
    if res.returncode != 0:
        raise RuntimeError(
            f"Command failed ({res.returncode}): {' '.join(cmd)}\n"
            f"STDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}"
        )
    return res


def _load_plugin_module(entry_py: Path) -> Any:
    spec = importlib.util.spec_from_file_location(
        "hermes_flux_relay_host_verify",
        str(entry_py),
        submodule_search_locations=[str(entry_py.parent)],
    )
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Cannot load plugin module from {entry_py}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


def _ensure_real_hermes_platform_stubs_or_imports(
    *,
    require_hermes_host: bool,
    hermes_home: Path,
) -> tuple[bool, Any]:
    """Ensures gateway.platforms.base / gateway.config exist (real in host mode, stubbed otherwise)."""
    if require_hermes_host:
        import gateway.config as gateway_cfg  # type: ignore[import-not-found]
        from gateway.config import Platform  # type: ignore[import-not-found]
        from gateway.platforms.base import BasePlatformAdapter  # type: ignore[import-not-found]

        gw_cfg = None
        loader = getattr(gateway_cfg, "load_gateway_config", None)
        if callable(loader):
            gw_cfg = loader()

        return True, (Platform, BasePlatformAdapter, gw_cfg)

    if "gateway.platforms.base" not in sys.modules:
        gateway_mod = types.ModuleType("gateway")
        gateway_cfg_mod = types.ModuleType("gateway.config")
        gateway_plat_mod = types.ModuleType("gateway.platforms")
        gateway_base_mod = types.ModuleType("gateway.platforms.base")

        class StubPlatform:
            def __init__(self, value: str) -> None:
                self.value = value

        class StubSendResult:
            def __init__(self, success: bool, error: str = "") -> None:
                self.success = success
                self.error = error

        class StubBasePlatformAdapter:
            def __init__(self, config: Any = None, platform: Any = None) -> None:
                self.config = config
                self.platform = platform
                self._running = False

            @property
            def is_connected(self) -> bool:
                return self._running

            def _mark_connected(self) -> None:
                self._running = True

            def _mark_disconnected(self) -> None:
                self._running = False

        gateway_cfg_mod.Platform = StubPlatform  # type: ignore[attr-defined]
        gateway_base_mod.BasePlatformAdapter = StubBasePlatformAdapter  # type: ignore[attr-defined]
        gateway_base_mod.SendResult = StubSendResult  # type: ignore[attr-defined]
        sys.modules["gateway"] = gateway_mod
        sys.modules["gateway.config"] = gateway_cfg_mod
        sys.modules["gateway.platforms"] = gateway_plat_mod
        sys.modules["gateway.platforms.base"] = gateway_base_mod
    from gateway.config import Platform  # type: ignore[import-not-found]
    from gateway.platforms.base import BasePlatformAdapter  # type: ignore[import-not-found]

    return False, (Platform, BasePlatformAdapter, None)


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Verify hermes-flux-relay against Hermes host & real Rust sidecar")
    parser.add_argument("--plugin-dir", default=str(Path(__file__).resolve().parents[1]))
    parser.add_argument("--sidecar-bin", default=None)
    parser.add_argument("--require-hermes-host", action="store_true")
    args = parser.parse_args(argv)

    plugin_dir = Path(args.plugin_dir).resolve()
    if not (plugin_dir / "plugin.yaml").is_file():
        raise FileNotFoundError(f"plugin.yaml not found in {plugin_dir}")

    sidecar_bin: Optional[Path] = None
    if args.sidecar_bin:
        sidecar_bin = Path(args.sidecar_bin).resolve()
        if not sidecar_bin.is_file():
            raise FileNotFoundError(f"Sidecar binary not found: {sidecar_bin}")

    hermes_bin = shutil.which("hermes")
    if args.require_hermes_host and not hermes_bin:
        raise RuntimeError("--require-hermes-host set, but `hermes` CLI is not on PATH")

    pop_ticket = secrets.token_bytes(16)
    ws_pop = MockWsPopServer(pop_id="pop-local-1", expected_ticket=pop_ticket)
    gw_srv, gw_addr, cp_srv, cp_addr, state = _start_fixtures(ws_pop.port, pop_ticket)
    summary: Dict[str, Any] = {
        "ok": False,
        "requireHermesHost": bool(args.require_hermes_host),
        "hermesBin": hermes_bin,
        "sidecarBin": str(sidecar_bin) if sidecar_bin else None,
        "checks": {},
    }

    try:
        if os.name != "nt":
            # Ensure created directories and child Hermes config files do not inherit permissive 0002/0000 container umask
            os.umask(0o022)
        with tempfile.TemporaryDirectory(
            prefix="hermes-host-verify-",
            ignore_cleanup_errors=(os.name == "nt"),
        ) as tmp:
            tmp_path = Path(tmp)
            isolated_home = tmp_path / "user-home"
            isolated_home.mkdir(parents=True, exist_ok=True)
            hermes_home = tmp_path / "hermes-home"
            hermes_home.mkdir(parents=True, exist_ok=True)
            install_id_file = hermes_home / "install_id"
            gw_state_file = hermes_home / "gateway_state.json"
            install_id_file.write_text(f"{state.install_id}\n", encoding="utf-8")
            gw_state_file.write_text(
                json.dumps({"install_id": state.install_id, "listener_base": f"http://{gw_addr}"}),
                encoding="utf-8",
            )
            if os.name != "nt":
                os.chmod(isolated_home, 0o700)
                os.chmod(hermes_home, 0o700)
                os.chmod(install_id_file, 0o600)
                os.chmod(gw_state_file, 0o600)

            env = os.environ.copy()
            env["HOME"] = str(isolated_home)
            env["USERPROFILE"] = str(isolated_home)
            env["HERMES_HOME"] = str(hermes_home)
            env["HERMES_RELAY_CONTROL_PLANE_URL"] = f"http://{cp_addr}"
            env["OPENAI_API_KEY"] = "sk-sentinel-must-not-leak-to-sidecar"
            env["ANTHROPIC_API_KEY"] = "sk-ant-sentinel-must-not-leak"
            env["HERMES_RELAY_INSECURE_WS_TEST"] = "1"
            env["HERMES_RELAY_ROOT_KEYRING_HEX"] = "aa" * 32
            env["PYTHONUTF8"] = "1"
            env["PYTHONIOENCODING"] = "utf-8"
            env.pop("HERMES_GATEWAY_ADDR", None)
            env.pop("HERMES_RELAY_STATE_DIR", None)

            # Phase 1: Official Hermes CLI validate + install + enable + relay CLI
            if args.require_hermes_host and hermes_bin:
                val_res = _run_cmd(
                    [hermes_bin, "plugins", "validate", str(plugin_dir), "--install-deps", "--json"],
                    env=env,
                )
                val_parsed = json.loads(val_res.stdout) if val_res.stdout.strip().startswith("{") else {"raw": val_res.stdout.strip()}
                if isinstance(val_parsed, dict) and "ok" in val_parsed:
                    assert val_parsed["ok"] is True, f"plugins validate not ok: {val_parsed}"
                    assert not val_parsed.get("warnings"), f"plugins validate emitted warnings: {val_parsed.get('warnings')}"
                summary["checks"]["pluginsValidate"] = val_parsed

                py_pkg_root = str(plugin_dir / "plugin-py")
                if py_pkg_root not in sys.path:
                    sys.path.insert(0, py_pkg_root)
                from hermes_flux_relay.plugin_install import install_plugin_dir  # noqa: E402

                inst_res = install_plugin_dir(
                    hermes_home=hermes_home,
                    enable=True,
                    hermes_bin=hermes_bin,
                )
                assert inst_res["ok"] is True, f"install_plugin_dir failed: {inst_res}"
                assert inst_res["pluginEnabled"] is True, f"hermes plugins enable failed: {inst_res}"
                installed_dir = hermes_home / "plugins" / "hermes-flux-relay"
                assert (installed_dir / "plugin.yaml").is_file(), "installed plugin.yaml missing"

                val_inst_res = _run_cmd(
                    [hermes_bin, "plugins", "validate", str(installed_dir), "--json"],
                    env=env,
                )
                val_inst_parsed = json.loads(val_inst_res.stdout) if val_inst_res.stdout.strip().startswith("{") else {"raw": val_inst_res.stdout.strip()}
                if isinstance(val_inst_parsed, dict) and "ok" in val_inst_parsed:
                    assert val_inst_parsed["ok"] is True, f"installed plugins validate not ok: {val_inst_parsed}"
                    assert not val_inst_parsed.get("warnings"), f"installed plugins validate emitted warnings: {val_inst_parsed.get('warnings')}"
                summary["checks"]["installedPluginsValidate"] = val_inst_parsed

                help_res = _run_cmd([hermes_bin, "relay", "--help"], env=env)
                for subcmd in ("login", "up", "status", "devices", "revoke"):
                    assert subcmd in help_res.stdout, f"missing subcommand {subcmd} in hermes relay --help"

                status_res = _run_cmd([hermes_bin, "relay", "status"], env=env)
                status_json = json.loads(status_res.stdout)
                assert status_json["pluginInstalled"] is True, f"unexpected status: {status_json}"
                summary["checks"]["hermesRelayStatus"] = status_json

                gw_status_res = _run_cmd([hermes_bin, "gateway", "status"], env=env)
                summary["checks"]["gatewayStatusBeforeEnroll"] = gw_status_res.stdout.strip()

            # Phase 2: Enrollment (`up --auth-key-stdin` without `--no-install-plugin`) + devices + revoke
            if args.require_hermes_host and hermes_bin:
                entry_py = hermes_home / "plugins" / "hermes-flux-relay" / "__init__.py"
                entry_stat_before = entry_py.stat()
                up_res = _run_cmd(
                    [hermes_bin, "relay", "up", "--auth-key-stdin"],
                    env=env,
                    input_text=f"{state.pre_auth_key}\n",
                )
                up_out = up_res.stdout
                up_parsed_check = json.loads(up_out)
                assert up_parsed_check.get("preservedExisting") is True, f"expected existing install preserved: {up_out}"
                entry_stat_after = entry_py.stat()
                assert (
                    entry_stat_after.st_ino == entry_stat_before.st_ino
                    and entry_stat_after.st_mtime_ns == entry_stat_before.st_mtime_ns
                ), "hermes relay up overwrote existing installed plugin directory"
                dev_res = _run_cmd([hermes_bin, "relay", "devices"], env=env)
                dev_json = json.loads(dev_res.stdout)
                rev_res = _run_cmd([hermes_bin, "relay", "revoke", "--device-id", "dev_smoke_1"], env=env)
                rev_json = json.loads(rev_res.stdout)
                gw_after_res = _run_cmd([hermes_bin, "gateway", "status"], env=env)
                summary["checks"]["gatewayStatusAfterEnroll"] = gw_after_res.stdout.strip()
            else:
                import io
                from unittest import mock

                py_pkg_root = str(plugin_dir / "plugin-py")
                if py_pkg_root not in sys.path:
                    sys.path.insert(0, py_pkg_root)
                from hermes_flux_relay.cli import run_cli  # noqa: E402

                with mock.patch.dict(os.environ, env, clear=True):
                    out_up = io.StringIO()
                    assert (
                        run_cli(
                            ["up", "--auth-key-stdin", "--no-install-plugin"],
                            stdin=io.StringIO(f"{state.pre_auth_key}\n"),
                            stdout=out_up,
                        )
                        == 0
                    )
                    up_out = out_up.getvalue()

                    out_dev = io.StringIO()
                    assert run_cli(["devices"], stdout=out_dev) == 0
                    dev_json = json.loads(out_dev.getvalue())

                    out_rev = io.StringIO()
                    assert run_cli(["revoke", "--device-id", "dev_smoke_1"], stdout=out_rev) == 0
                    rev_json = json.loads(out_rev.getvalue())
                entry_py = plugin_dir / "__init__.py"

            up_json = json.loads(up_out)
            assert state.pre_auth_key not in up_out, "pre_auth_key leaked in up stdout"
            assert state.session_token not in up_out, "session_token leaked in up stdout"
            assert up_json["ok"] is True
            assert up_json["instanceId"] == state.canonical_instance_id
            assert up_json["gatewayAddr"] == gw_addr
            assert len(dev_json["devices"]) == 1
            assert rev_json["revoked"] is True and "dev_smoke_1" in state.revoked_devices

            state_dir = hermes_home / "relay"
            cfg_file = state_dir / "config.json"
            assert cfg_file.is_file(), f"missing enrolled config: {cfg_file}"
            if os.name != "nt":
                mode = cfg_file.stat().st_mode & 0o777
                assert mode == 0o600, f"expected 0600 on {cfg_file}, got {oct(mode)}"

            summary["checks"]["enrollmentAndDeviceCli"] = {
                "instanceId": up_json["instanceId"],
                "gatewayAddr": up_json["gatewayAddr"],
                "devicesCount": len(dev_json["devices"]),
                "revoked": state.revoked_devices,
            }

            # Phase 3: Real Host Platform Adapter + Real Rust Sidecar Lifecycle & Crash Auto-Restart
            from unittest import mock

            with mock.patch.dict(os.environ, env, clear=True):
                is_real_host, host_types = _ensure_real_hermes_platform_stubs_or_imports(
                    require_hermes_host=bool(args.require_hermes_host),
                    hermes_home=hermes_home,
                )
                Platform, BasePlatformAdapter, gw_cfg = host_types
                if gw_cfg is not None and hasattr(gw_cfg, "platforms"):
                    summary["checks"]["realGatewayPlatforms"] = [
                        str(getattr(k, "value", k)) for k in getattr(gw_cfg, "platforms", {}).keys()
                    ]

                plugin_mod = _load_plugin_module(entry_py)
                platforms_reg: Dict[str, Dict[str, Any]] = {}
                cli_reg: Dict[str, Dict[str, Any]] = {}
                unload_cbs: List[Callable[..., Any]] = []

                class HostRecorder:
                    def register_platform(self, **kwargs: Any) -> None:
                        platforms_reg[kwargs["name"]] = kwargs

                    def register_cli_command(self, **kwargs: Any) -> None:
                        cli_reg[kwargs["name"]] = kwargs

                    def on_unload(self, cb: Callable[..., Any]) -> None:
                        unload_cbs.append(cb)

                mgr = plugin_mod.register(HostRecorder())
                try:
                    assert "flux_relay" in platforms_reg
                    assert "relay" in cli_reg
                    assert len(unload_cbs) == 1

                    plat_info = platforms_reg["flux_relay"]
                    assert plat_info["check_fn"]() is True
                    assert plat_info["env_enablement_fn"]() is not None

                    extra: Dict[str, Any] = {
                        "state_dir": str(state_dir),
                        "watch_interval_sec": 0.3,
                    }
                    if sidecar_bin is not None:
                        extra["sidecar_bin"] = str(sidecar_bin)
                    stub_cfg = types.SimpleNamespace(enabled=True, extra=extra)
                    disabled_cfg = types.SimpleNamespace(enabled=False, extra=extra)
                    invalid_cfg = types.SimpleNamespace(
                        enabled=True,
                        extra={"gateway_addr": "10.0.0.5:9119"},
                    )
                    assert plat_info["validate_config"](stub_cfg) is True
                    assert plat_info["validate_config"](invalid_cfg) is False
                    assert plat_info["is_connected"](stub_cfg) is True
                    assert plat_info["is_connected"](disabled_cfg) is False
                    assert plat_info["is_connected"](invalid_cfg) is False

                    if is_real_host:
                        # Real Hermes Platform("flux_relay") must succeed when loaded by Hermes host.
                        assert Platform("flux_relay") is Platform("flux_relay")

                    adapter = plat_info["adapter_factory"](stub_cfg)
                    assert isinstance(adapter, BasePlatformAdapter)

                    if sidecar_bin is not None:
                        assert asyncio.run(adapter.connect()) is True
                        assert adapter.is_connected is True
                        assert plat_info["is_connected"](stub_cfg) is True

                        _wait_until(
                            lambda: (
                                len(state.assign_calls) >= 1
                                and state.gw_status_probes >= 2
                                and ws_pop.auth_hello_count >= 1
                            ),
                            timeout=10.0,
                            label="initial real sidecar assign + gateway probe + WS AuthHello",
                        )
                        assert mgr.is_running() is True
                        proc1 = mgr.process
                        assert proc1 is not None
                        pid1 = proc1.pid

                        cmdline_path = Path(f"/proc/{pid1}/cmdline")
                        if cmdline_path.is_file():
                            cmdline_text = cmdline_path.read_bytes().decode("utf-8", errors="ignore")
                            saved_cfg = json.loads(cfg_file.read_text(encoding="utf-8"))
                            for secret_key in ("session_token", "ed25519_seed_hex", "x25519_seed_hex"):
                                secret_val = str(saved_cfg.get(secret_key) or "")
                                if secret_val:
                                    assert secret_val not in cmdline_text, f"{secret_key} leaked in /proc/{pid1}/cmdline"
                            assert state.pre_auth_key not in cmdline_text

                        environ_path = Path(f"/proc/{pid1}/environ")
                        if environ_path.is_file():
                            proc_env: Dict[str, str] = {}
                            for entry in environ_path.read_bytes().split(b"\x00"):
                                if not entry or b"=" not in entry:
                                    continue
                                raw_k, raw_v = entry.split(b"=", 1)
                                proc_env[raw_k.decode("utf-8", errors="ignore")] = raw_v.decode("utf-8", errors="ignore")
                            for forbidden_key in (
                                "OPENAI_API_KEY",
                                "ANTHROPIC_API_KEY",
                                "HERMES_RELAY_INSECURE_WS_TEST",
                                "HERMES_RELAY_ROOT_KEYRING_HEX",
                                "PATH",
                                "HOME",
                            ):
                                assert forbidden_key not in proc_env, f"{forbidden_key} leaked in /proc/{pid1}/environ"
                            for sentinel_val in (
                                "sk-sentinel-must-not-leak-to-sidecar",
                                "sk-ant-sentinel-must-not-leak",
                            ):
                                assert sentinel_val not in proc_env.values(), (
                                    f"sentinel secret leaked in /proc/{pid1}/environ"
                                )
                            assert proc_env.get("HERMES_RELAY_INSTANCE_ID") == state.canonical_instance_id, (
                                f"missing HERMES_RELAY_INSTANCE_ID in /proc/{pid1}/environ"
                            )

                        # Kill real Rust sidecar and verify truthful liveness + watchdog auto-restart.
                        # Under the VPS-F3 contract, plat_info["is_connected"](cfg) is Hermes's
                        # platform enablement gate (True for valid enabled config, False for
                        # disabled/invalid config) so reconcile never stops standby/respawn,
                        # while live sidecar status lives on adapter.is_connected and mgr.is_running().
                        proc1.kill()
                        proc1.wait(timeout=5)
                        assert mgr.is_running() is False
                        assert plat_info["is_connected"](stub_cfg) is True
                        assert plat_info["is_connected"](disabled_cfg) is False

                        _wait_until(
                            lambda: (
                                mgr.is_running()
                                and adapter.is_connected
                                and mgr.process is not None
                                and mgr.process.pid != pid1
                                and ws_pop.auth_hello_count >= 2
                            ),
                            timeout=10.0,
                            label="watchdog respawn of real Rust sidecar + second WS AuthHello",
                        )
                        pid2 = mgr.process.pid  # type: ignore[union-attr]
                        assert adapter.is_connected is True
                        assert plat_info["is_connected"](stub_cfg) is True

                        asyncio.run(adapter.disconnect())
                        assert adapter.is_connected is False
                        assert mgr.is_running() is False
                        assert mgr.process is None
                        assert plat_info["is_connected"](stub_cfg) is True
                        assert plat_info["is_connected"](disabled_cfg) is False

                        # Verify on_unload callback cleans up a running sidecar
                        assert asyncio.run(adapter.connect()) is True
                        _wait_until(
                            lambda: mgr.is_running() and adapter.is_connected and ws_pop.auth_hello_count >= 3,
                            timeout=10.0,
                            label="reconnect before on_unload check + third WS AuthHello",
                        )
                        pid3 = mgr.process.pid  # type: ignore[union-attr]
                        unload_cbs[0]()
                        assert adapter.is_connected is False
                        assert mgr.is_running() is False
                        assert mgr.process is None
                        assert plat_info["is_connected"](stub_cfg) is True
                        assert plat_info["is_connected"](disabled_cfg) is False

                        summary["checks"]["realSidecarLifecycle"] = {
                            "pid1": pid1,
                            "pid2AfterCrashRespawn": pid2,
                            "pid3StoppedByOnUnload": pid3,
                            "assignCalls": len(state.assign_calls),
                            "gwStatusProbes": state.gw_status_probes,
                            "wsAuthHelloCount": ws_pop.auth_hello_count,
                        }
                finally:
                    mgr.on_gateway_shutdown()

            # Phase 3b: Real upstream Hermes Dashboard Plugin API discovery, mount & security verification
            if args.require_hermes_host:
                try:
                    from fastapi import FastAPI, HTTPException
                    from fastapi.testclient import TestClient
                    from hermes_cli.plugin_events import dashboard_router as upstream_dashboard_router
                    ws_dash = importlib.import_module("hermes_cli" + ".web_server_dashboard")
                except ImportError as exc:
                    raise RuntimeError(f"Upstream Hermes dashboard modules missing: {exc}") from exc

                dash_state_dir = tmp_path / "dash_enroll_state"
                dash_state_dir.mkdir(parents=True, exist_ok=True)
                dash_env = dict(env)
                dash_env["HERMES_RELAY_STATE_DIR"] = str(dash_state_dir)
                dash_env["HERMES_RELAY_CONTROL_PLANE_URL"] = f"http://{cp_addr}"
                dash_env["HERMES_RELAY_PINNED_ROOT_VK_HEX"] = state.root_vk_hex

                with mock.patch.dict(os.environ, dash_env, clear=True):
                    discovered = ws_dash._discover_dashboard_plugins([(hermes_home / "plugins", "user")])
                    relay_dash = next((p for p in discovered if p.get("name") == "hermes-flux-relay"), None)
                    assert relay_dash is not None, f"Upstream did not discover hermes-flux-relay dashboard manifest: {discovered}"
                    assert relay_dash.get("_api_file") == "api.py"

                    dash_api_path = Path(str(relay_dash["_dir"])) / "api.py"
                    dash_mod = _load_plugin_module(dash_api_path)
                    built_router = upstream_dashboard_router(dash_mod, "hermes-flux-relay")
                    assert built_router is not None
                    dash_api_src = dash_api_path.read_text(encoding="utf-8")
                    assert "active_host_bound=True" in dash_api_src, "installed dashboard/api.py must pass active_host_bound=True"

                    # Also verify our production router builder enforces auth/CSRF/DNS-rebind/409/fast-return
                    pkg_api = importlib.import_module("hermes_flux_relay_dashboard_pkg.dashboard_api")
                    test_app = FastAPI()
                    test_app.state.auth_required = True

                    def _mock_auth(req: Any) -> None:
                        if req.headers.get("x-test-auth") != "ok":
                            raise HTTPException(status_code=401, detail="Unauthorized")

                    test_app.include_router(
                        pkg_api.build_dashboard_router(
                            state_dir=dash_state_dir,
                            auth_checker=_mock_auth,
                        ),
                        prefix="/api/plugins/hermes-flux-relay",
                    )
                    client = TestClient(test_app)
                    r_unauth = client.get("/api/plugins/hermes-flux-relay/status")
                    assert r_unauth.status_code == 401, f"expected 401, got {r_unauth.status_code}: {r_unauth.text}"
                    r_no_hdr = client.post(
                        "/api/plugins/hermes-flux-relay/enroll",
                        headers={"x-test-auth": "ok", "host": "127.0.0.1:9119"},
                        json={"pre_auth_key": state.pre_auth_key},
                    )
                    assert r_no_hdr.status_code == 403, f"expected 403, got {r_no_hdr.status_code}: {r_no_hdr.text}"
                    r_origin = client.post(
                        "/api/plugins/hermes-flux-relay/enroll",
                        headers={
                            "x-test-auth": "ok",
                            "host": "127.0.0.1:9119",
                            "origin": "http://evil.example",
                            "x-hermes-flux-enroll": "1",
                        },
                        json={"pre_auth_key": state.pre_auth_key},
                    )
                    assert r_origin.status_code == 403, f"expected 403, got {r_origin.status_code}: {r_origin.text}"
                    t0 = time.monotonic()
                    r_ok = client.post(
                        "/api/plugins/hermes-flux-relay/enroll",
                        headers={
                            "x-test-auth": "ok",
                            "host": "127.0.0.1:9119",
                            "x-hermes-flux-enroll": "1",
                        },
                        json={"pre_auth_key": state.pre_auth_key},
                    )
                    elapsed = time.monotonic() - t0
                    assert r_ok.status_code == 200, f"expected 200, got {r_ok.status_code}: {r_ok.text}"
                    ok_body = r_ok.json()
                    assert ok_body["ok"] is True
                    assert ok_body["sidecarStarting"] is True
                    assert elapsed < 5.0, f"enroll blocked too long: {elapsed:.2f}s"

                    # Config must not contain pre_auth_key
                    dash_cfg_text = (dash_state_dir / "config.json").read_text(encoding="utf-8")
                    assert state.pre_auth_key not in dash_cfg_text

                    # Second enroll -> 409 ALREADY_ENROLLED
                    r_dup = client.post(
                        "/api/plugins/hermes-flux-relay/enroll",
                        headers={
                            "x-test-auth": "ok",
                            "host": "127.0.0.1:9119",
                            "x-hermes-flux-enroll": "1",
                        },
                        json={"pre_auth_key": state.pre_auth_key},
                    )
                    assert r_dup.status_code == 409
                    assert r_dup.json()["detail"] == "ALREADY_ENROLLED"

                    # GET /status must not leak secrets
                    r_st = client.get(
                        "/api/plugins/hermes-flux-relay/status",
                        headers={"x-test-auth": "ok"},
                    )
                    assert r_st.status_code == 200
                    st_body = r_st.json()
                    assert st_body["enrolled"] is True
                    assert st_body["instanceId"] == ok_body["instanceId"]
                    assert "session_token" not in r_st.text and "sessionToken" not in r_st.text

                    # hermes relay unbind clears enrollment and allows re-enroll
                    assert hermes_bin is not None
                    ub_out = _run_cmd(
                        [hermes_bin, "relay", "--state-dir", str(dash_state_dir), "unbind"],
                        env=dash_env,
                    )
                    assert json.loads(ub_out.stdout)["unbound"] is True
                    r_re = client.post(
                        "/api/plugins/hermes-flux-relay/enroll",
                        headers={
                            "x-test-auth": "ok",
                            "host": "127.0.0.1:9119",
                            "x-hermes-flux-enroll": "1",
                        },
                        json={"pre_auth_key": state.pre_auth_key},
                    )
                    assert r_re.status_code == 200

                    summary["checks"]["dashboardEnrollApi"] = {
                        "discoveredManifest": str(relay_dash.get("_dir")),
                        "enrollElapsedSec": round(elapsed, 3),
                        "auth401": True,
                        "header403": True,
                        "origin403": True,
                        "duplicate409": True,
                        "unbindAndReEnroll": True,
                    }

            # Phase 4: Official disable cleanup
            if args.require_hermes_host and hermes_bin:
                _run_cmd([hermes_bin, "plugins", "disable", "hermes-flux-relay"], env=env)
                summary["checks"]["pluginsDisable"] = "ok"

        summary["ok"] = True
        print(json.dumps(summary, indent=2))
        return 0
    finally:
        ws_pop.close()
        gw_srv.shutdown()
        gw_srv.server_close()
        cp_srv.shutdown()
        cp_srv.server_close()


if __name__ == "__main__":
    raise SystemExit(main())
