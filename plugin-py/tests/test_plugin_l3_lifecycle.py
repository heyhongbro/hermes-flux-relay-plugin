"""Self-contained L3 integration tests for hermes-flux-relay lifecycle, discovery, and enrollment."""

from __future__ import annotations

import asyncio
import http.server
import io
import json
import os
import sys
import tempfile
import threading
import time
import types
import unittest
from pathlib import Path
from unittest import mock

PLUGIN_ROOT = Path(__file__).resolve().parents[1]
if str(PLUGIN_ROOT) not in sys.path:
    sys.path.insert(0, str(PLUGIN_ROOT))

from hermes_flux_relay import SidecarLifecycleManager, register  # noqa: E402
from hermes_flux_relay.cli import run_cli  # noqa: E402
from hermes_flux_relay.platform_adapter import (  # noqa: E402
    PLATFORM_NAME,
    build_relay_adapter,
    env_enablement,
    is_connected_check,
    validate_config,
)
from hermes_flux_relay.state import PLUGIN_VERSION, load_config, probe_gateway_status  # noqa: E402


def _start_loopback_http_server(handler_cls):
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
    server.daemon_threads = True
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, f"127.0.0.1:{server.server_address[1]}"


class RelayPluginL3LifecycleTests(unittest.TestCase):
    def test_l3_up_discovers_non_9119_port_skips_wrong_install_id_and_adopts_canonical_id(self) -> None:
        install_id_target = "gw_install_l3_target"
        install_id_decoy = "gw_install_l3_decoy"
        canonical_id = "inst_canonical_l3_001"
        exchange_calls = []

        class TargetGatewayHandler(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802
                if self.path == "/api/status":
                    body = json.dumps({"overall": "ok", "install_id": install_id_target}).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    self.wfile.write(body)
                    return
                self.send_response(404)
                self.end_headers()

            def log_message(self, format: str, *args) -> None:  # noqa: A002, ARG002
                return

        class DecoyGatewayHandler(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802
                if self.path == "/api/status":
                    body = json.dumps({"overall": "ok", "install_id": install_id_decoy}).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    self.wfile.write(body)
                    return
                self.send_response(404)
                self.end_headers()

            def log_message(self, format: str, *args) -> None:  # noqa: A002, ARG002
                return

        class ControlPlaneHandler(http.server.BaseHTTPRequestHandler):
            def do_POST(self) -> None:  # noqa: N802
                length = int(self.headers.get("Content-Length", "0") or "0")
                raw = self.rfile.read(length).decode("utf-8")
                payload = json.loads(raw) if raw else {}
                if self.path == "/v1/auth/pre-auth-keys/exchange":
                    exchange_calls.append(payload)
                    resp = {
                        "ok": True,
                        "instanceId": canonical_id,
                        "rootPubKeyHex": "11" * 32,
                        "popManifestB64": "AQIDBA==",
                        "sessionToken": f"sess_l3_{len(exchange_calls)}",
                        "keyEpoch": len(exchange_calls),
                    }
                    data = json.dumps(resp).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    self.wfile.write(data)
                    return
                self.send_response(404)
                self.end_headers()

            def log_message(self, format: str, *args) -> None:  # noqa: A002, ARG002
                return

        gw_decoy, decoy_addr = _start_loopback_http_server(DecoyGatewayHandler)
        gw_target, target_addr = _start_loopback_http_server(TargetGatewayHandler)
        cp_srv, cp_addr = _start_loopback_http_server(ControlPlaneHandler)
        try:
            with tempfile.TemporaryDirectory() as tmp:
                tmp_path = Path(tmp)
                hermes_home = tmp_path / "hermes-home"
                hermes_home.mkdir()
                state_dir = tmp_path / "relay-state"
                # Put decoy first via saved/hint port and real target in gateway_state.json
                # gateway_state.json has install_id -> discovery must skip decoy and hit target_addr
                (hermes_home / "gateway_state.json").write_text(
                    json.dumps(
                        {
                            "install_id": install_id_target,
                            "listener_base": f"http://{target_addr}",
                        }
                    ),
                    encoding="utf-8",
                )
                env_overrides = {
                    "HERMES_HOME": str(hermes_home),
                    "HERMES_SERVE_PORT": decoy_addr.split(":")[1],
                }
                with mock.patch.dict(os.environ, env_overrides, clear=False):
                    with mock.patch("hermes_flux_relay.plugin_install.find_hermes_cli", return_value=None):
                        out1 = io.StringIO()
                        rc1 = run_cli(
                            [
                                "--control-plane",
                                f"http://{cp_addr}",
                                "--state-dir",
                                str(state_dir),
                                "up",
                                "--auth-key-stdin",
                            ],
                            stdin=io.StringIO("hf_pre_l3_secret_1\n"),
                            stdout=out1,
                        )
                        self.assertEqual(rc1, 0)
                        res1 = json.loads(out1.getvalue())
                        self.assertTrue(res1["ok"])
                        self.assertEqual(res1["gatewayAddr"], target_addr)
                        self.assertEqual(res1["instanceId"], canonical_id)
                        self.assertEqual(res1["installId"], install_id_target)
                        self.assertTrue(res1.get("pluginInstalled"), f"plugin install failed: {res1}")

                        # Re-enroll same gateway -> must preserve canonical instanceId cleanly
                        out2 = io.StringIO()
                        rc2 = run_cli(
                            [
                                "--control-plane",
                                f"http://{cp_addr}",
                                "--state-dir",
                                str(state_dir),
                                "up",
                                "--auth-key-stdin",
                                "--no-install-plugin",
                            ],
                            stdin=io.StringIO("hf_pre_l3_secret_2\n"),
                            stdout=out2,
                        )
                        self.assertEqual(rc2, 0)
                        res2 = json.loads(out2.getvalue())
                        self.assertEqual(res2["instanceId"], canonical_id)
                        self.assertEqual(len(exchange_calls), 2)
                        self.assertEqual(exchange_calls[0]["install_id"], install_id_target)
                        self.assertEqual(exchange_calls[1]["instance_id"], canonical_id)

                cfg = load_config(state_dir)
                self.assertEqual(cfg["gateway_addr"], target_addr)
                self.assertEqual(cfg["instance_id"], canonical_id)
                installed_yaml = (hermes_home / "plugins" / "hermes-flux-relay" / "plugin.yaml").read_text(
                    encoding="utf-8"
                )
                self.assertIn(f'version: "{PLUGIN_VERSION}"', installed_yaml)
        finally:
            gw_decoy.shutdown()
            gw_decoy.server_close()
            gw_target.shutdown()
            gw_target.server_close()
            cp_srv.shutdown()
            cp_srv.server_close()

    def test_l3_platform_adapter_connect_disconnect_and_env_enablement(self) -> None:
        install_id = "gw_adapter_l3"

        class AdapterGatewayHandler(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802
                if self.path == "/api/status":
                    body = json.dumps({"overall": "ok", "install_id": install_id}).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    self.wfile.write(body)
                    return
                self.send_response(404)
                self.end_headers()

            def log_message(self, format: str, *args) -> None:  # noqa: A002, ARG002
                return

        gw_srv, gw_addr = _start_loopback_http_server(AdapterGatewayHandler)
        try:
            with tempfile.TemporaryDirectory() as tmp:
                tmp_path = Path(tmp)
                state_dir = tmp_path / "state"
                state_dir.mkdir()
                fake_bin = tmp_path / "hermes-flux-relay-sidecar"
                fake_bin.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
                (state_dir / "config.json").write_text(
                    json.dumps(
                        {
                            "instance_id": "inst_adapter_l3",
                            "gateway_install_id": install_id,
                            "control_plane_url": "http://127.0.0.1:4100",
                            "gateway_addr": gw_addr,
                            "pop_manifest_b64": "AQID",
                            "root_pub_key_hex": "11" * 32,
                            "ed25519_seed_hex": "22" * 32,
                            "x25519_seed_hex": "33" * 32,
                            "gw_identity_pub_key_hex": "44" * 32,
                            "gw_pub_key_hex": "55" * 32,
                        }
                    ),
                    encoding="utf-8",
                )

                # Verify env_enablement accepts valid loopback and drops non-loopback HERMES_GATEWAY_ADDR
                with mock.patch.dict(
                    os.environ,
                    {
                        "HERMES_RELAY_STATE_DIR": str(state_dir),
                        "HERMES_GATEWAY_ADDR": "10.0.0.5:9119",
                    },
                    clear=False,
                ):
                    seeded = env_enablement()
                    self.assertIsNotNone(seeded)
                    self.assertNotIn("gateway_addr", seeded)

                spawned = []

                class FakeProc:
                    def __init__(self, cmd, env):
                        self.cmd = list(cmd)
                        self.env = dict(env or {})
                        self._rc = None
                        self.terminated = False

                    def poll(self):
                        return self._rc

                    def terminate(self):
                        self.terminated = True
                        self._rc = 0

                    def wait(self, timeout=None):  # noqa: ARG002
                        self._rc = 0
                        return 0

                    def kill(self):
                        self._rc = -9

                def fake_popen(cmd, env=None):
                    p = FakeProc(cmd, env)
                    spawned.append(p)
                    return p

                mgr = SidecarLifecycleManager(popen_fn=fake_popen)

                # Stub gateway.config & gateway.platforms.base absent in standalone plugin CI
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
                    def __init__(self, config=None, platform=None) -> None:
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

                gateway_cfg_mod.Platform = StubPlatform
                gateway_base_mod.BasePlatformAdapter = StubBasePlatformAdapter
                gateway_base_mod.SendResult = StubSendResult

                stub_cfg = types.SimpleNamespace(
                    extra={
                        "state_dir": str(state_dir),
                        "sidecar_bin": str(fake_bin),
                        "watch_interval_sec": 0,
                    }
                )
                with mock.patch.dict(
                    sys.modules,
                    {
                        "gateway": gateway_mod,
                        "gateway.config": gateway_cfg_mod,
                        "gateway.platforms": gateway_plat_mod,
                        "gateway.platforms.base": gateway_base_mod,
                    },
                ):
                    adapter = build_relay_adapter(stub_cfg, mgr)
                    self.assertEqual(adapter.platform.value, PLATFORM_NAME)
                    self.assertFalse(hasattr(adapter, "connected"))

                    async def exercise():
                        ok = await adapter.connect()
                        self.assertTrue(ok)
                        self.assertTrue(adapter.is_connected)
                        self.assertEqual(len(spawned), 1)
                        self.assertEqual(spawned[0].cmd, [str(fake_bin)])
                        self.assertEqual(spawned[0].env["HERMES_GATEWAY_ADDR"], gw_addr)
                        self.assertEqual(spawned[0].env["HERMES_RELAY_INSTANCE_ID"], "inst_adapter_l3")
                        res = await adapter.send("chat_1", "hi")
                        self.assertFalse(res.success)
                        await adapter.disconnect()
                        self.assertFalse(adapter.is_connected)
                        self.assertTrue(spawned[0].terminated)

                    asyncio.run(exercise())

                # register() hooks platform cleanly
                registered = {}

                class StubRegistry:
                    def register_platform(self, **kwargs):
                        registered.update(kwargs)

                reg_mgr = register(StubRegistry())
                try:
                    self.assertEqual(registered["name"], PLATFORM_NAME)
                    self.assertTrue(callable(registered["adapter_factory"]))
                    self.assertTrue(callable(registered["env_enablement_fn"]))
                finally:
                    reg_mgr.on_gateway_shutdown()
        finally:
            gw_srv.shutdown()
            gw_srv.server_close()

    def test_l3_sidecar_crash_liveness_and_watchdog_auto_restart(self) -> None:
        import time

        install_id = "gw_watchdog_l3"

        class WatchdogGatewayHandler(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802
                if self.path == "/api/status":
                    body = json.dumps({"overall": "ok", "install_id": install_id}).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    self.wfile.write(body)
                    return
                self.send_response(404)
                self.end_headers()

            def log_message(self, format: str, *args) -> None:  # noqa: A002, ARG002
                return

        gw_srv, gw_addr = _start_loopback_http_server(WatchdogGatewayHandler)
        try:
            with tempfile.TemporaryDirectory() as tmp:
                tmp_path = Path(tmp)
                state_dir = tmp_path / "state"
                state_dir.mkdir()
                fake_bin = tmp_path / "hermes-flux-relay-sidecar"
                fake_bin.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
                (state_dir / "config.json").write_text(
                    json.dumps(
                        {
                            "instance_id": "inst_watchdog_l3",
                            "gateway_install_id": install_id,
                            "control_plane_url": "http://127.0.0.1:4100",
                            "gateway_addr": gw_addr,
                            "pop_manifest_b64": "AQID",
                            "root_pub_key_hex": "11" * 32,
                            "ed25519_seed_hex": "22" * 32,
                            "x25519_seed_hex": "33" * 32,
                            "gw_identity_pub_key_hex": "44" * 32,
                            "gw_pub_key_hex": "55" * 32,
                        }
                    ),
                    encoding="utf-8",
                )

                spawned = []
                respawn_started = threading.Event()
                allow_respawn = threading.Event()
                spawn_event = threading.Event()

                class CrashableProc:
                    def __init__(self, cmd, env):
                        self.cmd = list(cmd)
                        self.env = dict(env or {})
                        self._rc = None
                        self.terminated = False

                    def poll(self):
                        return self._rc

                    def crash(self, rc: int = 1):
                        self._rc = rc

                    def terminate(self):
                        self.terminated = True
                        self._rc = 0

                    def wait(self, timeout=None):  # noqa: ARG002
                        self._rc = 0
                        return 0

                    def kill(self):
                        self._rc = -9

                def fake_popen(cmd, env=None):
                    if len(spawned) >= 1:
                        respawn_started.set()
                        allow_respawn.wait(timeout=3.0)
                    p = CrashableProc(cmd, env)
                    spawned.append(p)
                    if len(spawned) >= 2:
                        spawn_event.set()
                    return p

                hermes_home = tmp_path / "hermes-home"
                hermes_home.mkdir()
                probed_addrs: list[str] = []
                probed_lock = threading.Lock()

                def recording_probe(addr: str):
                    with probed_lock:
                        probed_addrs.append(addr)
                    return probe_gateway_status(addr)

                mgr = SidecarLifecycleManager(
                    popen_fn=fake_popen,
                    watch_interval_sec=0.05,
                    probe_status_fn=recording_probe,
                )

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
                    def __init__(self, config=None, platform=None) -> None:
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

                gateway_cfg_mod.Platform = StubPlatform
                gateway_base_mod.BasePlatformAdapter = StubBasePlatformAdapter
                gateway_base_mod.SendResult = StubSendResult

                stub_cfg = types.SimpleNamespace(
                    extra={
                        "state_dir": str(state_dir),
                        "sidecar_bin": str(fake_bin),
                        "watch_interval_sec": 0.05,
                    }
                )
                unenrolled_dir = tmp_path / "unenrolled"
                unenrolled_dir.mkdir()
                unenrolled_cfg = types.SimpleNamespace(
                    extra={
                        "state_dir": str(unenrolled_dir),
                        "sidecar_bin": str(fake_bin),
                        "watch_interval_sec": 0,
                    }
                )

                with (
                    mock.patch.dict(
                        os.environ,
                        {
                            "HOME": str(tmp_path),
                            "USERPROFILE": str(tmp_path),
                            "HERMES_HOME": str(hermes_home),
                        },
                        clear=False,
                    ),
                    mock.patch.dict(
                        sys.modules,
                        {
                            "gateway": gateway_mod,
                            "gateway.config": gateway_cfg_mod,
                            "gateway.platforms": gateway_plat_mod,
                            "gateway.platforms.base": gateway_base_mod,
                        },
                    ),
                ):
                    for env_key in (
                        "HERMES_GATEWAY_ADDR",
                        "HERMES_DASHBOARD_PORT",
                        "HERMES_SERVE_PORT",
                        "HERMES_WEBAPP_PORT",
                        "HERMES_RELAY_STATE_DIR",
                        "HERMES_DATA_DIR_SUFFIX",
                    ):
                        os.environ.pop(env_key, None)

                    # Unenrolled connect enters standby without marking connected, while keeping
                    # the Hermes platform enablement gate True so reconcile does not stop standby.
                    standby_mgr = SidecarLifecycleManager(
                        popen_fn=fake_popen,
                        watch_interval_sec=0,
                        probe_status_fn=recording_probe,
                    )
                    standby_adapter = build_relay_adapter(unenrolled_cfg, standby_mgr)
                    self.assertFalse(hasattr(standby_adapter, "connected"))
                    self.assertTrue(asyncio.run(standby_adapter.connect()))
                    self.assertFalse(standby_adapter.is_connected)
                    self.assertFalse(standby_mgr.is_running())
                    self.assertTrue(is_connected_check(unenrolled_cfg, standby_mgr))

                    # Enrolled connect starts sidecar and truthfully reports liveness on adapter.is_connected / mgr
                    adapter = build_relay_adapter(stub_cfg, mgr)
                    self.assertFalse(hasattr(adapter, "connected"))
                    self.assertTrue(asyncio.run(adapter.connect()))
                    self.assertTrue(adapter.is_connected)
                    self.assertTrue(mgr.is_running())
                    self.assertTrue(is_connected_check(stub_cfg, mgr))
                    self.assertEqual(len(spawned), 1)

                    # Crash sidecar: live status (adapter.is_connected / mgr.is_running) must drop to False,
                    # while is_connected_check remains True so Hermes reconcile does not kill the watchdog.
                    self.assertTrue(validate_config(stub_cfg))
                    spawned[0].crash(1)
                    self.assertTrue(respawn_started.wait(timeout=3.0), "watchdog did not detect crash")
                    self.assertFalse(adapter.is_connected)
                    self.assertFalse(mgr.is_running())
                    self.assertTrue(is_connected_check(stub_cfg, mgr))
                    allow_respawn.set()

                    # Watchdog respawns sidecar automatically and flips live status back to True
                    self.assertTrue(spawn_event.wait(timeout=3.0), "watchdog did not restart crashed sidecar")
                    deadline = time.monotonic() + 2.0
                    while not (adapter.is_connected and mgr.is_running()) and time.monotonic() < deadline:
                        time.sleep(0.02)
                    self.assertTrue(adapter.is_connected)
                    self.assertTrue(mgr.is_running())
                    self.assertTrue(is_connected_check(stub_cfg, mgr))

                    asyncio.run(adapter.disconnect())
                    self.assertFalse(adapter.is_connected)
                    self.assertFalse(mgr.is_running())
                    self.assertFalse(
                        is_connected_check(types.SimpleNamespace(enabled=False, extra=stub_cfg.extra), mgr)
                    )
                    self.assertTrue(is_connected_check(stub_cfg, mgr))
                    self.assertTrue(spawned[-1].terminated)
                    with probed_lock:
                        observed = list(probed_addrs)
                    self.assertGreaterEqual(len(observed), 1)
                    self.assertEqual(set(observed), {gw_addr})
                    self.assertNotIn("127.0.0.1:9119", observed)
        finally:
            gw_srv.shutdown()
            gw_srv.server_close()

    def test_l3_standby_before_enroll_auto_starts_sidecar_and_flips_adapter_connected(self) -> None:
        install_id = "gw_standby_enroll_l3"

        class GatewayHandler(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802
                if self.path == "/api/status":
                    body = json.dumps({"overall": "ok", "install_id": install_id}).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    self.wfile.write(body)
                    return
                self.send_response(404)
                self.end_headers()

            def log_message(self, format: str, *args) -> None:  # noqa: A002, ARG002
                return

        gw_srv, gw_addr = _start_loopback_http_server(GatewayHandler)
        try:
            with tempfile.TemporaryDirectory() as tmp:
                tmp_path = Path(tmp)
                hermes_home = tmp_path / "hermes-home"
                hermes_home.mkdir()
                state_dir = hermes_home / "relay"
                fake_bin = tmp_path / "hermes-flux-relay-sidecar"
                fake_bin.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")

                spawn_event = threading.Event()
                spawned = []

                class LiveProc:
                    def __init__(self, cmd, env=None) -> None:
                        self.cmd = list(cmd)
                        self.env = dict(env or {})
                        self.terminated = False
                        spawned.append(self)
                        spawn_event.set()

                    def poll(self):
                        return 0 if self.terminated else None

                    def terminate(self):
                        self.terminated = True

                    def wait(self, timeout=None):  # noqa: ARG002
                        return 0

                    def kill(self):
                        self.terminated = True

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
                    def __init__(self, config=None, platform=None) -> None:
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

                gateway_cfg_mod.Platform = StubPlatform
                gateway_base_mod.BasePlatformAdapter = StubBasePlatformAdapter
                gateway_base_mod.SendResult = StubSendResult

                probed_addrs: list[str] = []
                probed_lock = threading.Lock()

                def recording_probe(addr: str):
                    with probed_lock:
                        probed_addrs.append(addr)
                    return probe_gateway_status(addr)

                with mock.patch.dict(
                    os.environ,
                    {
                        "HOME": str(tmp_path),
                        "USERPROFILE": str(tmp_path),
                        "HERMES_HOME": str(hermes_home),
                    },
                    clear=False,
                ):
                    for env_key in (
                        "HERMES_RELAY_STATE_DIR",
                        "HERMES_GATEWAY_ADDR",
                        "HERMES_DASHBOARD_PORT",
                        "HERMES_SERVE_PORT",
                        "HERMES_WEBAPP_PORT",
                        "HERMES_DATA_DIR_SUFFIX",
                    ):
                        os.environ.pop(env_key, None)
                    seeded = env_enablement()
                    self.assertEqual(seeded, {"state_dir": str(state_dir)})
                    self.assertTrue(validate_config(types.SimpleNamespace(extra=seeded)))

                    mgr = SidecarLifecycleManager(
                        popen_fn=LiveProc,
                        watch_interval_sec=0.1,
                        probe_status_fn=recording_probe,
                    )
                    cfg = types.SimpleNamespace(
                        extra={
                            "state_dir": str(state_dir),
                            "sidecar_bin": str(fake_bin),
                            "watch_interval_sec": 0.1,
                        }
                    )
                    with mock.patch.dict(
                        sys.modules,
                        {
                            "gateway": gateway_mod,
                            "gateway.config": gateway_cfg_mod,
                            "gateway.platforms": gateway_plat_mod,
                            "gateway.platforms.base": gateway_base_mod,
                        },
                    ):
                        adapter = build_relay_adapter(cfg, mgr)
                        self.assertFalse(hasattr(adapter, "connected"))
                        self.assertTrue(asyncio.run(adapter.connect()))
                        self.assertFalse(adapter.is_connected)
                        self.assertFalse(mgr.is_running())
                        self.assertTrue(is_connected_check(cfg, mgr))
                        self.assertEqual(len(spawned), 0)

                        state_dir.mkdir(parents=True, exist_ok=True)
                        (state_dir / "config.json").write_text(
                            json.dumps(
                                {
                                    "instance_id": "inst_later_enroll",
                                    "gateway_install_id": install_id,
                                    "control_plane_url": "http://127.0.0.1:4100",
                                    "gateway_addr": gw_addr,
                                    "pop_manifest_b64": "AQID",
                                    "root_pub_key_hex": "11" * 32,
                                    "ed25519_seed_hex": "22" * 32,
                                    "x25519_seed_hex": "33" * 32,
                                    "gw_identity_pub_key_hex": "44" * 32,
                                    "gw_pub_key_hex": "55" * 32,
                                }
                            ),
                            encoding="utf-8",
                        )

                        self.assertTrue(spawn_event.wait(timeout=3.0), "standby watcher did not start sidecar after enrollment")
                        deadline = time.monotonic() + 2.0
                        while not (adapter.is_connected and mgr.is_running()) and time.monotonic() < deadline:
                            time.sleep(0.02)
                        self.assertTrue(adapter.is_connected)
                        self.assertTrue(mgr.is_running())
                        self.assertTrue(is_connected_check(cfg, mgr))

                        asyncio.run(adapter.disconnect())
                        self.assertFalse(adapter.is_connected)
                        self.assertFalse(mgr.is_running())
                        self.assertFalse(
                            is_connected_check(types.SimpleNamespace(enabled=False, extra=cfg.extra), mgr)
                        )
                        self.assertTrue(is_connected_check(cfg, mgr))
                        self.assertTrue(spawned[-1].terminated)
                        with probed_lock:
                            observed = list(probed_addrs)
                        self.assertGreaterEqual(len(observed), 1)
                        self.assertEqual(set(observed), {gw_addr})
                        self.assertNotIn("127.0.0.1:9119", observed)
        finally:
            gw_srv.shutdown()
            gw_srv.server_close()

    def test_l3_hot_reload_inside_live_gateway_process_fallback_without_restart(self) -> None:
        install_id = "gw_hot_reload_l3"

        class GatewayHandler(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802
                if self.path == "/api/status":
                    body = json.dumps({"overall": "ok", "install_id": install_id}).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    self.wfile.write(body)
                    return
                self.send_response(404)
                self.end_headers()

            def log_message(self, format: str, *args) -> None:  # noqa: A002, ARG002
                return

        gw_srv, gw_addr = _start_loopback_http_server(GatewayHandler)
        try:
            with tempfile.TemporaryDirectory() as tmp:
                tmp_path = Path(tmp)
                hermes_home = tmp_path / "hermes-home"
                hermes_home.mkdir()
                state_dir = hermes_home / "relay"
                fake_bin = tmp_path / "hermes-flux-relay-sidecar"
                fake_bin.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")

                class StubRegistry:
                    def __init__(self) -> None:
                        self.unload_cbs = []

                    def register_platform(self, **_kwargs) -> None:
                        return

                    def register_cli_command(self, **_kwargs) -> None:
                        return

                    def on_unload(self, cb) -> None:
                        self.unload_cbs.append(cb)

                # Non-gateway processes (absent PID or mismatched PID) must not arm live fallback.
                with mock.patch.dict(os.environ, {"HERMES_HOME": str(hermes_home)}, clear=False):
                    (hermes_home / "gateway.pid").write_text(json.dumps({"pid": os.getpid() + 999999}), encoding="utf-8")
                    reg_cli = StubRegistry()
                    mgr_cli = register(
                        reg_cli,
                        live_gateway_fallback_delay_sec=0.05,
                        live_gateway_watch_interval_sec=0.1,
                    )
                    try:
                        self.assertIsNone(mgr_cli._fallback_timer)
                        self.assertFalse(mgr_cli.started)
                    finally:
                        mgr_cli.on_gateway_shutdown()

                # Live gateway process hot-reload (matching os.getpid()) enters standby without adapter.connect().
                spawn_event = threading.Event()
                spawned = []

                class HotProc:
                    def __init__(self, cmd, env=None) -> None:
                        self.cmd = list(cmd)
                        self.env = dict(env or {})
                        self.terminated = False
                        spawned.append(self)
                        spawn_event.set()

                    def poll(self):
                        return 0 if self.terminated else None

                    def terminate(self):
                        self.terminated = True

                    def wait(self, timeout=None):  # noqa: ARG002
                        return 0

                    def kill(self):
                        self.terminated = True

                with (
                    mock.patch.dict(
                        os.environ,
                        {
                            "HOME": str(tmp_path),
                            "USERPROFILE": str(tmp_path),
                            "HERMES_HOME": str(hermes_home),
                        },
                        clear=False,
                    ),
                    mock.patch("hermes_flux_relay.resolve_sidecar_binary", return_value=fake_bin),
                    mock.patch("hermes_flux_relay.subprocess.Popen", side_effect=HotProc),
                ):
                    os.environ.pop("HERMES_RELAY_STATE_DIR", None)
                    os.environ.pop("HERMES_GATEWAY_ADDR", None)
                    (hermes_home / "gateway.pid").write_text(json.dumps({"pid": os.getpid()}), encoding="utf-8")
                    reg_live = StubRegistry()
                    mgr_live = register(
                        reg_live,
                        live_gateway_fallback_delay_sec=0.05,
                        live_gateway_watch_interval_sec=0.1,
                    )
                    try:
                        deadline = time.monotonic() + 2.0
                        while not mgr_live.started and time.monotonic() < deadline:
                            time.sleep(0.02)
                        self.assertTrue(mgr_live.started)
                        self.assertEqual(len(spawned), 0)

                        state_dir.mkdir(parents=True, exist_ok=True)
                        (state_dir / "config.json").write_text(
                            json.dumps(
                                {
                                    "instance_id": "inst_hot_reload",
                                    "gateway_install_id": install_id,
                                    "control_plane_url": "http://127.0.0.1:4100",
                                    "gateway_addr": gw_addr,
                                    "pop_manifest_b64": "AQID",
                                    "root_pub_key_hex": "11" * 32,
                                    "ed25519_seed_hex": "22" * 32,
                                    "x25519_seed_hex": "33" * 32,
                                    "gw_identity_pub_key_hex": "44" * 32,
                                    "gw_pub_key_hex": "55" * 32,
                                }
                            ),
                            encoding="utf-8",
                        )

                        self.assertTrue(spawn_event.wait(timeout=3.0), "live gateway fallback did not auto-start sidecar")
                        self.assertEqual(len(spawned), 1)
                        self.assertTrue(mgr_live.is_running())
                    finally:
                        reg_live.unload_cbs[0]()
                    self.assertFalse(mgr_live.is_running())
                    self.assertTrue(spawned[-1].terminated)
        finally:
            gw_srv.shutdown()
            gw_srv.server_close()

    def test_l3_preferred_pop_and_region_propagate_through_cli_up_and_serve(self) -> None:
        class GatewayHandler(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802
                if self.path == "/api/status":
                    body = json.dumps({"overall": "ok", "install_id": "gw_pref_l3"}).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    self.wfile.write(body)
                    return
                self.send_response(404)
                self.end_headers()

            def log_message(self, format: str, *args) -> None:  # noqa: A002, ARG002
                return

        class ControlPlaneHandler(http.server.BaseHTTPRequestHandler):
            def do_POST(self) -> None:  # noqa: N802
                length = int(self.headers.get("Content-Length", "0"))
                _ = self.rfile.read(length) if length > 0 else b"{}"
                if self.path == "/v1/auth/pre-auth-keys/exchange":
                    body = json.dumps(
                        {
                            "ok": True,
                            "instanceId": "inst_pref_l3",
                            "popManifestB64": "AQID",
                            "rootPubKeyHex": "11" * 32,
                            "sessionToken": "gw_tok_pref_l3",
                        }
                    ).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    self.wfile.write(body)
                    return
                self.send_response(404)
                self.end_headers()

            def log_message(self, format: str, *args) -> None:  # noqa: A002, ARG002
                return

        gw_srv, gw_addr = _start_loopback_http_server(GatewayHandler)
        cp_srv, cp_addr = _start_loopback_http_server(ControlPlaneHandler)
        spawned_envs: list[dict[str, str]] = []

        class StubProc:
            def __init__(self, cmd, env=None) -> None:  # noqa: ARG002
                self.pid = 4242
                spawned_envs.append(dict(env or {}))

            def wait(self, timeout=None):  # noqa: ARG002
                return 0

        try:
            with tempfile.TemporaryDirectory() as tmp:
                tmp_path = Path(tmp)
                hermes_home = tmp_path / "hermes-home"
                hermes_home.mkdir()
                state_dir = tmp_path / "relay-state"
                fake_bin = tmp_path / "hermes-flux-relay-sidecar"
                fake_bin.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")

                with mock.patch.dict(
                    os.environ,
                    {
                        "HOME": str(tmp_path),
                        "USERPROFILE": str(tmp_path),
                        "HERMES_HOME": str(hermes_home),
                    },
                    clear=False,
                ):
                    os.environ.pop("HERMES_RELAY_PREFERRED_POP", None)
                    os.environ.pop("HERMES_RELAY_PREFERRED_REGION", None)

                    out_up = io.StringIO()
                    rc_up = run_cli(
                        [
                            "--control-plane",
                            f"http://{cp_addr}",
                            "--state-dir",
                            str(state_dir),
                            "up",
                            "--gateway-addr",
                            gw_addr,
                            "--auth-key-stdin",
                            "--no-install-plugin",
                            "--start",
                            "--sidecar-bin",
                            str(fake_bin),
                            "--preferred-pop",
                            "pop-cn-1",
                            "--preferred-region",
                            "cn",
                        ],
                        stdin=io.StringIO("hf_pre_pref_l3\n"),
                        stdout=out_up,
                        popen_fn=StubProc,
                    )
                    self.assertEqual(rc_up, 0)
                    res_up = json.loads(out_up.getvalue())
                    self.assertTrue(res_up["started"])
                    self.assertEqual(spawned_envs[-1].get("HERMES_RELAY_PREFERRED_POP"), "pop-cn-1")
                    self.assertEqual(spawned_envs[-1].get("HERMES_RELAY_PREFERRED_REGION"), "cn")

                    rc_serve = run_cli(
                        [
                            "--state-dir",
                            str(state_dir),
                            "serve",
                            "--gateway-addr",
                            gw_addr,
                            "--sidecar-bin",
                            str(fake_bin),
                            "--preferred-pop",
                            "pop-cn-2",
                            "--preferred-region",
                            "ap",
                        ],
                        popen_fn=StubProc,
                    )
                    self.assertEqual(rc_serve, 0)
                    self.assertEqual(spawned_envs[-1].get("HERMES_RELAY_PREFERRED_POP"), "pop-cn-2")
                    self.assertEqual(spawned_envs[-1].get("HERMES_RELAY_PREFERRED_REGION"), "ap")
        finally:
            gw_srv.shutdown()
            gw_srv.server_close()
            cp_srv.shutdown()
            cp_srv.server_close()

    def test_tc_plug_p2_01_serve_sigterm_terminates_sidecar_without_orphans(self) -> None:
        """TC-PLUG-P2-01 (Bug #10): SIGTERM forwarded to child sidecar with zero orphan survivors."""
        import signal
        import subprocess
        from hermes_flux_relay.cli import _terminate_sidecar_proc, run_cli

        # 1. Verify timeout fallback escalates terminate -> kill
        class HangingProc:
            def __init__(self) -> None:
                self.terminated = False
                self.killed = False
                self.wait_calls = 0

            def poll(self):
                return 0 if self.killed else None

            def terminate(self) -> None:
                self.terminated = True

            def kill(self) -> None:
                self.killed = True

            def wait(self, timeout=None):  # noqa: ARG002
                self.wait_calls += 1
                if self.wait_calls == 1 and not self.killed:
                    raise subprocess.TimeoutExpired(cmd="sidecar", timeout=5)
                return -9

        hanging = HangingProc()
        _terminate_sidecar_proc(hanging, wait_timeout=0.01)
        self.assertTrue(hanging.terminated)
        self.assertTrue(hanging.killed)

        # 2. Real sleeping subprocess spawned through CLI `serve` killed cleanly on SIGTERM
        class GatewayHandler(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802
                if self.path == "/api/status":
                    body = json.dumps({"overall": "ok", "install_id": "gw_sigterm_l3"}).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                else:
                    self.send_response(404)
                    self.end_headers()

            def log_message(self, format: str, *args) -> None:  # noqa: A002, ANN001
                return

        gw_srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), GatewayHandler)
        gw_addr = f"127.0.0.1:{gw_srv.server_address[1]}"
        gw_thread = threading.Thread(target=gw_srv.serve_forever, daemon=True)
        gw_thread.start()

        real_procs: list[subprocess.Popen] = []
        child_script = "import time; time.sleep(60)"

        try:
            with tempfile.TemporaryDirectory() as tmp:
                tmp_path = Path(tmp)
                state_dir = tmp_path / "relay"
                state_dir.mkdir(parents=True, exist_ok=True)
                fake_bin = tmp_path / "hermes-flux-relay-sidecar"
                fake_bin.write_text("#!/bin/sh\nsleep 60\n", encoding="utf-8")
                (state_dir / "config.json").write_text(
                    json.dumps(
                        {
                            "instance_id": "inst_sigterm_l3",
                            "gateway_install_id": "gw_sigterm_l3",
                            "control_plane_url": "http://127.0.0.1:4100",
                            "gateway_addr": gw_addr,
                            "pop_manifest_b64": "AQID",
                            "root_pub_key_hex": "11" * 32,
                            "ed25519_seed_hex": "22" * 32,
                            "x25519_seed_hex": "33" * 32,
                            "gw_identity_pub_key_hex": "44" * 32,
                            "gw_pub_key_hex": "55" * 32,
                        }
                    ),
                    encoding="utf-8",
                )

                def _spawn_real_sleeper(_cmd, env=None):
                    p = subprocess.Popen([sys.executable, "-c", child_script], env=env)
                    real_procs.append(p)
                    return p

                def _fire_sigterm() -> None:
                    deadline = time.monotonic() + 3.0
                    while not real_procs and time.monotonic() < deadline:
                        time.sleep(0.02)
                    signal.raise_signal(signal.SIGTERM)

                timer = threading.Timer(0.15, _fire_sigterm)
                timer.start()
                rc = run_cli(
                    [
                        "--state-dir",
                        str(state_dir),
                        "serve",
                        "--gateway-addr",
                        gw_addr,
                        "--sidecar-bin",
                        str(fake_bin),
                    ],
                    popen_fn=_spawn_real_sleeper,
                )
                timer.join(timeout=2.0)

                self.assertEqual(rc, 0)
                self.assertEqual(len(real_procs), 1)
                self.assertIsNotNone(real_procs[0].poll(), "child sidecar must not survive parent SIGTERM")
        finally:
            for p in real_procs:
                if p.poll() is None:
                    p.kill()
                    p.wait(timeout=2)
            gw_srv.shutdown()
            gw_srv.server_close()

    def test_single_instance_sidecar_handover_terminates_old_sidecar_and_preserves_new_pid(self) -> None:
        import subprocess
        from hermes_flux_relay.state import (
            clear_sidecar_pid_record,
            read_sidecar_pid_record,
            write_sidecar_pid_record,
        )

        class GatewayHandler(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802
                if self.path == "/api/status":
                    body = json.dumps({"overall": "ok", "install_id": "gw_handover_l3"}).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                else:
                    self.send_response(404)
                    self.end_headers()

            def log_message(self, format: str, *args) -> None:  # noqa: A002, ANN001
                return

        gw_srv, gw_addr = _start_loopback_http_server(GatewayHandler)
        real_procs: list[subprocess.Popen] = []
        try:
            with tempfile.TemporaryDirectory() as tmp:
                tmp_path = Path(tmp)
                state_dir = tmp_path / "relay"
                state_dir.mkdir(parents=True, exist_ok=True)
                fake_bin = tmp_path / "hermes-flux-relay-sidecar"
                fake_bin.write_text(
                    "import sys, time\n"
                    "if '--wait-stdin' in sys.argv:\n"
                    "    sys.stdin.read()\n"
                    "time.sleep(60)\n",
                    encoding="utf-8",
                )
                (state_dir / "config.json").write_text(
                    json.dumps(
                        {
                            "instance_id": "inst_handover_l3",
                            "gateway_install_id": "gw_handover_l3",
                            "control_plane_url": "http://127.0.0.1:4100",
                            "gateway_addr": gw_addr,
                            "pop_manifest_b64": "AQID",
                            "root_pub_key_hex": "11" * 32,
                            "ed25519_seed_hex": "22" * 32,
                            "x25519_seed_hex": "33" * 32,
                            "gw_identity_pub_key_hex": "44" * 32,
                            "gw_pub_key_hex": "55" * 32,
                        }
                    ),
                    encoding="utf-8",
                )

                old_proc = subprocess.Popen([sys.executable, str(fake_bin)])
                real_procs.append(old_proc)
                write_sidecar_pid_record(
                    state_dir,
                    pid=old_proc.pid,
                    bin_path=str(fake_bin),
                    instance_id="inst_handover_l3",
                )

                def _spawn_new(_cmd, env=None, stdin=None, stderr=None):
                    p = subprocess.Popen(
                        [sys.executable, str(fake_bin), "--wait-stdin"],
                        env=env,
                        stdin=stdin,
                        stderr=stderr,
                    )
                    real_procs.append(p)
                    return p

                mgr = SidecarLifecycleManager(popen_fn=_spawn_new, watch_interval_sec=0)
                try:
                    new_proc = mgr.on_gateway_startup({
                        "state_dir": str(state_dir),
                        "sidecar_bin": str(fake_bin),
                        "instance_id": "inst_handover_l3",
                        "gateway_addr": gw_addr,
                        "watch_interval_sec": 0,
                    })
                    self.assertIsNotNone(new_proc)
                    # Old sidecar must have been terminated during handover
                    old_rc = old_proc.wait(timeout=4)
                    self.assertIsNotNone(old_rc)
                    self.assertIsNone(new_proc.poll(), "new sidecar must remain alive")
                    rec = read_sidecar_pid_record(state_dir)
                    self.assertIsNotNone(rec)
                    self.assertEqual(rec["pid"], new_proc.pid)

                    # Old gateway late cleanup must NOT remove the new gateway's PID file
                    self.assertFalse(clear_sidecar_pid_record(state_dir, expected_pid=old_proc.pid))
                    self.assertEqual(read_sidecar_pid_record(state_dir)["pid"], new_proc.pid)
                finally:
                    mgr.on_gateway_shutdown()

                self.assertIsNone(read_sidecar_pid_record(state_dir))
                self.assertIsNotNone(new_proc.poll(), "new sidecar must exit cleanly on shutdown")
        finally:
            for p in real_procs:
                if p.poll() is None:
                    p.kill()
                    p.wait(timeout=2)
            gw_srv.shutdown()
            gw_srv.server_close()

    def test_l3_vps_f3_reconcile_during_standby_discovery_wait_hot_enroll_and_restart(self) -> None:
        """Regression for VPS-F3: Hermes v1.0.7/v1.1.2 reconcile_profile_platforms must not stop
        flux_relay during enrolled discovery-wait standby, unenrolled hot-enroll standby,
        transient sidecar crash respawn, or block hot re-enable after disable."""
        install_id = "gw_vps_f3_reconcile"
        gateway_ready = threading.Event()

        class DelayedGatewayHandler(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802
                if self.path == "/api/status" and gateway_ready.is_set():
                    body = json.dumps({"overall": "ok", "install_id": install_id}).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    self.wfile.write(body)
                    return
                self.send_response(503)
                self.end_headers()

            def log_message(self, _fmt: str, *_args) -> None:  # noqa: D401
                return

        gw_srv, gw_addr = _start_loopback_http_server(DelayedGatewayHandler)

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
            def __init__(self, config=None, platform=None) -> None:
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

        gateway_cfg_mod.Platform = StubPlatform
        gateway_base_mod.BasePlatformAdapter = StubBasePlatformAdapter
        gateway_base_mod.SendResult = StubSendResult

        class FakeRegistry:
            def __init__(self) -> None:
                self.platform_entry: dict[str, object] = {}

            def register_platform(self, **kwargs) -> None:
                self.platform_entry = dict(kwargs)

        class CrashableSidecar:
            def __init__(self) -> None:
                self._rc: int | None = None
                self.terminated = False

            def poll(self):
                return self._rc

            def crash(self, code: int = 1) -> None:
                self._rc = code

            def terminate(self) -> None:
                self.terminated = True
                self._rc = 0

            def wait(self, timeout=None):  # noqa: ARG002
                if self._rc is None:
                    self._rc = 0
                return self._rc

            def kill(self) -> None:
                self._rc = -9

        def _simulate_hermes_reconcile(
            entry: dict[str, object],
            adapter_obj: object,
            reconcile_cfg: object,
        ) -> bool:
            """Mirrors Hermes v1.0.7/v1.1.2 config_env + reconcile_profile_platforms decision."""
            check_fn = entry["is_connected"]
            if not check_fn(reconcile_cfg):
                asyncio.run(adapter_obj.disconnect())
                return False
            return True

        try:
            with tempfile.TemporaryDirectory() as tmp:
                tmp_path = Path(tmp)
                hermes_home = tmp_path / "hermes-home"
                hermes_home.mkdir()
                fake_bin = tmp_path / "hermes-flux-sidecar"
                fake_bin.write_bytes(b"fake")

                probed_addrs: list[str] = []
                probed_lock = threading.Lock()

                def recording_probe(addr: str):
                    with probed_lock:
                        probed_addrs.append(addr)
                    return probe_gateway_status(addr)

                with (
                    mock.patch.dict(
                        os.environ,
                        {
                            "HOME": str(tmp_path),
                            "USERPROFILE": str(tmp_path),
                            "HERMES_HOME": str(hermes_home),
                        },
                        clear=False,
                    ),
                    mock.patch.dict(
                        sys.modules,
                        {
                            "gateway": gateway_mod,
                            "gateway.config": gateway_cfg_mod,
                            "gateway.platforms": gateway_plat_mod,
                            "gateway.platforms.base": gateway_base_mod,
                        },
                    ),
                ):
                    for env_key in (
                        "HERMES_GATEWAY_ADDR",
                        "HERMES_DASHBOARD_PORT",
                        "HERMES_SERVE_PORT",
                        "HERMES_WEBAPP_PORT",
                        "HERMES_RELAY_STATE_DIR",
                        "HERMES_DATA_DIR_SUFFIX",
                    ):
                        os.environ.pop(env_key, None)

                    # --- Scenario 1: Enrolled implicit-discovery standby (exact VPS-F3 reproduction) ---
                    enrolled_state_dir = tmp_path / "enrolled-standby"
                    enrolled_state_dir.mkdir()
                    (enrolled_state_dir / "config.json").write_text(
                        json.dumps(
                            {
                                "instance_id": "inst_vps_f3_enrolled",
                                "gateway_install_id": install_id,
                                "control_plane_url": "http://127.0.0.1:4100",
                                "gateway_addr": gw_addr,
                                "pop_manifest_b64": "AQID",
                                "root_pub_key_hex": "11" * 32,
                                "ed25519_seed_hex": "22" * 32,
                                "x25519_seed_hex": "33" * 32,
                                "gw_identity_pub_key_hex": "44" * 32,
                                "gw_pub_key_hex": "55" * 32,
                            }
                        ),
                        encoding="utf-8",
                    )

                    spawned_1: list[CrashableSidecar] = []
                    first_spawn_1 = threading.Event()
                    respawn_started_1 = threading.Event()
                    allow_respawn_1 = threading.Event()
                    second_spawn_1 = threading.Event()
                    reenable_spawn_1 = threading.Event()

                    def fake_popen_1(_cmd, env=None):  # noqa: ARG001
                        idx = len(spawned_1)
                        if idx == 1:
                            respawn_started_1.set()
                            allow_respawn_1.wait(timeout=3.0)
                        proc = CrashableSidecar()
                        spawned_1.append(proc)
                        if idx == 0:
                            first_spawn_1.set()
                        elif idx == 1:
                            second_spawn_1.set()
                        elif idx == 2:
                            reenable_spawn_1.set()
                        return proc

                    registry_1 = FakeRegistry()
                    mgr_1 = register(
                        registry_1,
                        live_gateway_fallback_delay_sec=0,
                        live_gateway_watch_interval_sec=0.05,
                    )
                    mgr_1._popen_fn = fake_popen_1
                    mgr_1._probe_status_fn = recording_probe
                    try:
                        plat_cfg_1 = types.SimpleNamespace(
                            enabled=True,
                            extra={
                                "state_dir": str(enrolled_state_dir),
                                "sidecar_bin": str(fake_bin),
                                "watch_interval_sec": 0.05,
                            },
                        )
                        adapter_1 = registry_1.platform_entry["adapter_factory"](plat_cfg_1)
                        self.assertFalse(hasattr(adapter_1, "connected"))
                        self.assertTrue(asyncio.run(adapter_1.connect()))
                        # Gateway Webapp has not bound yet -> standby (started=True, running=False)
                        self.assertTrue(mgr_1.started)
                        self.assertFalse(mgr_1.is_running())
                        self.assertFalse(adapter_1.is_connected)
                        self.assertEqual(len(spawned_1), 0)

                        # Hermes v1.0.7/v1.1.2 fires plugin-loaded-during-start reconcile while in standby
                        reconcile_cfg_1 = types.SimpleNamespace(enabled=True, extra=dict(plat_cfg_1.extra))
                        self.assertTrue(
                            _simulate_hermes_reconcile(registry_1.platform_entry, adapter_1, reconcile_cfg_1),
                            "VPS-F3 regression: reconcile stopped flux_relay during enrolled discovery standby",
                        )
                        self.assertTrue(mgr_1.started)
                        self.assertFalse(mgr_1.stopped)

                        # Embedded Webapp binds /api/status -> surviving watcher spawns sidecar
                        gateway_ready.set()
                        self.assertTrue(
                            first_spawn_1.wait(timeout=3.0),
                            "watcher did not spawn sidecar after gateway became ready",
                        )
                        deadline = time.monotonic() + 2.0
                        while not (adapter_1.is_connected and mgr_1.is_running()) and time.monotonic() < deadline:
                            time.sleep(0.02)
                        self.assertTrue(adapter_1.is_connected)
                        self.assertTrue(mgr_1.is_running())

                        # --- Scenario 3: Transient sidecar crash / restart window ---
                        spawned_1[0].crash(1)
                        self.assertTrue(respawn_started_1.wait(timeout=3.0), "watchdog did not enter respawn")
                        self.assertFalse(adapter_1.is_connected)
                        self.assertFalse(mgr_1.is_running())
                        self.assertTrue(
                            _simulate_hermes_reconcile(registry_1.platform_entry, adapter_1, reconcile_cfg_1),
                            "VPS-F3 regression: reconcile stopped flux_relay during sidecar crash respawn",
                        )
                        allow_respawn_1.set()
                        self.assertTrue(second_spawn_1.wait(timeout=3.0), "sidecar did not respawn")
                        deadline = time.monotonic() + 2.0
                        while not (adapter_1.is_connected and mgr_1.is_running()) and time.monotonic() < deadline:
                            time.sleep(0.02)
                        self.assertTrue(adapter_1.is_connected)
                        self.assertTrue(mgr_1.is_running())

                        # --- Scenario 4: Negative controls + disable/re-enable lifecycle ---
                        is_conn = registry_1.platform_entry["is_connected"]
                        self.assertFalse(validate_config(None))
                        self.assertFalse(is_conn(None))
                        self.assertFalse(validate_config(types.SimpleNamespace(extra="not-a-dict")))
                        self.assertFalse(is_conn(types.SimpleNamespace(enabled=True, extra="not-a-dict")))
                        non_loopback_cfg = types.SimpleNamespace(
                            enabled=True,
                            extra={"gateway_addr": "10.0.0.5:9119"},
                        )
                        self.assertFalse(validate_config(non_loopback_cfg))
                        self.assertFalse(is_conn(non_loopback_cfg))
                        valid_loopback_cfg = types.SimpleNamespace(
                            enabled=True,
                            extra={"gateway_addr": gw_addr},
                        )
                        self.assertTrue(validate_config(valid_loopback_cfg))
                        self.assertTrue(is_conn(valid_loopback_cfg))

                        # Explicit disable stops adapter via reconcile
                        disabled_cfg = types.SimpleNamespace(enabled=False, extra=dict(plat_cfg_1.extra))
                        self.assertTrue(validate_config(disabled_cfg))
                        self.assertFalse(
                            _simulate_hermes_reconcile(registry_1.platform_entry, adapter_1, disabled_cfg)
                        )
                        self.assertTrue(mgr_1.stopped)
                        self.assertFalse(adapter_1.is_connected)
                        self.assertFalse(mgr_1.is_running())

                        # Hot re-enable after disable must pass is_connected and restart sidecar
                        self.assertTrue(is_conn(reconcile_cfg_1))
                        self.assertTrue(asyncio.run(adapter_1.connect()))
                        self.assertTrue(reenable_spawn_1.wait(timeout=3.0))
                        self.assertTrue(adapter_1.is_connected)
                        self.assertTrue(mgr_1.is_running())
                    finally:
                        mgr_1.on_gateway_shutdown()

                    # --- Scenario 2: Unenrolled standby awaiting zero-restart hot-enrollment ---
                    unenrolled_state_dir = tmp_path / "unenrolled-hot-enroll"
                    unenrolled_state_dir.mkdir()
                    spawned_2: list[CrashableSidecar] = []
                    hot_enroll_spawn = threading.Event()

                    def fake_popen_2(_cmd, env=None):  # noqa: ARG001
                        proc = CrashableSidecar()
                        spawned_2.append(proc)
                        hot_enroll_spawn.set()
                        return proc

                    registry_2 = FakeRegistry()
                    mgr_2 = register(
                        registry_2,
                        live_gateway_fallback_delay_sec=0,
                        live_gateway_watch_interval_sec=0.05,
                    )
                    mgr_2._popen_fn = fake_popen_2
                    mgr_2._probe_status_fn = recording_probe
                    try:
                        plat_cfg_2 = types.SimpleNamespace(
                            enabled=True,
                            extra={
                                "state_dir": str(unenrolled_state_dir),
                                "sidecar_bin": str(fake_bin),
                                "watch_interval_sec": 0.05,
                            },
                        )
                        adapter_2 = registry_2.platform_entry["adapter_factory"](plat_cfg_2)
                        self.assertFalse(hasattr(adapter_2, "connected"))
                        self.assertTrue(asyncio.run(adapter_2.connect()))
                        self.assertTrue(mgr_2.started)
                        self.assertFalse(mgr_2.is_running())
                        self.assertFalse(adapter_2.is_connected)
                        self.assertEqual(len(spawned_2), 0)

                        # Reconcile fires before user runs `hermes relay up` -> must stay in standby
                        reconcile_cfg_2 = types.SimpleNamespace(enabled=True, extra=dict(plat_cfg_2.extra))
                        self.assertTrue(
                            _simulate_hermes_reconcile(registry_2.platform_entry, adapter_2, reconcile_cfg_2),
                            "VPS-F3 regression: reconcile stopped flux_relay during unenrolled hot-enroll standby",
                        )
                        self.assertFalse(mgr_2.stopped)

                        # User enrolls while gateway stays running -> surviving watcher auto-starts sidecar
                        (unenrolled_state_dir / "config.json").write_text(
                            json.dumps(
                                {
                                    "instance_id": "inst_vps_f3_hot_enroll",
                                    "gateway_install_id": install_id,
                                    "control_plane_url": "http://127.0.0.1:4100",
                                    "gateway_addr": gw_addr,
                                    "pop_manifest_b64": "AQID",
                                    "root_pub_key_hex": "11" * 32,
                                    "ed25519_seed_hex": "22" * 32,
                                    "x25519_seed_hex": "33" * 32,
                                    "gw_identity_pub_key_hex": "44" * 32,
                                    "gw_pub_key_hex": "55" * 32,
                                }
                            ),
                            encoding="utf-8",
                        )
                        self.assertTrue(
                            hot_enroll_spawn.wait(timeout=3.0),
                            "watcher did not spawn sidecar after hot enrollment",
                        )
                        deadline = time.monotonic() + 2.0
                        while not (adapter_2.is_connected and mgr_2.is_running()) and time.monotonic() < deadline:
                            time.sleep(0.02)
                        self.assertTrue(adapter_2.is_connected)
                        self.assertTrue(mgr_2.is_running())
                    finally:
                        mgr_2.on_gateway_shutdown()

                    with probed_lock:
                        observed_probes = list(probed_addrs)
                    self.assertGreaterEqual(len(observed_probes), 2)
                    self.assertEqual(set(observed_probes), {gw_addr})
                    self.assertNotIn("127.0.0.1:9119", observed_probes)
        finally:
            gw_srv.shutdown()
            gw_srv.server_close()


if __name__ == "__main__":
    unittest.main()
