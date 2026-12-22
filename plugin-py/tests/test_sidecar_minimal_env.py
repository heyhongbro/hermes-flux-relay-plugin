"""Red-to-Green tests for strict minimal environment isolation on all sidecar launch paths."""

from __future__ import annotations

import io
import json
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

TESTS_DIR = Path(__file__).resolve().parent
PLUGIN_PY_ROOT = TESTS_DIR.parent
if str(PLUGIN_PY_ROOT) not in sys.path:
    sys.path.insert(0, str(PLUGIN_PY_ROOT))

from hermes_flux_relay import SidecarLifecycleManager  # noqa: E402
from hermes_flux_relay.cli import run_cli  # noqa: E402
from hermes_flux_relay.state import build_sidecar_env, save_config  # noqa: E402

_SENTINEL_SECRETS = {
    "OPENAI_API_KEY": "sk-openai-sentinel",
    "ANTHROPIC_API_KEY": "sk-ant-sentinel",
    "TELEGRAM_BOT_TOKEN": "12345:tg-secret",
    "AWS_SECRET_ACCESS_KEY": "aws-secret",
    "GITHUB_TOKEN": "ghp_sentinel",
    "HERMES_AUTH_TOKEN": "hermes-secret",
}

_FORBIDDEN_AMBIENT_ENV = {
    **_SENTINEL_SECRETS,
    "HERMES_RELAY_ROOT_KEYRING_HEX": "aa" * 32,
    "RUST_BACKTRACE": "full",
    "HERMES_RELAY_POP_WS_URL": "ws://evil.invalid",
    "HERMES_RELAY_POP_TICKET_HEX": "deadbeef",
    "HERMES_RELAY_INSECURE_WS_TEST": "1",
    "PATH": "/usr/bin:/bin",
    "HOME": "/tmp/fake-home",
}


def _enrolled_cfg(
    *,
    instance_id: str = "inst_min_env_1",
    pop_manifest_b64: str = "AQID",
) -> dict[str, object]:
    return {
        "instance_id": instance_id,
        "control_plane_url": "https://broker.hermesflux.com",
        "gateway_addr": "127.0.0.1:9119",
        "pop_manifest_b64": pop_manifest_b64,
        "root_pub_key_hex": "11" * 32,
        "ed25519_seed_hex": "22" * 32,
        "x25519_seed_hex": "33" * 32,
        "gateway_token": "hf_gw_min_env.sig",
    }


def _write_fake_bin(path: Path) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    return path


class _RecordingProc:
    def __init__(self, argv, env=None, stdin=None, stderr=None) -> None:
        self.argv = list(argv)
        self.env = dict(env or {})
        self.stdin = stdin
        self.stderr = stderr
        self.pid = 42001
        self._terminated = False

    def poll(self):
        return 0 if self._terminated else None

    def terminate(self) -> None:
        self._terminated = True

    def kill(self) -> None:
        self._terminated = True

    def wait(self, timeout=None):  # noqa: ARG002
        return 0


class _SimpleRecordingProc:
    """Rejects stdin/stderr kwargs to exercise TypeError fallback branches."""

    def __init__(self, argv, env=None) -> None:
        self.argv = list(argv)
        self.env = dict(env or {})
        self.pid = 42002
        self._terminated = False

    def poll(self):
        return 0 if self._terminated else None

    def terminate(self) -> None:
        self._terminated = True

    def kill(self) -> None:
        self._terminated = True

    def wait(self, timeout=None):  # noqa: ARG002
        return 0


class SidecarMinimalEnvTests(unittest.TestCase):
    def _assert_no_forbidden_env(self, captured_env: dict[str, str], *, context: str) -> None:
        for key, val in _FORBIDDEN_AMBIENT_ENV.items():
            self.assertNotIn(key, captured_env, f"{context}: leaked forbidden key {key}")
            if len(val) > 1:
                self.assertNotIn(val, captured_env.values(), f"{context}: leaked forbidden value for {key}")

    def test_lifecycle_enrolled_startup_and_reload_strip_host_secrets(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            state_dir = tmp_path / "relay"
            fake_bin = _write_fake_bin(tmp_path / "hermes-flux-relay-sidecar")
            cfg = _enrolled_cfg(instance_id="inst_min_env_a", pop_manifest_b64="AQID")
            save_config(state_dir, cfg)

            spawned: list[_RecordingProc] = []

            def fake_popen(argv, env=None, stdin=None, stderr=None):
                proc = _RecordingProc(argv, env=env, stdin=stdin, stderr=stderr)
                spawned.append(proc)
                return proc

            mgr = SidecarLifecycleManager(popen_fn=fake_popen, watch_interval_sec=0)
            try:
                with mock.patch.dict(os.environ, _FORBIDDEN_AMBIENT_ENV, clear=True):
                    proc = mgr.on_gateway_startup(
                        {
                            "state_dir": str(state_dir),
                            "sidecar_bin": str(fake_bin),
                            "gateway_addr": "127.0.0.1:9119",
                            "watch_interval_sec": 0,
                        }
                    )
                    self.assertIsNotNone(proc)
                    self.assertEqual(len(spawned), 1)
                    self._assert_no_forbidden_env(spawned[0].env, context="on_gateway_startup(enrolled)")
                    self.assertEqual(spawned[0].env.get("HERMES_RELAY_INSTANCE_ID"), "inst_min_env_a")
                    self.assertEqual(spawned[0].env.get("HERMES_GATEWAY_ADDR"), "127.0.0.1:9119")
                    self.assertEqual(spawned[0].env.get("HERMES_RELAY_STATE_DIR"), str(state_dir))
                    self.assertEqual(spawned[0].env.get("HERMES_RELAY_WATCH_STDIN_EOF"), "1")

                    # Trigger config change reload
                    cfg["instance_id"] = "inst_min_env_b"
                    cfg["pop_manifest_b64"] = "BAUG"
                    time.sleep(0.02)
                    save_config(state_dir, cfg)
                    self.assertTrue(mgr.reload_on_config_change())
                    self.assertEqual(len(spawned), 2)
                    self._assert_no_forbidden_env(spawned[1].env, context="reload_on_config_change")
                    self.assertEqual(spawned[1].env.get("HERMES_RELAY_INSTANCE_ID"), "inst_min_env_b")
                    self.assertEqual(spawned[1].env.get("HERMES_RELAY_WATCH_STDIN_EOF"), "1")
            finally:
                mgr.on_gateway_shutdown()

    def test_lifecycle_unenrolled_direct_launch_strips_host_secrets_and_sets_state_dir(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            state_dir = tmp_path / "relay-direct"
            fake_bin = _write_fake_bin(tmp_path / "hermes-flux-relay-sidecar")
            spawned: list[_RecordingProc] = []

            def fake_popen(argv, env=None, stdin=None, stderr=None):
                proc = _RecordingProc(argv, env=env, stdin=stdin, stderr=stderr)
                spawned.append(proc)
                return proc

            mgr = SidecarLifecycleManager(popen_fn=fake_popen, watch_interval_sec=0)
            try:
                with mock.patch.dict(os.environ, _FORBIDDEN_AMBIENT_ENV, clear=True):
                    proc = mgr.on_gateway_startup(
                        {
                            "state_dir": str(state_dir),
                            "sidecar_bin": str(fake_bin),
                            "instance_id": "inst_direct_1",
                            "watch_interval_sec": 0,
                        }
                    )
                    self.assertIsNotNone(proc)
                    self.assertEqual(len(spawned), 1)
                    self._assert_no_forbidden_env(spawned[0].env, context="on_gateway_startup(direct)")
                    self.assertEqual(spawned[0].env.get("HERMES_RELAY_INSTANCE_ID"), "inst_direct_1")
                    self.assertEqual(spawned[0].env.get("HERMES_GATEWAY_ADDR"), "127.0.0.1:9119")
                    self.assertEqual(spawned[0].env.get("HERMES_RELAY_STATE_DIR"), str(state_dir))
                    self.assertEqual(spawned[0].env.get("HERMES_RELAY_WATCH_STDIN_EOF"), "1")
            finally:
                mgr.on_gateway_shutdown()

    def test_lifecycle_explicit_insecure_ws_test_flag_only(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            state_dir = tmp_path / "relay-insecure"
            fake_bin = _write_fake_bin(tmp_path / "hermes-flux-relay-sidecar")
            save_config(state_dir, _enrolled_cfg())
            spawned: list[_RecordingProc] = []

            def fake_popen(argv, env=None, stdin=None, stderr=None):
                proc = _RecordingProc(argv, env=env, stdin=stdin, stderr=stderr)
                spawned.append(proc)
                return proc

            mgr = SidecarLifecycleManager(popen_fn=fake_popen, watch_interval_sec=0)
            try:
                with mock.patch.dict(os.environ, {}, clear=True):
                    mgr.on_gateway_startup(
                        {
                            "state_dir": str(state_dir),
                            "sidecar_bin": str(fake_bin),
                            "gateway_addr": "127.0.0.1:9119",
                            "insecure_ws_test": True,
                            "watch_interval_sec": 0,
                        }
                    )
                    self.assertEqual(spawned[0].env.get("HERMES_RELAY_INSECURE_WS_TEST"), "1")
            finally:
                mgr.on_gateway_shutdown()

            # TypeError fallback (no stdin/stderr kwargs) must still strip secrets and omit HERMES_RELAY_WATCH_STDIN_EOF
            fb_spawned: list[_SimpleRecordingProc] = []

            def fake_popen_fb(argv, env=None):
                proc = _SimpleRecordingProc(argv, env=env)
                fb_spawned.append(proc)
                return proc

            mgr_fb = SidecarLifecycleManager(popen_fn=fake_popen_fb, watch_interval_sec=0)
            try:
                with mock.patch.dict(os.environ, _FORBIDDEN_AMBIENT_ENV, clear=True):
                    mgr_fb.on_gateway_startup(
                        {
                            "state_dir": str(state_dir),
                            "sidecar_bin": str(fake_bin),
                            "gateway_addr": "127.0.0.1:9119",
                            "watch_interval_sec": 0,
                        }
                    )
                    self.assertEqual(len(fb_spawned), 1)
                    self._assert_no_forbidden_env(fb_spawned[0].env, context="on_gateway_startup(fallback)")
                    self.assertNotIn("HERMES_RELAY_WATCH_STDIN_EOF", fb_spawned[0].env)
            finally:
                mgr_fb.on_gateway_shutdown()

            # Without cfg["insecure_ws_test"], ambient env must NOT propagate it.
            mgr2 = SidecarLifecycleManager(popen_fn=fake_popen, watch_interval_sec=0)
            try:
                with mock.patch.dict(os.environ, {"HERMES_RELAY_INSECURE_WS_TEST": "1"}, clear=True):
                    mgr2.on_gateway_startup(
                        {
                            "state_dir": str(state_dir),
                            "sidecar_bin": str(fake_bin),
                            "gateway_addr": "127.0.0.1:9119",
                            "watch_interval_sec": 0,
                        }
                    )
                    self.assertNotIn("HERMES_RELAY_INSECURE_WS_TEST", spawned[1].env)
            finally:
                mgr2.on_gateway_shutdown()

    def test_cli_up_start_strips_host_secrets_and_omits_watch_stdin_eof(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            state_dir = tmp_path / "relay-up"
            fake_bin = _write_fake_bin(tmp_path / "hermes-flux-relay-sidecar")
            spawned: list[_SimpleRecordingProc] = []

            def fake_popen(argv, env=None):
                proc = _SimpleRecordingProc(argv, env=env)
                spawned.append(proc)
                return proc

            def fake_exchange(url: str, method: str = "GET", body=None, headers=None):
                return {
                    "ok": True,
                    "instanceId": "inst_cli_up_min",
                    "rootPubKeyHex": "11" * 32,
                    "popManifestB64": "AQID",
                    "sessionToken": "sess_cli_up_min",
                }

            up_env = {**_FORBIDDEN_AMBIENT_ENV, "HERMES_HOME": str(tmp_path / "hermes-home")}
            with mock.patch.dict(os.environ, up_env, clear=True):
                rc = run_cli(
                    [
                        "--control-plane",
                        "https://broker.hermesflux.com",
                        "--state-dir",
                        str(state_dir),
                        "up",
                        "--auth-key-stdin",
                        "--no-install-plugin",
                        "--gateway-addr",
                        "127.0.0.1:9119",
                        "--start",
                        "--sidecar-bin",
                        str(fake_bin),
                    ],
                    stdin=io.StringIO("hf_pre_min_env\n"),
                    stdout=io.StringIO(),
                    http_json=fake_exchange,
                    popen_fn=fake_popen,
                )
                self.assertEqual(rc, 0)
                self.assertEqual(len(spawned), 1)
                self._assert_no_forbidden_env(spawned[0].env, context="cli up --start")
                self.assertNotIn("HERMES_HOME", spawned[0].env)
                self.assertNotIn("HERMES_RELAY_WATCH_STDIN_EOF", spawned[0].env)
                self.assertEqual(spawned[0].env.get("HERMES_RELAY_INSTANCE_ID"), "inst_cli_up_min")

                # Explicit --insecure-ws-test sets HERMES_RELAY_INSECURE_WS_TEST=1
                rc_insecure = run_cli(
                    [
                        "--control-plane",
                        "https://broker.hermesflux.com",
                        "--state-dir",
                        str(state_dir),
                        "up",
                        "--auth-key-stdin",
                        "--no-install-plugin",
                        "--gateway-addr",
                        "127.0.0.1:9119",
                        "--start",
                        "--insecure-ws-test",
                        "--sidecar-bin",
                        str(fake_bin),
                    ],
                    stdin=io.StringIO("hf_pre_min_env_2\n"),
                    stdout=io.StringIO(),
                    http_json=fake_exchange,
                    popen_fn=fake_popen,
                )
                self.assertEqual(rc_insecure, 0)
                self.assertEqual(spawned[1].env.get("HERMES_RELAY_INSECURE_WS_TEST"), "1")

    def test_cli_serve_strips_host_secrets_with_stdin_and_typeerror_fallback(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            state_dir = tmp_path / "relay-serve"
            fake_bin = _write_fake_bin(tmp_path / "hermes-flux-relay-sidecar")
            save_config(state_dir, _enrolled_cfg(instance_id="inst_cli_serve_min"))

            spawned_piped: list[_RecordingProc] = []

            def fake_popen_piped(argv, env=None, stdin=None):
                proc = _RecordingProc(argv, env=env, stdin=stdin)
                spawned_piped.append(proc)
                return proc

            with mock.patch.dict(os.environ, _FORBIDDEN_AMBIENT_ENV, clear=True):
                rc = run_cli(
                    [
                        "--state-dir",
                        str(state_dir),
                        "serve",
                        "--gateway-addr",
                        "127.0.0.1:9119",
                        "--sidecar-bin",
                        str(fake_bin),
                    ],
                    popen_fn=fake_popen_piped,
                )
                self.assertEqual(rc, 0)
                self.assertEqual(len(spawned_piped), 1)
                self._assert_no_forbidden_env(spawned_piped[0].env, context="cli serve (piped)")
                self.assertEqual(spawned_piped[0].env.get("HERMES_RELAY_WATCH_STDIN_EOF"), "1")
                self.assertEqual(spawned_piped[0].env.get("HERMES_RELAY_INSTANCE_ID"), "inst_cli_serve_min")

                # Explicit --insecure-ws-test works
                rc_insecure = run_cli(
                    [
                        "--state-dir",
                        str(state_dir),
                        "serve",
                        "--gateway-addr",
                        "127.0.0.1:9119",
                        "--insecure-ws-test",
                        "--sidecar-bin",
                        str(fake_bin),
                    ],
                    popen_fn=fake_popen_piped,
                )
                self.assertEqual(rc_insecure, 0)
                self.assertEqual(spawned_piped[1].env.get("HERMES_RELAY_INSECURE_WS_TEST"), "1")

            # TypeError fallback (no stdin kwarg) must still strip secrets and omit HERMES_RELAY_WATCH_STDIN_EOF
            spawned_fallback: list[_SimpleRecordingProc] = []

            def fake_popen_fallback(argv, env=None):
                proc = _SimpleRecordingProc(argv, env=env)
                spawned_fallback.append(proc)
                return proc

            with mock.patch.dict(os.environ, _FORBIDDEN_AMBIENT_ENV, clear=True):
                rc_fb = run_cli(
                    [
                        "--state-dir",
                        str(state_dir),
                        "serve",
                        "--gateway-addr",
                        "127.0.0.1:9119",
                        "--sidecar-bin",
                        str(fake_bin),
                    ],
                    popen_fn=fake_popen_fallback,
                )
                self.assertEqual(rc_fb, 0)
                self.assertEqual(len(spawned_fallback), 1)
                self._assert_no_forbidden_env(spawned_fallback[0].env, context="cli serve (fallback)")
                self.assertNotIn("HERMES_RELAY_WATCH_STDIN_EOF", spawned_fallback[0].env)

    def test_build_sidecar_process_env_posix_windows_and_allowlist(self) -> None:
        from hermes_flux_relay.state import build_sidecar_process_env

        mixed_host = {
            **_FORBIDDEN_AMBIENT_ENV,
            "SystemRoot": "C:\\Windows",
            "SystemDrive": "C:",
            "windir": "C:\\Windows",
            "HERMES_GATEWAY_VERSION": " 0.24.0 ",
            "HERMES_RELAY_HEARTBEAT_MS": "15000",
            "HERMES_RELAY_BLACKHOLE_TIMEOUT_MS": "45000",
            "DO_NOT_TRACK": "1",
            "HERMES_TELEMETRY": "0",
        }

        posix_env = build_sidecar_process_env(
            {"HERMES_RELAY_INSTANCE_ID": "inst_posix"},
            source_env=mixed_host,
            platform_name="posix",
        )
        self.assertEqual(
            posix_env,
            {
                "HERMES_GATEWAY_VERSION": "0.24.0",
                "HERMES_RELAY_HEARTBEAT_MS": "15000",
                "HERMES_RELAY_BLACKHOLE_TIMEOUT_MS": "45000",
                "DO_NOT_TRACK": "1",
                "HERMES_TELEMETRY": "0",
                "HERMES_RELAY_INSTANCE_ID": "inst_posix",
            },
        )
        for os_key in ("SYSTEMROOT", "SystemRoot", "SYSTEMDRIVE", "SystemDrive", "WINDIR", "windir", "PATH", "HOME"):
            self.assertNotIn(os_key, posix_env)

        nt_env = build_sidecar_process_env(
            {"HERMES_RELAY_INSTANCE_ID": "inst_nt"},
            source_env=mixed_host,
            platform_name="nt",
            watch_stdin_eof=True,
        )
        self.assertEqual(nt_env.get("SYSTEMROOT"), "C:\\Windows")
        self.assertEqual(nt_env.get("SYSTEMDRIVE"), "C:")
        self.assertEqual(nt_env.get("WINDIR"), "C:\\Windows")
        self.assertNotIn("SystemRoot", nt_env)
        self.assertNotIn("SystemDrive", nt_env)
        self.assertNotIn("windir", nt_env)
        self.assertEqual(nt_env.get("HERMES_RELAY_WATCH_STDIN_EOF"), "1")
        for forbidden in _FORBIDDEN_AMBIENT_ENV:
            self.assertNotIn(forbidden, nt_env)

        # Invalid/non-matching optional values are rejected
        bad_optional = build_sidecar_process_env(
            source_env={
                "HERMES_GATEWAY_VERSION": "   ",
                "HERMES_RELAY_HEARTBEAT_MS": "0",
                "HERMES_RELAY_BLACKHOLE_TIMEOUT_MS": "-5",
                "DO_NOT_TRACK": "0",
                "HERMES_TELEMETRY": "1",
            },
            platform_name="posix",
        )
        self.assertEqual(bad_optional, {})

        non_digit_ms = build_sidecar_process_env(
            sidecar_env={"HERMES_RELAY_INSTANCE_ID": "inst_ok", "IGNORED_NONE": None},  # type: ignore[dict-item]
            source_env={
                "HERMES_RELAY_HEARTBEAT_MS": "abc",
                "HERMES_RELAY_BLACKHOLE_TIMEOUT_MS": "12ms",
                "DO_NOT_TRACK": "true",
            },
            platform_name="posix",
        )
        self.assertEqual(non_digit_ms, {"HERMES_RELAY_INSTANCE_ID": "inst_ok"})

        unicode_and_leading_zero = build_sidecar_process_env(
            source_env={
                "HERMES_RELAY_HEARTBEAT_MS": "²",
                "HERMES_RELAY_BLACKHOLE_TIMEOUT_MS": "015000",
            },
            platform_name="posix",
        )
        self.assertEqual(unicode_and_leading_zero, {"HERMES_RELAY_BLACKHOLE_TIMEOUT_MS": "15000"})

    def test_build_sidecar_env_uses_injected_env_mapping(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            state_dir = Path(tmp) / "relay"
            state_dir.mkdir(parents=True, exist_ok=True)
            (state_dir / "telemetry.json").write_text(
                json.dumps({"anon_plugin_id": "anon-1", "opt_in": True}),
                encoding="utf-8",
            )
            cfg = _enrolled_cfg()
            cfg["gateway_addr"] = "127.0.0.1:9119"
            cfg["preferred_pop"] = "pop-cfg"
            cfg["preferred_region"] = "us"

            live_env = {
                "HERMES_GATEWAY_ADDR": "127.0.0.1:19999",
                "HERMES_RELAY_PREFERRED_POP": "pop-live",
                "HERMES_RELAY_PREFERRED_REGION": "eu",
                "DO_NOT_TRACK": "0",
                "HERMES_TELEMETRY": "1",
            }
            custom_env = {
                "HERMES_GATEWAY_ADDR": "127.0.0.1:18888",
                "HERMES_RELAY_PREFERRED_POP": "pop-custom",
                "HERMES_RELAY_PREFERRED_REGION": "ap",
                "DO_NOT_TRACK": "1",
                "HERMES_TELEMETRY": "1",
            }
            with mock.patch.dict(os.environ, live_env, clear=True):
                built = build_sidecar_env(cfg, state_dir=state_dir, env=custom_env)
            self.assertEqual(built["HERMES_GATEWAY_ADDR"], "127.0.0.1:18888")
            self.assertEqual(built["HERMES_RELAY_PREFERRED_POP"], "pop-custom")
            self.assertEqual(built["HERMES_RELAY_PREFERRED_REGION"], "ap")
            self.assertEqual(built["HERMES_RELAY_TELEMETRY_ENABLED"], "0")

            # Also verify HERMES_TELEMETRY=0 alone disables telemetry via injected env
            with mock.patch.dict(os.environ, live_env, clear=True):
                built2 = build_sidecar_env(
                    cfg,
                    state_dir=state_dir,
                    env={"HERMES_TELEMETRY": "0"},
                )
            self.assertEqual(built2["HERMES_RELAY_TELEMETRY_ENABLED"], "0")
            self.assertEqual(built2["HERMES_GATEWAY_ADDR"], "127.0.0.1:9119")
            self.assertEqual(built2["HERMES_RELAY_PREFERRED_POP"], "pop-cfg")
            self.assertEqual(built2["HERMES_RELAY_PREFERRED_REGION"], "us")


if __name__ == "__main__":
    unittest.main()
