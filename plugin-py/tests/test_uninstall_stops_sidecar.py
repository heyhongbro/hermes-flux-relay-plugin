"""Tests verifying plugin uninstall cleanly stops sidecar and prevents respawn."""

from __future__ import annotations

import io
import os
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

_PLUGIN_ROOT = Path(__file__).resolve().parent.parent
if str(_PLUGIN_ROOT) not in sys.path:
    sys.path.insert(0, str(_PLUGIN_ROOT))

from hermes_flux_relay import SidecarLifecycleManager
from hermes_flux_relay.cli import run_cli
from hermes_flux_relay.plugin_install import install_plugin_dir, uninstall_plugin_dir
from hermes_flux_relay.state import (
    GatewayDiscoveryError,
    build_sidecar_process_env,
    read_sidecar_pid_record,
    save_config,
    write_sidecar_pid_record,
)


class _FakePipe:
    def __init__(self) -> None:
        self.closed = False

    def close(self) -> None:
        self.closed = True

    def readline(self) -> bytes:
        return b""


class _FakeProc:
    def __init__(self, pid: int = 4242, *, returncode: int | None = None, env: dict | None = None) -> None:
        self.pid = pid
        self.env = dict(env or {})
        self.stdin = _FakePipe()
        self.stderr = _FakePipe()
        self._rc = returncode
        self.terminated = False
        self.killed = False

    def poll(self) -> int | None:
        return self._rc

    def terminate(self) -> None:
        self.terminated = True
        self._rc = 0

    def kill(self) -> None:
        self.killed = True
        self._rc = -9

    def wait(self, timeout: float | None = None) -> int:
        if self._rc is None:
            self._rc = 0
        return self._rc


def _enrolled_cfg() -> dict:
    return {
        "instance_id": "inst_1",
        "pop_manifest_b64": "AAAA",
        "root_pub_key_hex": "00" * 32,
        "control_plane_url": "https://broker.example",
        "ed25519_seed_hex": "11" * 32,
        "x25519_seed_hex": "22" * 32,
        "gateway_addr": "127.0.0.1:9119",
    }


class TestUninstallStopsSidecar(unittest.TestCase):
    def test_uninstall_plugin_dir_removes_dir_before_stopping_sidecar(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "hermes"
            state_dir = home / "relay"
            plugin_dir = home / "plugins" / "hermes-flux-relay"
            install_plugin_dir(hermes_home=home, enable=False)
            write_sidecar_pid_record(state_dir, pid=99999, instance_id="inst_1")

            order: list[str] = []

            def _fake_term(sd: Path) -> bool:
                order.append(f"term:{sd}:dir_exists={plugin_dir.exists()}")
                return True

            with mock.patch(
                "hermes_flux_relay.plugin_install.terminate_existing_sidecar",
                side_effect=_fake_term,
            ) as mock_term:
                res = uninstall_plugin_dir(hermes_home=home, disable=False)

            mock_term.assert_called_once_with(state_dir)
            self.assertEqual(order, [f"term:{state_dir}:dir_exists=False"])
            self.assertTrue(res["ok"])
            self.assertTrue(res["removed"])
            self.assertTrue(res["sidecarStopped"])
            self.assertFalse(plugin_dir.exists())

            # Custom state_dir override
            install_plugin_dir(hermes_home=home, enable=False)
            custom_state = Path(tmp) / "custom-state"
            with mock.patch(
                "hermes_flux_relay.plugin_install.terminate_existing_sidecar",
                return_value=False,
            ) as mock_term2:
                res2 = uninstall_plugin_dir(
                    hermes_home=home, disable=False, state_dir=custom_state
                )
            mock_term2.assert_called_once_with(custom_state)
            self.assertFalse(res2["sidecarStopped"])

    def test_cli_uninstall_plugin_forwards_state_dir_and_env(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "hermes"
            explicit_state = Path(tmp) / "explicit-state"
            env_state = Path(tmp) / "env-state"

            with mock.patch(
                "hermes_flux_relay.cli.uninstall_plugin_dir",
                return_value={"ok": True, "removed": True, "sidecarStopped": True},
            ) as mock_uninst:
                out = io.StringIO()
                rc = run_cli(
                    [
                        "--state-dir", str(explicit_state),
                        "uninstall-plugin",
                        "--hermes-home", str(home),
                        "--no-disable",
                    ],
                    stdout=out,
                )
            self.assertEqual(rc, 0)
            mock_uninst.assert_called_once_with(
                hermes_home=str(home),
                disable=False,
                state_dir=explicit_state,
            )

            with (
                mock.patch.dict(os.environ, {"HERMES_RELAY_STATE_DIR": str(env_state)}, clear=False),
                mock.patch(
                    "hermes_flux_relay.cli.uninstall_plugin_dir",
                    return_value={"ok": True, "removed": True, "sidecarStopped": True},
                ) as mock_uninst2,
            ):
                out2 = io.StringIO()
                rc2 = run_cli(["uninstall-plugin", "--no-disable"], stdout=out2)
            self.assertEqual(rc2, 0)
            mock_uninst2.assert_called_once_with(
                hermes_home=None,
                disable=False,
                state_dir=env_state,
            )

    def test_build_sidecar_process_env_sets_watch_manifest_only_when_given(self) -> None:
        env_with = build_sidecar_process_env(
            {"HERMES_RELAY_INSTANCE_ID": "inst_1"},
            source_env={"SECRET_TOKEN": "must-not-leak"},
            watch_plugin_manifest="/opt/data/plugins/hermes-flux-relay/plugin.yaml",
        )
        self.assertEqual(
            env_with.get("HERMES_RELAY_WATCH_PLUGIN_MANIFEST"),
            "/opt/data/plugins/hermes-flux-relay/plugin.yaml",
        )
        self.assertNotIn("SECRET_TOKEN", env_with)

        env_empty = build_sidecar_process_env(
            {"HERMES_RELAY_INSTANCE_ID": "inst_1"},
            source_env={"SECRET_TOKEN": "must-not-leak"},
            watch_plugin_manifest="   ",
        )
        self.assertNotIn("HERMES_RELAY_WATCH_PLUGIN_MANIFEST", env_empty)

        env_none = build_sidecar_process_env(
            {"HERMES_RELAY_INSTANCE_ID": "inst_1"},
            source_env={"SECRET_TOKEN": "must-not-leak"},
        )
        self.assertNotIn("HERMES_RELAY_WATCH_PLUGIN_MANIFEST", env_none)

    def test_lifecycle_manager_passes_manifest_env_only_when_present(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            state_dir = root / "state"
            manifest = root / "plugin" / "plugin.yaml"
            manifest.parent.mkdir(parents=True)
            manifest.write_text('name: hermes-flux-relay\nversion: "0.1.16"\n', encoding="utf-8")
            fake_bin = root / "sidecar"
            fake_bin.write_bytes(b"#!/bin/sh\n")
            save_config(state_dir, _enrolled_cfg())

            spawned: list[_FakeProc] = []
            mgr = SidecarLifecycleManager(
                popen_fn=lambda _cmd, env=None, **_kw: spawned.append(_FakeProc(5000, env=env)) or spawned[-1],
                plugin_manifest_path=manifest,
                probe_status_fn=lambda _addr: {"install_id": "hw_1"},
            )
            try:
                mgr.on_gateway_startup(
                    {
                        "state_dir": str(state_dir),
                        "sidecar_bin": str(fake_bin),
                        "gateway_addr": "127.0.0.1:9119",
                        "watch_interval_sec": 0,
                    }
                )
                self.assertEqual(len(spawned), 1)
                self.assertEqual(
                    spawned[0].env.get("HERMES_RELAY_WATCH_PLUGIN_MANIFEST"),
                    str(manifest),
                )
            finally:
                mgr.on_gateway_shutdown()

            # Missing manifest at boot must NOT arm watch env
            spawned2: list[_FakeProc] = []
            mgr2 = SidecarLifecycleManager(
                popen_fn=lambda _cmd, env=None, **_kw: spawned2.append(_FakeProc(6000, env=env)) or spawned2[-1],
                plugin_manifest_path=root / "does-not-exist" / "plugin.yaml",
                probe_status_fn=lambda _addr: {"install_id": "hw_1"},
            )
            try:
                mgr2.on_gateway_startup(
                    {
                        "state_dir": str(state_dir),
                        "sidecar_bin": str(fake_bin),
                        "gateway_addr": "127.0.0.1:9119",
                        "watch_interval_sec": 0,
                    }
                )
                self.assertEqual(len(spawned2), 1)
                self.assertNotIn("HERMES_RELAY_WATCH_PLUGIN_MANIFEST", spawned2[0].env)
            finally:
                mgr2.on_gateway_shutdown()

    def test_watcher_deterministic_2tick_debounce_and_streak_reset(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            state_dir = root / "state"
            manifest = root / "plugin" / "plugin.yaml"
            manifest.parent.mkdir(parents=True)
            manifest.write_text('name: hermes-flux-relay\nversion: "0.1.16"\n', encoding="utf-8")
            fake_bin = root / "sidecar"
            fake_bin.write_bytes(b"#!/bin/sh\n")
            save_config(state_dir, _enrolled_cfg())

            # Deterministic sequence for watcher checks after startup:
            # miss1 -> present (reset!) -> miss2 (still running!) -> miss3 (confirmed uninstall!)
            orig_exists = Path.exists
            checks_seen = 0
            watch_started = threading.Event()
            lock = threading.Lock()
            seq = [False, True, False, False]
            after_seq = False
            checkpoints = [threading.Event() for _ in range(4)]
            allow_fourth_check = threading.Event()

            def _controlled_exists(self_path: Path) -> bool:
                nonlocal checks_seen
                if self_path == manifest and watch_started.is_set():
                    with lock:
                        idx = checks_seen
                        checks_seen += 1
                    val = seq[idx] if idx < len(seq) else after_seq
                    if idx == 3:
                        checkpoints[3].set()
                        allow_fourth_check.wait(timeout=5.0)
                    elif idx < len(checkpoints):
                        checkpoints[idx].set()
                    return val
                return orig_exists(self_path)

            spawned: list[_FakeProc] = []
            mgr = SidecarLifecycleManager(
                popen_fn=lambda _cmd, env=None, **_kw: spawned.append(_FakeProc(7000, env=env)) or spawned[-1],
                watch_interval_sec=0.01,
                plugin_manifest_path=manifest,
                probe_status_fn=lambda _addr: {"install_id": "hw_1"},
            )
            try:
                with mock.patch.object(Path, "exists", _controlled_exists):
                    mgr.on_gateway_startup(
                        {
                            "state_dir": str(state_dir),
                            "sidecar_bin": str(fake_bin),
                            "gateway_addr": "127.0.0.1:9119",
                            "watch_interval_sec": 0,
                        }
                    )
                    watch_started.set()
                    mgr.start_config_watcher(0.01)

                    # Reaching the 4th check proves miss1 -> present (reset) -> miss2 all completed
                    # without stopping the sidecar; hold the 4th check behind a barrier so OS timer
                    # jitter cannot deliver miss3 before these assertions run.
                    self.assertTrue(checkpoints[3].wait(timeout=2.0), "watcher did not advance past 3rd check")
                    self.assertTrue(mgr.is_running(), "single miss after reset must NOT stop sidecar")
                    self.assertFalse(mgr.stopped)

                    # Release miss3 (2nd consecutive miss): must stop, clear pid, and halt without respawn
                    allow_fourth_check.set()
                    deadline = time.monotonic() + 1.5
                    while time.monotonic() < deadline and (
                        not mgr.stopped or read_sidecar_pid_record(state_dir) is not None
                    ):
                        time.sleep(0.01)

                    self.assertTrue(mgr.stopped, "2nd consecutive miss must stop manager")
                    self.assertTrue(spawned[0].stdin.closed, "must close sidecar stdin pipe")
                    self.assertTrue(spawned[0].terminated, "must terminate sidecar process")
                    self.assertIsNone(read_sidecar_pid_record(state_dir))
                    self.assertEqual(len(spawned), 1, "must NOT respawn sidecar after uninstall")
            finally:
                allow_fourth_check.set()
                mgr.on_gateway_shutdown()

    def test_standby_and_discovery_deferred_startup_latch_manifest_and_never_spawn_after_uninstall(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            state_dir = root / "state"
            manifest = root / "plugin" / "plugin.yaml"
            manifest.parent.mkdir(parents=True)
            manifest.write_text('name: hermes-flux-relay\nversion: "0.1.16"\n', encoding="utf-8")
            fake_bin = root / "sidecar"
            fake_bin.write_bytes(b"#!/bin/sh\n")
            save_config(state_dir, _enrolled_cfg())

            # Simulate GatewayDiscoveryError on initial startup (no sidecar spawned yet)
            spawned: list[_FakeProc] = []

            def _fail_discover(_addr: str):
                raise GatewayDiscoveryError("gateway not listening yet")

            mgr = SidecarLifecycleManager(
                popen_fn=lambda _cmd, env=None, **_kw: spawned.append(_FakeProc(7500, env=env)) or spawned[-1],
                watch_interval_sec=0.02,
                plugin_manifest_path=manifest,
                probe_status_fn=_fail_discover,
            )
            try:
                with mock.patch("hermes_flux_relay.discover_gateway_addr", side_effect=GatewayDiscoveryError("not ready")):
                    mgr.on_gateway_startup(
                        {
                            "state_dir": str(state_dir),
                            "sidecar_bin": str(fake_bin),
                            "watch_interval_sec": 0.02,
                        }
                    )
                self.assertEqual(len(spawned), 0)
                manifest.unlink()
                deadline = time.monotonic() + 1.5
                while time.monotonic() < deadline and not mgr.stopped:
                    time.sleep(0.02)
                self.assertTrue(mgr.stopped, "deferred watcher must halt after manifest uninstall")
                self.assertEqual(len(spawned), 0, "must never spawn sidecar after uninstall")
            finally:
                mgr.on_gateway_shutdown()

    def test_watcher_halts_without_respawn_when_dead_proc_and_manifest_removed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            state_dir = root / "state"
            manifest = root / "plugin" / "plugin.yaml"
            manifest.parent.mkdir(parents=True)
            manifest.write_text('name: hermes-flux-relay\nversion: "0.1.16"\n', encoding="utf-8")
            fake_bin = root / "sidecar"
            fake_bin.write_bytes(b"#!/bin/sh\n")
            save_config(state_dir, _enrolled_cfg())

            spawned: list[_FakeProc] = []
            mgr = SidecarLifecycleManager(
                popen_fn=lambda _cmd, env=None, **_kw: spawned.append(_FakeProc(8000, env=env)) or spawned[-1],
                watch_interval_sec=0.02,
                plugin_manifest_path=manifest,
                probe_status_fn=lambda _addr: {"install_id": "hw_1"},
            )
            try:
                mgr.on_gateway_startup(
                    {
                        "state_dir": str(state_dir),
                        "sidecar_bin": str(fake_bin),
                        "gateway_addr": "127.0.0.1:9119",
                        "watch_interval_sec": 0.02,
                    }
                )
                manifest.unlink()
                spawned[0]._rc = 0

                deadline = time.monotonic() + 1.5
                while time.monotonic() < deadline and not mgr.stopped:
                    time.sleep(0.02)

                self.assertTrue(mgr.stopped)
                self.assertEqual(len(spawned), 1, "must NOT respawn a dead sidecar after uninstall")
            finally:
                mgr.on_gateway_shutdown()

    def test_cli_up_passes_watch_manifest_only_when_plugin_installed_and_serve_omits_it(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            home = root / "hermes"
            state_dir = root / "state"
            home.mkdir(parents=True)
            fake_bin = root / "sidecar"
            fake_bin.write_bytes(b"#!/bin/sh\n")

            def _http_json(_url, **_kwargs):
                return {
                    "ok": True,
                    "instanceId": "inst_cli_1",
                    "popManifestB64": "AAAA",
                    "rootPubKeyHex": "00" * 32,
                }

            spawned_with: list[_FakeProc] = []
            with (
                mock.patch("hermes_flux_relay.cli.resolve_hermes_home", return_value=home),
                mock.patch("hermes_flux_relay.cli.discover_gateway_addr", return_value="127.0.0.1:9119"),
                mock.patch("hermes_flux_relay.cli.probe_gateway_install_id", return_value="hw_cli"),
                mock.patch("hermes_flux_relay.cli.install_plugin_dir") as mock_inst,
            ):
                plugin_dir = home / "plugins" / "hermes-flux-relay"
                plugin_dir.mkdir(parents=True)
                manifest = plugin_dir / "plugin.yaml"
                manifest.write_text('name: hermes-flux-relay\nversion: "0.1.16"\n', encoding="utf-8")
                mock_inst.return_value = {"pluginDir": str(plugin_dir), "pluginEnabled": True}

                out = io.StringIO()
                rc = run_cli(
                    [
                        "--control-plane", "https://broker.example",
                        "--state-dir", str(state_dir),
                        "up",
                        "--auth-key-stdin",
                        "--sidecar-bin", str(fake_bin),
                        "--start",
                    ],
                    stdin=io.StringIO("hf_pre_test\n"),
                    stdout=out,
                    http_json=_http_json,
                    popen_fn=lambda _cmd, env=None, **_kw: spawned_with.append(_FakeProc(9100, env=env)) or spawned_with[-1],
                )
                self.assertEqual(rc, 0, out.getvalue())
                self.assertEqual(len(spawned_with), 1)
                self.assertEqual(
                    spawned_with[0].env.get("HERMES_RELAY_WATCH_PLUGIN_MANIFEST"),
                    str(manifest),
                )

                # With --no-install-plugin, omit HERMES_RELAY_WATCH_PLUGIN_MANIFEST
                spawned_without: list[_FakeProc] = []
                out2 = io.StringIO()
                rc2 = run_cli(
                    [
                        "--control-plane", "https://broker.example",
                        "--state-dir", str(state_dir),
                        "up",
                        "--auth-key-stdin",
                        "--sidecar-bin", str(fake_bin),
                        "--no-install-plugin",
                        "--start",
                    ],
                    stdin=io.StringIO("hf_pre_test\n"),
                    stdout=out2,
                    http_json=_http_json,
                    popen_fn=lambda _cmd, env=None, **_kw: spawned_without.append(_FakeProc(9200, env=env)) or spawned_without[-1],
                )
                self.assertEqual(rc2, 0, out2.getvalue())
                self.assertEqual(len(spawned_without), 1)
                self.assertNotIn("HERMES_RELAY_WATCH_PLUGIN_MANIFEST", spawned_without[0].env)

                # Standalone `serve` omits HERMES_RELAY_WATCH_PLUGIN_MANIFEST
                spawned_serve: list[_FakeProc] = []
                out3 = io.StringIO()
                rc3 = run_cli(
                    [
                        "--state-dir", str(state_dir),
                        "serve",
                        "--sidecar-bin", str(fake_bin),
                        "--gateway-addr", "127.0.0.1:9119",
                    ],
                    stdout=out3,
                    popen_fn=lambda _cmd, env=None, **_kw: spawned_serve.append(_FakeProc(9300, env=env)) or spawned_serve[-1],
                )
                self.assertEqual(rc3, 0, out3.getvalue())
                self.assertEqual(len(spawned_serve), 1)
                self.assertNotIn("HERMES_RELAY_WATCH_PLUGIN_MANIFEST", spawned_serve[0].env)


if __name__ == "__main__":
    unittest.main()
