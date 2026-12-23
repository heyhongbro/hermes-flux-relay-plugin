"""Red-to-Green tests for anti-brick sidecar fallback and background upgrade recovery."""

from __future__ import annotations

import os
import stat
import subprocess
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


def _write_fake_sidecar(path: Path) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(b"#!/bin/sh\nexit 0\n")
    if os.name != "nt":
        path.chmod(path.stat().st_mode | stat.S_IXUSR)
    return path


def _enrolled_cfg() -> dict[str, object]:
    return {
        "instance_id": "inst_antibrick",
        "control_plane_url": "https://cloud.hermesflux.com",
        "gateway_addr": "127.0.0.1:9119",
        "pop_manifest_b64": "AQID",
        "root_pub_key_hex": "11" * 32,
        "ed25519_seed_hex": "22" * 32,
        "x25519_seed_hex": "33" * 32,
    }


class AntiBrickRecoveryTests(unittest.TestCase):
    def test_resolve_sidecar_binary_falls_back_to_newest_cached_version_when_download_fails(self) -> None:
        from hermes_flux_relay.bootstrap import resolve_sidecar_binary, sidecar_asset_name

        asset = sidecar_asset_name()
        with tempfile.TemporaryDirectory() as tmp:
            cache = Path(tmp) / "bin"
            _write_fake_sidecar(cache / "v0.1.8" / asset)
            _write_fake_sidecar(cache / "v0.1.9" / asset)
            v10 = _write_fake_sidecar(cache / "v0.1.10" / asset)
            # Stray .tmp files must be ignored
            tmp_partial = cache / "v9.9.9" / f"{asset}.tmp"
            tmp_partial.parent.mkdir(parents=True, exist_ok=True)
            tmp_partial.write_bytes(b"partial")

            with (
                mock.patch("hermes_flux_relay.bootstrap.PLUGIN_VERSION", "0.2.0"),
                mock.patch(
                    "hermes_flux_relay.bootstrap.download_sidecar_with_fallback",
                    side_effect=RuntimeError("mirror unavailable"),
                ),
            ):
                chosen = resolve_sidecar_binary(cache_dir=cache, allow_stale_fallback=True)
                self.assertEqual(chosen, v10)

                with self.assertRaises(RuntimeError):
                    resolve_sidecar_binary(cache_dir=cache, allow_stale_fallback=False)

                empty_cache = Path(tmp) / "empty-bin"
                with self.assertRaises(RuntimeError):
                    resolve_sidecar_binary(cache_dir=empty_cache, allow_stale_fallback=True)

    def test_on_gateway_startup_starts_config_watcher_and_recovers_when_initial_download_fails(self) -> None:
        from hermes_flux_relay import SidecarLifecycleManager
        from hermes_flux_relay.bootstrap import sidecar_asset_name
        from hermes_flux_relay.state import PLUGIN_VERSION, save_config

        asset = sidecar_asset_name()
        with tempfile.TemporaryDirectory() as tmp:
            sdir = Path(tmp) / "relay"
            cache = Path(tmp) / "bin"
            save_config(sdir, _enrolled_cfg())

            attempts = {"download": 0}
            spawned: list[list[str]] = []

            class SleepProc:
                def __init__(self, cmd, env=None, stdin=None, stderr=None):  # noqa: ARG002
                    spawned.append(list(cmd))
                    self._p = subprocess.Popen(
                        [sys.executable, "-c", "import time; time.sleep(30)"],
                        env=env,
                        stdin=stdin,
                        stderr=stderr,
                    )
                    self.pid = self._p.pid
                    self.stdin = stdin
                    self.stderr = stderr

                def poll(self):
                    return self._p.poll()

                def wait(self, timeout=None):
                    return self._p.wait(timeout=timeout)

                def terminate(self):
                    self._p.terminate()
                    try:
                        self._p.wait(timeout=2)
                    except subprocess.TimeoutExpired:
                        self._p.kill()
                        self._p.wait(timeout=2)

                def kill(self):
                    self._p.kill()
                    self._p.wait(timeout=2)

            def flaky_download(dest_dir: Path, *args, **kwargs):  # noqa: ARG001
                attempts["download"] += 1
                if attempts["download"] == 1:
                    raise RuntimeError("transient TLS failure")
                return _write_fake_sidecar(Path(dest_dir) / asset)

            mgr = SidecarLifecycleManager(popen_fn=SleepProc, watch_interval_sec=0.05)
            try:
                with mock.patch("hermes_flux_relay.bootstrap.download_sidecar_with_fallback", side_effect=flaky_download):
                    proc = mgr.on_gateway_startup(
                        {
                            "state_dir": str(sdir),
                            "cache_dir": str(cache),
                            "gateway_addr": "127.0.0.1:9119",
                            "watch_interval_sec": 0.05,
                        }
                    )
                    self.assertIsNone(proc)
                    deadline = time.monotonic() + 3.0
                    while time.monotonic() < deadline and not mgr.is_running():
                        time.sleep(0.03)
                    self.assertTrue(mgr.is_running(), "watcher must recover and start sidecar after transient failure")
                    target_path = cache / f"v{PLUGIN_VERSION}" / asset
                    self.assertEqual(spawned[-1], [str(target_path)])
            finally:
                mgr.on_gateway_shutdown()

    def test_watcher_upgrades_from_stale_fallback_sidecar_when_target_version_becomes_available(self) -> None:
        import hashlib
        from hermes_flux_relay import SidecarLifecycleManager
        from hermes_flux_relay.bootstrap import PINNED_SIDECAR_SHA256, sidecar_asset_name
        from hermes_flux_relay.state import PLUGIN_VERSION, save_config

        asset = sidecar_asset_name()
        with tempfile.TemporaryDirectory() as tmp:
            sdir = Path(tmp) / "relay"
            cache = Path(tmp) / "bin"
            stale_bin = _write_fake_sidecar(cache / "v0.0.1" / asset)
            save_config(sdir, _enrolled_cfg())

            attempts = {"download": 0}
            spawned: list[str] = []

            class SleepProc:
                def __init__(self, cmd, env=None, stdin=None, stderr=None):  # noqa: ARG002
                    spawned.append(str(cmd[0]))
                    self._p = subprocess.Popen(
                        [sys.executable, "-c", "import time; time.sleep(30)"],
                        env=env,
                        stdin=stdin,
                        stderr=stderr,
                    )
                    self.pid = self._p.pid
                    self.stdin = stdin
                    self.stderr = stderr

                def poll(self):
                    return self._p.poll()

                def wait(self, timeout=None):
                    return self._p.wait(timeout=timeout)

                def terminate(self):
                    self._p.terminate()
                    try:
                        self._p.wait(timeout=2)
                    except subprocess.TimeoutExpired:
                        self._p.kill()
                        self._p.wait(timeout=2)

                def kill(self):
                    self._p.kill()
                    self._p.wait(timeout=2)

            def flaky_download(dest_dir: Path, *args, **kwargs):  # noqa: ARG001
                attempts["download"] += 1
                if attempts["download"] == 1:
                    raise RuntimeError("target asset not mirrored yet")
                return _write_fake_sidecar(Path(dest_dir) / asset)

            mgr = SidecarLifecycleManager(
                popen_fn=SleepProc,
                watch_interval_sec=0.05,
                stale_upgrade_interval_sec=0.05,
            )
            fake_sha = hashlib.sha256(b"#!/bin/sh\nexit 0\n").hexdigest()
            try:
                with (
                    mock.patch.dict(PINNED_SIDECAR_SHA256, {asset: fake_sha}, clear=False),
                    mock.patch("hermes_flux_relay.bootstrap.download_sidecar_with_fallback", side_effect=flaky_download),
                ):
                    proc = mgr.on_gateway_startup(
                        {
                            "state_dir": str(sdir),
                            "cache_dir": str(cache),
                            "gateway_addr": "127.0.0.1:9119",
                            "watch_interval_sec": 0.05,
                        }
                    )
                    self.assertIsNotNone(proc, "startup must fall back to cached sidecar instead of bricking")
                    self.assertEqual(spawned[0], str(stale_bin))

                    target_path = cache / f"v{PLUGIN_VERSION}" / asset
                    deadline = time.monotonic() + 3.0
                    while time.monotonic() < deadline and (
                        len(spawned) < 2 or spawned[-1] != str(target_path) or not mgr.is_running()
                    ):
                        time.sleep(0.03)
                    self.assertGreaterEqual(len(spawned), 2)
                    self.assertEqual(spawned[-1], str(target_path))
                    self.assertTrue(mgr.is_running())
            finally:
                mgr.on_gateway_shutdown()

    def test_stale_upgrade_keeps_fallback_running_when_precheck_or_watcher_raises(self) -> None:
        from hermes_flux_relay import SidecarLifecycleManager
        from hermes_flux_relay.bootstrap import sidecar_asset_name
        from hermes_flux_relay.state import PLUGIN_VERSION, save_config

        asset = sidecar_asset_name()
        with tempfile.TemporaryDirectory() as tmp:
            sdir = Path(tmp) / "relay"
            cache = Path(tmp) / "bin"
            _write_fake_sidecar(cache / "v0.0.1" / asset)
            save_config(sdir, _enrolled_cfg())

            procs: list[subprocess.Popen] = []

            def spawn_sleep(cmd, env=None, stdin=None, stderr=None):  # noqa: ARG001
                p = subprocess.Popen(
                    [sys.executable, "-c", "import time; time.sleep(30)"],
                    env=env,
                    stdin=stdin,
                    stderr=stderr,
                )
                procs.append(p)
                return p

            mgr = SidecarLifecycleManager(
                popen_fn=spawn_sleep,
                watch_interval_sec=0.05,
                stale_upgrade_interval_sec=0.0,
            )
            try:
                with mock.patch("hermes_flux_relay.bootstrap.download_sidecar_with_fallback", side_effect=RuntimeError("offline")):
                    mgr.on_gateway_startup(
                        {
                            "state_dir": str(sdir),
                            "cache_dir": str(cache),
                            "gateway_addr": "127.0.0.1:9119",
                            "watch_interval_sec": 0.05,
                        }
                    )
                self.assertTrue(mgr._running_stale_sidecar)
                first_proc = mgr._proc
                self.assertIsNotNone(first_proc)
                with mock.patch(
                    "hermes_flux_relay.bootstrap.download_sidecar_with_fallback",
                    side_effect=lambda dest, *a, **kw: _write_fake_sidecar(Path(dest) / asset),
                ):
                    with mock.patch.object(mgr, "_resolve_gateway_addr", side_effect=RuntimeError("transient discovery fail")):
                        upgraded = mgr._try_upgrade_stale_sidecar()
                        self.assertFalse(upgraded)
                # Existing fallback process must still be alive and unchanged!
                self.assertIs(mgr._proc, first_proc)
                self.assertTrue(mgr.is_running())

                # Watcher loop must stay alive even if _try_upgrade_stale_sidecar raises repeatedly
                attempts = {"count": 0}
                def flaky_upgrade():
                    attempts["count"] += 1
                    raise RuntimeError("boom in upgrade")
                with mock.patch.object(mgr, "_try_upgrade_stale_sidecar", side_effect=flaky_upgrade):
                    deadline = time.monotonic() + 2.0
                    while time.monotonic() < deadline and attempts["count"] < 2:
                        time.sleep(0.03)
                    self.assertGreaterEqual(attempts["count"], 2)
                    self.assertTrue(mgr._watch_thread is not None and mgr._watch_thread.is_alive())
            finally:
                mgr.on_gateway_shutdown()
                for p in procs:
                    if p.stdin:
                        p.stdin.close()
                    if p.stderr:
                        p.stderr.close()


if __name__ == "__main__":
    unittest.main()
