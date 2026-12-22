"""L2 unit tests for dashboard enrollment API, locking, anti-rollback, unbind, and packaging."""

from __future__ import annotations

import json
import os
import sys
import tempfile
import threading
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from hermes_flux_relay.cli import run_cli
from hermes_flux_relay.dashboard_api import validate_enroll_security_headers
from hermes_flux_relay.enrollment import (
    EnrollmentError,
    enroll_with_pre_auth_key,
    get_enrollment_status,
    unbind_local_enrollment,
)
from hermes_flux_relay.plugin_install import install_plugin_dir
from hermes_flux_relay.state import config_path, load_config, save_config


ROOT_VK_A = "aa" * 32
ROOT_VK_B = "bb" * 32


class DashboardEnrollmentL2Tests(unittest.TestCase):
    def test_enroll_status_409_and_unbind_lifecycle(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            state_dir = Path(td) / "state"
            calls = []

            def fake_http(url: str, *, method: str = "POST", body=None):
                calls.append((url, method, dict(body or {})))
                return {
                    "ok": True,
                    "instanceId": "inst_enroll_001",
                    "popManifestB64": "bWFuaWZlc3Q=",
                    "rootPubKeyHex": ROOT_VK_A,
                    "sessionToken": "sess_secret_value",
                    "keyEpoch": 1,
                }

            st0 = get_enrollment_status(state_dir)
            self.assertEqual(st0["installed"], True)
            self.assertEqual(st0["enrolled"], False)
            self.assertNotIn("sessionToken", st0)

            res = enroll_with_pre_auth_key(
                "hf_pre_one_time_secret_123",
                state_dir=state_dir,
                reject_if_enrolled=True,
                allow_loopback_http_probe=False,
                http_json=fake_http,
            )
            self.assertEqual(res["ok"], True)
            self.assertEqual(res["instanceId"], "inst_enroll_001")
            self.assertEqual(res["sidecarStarting"], True)
            self.assertEqual(len(calls), 1)
            self.assertTrue(calls[0][0].endswith("/v1/auth/pre-auth-keys/exchange"))

            saved_text = config_path(state_dir).read_text(encoding="utf-8")
            self.assertNotIn("hf_pre_one_time_secret_123", saved_text)
            if os.name != "nt":
                self.assertEqual(config_path(state_dir).stat().st_mode & 0o777, 0o600)

            st1 = get_enrollment_status(state_dir)
            self.assertEqual(st1["enrolled"], True)
            self.assertEqual(st1["instanceId"], "inst_enroll_001")
            self.assertNotIn("session_token", st1)
            self.assertNotIn("sessionToken", st1)
            self.assertNotIn("pop_manifest_b64", st1)

            # Second enroll MUST reject with 409 ALREADY_ENROLLED
            with self.assertRaises(EnrollmentError) as ctx:
                enroll_with_pre_auth_key(
                    "hf_pre_second_attempt",
                    state_dir=state_dir,
                    reject_if_enrolled=True,
                    http_json=fake_http,
                )
            self.assertEqual(ctx.exception.status_code, 409)
            self.assertEqual(ctx.exception.code, "ALREADY_ENROLLED")
            self.assertEqual(ctx.exception.instance_id, "inst_enroll_001")

            # Unbind via CLI preserves root_pub_key_hex pin and clears enrollment
            from io import StringIO

            buf = StringIO()
            rc = run_cli(["--state-dir", str(state_dir), "unbind"], stdout=buf)
            self.assertEqual(rc, 0)
            unbind_json = json.loads(buf.getvalue())
            self.assertEqual(unbind_json["ok"], True)
            self.assertEqual(unbind_json["unbound"], True)
            self.assertEqual(unbind_json["previousInstanceId"], "inst_enroll_001")

            after_unbind = load_config(state_dir)
            self.assertEqual(after_unbind.get("root_pub_key_hex"), ROOT_VK_A)
            self.assertIsNone(after_unbind.get("pop_manifest_b64"))
            self.assertIsNone(after_unbind.get("instance_id"))
            self.assertIsNone(after_unbind.get("session_token"))

            # Re-enroll with mismatched root key MUST fail (anti-MITM pin preserved!)
            with self.assertRaises(EnrollmentError) as root_ctx:
                enroll_with_pre_auth_key(
                    "hf_pre_re_enroll_bad_root",
                    state_dir=state_dir,
                    reject_if_enrolled=True,
                    http_json=lambda _u, **_kw: {
                        "ok": True,
                        "instanceId": "inst_evil",
                        "popManifestB64": "bWFuaWZlc3Q=",
                        "rootPubKeyHex": ROOT_VK_B,
                    },
                )
            self.assertEqual(root_ctx.exception.code, "ROOT_KEY_MISMATCH")

    def test_anti_rollback_root_pin_cross_check(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            state_dir = Path(td) / "state"
            state_dir.mkdir(parents=True)
            (state_dir / "anti_rollback.json").write_text(
                json.dumps({"pinned_root_vk_hex": ROOT_VK_A}),
                encoding="utf-8",
            )
            with self.assertRaises(EnrollmentError) as ctx:
                enroll_with_pre_auth_key(
                    "hf_pre_test_ar",
                    state_dir=state_dir,
                    reject_if_enrolled=True,
                    http_json=lambda _u, **_kw: {
                        "ok": True,
                        "instanceId": "inst_ar",
                        "popManifestB64": "bWFuaWZlc3Q=",
                        "rootPubKeyHex": ROOT_VK_B,
                    },
                )
            self.assertEqual(ctx.exception.code, "ROOT_KEY_MISMATCH")

    def test_concurrent_enroll_race_only_one_wins(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            state_dir = Path(td) / "state"
            barrier = threading.Barrier(2)
            outcomes: list[str] = []
            lock = threading.Lock()

            def fake_http(_url: str, *, method: str = "POST", body=None):
                return {
                    "ok": True,
                    "instanceId": "inst_race_winner",
                    "popManifestB64": "bWFuaWZlc3Q=",
                    "rootPubKeyHex": ROOT_VK_A,
                }

            def worker(key: str) -> None:
                barrier.wait()
                try:
                    enroll_with_pre_auth_key(
                        key,
                        state_dir=state_dir,
                        reject_if_enrolled=True,
                        http_json=fake_http,
                    )
                    with lock:
                        outcomes.append("ok")
                except EnrollmentError as exc:
                    with lock:
                        outcomes.append(f"{exc.status_code}:{exc.code}")

            t1 = threading.Thread(target=worker, args=("hf_pre_race_1",))
            t2 = threading.Thread(target=worker, args=("hf_pre_race_2",))
            t1.start()
            t2.start()
            t1.join(timeout=10)
            t2.join(timeout=10)
            self.assertEqual(sorted(outcomes), ["409:ALREADY_ENROLLED", "ok"])

    def test_security_header_guards(self) -> None:
        # Missing custom header -> 403
        rej = validate_enroll_security_headers(
            headers={"host": "127.0.0.1:9119"},
            client_host="127.0.0.1",
            auth_required=False,
        )
        self.assertIsNotNone(rej)
        self.assertEqual(rej[0], 403)
        self.assertEqual(rej[1], "MISSING_ENROLL_HEADER")

        # Passwordless remote client -> 403
        rej = validate_enroll_security_headers(
            headers={"host": "192.168.1.25:9119", "x-hermes-flux-enroll": "1"},
            client_host="192.168.1.88",
            auth_required=False,
        )
        self.assertIsNotNone(rej)
        self.assertEqual(rej[1], "PASSWORDLESS_REMOTE_FORBIDDEN")

        # DNS rebinding to loopback -> 403
        rej = validate_enroll_security_headers(
            headers={"host": "evil.example:9119", "x-hermes-flux-enroll": "1"},
            client_host="127.0.0.1",
            auth_required=False,
        )
        self.assertIsNotNone(rej)
        self.assertEqual(rej[1], "INVALID_HOST")

        # Origin mismatch -> 403
        rej = validate_enroll_security_headers(
            headers={
                "host": "192.168.1.25:9119",
                "origin": "http://attacker.example",
                "x-hermes-flux-enroll": "1",
            },
            client_host="192.168.1.88",
            auth_required=True,
        )
        self.assertIsNotNone(rej)
        self.assertEqual(rej[1], "ORIGIN_MISMATCH")

        # Valid authenticated LAN request -> allowed
        self.assertIsNone(
            validate_enroll_security_headers(
                headers={
                    "host": "192.168.1.25:9119",
                    "origin": "http://192.168.1.25:9119",
                    "x-hermes-flux-enroll": "1",
                },
                client_host="192.168.1.88",
                auth_required=True,
            )
        )

    def test_directory_install_emits_dashboard_manifest_and_api(self) -> None:
        repo_manifest = Path(__file__).resolve().parent.parent.parent / "dashboard" / "manifest.json"
        self.assertTrue(repo_manifest.is_file())
        parsed_repo = json.loads(repo_manifest.read_text(encoding="utf-8"))
        self.assertEqual(parsed_repo["name"], "hermes-flux-relay")
        self.assertEqual(parsed_repo["api"], "api.py")

        with tempfile.TemporaryDirectory() as td:
            home = Path(td) / ".hermes"
            home.mkdir(parents=True)
            res = install_plugin_dir(hermes_home=home, enable=False, force=True)
            plugin_dir = Path(res["pluginDir"])
            manifest_path = plugin_dir / "dashboard" / "manifest.json"
            api_path = plugin_dir / "dashboard" / "api.py"
            self.assertTrue(manifest_path.is_file())
            self.assertTrue(api_path.is_file())
            parsed_dir = json.loads(manifest_path.read_text(encoding="utf-8"))
            self.assertEqual(parsed_dir["name"], "hermes-flux-relay")
            self.assertEqual(parsed_dir["api"], "api.py")
            self.assertTrue((plugin_dir / "hermes_flux_relay" / "enrollment.py").is_file())
            self.assertTrue((plugin_dir / "hermes_flux_relay" / "dashboard_api.py").is_file())

    def test_error_redaction_and_invalid_key(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            state_dir = Path(td) / "state"
            with self.assertRaises(EnrollmentError) as bad_ctx:
                enroll_with_pre_auth_key("   ", state_dir=state_dir)
            self.assertEqual(bad_ctx.exception.status_code, 400)

            with self.assertRaises(EnrollmentError) as leak_ctx:
                enroll_with_pre_auth_key(
                    "hf_pre_supersecret_xyz",
                    state_dir=state_dir,
                    http_json=lambda _u, **_kw: (_ for _ in ()).throw(
                        RuntimeError("boom hf_pre_supersecret_xyz Bearer tok.123")
                    ),
                )
            self.assertNotIn("hf_pre_supersecret_xyz", str(leak_ctx.exception))
            self.assertNotIn("tok.123", str(leak_ctx.exception))
            save_config(state_dir, {"root_pub_key_hex": ROOT_VK_A})
            self.assertEqual(unbind_local_enrollment(state_dir)["unbound"], False)

    def test_force_rebind_resets_instance_state_preserves_pin_and_terminates_before_save(self) -> None:
        from unittest import mock

        with tempfile.TemporaryDirectory() as td:
            state_dir = Path(td) / "state"
            state_dir.mkdir(parents=True)
            events: list[str] = []

            # Initial enrollment for Account A
            enroll_with_pre_auth_key(
                "hf_pre_acc_a",
                state_dir=state_dir,
                http_json=lambda _u, **_kw: {
                    "ok": True,
                    "instanceId": "inst_acc_a",
                    "popManifestB64": "bWFuaWZlc3RfYQ==",
                    "rootPubKeyHex": ROOT_VK_A,
                    "sessionToken": "sess_old_a",
                    "gatewayToken": "gw_tok_old_a",
                },
            )
            # Seed sidecar state written under Account A
            (state_dir / "authorized_devices.json").write_text('["aa"]', encoding="utf-8")
            (state_dir / "revoked_devices.json").write_text('["bb"]', encoding="utf-8")
            (state_dir / "runtime_policy.json").write_text('{"target":"inst_acc_a"}', encoding="utf-8")
            (state_dir / "anti_rollback.json").write_text(
                json.dumps(
                    {
                        "pinned_root_vk_hex": ROOT_VK_A,
                        "manifest_version": 9,
                        "last_applied_policy_version": 4,
                        "last_applied_cmd_epoch": 17,
                    }
                ),
                encoding="utf-8",
            )

            # Same-account re-enroll with force_rebind keeps sidecar state & rebound=False
            same_res = enroll_with_pre_auth_key(
                "hf_pre_same_a",
                state_dir=state_dir,
                reject_if_enrolled=False,
                http_json=lambda _u, **_kw: {
                    "ok": True,
                    "instanceId": "inst_acc_a",
                    "reboundFromPreviousOwner": False,
                    "popManifestB64": "bWFuaWZlc3RfYTJ=",
                    "rootPubKeyHex": ROOT_VK_A,
                    "sessionToken": "sess_new_a",
                },
            )
            self.assertEqual(same_res["rebound"], False)
            self.assertTrue((state_dir / "authorized_devices.json").exists())
            self.assertEqual(json.loads((state_dir / "anti_rollback.json").read_text())["last_applied_cmd_epoch"], 17)
            self.assertIsNone(load_config(state_dir).get("gateway_token"))

            # Mismatched root key on force_rebind must fail without wiping Account A state
            with self.assertRaises(EnrollmentError) as bad_root:
                enroll_with_pre_auth_key(
                    "hf_pre_evil",
                    state_dir=state_dir,
                    reject_if_enrolled=False,
                    http_json=lambda _u, **_kw: {
                        "ok": True,
                        "instanceId": "inst_evil",
                        "reboundFromPreviousOwner": True,
                        "popManifestB64": "bWFuaWZlc3Q=",
                        "rootPubKeyHex": ROOT_VK_B,
                    },
                )
            self.assertEqual(bad_root.exception.code, "ROOT_KEY_MISMATCH")
            self.assertEqual(load_config(state_dir)["instance_id"], "inst_acc_a")
            self.assertTrue((state_dir / "authorized_devices.json").exists())

            # Cross-account force_rebind MUST terminate old sidecar BEFORE saving new config
            from hermes_flux_relay import enrollment as enroll_mod

            orig_save = enroll_mod.save_config

            def tracked_save(sd: Path, data: dict):
                events.append("save_config")
                return orig_save(sd, data)

            def tracked_term(_sd: Path, **_kw):
                events.append("terminate_existing_sidecar")
                return 1234

            with (
                mock.patch.object(enroll_mod, "save_config", side_effect=tracked_save),
                mock.patch.object(enroll_mod, "terminate_existing_sidecar", side_effect=tracked_term),
            ):
                rebind_res = enroll_with_pre_auth_key(
                    "hf_pre_acc_b",
                    state_dir=state_dir,
                    reject_if_enrolled=False,
                    http_json=lambda _u, **_kw: {
                        "ok": True,
                        "instanceId": "inst_acc_b",
                        "reboundFromPreviousOwner": True,
                        "popManifestB64": "bWFuaWZlc3RfYg==",
                        "rootPubKeyHex": ROOT_VK_A,
                        "sessionToken": "sess_b",
                    },
                )

            self.assertEqual(rebind_res["rebound"], True)
            self.assertEqual(rebind_res["previousInstanceId"], "inst_acc_a")
            self.assertEqual(events, ["terminate_existing_sidecar", "save_config"])
            self.assertFalse((state_dir / "authorized_devices.json").exists())
            self.assertFalse((state_dir / "revoked_devices.json").exists())
            self.assertFalse((state_dir / "runtime_policy.json").exists())
            ar = json.loads((state_dir / "anti_rollback.json").read_text(encoding="utf-8"))
            self.assertEqual(ar["last_applied_cmd_epoch"], 0)
            self.assertEqual(ar["pinned_root_vk_hex"], ROOT_VK_A)
            self.assertEqual(ar["manifest_version"], 9)
            self.assertEqual(ar["last_applied_policy_version"], 4)
            new_cfg = load_config(state_dir)
            self.assertEqual(new_cfg["instance_id"], "inst_acc_b")
            self.assertEqual(new_cfg["session_token"], "sess_b")
            self.assertIsNone(new_cfg.get("gateway_token"))

    def test_security_guard_rejects_forwarded_passwordless_loopback(self) -> None:
        for hdr_key in ("x-forwarded-for", "forwarded"):
            rej = validate_enroll_security_headers(
                headers={
                    "host": "127.0.0.1:9119",
                    "x-hermes-flux-enroll": "1",
                    hdr_key: "203.0.113.10",
                },
                client_host="127.0.0.1",
                auth_required=None,
            )
            self.assertIsNotNone(rej)
            self.assertEqual(rej[0], 403)
            self.assertEqual(rej[1], "PASSWORDLESS_REMOTE_FORBIDDEN")

    def test_sidecar_lifecycle_hot_reloads_on_config_change_and_stops_on_delete(self) -> None:
        from hermes_flux_relay import SidecarLifecycleManager
        import time

        class FakeProc:
            _next_pid = 5000

            def __init__(self, args, env=None, **_kw):
                FakeProc._next_pid += 1
                self.pid = FakeProc._next_pid
                self.env = dict(env or {})
                self.terminated = False
                self._rc = None

            def poll(self):
                return self._rc

            def terminate(self):
                self.terminated = True
                self._rc = 0

            def wait(self, timeout=None):
                self._rc = 0
                return 0

            def kill(self):
                self._rc = -9

        with tempfile.TemporaryDirectory() as td:
            state_dir = Path(td) / "state"
            state_dir.mkdir(parents=True)
            bin_path = Path(td) / "hermes-flux-relay-sidecar"
            bin_path.write_text("#!/bin/sh\n", encoding="utf-8")
            base_cfg = {
                "instance_id": "inst_live_a",
                "control_plane_url": "https://cloud.hermesflux.com",
                "pop_manifest_b64": "bWFuaWZlc3RfYQ==",
                "root_pub_key_hex": ROOT_VK_A,
                "ed25519_seed_hex": "11" * 32,
                "x25519_seed_hex": "22" * 32,
                "gateway_addr": "127.0.0.1:9119",
                "session_token": "tok_a",
            }
            save_config(state_dir, base_cfg)
            spawned: list[FakeProc] = []
            running_events: list[bool] = []

            def fake_popen(args, env=None, **_kw):
                p = FakeProc(args, env=env)
                spawned.append(p)
                return p

            mgr = SidecarLifecycleManager(popen_fn=fake_popen, watch_interval_sec=0)
            mgr.set_running_change_callback(running_events.append)
            mgr.on_gateway_startup(
                {
                    "state_dir": str(state_dir),
                    "sidecar_bin": str(bin_path),
                    "gateway_addr": "127.0.0.1:9119",
                    "watch_interval_sec": 0,
                }
            )
            self.assertEqual(len(spawned), 1)
            self.assertEqual(spawned[0].env["HERMES_RELAY_INSTANCE_ID"], "inst_live_a")

            # Irrelevant metadata change must NOT restart running sidecar
            time.sleep(0.02)
            meta_cfg = dict(base_cfg, hostname="renamed-host")
            save_config(state_dir, meta_cfg)
            self.assertEqual(mgr.reload_on_config_change(), False)
            self.assertEqual(len(spawned), 1)

            # Rebound instance_id MUST restart running sidecar cleanly
            time.sleep(0.02)
            rebound_cfg = dict(meta_cfg, instance_id="inst_live_b", session_token="tok_b")
            save_config(state_dir, rebound_cfg)
            self.assertEqual(mgr.reload_on_config_change(), True)
            self.assertEqual(spawned[0].terminated, True)
            self.assertEqual(len(spawned), 2)
            self.assertEqual(spawned[1].env["HERMES_RELAY_INSTANCE_ID"], "inst_live_b")

            # Deleting config.json MUST stop the running sidecar
            config_path(state_dir).unlink()
            self.assertTrue(mgr.config_changed())
            self.assertEqual(mgr.reload_on_config_change(), False)
            self.assertEqual(spawned[1].terminated, True)
            self.assertFalse(mgr.is_running())
            mgr.on_gateway_shutdown()

    def test_dashboard_api_shim_evicts_cached_pkg_modules(self) -> None:
        import importlib.util

        repo_api = Path(__file__).resolve().parent.parent.parent / "dashboard" / "api.py"
        src = repo_api.read_text(encoding="utf-8")
        self.assertIn('sys.modules.pop(_mod_name, None)', src)
        with tempfile.TemporaryDirectory() as td:
            home = Path(td) / ".hermes"
            home.mkdir(parents=True)
            res = install_plugin_dir(hermes_home=home, enable=False, force=True)
            installed_api = (Path(res["pluginDir"]) / "dashboard" / "api.py").read_text(encoding="utf-8")
            self.assertIn('sys.modules.pop(_mod_name, None)', installed_api)

    def test_get_enrollment_status_reads_disk_plugin_yaml_dynamically(self) -> None:
        from unittest import mock
        from hermes_flux_relay import enrollment as enrollment_mod

        with tempfile.TemporaryDirectory() as td:
            home = Path(td)
            state_dir = home / "relay"
            state_dir.mkdir(parents=True)
            plugin_dir = home / "plugins" / "hermes-flux-relay"
            plugin_dir.mkdir(parents=True)
            manifest = plugin_dir / "plugin.yaml"
            manifest.write_text(
                'name: hermes-flux-relay\nversion: "0.1.99"\nmeta:\n  version: "9.9.9"\n',
                encoding="utf-8",
            )

            with mock.patch.object(enrollment_mod, "PLUGIN_VERSION", "0.1.12"):
                st1 = get_enrollment_status(state_dir)
                self.assertEqual(st1["pluginVersion"], "0.1.99")

                # On-disk upgrade is reflected immediately without re-importing module
                manifest.write_text(
                    'name: hermes-flux-relay\nversion: "0.1.100" # inline comment\n',
                    encoding="utf-8",
                )
                st2 = get_enrollment_status(state_dir)
                self.assertEqual(st2["pluginVersion"], "0.1.100")

    def test_read_installed_plugin_version_non_canonical_dir_and_name_filter(self) -> None:
        from unittest import mock
        from hermes_flux_relay import enrollment as enrollment_mod

        with tempfile.TemporaryDirectory() as td:
            home = Path(td)
            state_dir = home / "relay"
            state_dir.mkdir(parents=True)
            # Decoy plugin with different name must be ignored
            other_dir = home / "plugins" / "aaa-other-plugin"
            other_dir.mkdir(parents=True)
            (other_dir / "plugin.yaml").write_text(
                'name: other-plugin\nversion: "9.9.9"\n',
                encoding="utf-8",
            )
            # Non-canonical clone folder declaring hermes-flux-relay must be picked up
            alt_dir = home / "plugins" / "hermes-flux-relay-plugin"
            alt_dir.mkdir(parents=True)
            (alt_dir / "plugin.yaml").write_text(
                'name: hermes-flux-relay\n  version: "8.8.8"\nversion: \'0.1.105\'\n',
                encoding="utf-8",
            )

            with mock.patch.object(enrollment_mod, "PLUGIN_VERSION", "0.1.12"):
                self.assertEqual(enrollment_mod.read_installed_plugin_version(state_dir), "0.1.105")

    def test_read_installed_plugin_version_fallback_to_constant(self) -> None:
        from unittest import mock
        from hermes_flux_relay import enrollment as enrollment_mod

        with tempfile.TemporaryDirectory() as td:
            missing = Path(td) / "missing.yaml"
            with mock.patch.object(enrollment_mod, "PLUGIN_VERSION", "0.0.0-sentinel"):
                self.assertEqual(
                    enrollment_mod.read_installed_plugin_version(
                        Path(td) / "state",
                        _manifest_candidates=[missing],
                    ),
                    "0.0.0-sentinel",
                )


if __name__ == "__main__":
    unittest.main()
