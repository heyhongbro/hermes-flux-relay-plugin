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


class _FakeReqHeaders(dict):
    def get(self, key: str, default: Any = None) -> Any:
        kl = key.lower()
        for k, v in self.items():
            if k.lower() == kl:
                return v
        return default


class _FakeDashboardRequest:
    def __init__(
        self,
        *,
        headers: dict[str, str],
        client_host: str | None = "127.0.0.1",
        auth_required: bool | None = True,
        hosted_http_authenticated: bool | None = None,
        session: object | None = None,
        body: object = None,
    ) -> None:
        import types

        self.headers = _FakeReqHeaders(headers)
        self.client = types.SimpleNamespace(host=client_host) if client_host is not None else None
        self.app = types.SimpleNamespace(state=types.SimpleNamespace(auth_required=auth_required))
        self.state = types.SimpleNamespace(
            hosted_http_authenticated=hosted_http_authenticated,
            session=session,
        )
        self._body = body
        self.body_read_calls = 0

    async def json(self) -> object:
        self.body_read_calls += 1
        return self._body


class Stage1CDashboardSecurityTests(unittest.TestCase):
    """Stage 1C PY-1C-35..PY-1C-41: absolute dashboard_api.py redlines & both mounted bridges."""

    def _snapshot_dir(self, state_dir: Path) -> dict[str, bytes]:
        if not state_dir.exists():
            return {}
        return {p.name: p.read_bytes() for p in sorted(state_dir.iterdir()) if p.is_file()}

    def _run_enroll_handler(
        self,
        req: _FakeDashboardRequest,
        *,
        state_dir: Path,
        hermes_home: object = None,
        use_hermes_home: bool = False,
        active_host_bound: bool = False,
        http_json=None,
    ) -> tuple[int, dict[str, object]]:
        import asyncio
        from hermes_flux_relay import dashboard_api as dapi

        handler = getattr(dapi, "handle_plugin_enroll_request", None)
        if handler is None:
            # Fallback to build_dashboard_router oracle on BASE if FastAPI is installed
            self.fail("handle_plugin_enroll_request missing (Stage 1C extraction required)")
        kwargs: dict[str, object] = {
            "state_dir": state_dir,
            "active_host_bound": active_host_bound,
            "http_json": http_json,
        }
        if use_hermes_home:
            kwargs["hermes_home"] = hermes_home
        return asyncio.run(handler(req, **kwargs))

    def _assert_guard_rejection(
        self,
        req: _FakeDashboardRequest,
        *,
        expected_code: str,
        expected_detail: str,
    ) -> None:
        with tempfile.TemporaryDirectory() as td:
            state_dir = Path(td) / "state"
            save_config(state_dir, {"hostname": "preexisting-sentinel"})
            before = self._snapshot_dir(state_dir)
            enroll_calls: list[object] = []

            status, body = self._run_enroll_handler(
                req,
                state_dir=state_dir,
                http_json=lambda *a, **kw: enroll_calls.append((a, kw)),
            )
            self.assertEqual(status, 403)
            self.assertEqual(body["ok"], False)
            self.assertEqual(body["code"], expected_code)
            self.assertEqual(body["detail"], expected_detail)
            self.assertEqual(len(enroll_calls), 0)
            self.assertEqual(req.body_read_calls, 0)
            self.assertEqual(self._snapshot_dir(state_dir), before)

    # Shared full PY-1C-35..39 guard matrix reused identically by stdlib tests AND PY-1C-41 ASGI (D10)
    _SHARED_GUARD_MATRIX = (
        # PY-1C-35: MISSING_ENROLL_HEADER
        (
            "PY-1C-35-missing",
            True,
            {"host": "127.0.0.1:9119", "origin": "http://127.0.0.1:9119", "content-type": "application/json"},
            "127.0.0.1",
            "MISSING_ENROLL_HEADER",
            "MISSING_ENROLL_HEADER: Missing X-Hermes-Flux-Enroll header.",
        ),
        (
            "PY-1C-35-zero",
            True,
            {
                "host": "127.0.0.1:9119",
                "origin": "http://127.0.0.1:9119",
                "x-hermes-flux-enroll": "0",
                "content-type": "application/json",
            },
            "127.0.0.1",
            "MISSING_ENROLL_HEADER",
            "MISSING_ENROLL_HEADER: Missing X-Hermes-Flux-Enroll header.",
        ),
        # PY-1C-36: INVALID_HOST (plugin-host & evil.example across 127.0.0.1 / ::1 and auth_required None / True)
        (
            "PY-1C-36-v4-plugin-host-none",
            None,
            {"host": "plugin-host", "x-hermes-flux-enroll": "1", "content-type": "application/json"},
            "127.0.0.1",
            "INVALID_HOST",
            "INVALID_HOST: Rejected non-loopback Host header on loopback request (DNS rebinding guard).",
        ),
        (
            "PY-1C-36-v4-plugin-host-true",
            True,
            {"host": "plugin-host", "x-hermes-flux-enroll": "1", "content-type": "application/json"},
            "127.0.0.1",
            "INVALID_HOST",
            "INVALID_HOST: Rejected non-loopback Host header on loopback request (DNS rebinding guard).",
        ),
        (
            "PY-1C-36-v4-evil-none",
            None,
            {"host": "evil.example:9119", "x-hermes-flux-enroll": "1", "content-type": "application/json"},
            "127.0.0.1",
            "INVALID_HOST",
            "INVALID_HOST: Rejected non-loopback Host header on loopback request (DNS rebinding guard).",
        ),
        (
            "PY-1C-36-v4-evil-true",
            True,
            {"host": "evil.example:9119", "x-hermes-flux-enroll": "1", "content-type": "application/json"},
            "127.0.0.1",
            "INVALID_HOST",
            "INVALID_HOST: Rejected non-loopback Host header on loopback request (DNS rebinding guard).",
        ),
        (
            "PY-1C-36-v6-plugin-host-none",
            None,
            {"host": "plugin-host", "x-hermes-flux-enroll": "1", "content-type": "application/json"},
            "::1",
            "INVALID_HOST",
            "INVALID_HOST: Rejected non-loopback Host header on loopback request (DNS rebinding guard).",
        ),
        (
            "PY-1C-36-v6-plugin-host-true",
            True,
            {"host": "plugin-host", "x-hermes-flux-enroll": "1", "content-type": "application/json"},
            "::1",
            "INVALID_HOST",
            "INVALID_HOST: Rejected non-loopback Host header on loopback request (DNS rebinding guard).",
        ),
        (
            "PY-1C-36-v6-evil-none",
            None,
            {"host": "evil.example:9119", "x-hermes-flux-enroll": "1", "content-type": "application/json"},
            "::1",
            "INVALID_HOST",
            "INVALID_HOST: Rejected non-loopback Host header on loopback request (DNS rebinding guard).",
        ),
        (
            "PY-1C-36-v6-evil-true",
            True,
            {"host": "evil.example:9119", "x-hermes-flux-enroll": "1", "content-type": "application/json"},
            "::1",
            "INVALID_HOST",
            "INVALID_HOST: Rejected non-loopback Host header on loopback request (DNS rebinding guard).",
        ),
        # PY-1C-37: ORIGIN_MISMATCH
        (
            "PY-1C-37-origin",
            True,
            {
                "host": "127.0.0.1:9119",
                "origin": "http://attacker.example",
                "x-hermes-flux-enroll": "1",
                "content-type": "application/json",
            },
            "127.0.0.1",
            "ORIGIN_MISMATCH",
            "ORIGIN_MISMATCH: Request Origin does not match Host.",
        ),
        # PY-1C-38: PASSWORDLESS_REMOTE_FORBIDDEN (remote IP)
        (
            "PY-1C-38-remote-none",
            None,
            {
                "host": "192.168.1.10:9119",
                "origin": "http://192.168.1.10:9119",
                "x-hermes-flux-enroll": "1",
                "content-type": "application/json",
            },
            "192.168.1.50",
            "PASSWORDLESS_REMOTE_FORBIDDEN",
            "PASSWORDLESS_REMOTE_FORBIDDEN: Enable Gateway password authentication or use host CLI to enroll.",
        ),
        (
            "PY-1C-38-remote-false",
            False,
            {
                "host": "192.168.1.10:9119",
                "origin": "http://192.168.1.10:9119",
                "x-hermes-flux-enroll": "1",
                "content-type": "application/json",
            },
            "192.168.1.50",
            "PASSWORDLESS_REMOTE_FORBIDDEN",
            "PASSWORDLESS_REMOTE_FORBIDDEN: Enable Gateway password authentication or use host CLI to enroll.",
        ),
        # PY-1C-39: PASSWORDLESS_REMOTE_FORBIDDEN (forwarded headers)
        (
            "PY-1C-39-xff-none",
            None,
            {
                "host": "127.0.0.1:9119",
                "x-hermes-flux-enroll": "1",
                "x-forwarded-for": "203.0.113.9",
                "content-type": "application/json",
            },
            "127.0.0.1",
            "PASSWORDLESS_REMOTE_FORBIDDEN",
            "PASSWORDLESS_REMOTE_FORBIDDEN: Enable Gateway password authentication or use host CLI to enroll.",
        ),
        (
            "PY-1C-39-xff-false",
            False,
            {
                "host": "127.0.0.1:9119",
                "x-hermes-flux-enroll": "1",
                "x-forwarded-for": "203.0.113.9",
                "content-type": "application/json",
            },
            "127.0.0.1",
            "PASSWORDLESS_REMOTE_FORBIDDEN",
            "PASSWORDLESS_REMOTE_FORBIDDEN: Enable Gateway password authentication or use host CLI to enroll.",
        ),
        (
            "PY-1C-39-fwd-none",
            None,
            {
                "host": "127.0.0.1:9119",
                "x-hermes-flux-enroll": "1",
                "forwarded": "for=203.0.113.9",
                "content-type": "application/json",
            },
            "127.0.0.1",
            "PASSWORDLESS_REMOTE_FORBIDDEN",
            "PASSWORDLESS_REMOTE_FORBIDDEN: Enable Gateway password authentication or use host CLI to enroll.",
        ),
        (
            "PY-1C-39-fwd-false",
            False,
            {
                "host": "127.0.0.1:9119",
                "x-hermes-flux-enroll": "1",
                "forwarded": "for=203.0.113.9",
                "content-type": "application/json",
            },
            "127.0.0.1",
            "PASSWORDLESS_REMOTE_FORBIDDEN",
            "PASSWORDLESS_REMOTE_FORBIDDEN: Enable Gateway password authentication or use host CLI to enroll.",
        ),
    )

    def _assert_guard_rejection(
        self,
        req: _FakeDashboardRequest,
        *,
        expected_code: str,
        expected_detail: str,
    ) -> None:
        # Direct validator regression control (works on BASE without handle_plugin_enroll_request;
        # full mounted-router ASGI regression is covered separately by test_original_router_asgi_guard_regression_control)
        direct_rej = validate_enroll_security_headers(
            headers=dict(req.headers.items()),
            client_host=req.client.host,
            auth_required=req.app.state.auth_required,
        )
        self.assertEqual(direct_rej, (403, expected_code, expected_detail))

        # Full extracted handler verification
        with tempfile.TemporaryDirectory() as td:
            state_dir = Path(td) / "state"
            save_config(state_dir, {"hostname": "sentinel"})
            before = self._snapshot_dir(state_dir)
            enroll_calls: list[object] = []
            code, body = self._run_enroll_handler(
                req,
                state_dir=state_dir,
                http_json=lambda *a, **kw: enroll_calls.append((a, kw)),
            )
            self.assertEqual(code, 403)
            self.assertEqual(body, {"ok": False, "code": expected_code, "detail": expected_detail})
            self.assertEqual(len(enroll_calls), 0)
            self.assertEqual(req.body_read_calls, 0)
            self.assertEqual(self._snapshot_dir(state_dir), before)

    # PY-1C-35: hosted_http_authenticated=True NEVER bypasses MISSING_ENROLL_HEADER
    def test_py_1c_35_hosted_auth_never_bypasses_missing_enroll_header(self) -> None:
        for _tag, auth_req, hdrs, client_ip, exp_code, exp_detail in self._SHARED_GUARD_MATRIX:
            if exp_code != "MISSING_ENROLL_HEADER":
                continue
            req = _FakeDashboardRequest(
                headers=hdrs,
                client_host=client_ip,
                auth_required=auth_req,
                hosted_http_authenticated=True,
                body={"pre_auth_key": "hf_pre_should_never_read"},
            )
            self._assert_guard_rejection(req, expected_code=exp_code, expected_detail=exp_detail)

    # PY-1C-36: hosted_http_authenticated=True NEVER bypasses INVALID_HOST (plugin-host & evil.example)
    def test_py_1c_36_hosted_auth_never_bypasses_invalid_host(self) -> None:
        for _tag, auth_req, hdrs, client_ip, exp_code, exp_detail in self._SHARED_GUARD_MATRIX:
            if exp_code != "INVALID_HOST":
                continue
            req = _FakeDashboardRequest(
                headers=hdrs,
                client_host=client_ip,
                auth_required=auth_req,
                hosted_http_authenticated=True,
                body={"pre_auth_key": "hf_pre_should_never_read"},
            )
            self._assert_guard_rejection(req, expected_code=exp_code, expected_detail=exp_detail)

    # PY-1C-37: hosted_http_authenticated=True NEVER bypasses ORIGIN_MISMATCH
    def test_py_1c_37_hosted_auth_never_bypasses_origin_mismatch(self) -> None:
        for _tag, auth_req, hdrs, client_ip, exp_code, exp_detail in self._SHARED_GUARD_MATRIX:
            if exp_code != "ORIGIN_MISMATCH":
                continue
            req = _FakeDashboardRequest(
                headers=hdrs,
                client_host=client_ip,
                auth_required=auth_req,
                hosted_http_authenticated=True,
                body={"pre_auth_key": "hf_pre_should_never_read"},
            )
            self._assert_guard_rejection(req, expected_code=exp_code, expected_detail=exp_detail)

    # PY-1C-38: hosted_http_authenticated=True NEVER bypasses PASSWORDLESS_REMOTE_FORBIDDEN (remote IP)
    def test_py_1c_38_hosted_auth_never_bypasses_passwordless_remote_ip(self) -> None:
        for tag, auth_req, hdrs, client_ip, exp_code, exp_detail in self._SHARED_GUARD_MATRIX:
            if not tag.startswith("PY-1C-38"):
                continue
            req = _FakeDashboardRequest(
                headers=hdrs,
                client_host=client_ip,
                auth_required=auth_req,
                hosted_http_authenticated=True,
                body={"pre_auth_key": "hf_pre_should_never_read"},
            )
            self._assert_guard_rejection(req, expected_code=exp_code, expected_detail=exp_detail)

    # PY-1C-39: hosted_http_authenticated=True NEVER bypasses PASSWORDLESS_REMOTE_FORBIDDEN (forwarded)
    def test_py_1c_39_hosted_auth_never_bypasses_passwordless_forwarded_headers(self) -> None:
        for tag, auth_req, hdrs, client_ip, exp_code, exp_detail in self._SHARED_GUARD_MATRIX:
            if not tag.startswith("PY-1C-39"):
                continue
            req = _FakeDashboardRequest(
                headers=hdrs,
                client_host=client_ip,
                auth_required=auth_req,
                hosted_http_authenticated=True,
                body={"pre_auth_key": "hf_pre_should_never_read"},
            )
            self._assert_guard_rejection(req, expected_code=exp_code, expected_detail=exp_detail)

    # PY-1C-40: Stdlib-only 401 (PY-1C-40a), pure read-only GET /status, & bound-home 200 (PY-1C-40b)
    def test_py_1c_40_stdlib_401_readonly_status_and_bound_home_200(self) -> None:
        import types
        from unittest import mock
        from hermes_flux_relay import dashboard_api as dapi
        from hermes_flux_relay import state as state_mod

        # PY-1C-40a: Fallback HTTPException raises status_code=401, detail="Unauthorized" without FastAPI
        fallback_cls = getattr(dapi, "_FallbackHTTPException", None)
        self.assertIsNotNone(fallback_cls, "_FallbackHTTPException must exist for stdlib-only 401")
        unauth_req = _FakeDashboardRequest(
            headers={"host": "127.0.0.1:9119"},
            client_host="127.0.0.1",
            auth_required=True,
            hosted_http_authenticated=None,
            session=None,
        )
        with mock.patch.object(dapi, "HTTPException", fallback_cls):
            with self.assertRaises(fallback_cls) as ctx_401:
                dapi._verify_gateway_auth(unauth_req)
        self.assertEqual(ctx_401.exception.status_code, 401)
        self.assertEqual(ctx_401.exception.detail, "Unauthorized")

        # Pure read-only GET /status + PY-1C-40b bound-home 200 with conflicting sentinels
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            fake_home = root / "user-home"
            (fake_home / ".hermes").mkdir(parents=True)
            (fake_home / ".hermes" / "install_id").write_text("decoy_user_home_99999999\n", encoding="utf-8")

            bound_home = root / "bound-hermes"
            bound_home.mkdir()
            if os.name != "nt":
                os.chmod(bound_home, 0o700)
            (bound_home / "install_id").write_text("real_bound_root_12345678\n", encoding="utf-8")
            if os.name != "nt":
                os.chmod(bound_home / "install_id", 0o600)

            state_parent = root / "unrelated-parent"
            state_dir = state_parent / "relay-state"
            state_dir.mkdir(parents=True)
            (state_parent / "install_id").write_text("decoy_state_parent_88888888\n", encoding="utf-8")

            # GET /status must be strictly read-only (0 files written, 0 keys generated)
            before_get = self._snapshot_dir(state_dir)
            st_req = _FakeDashboardRequest(
                headers={"host": "127.0.0.1:9119"},
                client_host="127.0.0.1",
                auth_required=True,
                session=object(),
            )
            with (
                mock.patch("pathlib.Path.home", return_value=fake_home),
                mock.patch.dict(os.environ, {"HERMES_HOME": str(bound_home)}, clear=False),
            ):
                os.environ.pop("HERMES_GATEWAY_ADDR", None)
                st_code, st_body = dapi.handle_plugin_status_request(st_req, state_dir=state_dir)
            self.assertEqual(st_code, 200)
            self.assertEqual(st_body.get("installId"), "real_bound_root_12345678")
            self.assertEqual(self._snapshot_dir(state_dir), before_get)

            # Unbound importable default returns NO decoy installId and writes 0 bytes
            fake_hc = types.ModuleType("hermes_constants")
            fake_hc.get_hermes_home = lambda: fake_home / ".hermes"  # type: ignore[attr-defined]
            with (
                mock.patch.dict(sys.modules, {"hermes_constants": fake_hc}),
                mock.patch("pathlib.Path.home", return_value=fake_home),
                mock.patch.dict(os.environ, {}, clear=False),
            ):
                os.environ.pop("HERMES_HOME", None)
                os.environ.pop("HERMES_DATA_DIR_SUFFIX", None)
                st_code_u, st_body_u = dapi.handle_plugin_status_request(st_req, state_dir=state_dir)
            self.assertEqual(st_code_u, 200)
            self.assertNotIn("installId", st_body_u)
            self.assertEqual(self._snapshot_dir(state_dir), before_get)

            # PY-1C-40b: valid authenticated in_process loopback POST /enroll -> 200, 0 local HTTP probes
            exchanges: list[dict[str, object]] = []

            def fake_exchange(_url: str, *, method: str = "POST", body=None):
                exchanges.append(dict(body or {}))
                return {
                    "ok": True,
                    "instanceId": "inst_canon_40b",
                    "popManifestB64": "bWFuaWZlc3Q=",
                    "rootPubKeyHex": ROOT_VK_A,
                    "sessionToken": "sess_40b",
                }

            ok_req = _FakeDashboardRequest(
                headers={
                    "host": "127.0.0.1:9119",
                    "x-hermes-flux-enroll": "1",
                    "content-type": "application/json",
                },
                client_host="127.0.0.1",
                auth_required=True,
                session=object(),
                body={"pre_auth_key": "hf_pre_valid_40b"},
            )
            with (
                mock.patch("pathlib.Path.home", return_value=fake_home),
                mock.patch.dict(os.environ, {"HERMES_HOME": str(bound_home)}, clear=False),
                mock.patch.object(state_mod, "probe_gateway_status_typed", side_effect=AssertionError("0 probes allowed")),
            ):
                os.environ.pop("HERMES_GATEWAY_ADDR", None)
                code_ok, body_ok = self._run_enroll_handler(
                    ok_req,
                    state_dir=state_dir,
                    http_json=fake_exchange,
                )
            self.assertEqual(code_ok, 200)
            self.assertEqual(body_ok["instanceId"], "inst_canon_40b")
            self.assertEqual(len(exchanges), 1)
            self.assertEqual(exchanges[0].get("install_id"), "real_bound_root_12345678")
            saved_cfg = load_config(state_dir)
            self.assertEqual(saved_cfg["root_pub_key_hex"], ROOT_VK_A)
            if os.name != "nt":
                self.assertEqual(config_path(state_dir).stat().st_mode & 0o777, 0o600)

            # Error & rebind paths on handle_plugin_enroll_request
            bad_ct_req = _FakeDashboardRequest(
                headers={"host": "127.0.0.1:9119", "x-hermes-flux-enroll": "1", "content-type": "text/plain"},
                client_host="127.0.0.1",
                auth_required=True,
                session=object(),
            )
            c_ct, b_ct = self._run_enroll_handler(bad_ct_req, state_dir=state_dir)
            self.assertEqual((c_ct, b_ct["code"]), (400, "INVALID_CONTENT_TYPE"))

            class _BadJsonReq(_FakeDashboardRequest):
                async def json(self):
                    raise ValueError("broken json")

            c_bj, b_bj = self._run_enroll_handler(
                _BadJsonReq(
                    headers={"host": "127.0.0.1:9119", "x-hermes-flux-enroll": "1", "content-type": "application/json"},
                    client_host="127.0.0.1",
                    auth_required=True,
                    session=object(),
                ),
                state_dir=state_dir,
            )
            self.assertEqual((c_bj, b_bj["code"]), (400, "INVALID_JSON"))

            c_nd, b_nd = self._run_enroll_handler(
                _FakeDashboardRequest(
                    headers={"host": "127.0.0.1:9119", "x-hermes-flux-enroll": "1", "content-type": "application/json"},
                    client_host="127.0.0.1",
                    auth_required=True,
                    session=object(),
                    body=["not-a-dict"],
                ),
                state_dir=state_dir,
            )
            self.assertEqual((c_nd, b_nd["code"]), (400, "INVALID_JSON"))

            # Already enrolled without force_rebind -> 409 carrying instanceId
            with mock.patch.dict(os.environ, {"HERMES_HOME": str(bound_home)}, clear=False):
                c_409, b_409 = self._run_enroll_handler(ok_req, state_dir=state_dir, http_json=fake_exchange)
            self.assertEqual(c_409, 409)
            self.assertEqual(b_409.get("instanceId"), "inst_canon_40b")

            # Rebind with force_rebind=True logs warning & returns 200
            rebind_req = _FakeDashboardRequest(
                headers={"host": "127.0.0.1:9119", "x-hermes-flux-enroll": "1", "content-type": "application/json"},
                client_host="127.0.0.1",
                auth_required=True,
                session=object(),
                body={"pre_auth_key": "hf_pre_rebind_40b", "force_rebind": True},
            )
            with (
                mock.patch.dict(os.environ, {"HERMES_HOME": str(bound_home)}, clear=False),
                self.assertLogs(dapi._logger, level="WARNING"),
            ):
                c_rb, b_rb = self._run_enroll_handler(
                    rebind_req,
                    state_dir=state_dir,
                    http_json=lambda _u, *, method="POST", body=None: {
                        "ok": True,
                        "instanceId": "inst_canon_40b_rebound",
                        "popManifestB64": "bWFuaWZlc3Q=",
                        "rootPubKeyHex": ROOT_VK_A,
                        "sessionToken": "sess_40b_2",
                    },
                )
            self.assertEqual(c_rb, 200)
            self.assertTrue(b_rb.get("rebound"))

            # Unexpected internal error returns 500 with secrets redacted
            with (
                mock.patch.dict(os.environ, {"HERMES_HOME": str(bound_home)}, clear=False),
                mock.patch.object(
                    dapi,
                    "enroll_with_pre_auth_key",
                    side_effect=RuntimeError("boom hf_pre_leak_secret_500"),
                ),
            ):
                c_500, b_500 = self._run_enroll_handler(
                    rebind_req,
                    state_dir=state_dir,
                )
            self.assertEqual(c_500, 500)
            self.assertEqual(b_500["code"], "ENROLL_INTERNAL_ERROR")
            self.assertNotIn("hf_pre_leak_secret_500", b_500["detail"])

    # Independent unchanged-original-router ASGI regression control (touches ZERO Stage 1C extracted names! R2-05)
    def test_original_router_asgi_guard_regression_control(self) -> None:
        from hermes_flux_relay import dashboard_api as dapi

        require_host = os.environ.get("HERMES_REQUIRE_HOST_TESTS") == "1"
        require_upstream_wrapper = os.environ.get("HERMES_REQUIRE_UPSTREAM_HOSTED_ADMISSION") == "1"
        try:
            from fastapi import FastAPI
            from fastapi.testclient import TestClient
        except ImportError:
            if require_host:
                self.fail("FastAPI/httpx TestClient is mandatory in host CI lanes (HERMES_REQUIRE_HOST_TESTS=1)")
            # In stdlib-only minimal env, verify build_dashboard_router fails closed and direct validator covers all 17 rows
            with self.assertRaises(RuntimeError):
                dapi.build_dashboard_router()
            for tag, auth_req, hdrs, client_ip, exp_code, exp_detail in self._SHARED_GUARD_MATRIX:
                self.assertEqual(
                    validate_enroll_security_headers(headers=hdrs, client_host=client_ip, auth_required=auth_req),
                    (403, exp_code, exp_detail),
                    tag,
                )
            return

        try:
            from hermes_cli.plugin_host_http_auth import with_hosted_admission  # type: ignore[import-not-found]
        except ImportError:
            if require_upstream_wrapper:
                self.fail(
                    "hermes_cli.plugin_host_http_auth.with_hosted_admission is mandatory in Hermes host CI lanes "
                    "(HERMES_REQUIRE_UPSTREAM_HOSTED_ADMISSION=1)"
                )

            def with_hosted_admission(app, authenticated):  # type: ignore[misc]
                async def scoped(scope, receive, send):
                    state = dict(scope.get("state") or {})
                    state["hosted_http_authenticated"] = authenticated is True
                    await app({**scope, "state": state}, receive, send)

                return scoped

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            state_dir = root / "orig-router-state"
            save_config(state_dir, {"hostname": "orig-router-sentinel"})
            before = self._snapshot_dir(state_dir)
            exchanges_orig: list[object] = []

            def _make_orig_asgi(*, hosted_flag: bool | None, auth_required: bool | None, session_obj: object | None = None):
                app = FastAPI()
                app.state.auth_required = auth_required
                if session_obj is not None:
                    @app.middleware("http")
                    async def _set_session(request, call_next):
                        request.state.session = session_obj
                        return await call_next(request)

                app.include_router(
                    dapi.build_dashboard_router(
                        state_dir=state_dir,
                        http_json=lambda *a, **kw: (
                            exchanges_orig.append((a, kw)),
                            {
                                "ok": True,
                                "instanceId": "inst_orig_router_200",
                                "popManifestB64": "bWFuaWZlc3Q=",
                                "rootPubKeyHex": ROOT_VK_A,
                            },
                        )[1],
                    ),
                    prefix="/api/plugins/hermes-flux-relay",
                )
                wrapped = with_hosted_admission(app, hosted_flag) if hosted_flag is not None else app
                receive_count = {"n": 0}

                async def _counting_app(scope, receive, send):
                    async def _counted_receive():
                        receive_count["n"] += 1
                        return await receive()

                    await wrapped(scope, _counted_receive, send)

                return _counting_app, receive_count

            # Complete ALL 17 guard-matrix rows on the unchanged original build_dashboard_router()
            for tag, auth_req, hdrs, client_ip, exp_code, exp_detail in self._SHARED_GUARD_MATRIX:
                asgi_app, recv_cnt = _make_orig_asgi(hosted_flag=True, auth_required=auth_req)
                tc = TestClient(asgi_app, client=(client_ip, 50000))
                r = tc.post(
                    "/api/plugins/hermes-flux-relay/enroll",
                    headers=hdrs,
                    json={"pre_auth_key": "hf_pre_orig_rejected"},
                )
                self.assertEqual(r.status_code, 403, f"{tag}: {r.text}")
                self.assertEqual(r.json(), {"ok": False, "code": exp_code, "detail": exp_detail}, tag)
                self.assertEqual(recv_cnt["n"], 0, f"ASGI receive must not be called on {tag}")
                self.assertEqual(len(exchanges_orig), 0, tag)
                self.assertEqual(self._snapshot_dir(state_dir), before, tag)

            # Unauthenticated -> 401; valid authenticated loopback -> 200
            for hosted_val in (None, False):
                asgi_401, _ = _make_orig_asgi(hosted_flag=hosted_val, auth_required=True, session_obj=None)
                tc_401 = TestClient(asgi_401, client=("127.0.0.1", 50000))
                r_401 = tc_401.get("/api/plugins/hermes-flux-relay/status")
                self.assertEqual(r_401.status_code, 401)
                self.assertEqual(r_401.json(), {"detail": "Unauthorized"})

            asgi_200, _ = _make_orig_asgi(hosted_flag=None, auth_required=True, session_obj=object())
            tc_200 = TestClient(asgi_200, client=("127.0.0.1", 50000))
            r_200 = tc_200.post(
                "/api/plugins/hermes-flux-relay/enroll",
                headers={"host": "127.0.0.1:9119", "x-hermes-flux-enroll": "1"},
                json={"pre_auth_key": "hf_pre_orig_200"},
            )
            self.assertEqual(r_200.status_code, 200, r_200.text)
            self.assertEqual(r_200.json()["instanceId"], "inst_orig_router_200")
            self.assertEqual(len(exchanges_orig), 1)

    # PY-1C-41: Mandatory Real FastAPI/Starlette/httpx ASGI Lane — BOTH Mounted Bridges + Upstream with_hosted_admission (D10, D13, R2-05)
    def test_py_1c_41_mandatory_host_fastapi_asgi_both_bridges(self) -> None:
        import importlib.util
        import types
        from unittest import mock

        require_host = os.environ.get("HERMES_REQUIRE_HOST_TESTS") == "1"
        require_upstream_wrapper = os.environ.get("HERMES_REQUIRE_UPSTREAM_HOSTED_ADMISSION") == "1"
        try:
            from fastapi import FastAPI
            from fastapi.testclient import TestClient
        except ImportError:
            if require_host:
                self.fail("FastAPI/httpx TestClient is mandatory in host CI lanes (HERMES_REQUIRE_HOST_TESTS=1)")
            self.skipTest("FastAPI/httpx not installed in stdlib-only environment")

        # Use REAL upstream hermes_cli.plugin_host_http_auth.with_hosted_admission when installed;
        # fail closed when HERMES_REQUIRE_UPSTREAM_HOSTED_ADMISSION=1 (both CI host jobs, D10)!
        try:
            from hermes_cli.plugin_host_http_auth import with_hosted_admission  # type: ignore[import-not-found]
        except ImportError:
            if require_upstream_wrapper:
                self.fail(
                    "hermes_cli.plugin_host_http_auth.with_hosted_admission is mandatory in Hermes host CI lanes "
                    "(HERMES_REQUIRE_UPSTREAM_HOSTED_ADMISSION=1)"
                )

            def with_hosted_admission(app, authenticated):  # type: ignore[misc]
                async def scoped(scope, receive, send):
                    state = dict(scope.get("state") or {})
                    state["hosted_http_authenticated"] = authenticated is True
                    await app({**scope, "state": state}, receive, send)

                return scoped

        from hermes_flux_relay import dashboard_api as dapi

        # 1. Complete ALL unchanged-original-router ASGI assertions BEFORE testing any newly extracted Stage 1C APIs (R2-05)
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            state_dir = root / "asgi-state"
            save_config(state_dir, {"hostname": "asgi-sentinel"})
            before = self._snapshot_dir(state_dir)
            exchanges_asgi: list[object] = []

            def _make_asgi_app(*, hosted_flag: bool | None, auth_required: bool | None, session_obj: object | None = None):
                app = FastAPI()
                app.state.auth_required = auth_required
                if session_obj is not None:
                    @app.middleware("http")
                    async def _set_session(request, call_next):
                        request.state.session = session_obj
                        return await call_next(request)

                app.include_router(
                    dapi.build_dashboard_router(
                        state_dir=state_dir,
                        http_json=lambda *a, **kw: (
                            exchanges_asgi.append((a, kw)),
                            {
                                "ok": True,
                                "instanceId": "inst_asgi_200",
                                "popManifestB64": "bWFuaWZlc3Q=",
                                "rootPubKeyHex": ROOT_VK_A,
                            },
                        )[1],
                    ),
                    prefix="/api/plugins/hermes-flux-relay",
                )
                wrapped = with_hosted_admission(app, hosted_flag) if hosted_flag is not None else app
                receive_count = {"n": 0}

                async def _counting_app(scope, receive, send):
                    async def _counted_receive():
                        receive_count["n"] += 1
                        return await receive()

                    await wrapped(scope, _counted_receive, send)

                return _counting_app, receive_count

            # Replay ALL 17 rows of _SHARED_GUARD_MATRIX through with_hosted_admission(app, True)
            for tag, auth_req, hdrs, client_ip, exp_code, exp_detail in self._SHARED_GUARD_MATRIX:
                asgi_app, recv_cnt = _make_asgi_app(hosted_flag=True, auth_required=auth_req)
                tc = TestClient(asgi_app, client=(client_ip, 50000))
                r = tc.post(
                    "/api/plugins/hermes-flux-relay/enroll",
                    headers=hdrs,
                    json={"pre_auth_key": "hf_pre_rejected"},
                )
                self.assertEqual(r.status_code, 403, f"{tag}: {r.text}")
                self.assertEqual(r.json(), {"ok": False, "code": exp_code, "detail": exp_detail}, tag)
                self.assertEqual(recv_cnt["n"], 0, f"ASGI receive must not be called on {tag}")
                self.assertEqual(len(exchanges_asgi), 0, tag)
                self.assertEqual(self._snapshot_dir(state_dir), before, tag)

            # Replay PY-1C-40a: unauth (hosted absent/False via with_hosted_admission) -> serialized 401
            for hosted_val in (None, False):
                asgi_401, _ = _make_asgi_app(hosted_flag=hosted_val, auth_required=True, session_obj=None)
                tc_401 = TestClient(asgi_401, client=("127.0.0.1", 50000))
                r_401 = tc_401.get("/api/plugins/hermes-flux-relay/status")
                self.assertEqual(r_401.status_code, 401)
                self.assertEqual(r_401.json(), {"detail": "Unauthorized"})

            # Replay PY-1C-40b: valid authenticated loopback -> serialized 200
            asgi_200, _ = _make_asgi_app(hosted_flag=None, auth_required=True, session_obj=object())
            tc_200 = TestClient(asgi_200, client=("127.0.0.1", 50000))
            r_200 = tc_200.post(
                "/api/plugins/hermes-flux-relay/enroll",
                headers={"host": "127.0.0.1:9119", "x-hermes-flux-enroll": "1"},
                json={"pre_auth_key": "hf_pre_asgi_200"},
            )
            self.assertEqual(r_200.status_code, 200, r_200.text)
            self.assertEqual(r_200.json()["instanceId"], "inst_asgi_200")
            self.assertEqual(len(exchanges_asgi), 1)

        # 2. Verify Stage 1C extracted handler & BOTH actual mounted bridges with reported active home EQUAL to platform default (D10)
        if not hasattr(dapi, "handle_plugin_enroll_request"):
            self.fail("handle_plugin_enroll_request missing (Stage 1C required)")

        def _load_bridge_router(bridge_path: Path):
            spec = importlib.util.spec_from_file_location(f"bridge_{bridge_path.parent.parent.name}", str(bridge_path))
            assert spec is not None and spec.loader is not None
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
            return mod.router

        repo_root = Path(__file__).resolve().parent.parent.parent
        checkout_bridge = repo_root / "dashboard" / "api.py"

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            fake_user_home = root / "user-home"
            fake_localappdata = fake_user_home / "AppData" / "Local"
            fake_localappdata.mkdir(parents=True)
            default_host_home = (
                (fake_localappdata / "hermes") if sys.platform == "win32" else (fake_user_home / ".hermes")
            )
            default_host_home.mkdir(parents=True)
            if os.name != "nt":
                os.chmod(default_host_home, 0o700)
            (default_host_home / "install_id").write_text("host_default_bridge_112233\n", encoding="utf-8")
            if os.name != "nt":
                os.chmod(default_host_home / "install_id", 0o600)

            inst_res = install_plugin_dir(hermes_home=default_host_home, enable=False, force=True)
            installed_bridge = Path(inst_res["pluginDir"]) / "dashboard" / "api.py"

            fake_hc = types.ModuleType("hermes_constants")
            fake_hc.get_hermes_home = lambda: default_host_home  # type: ignore[attr-defined]

            # Unbound control (active_host_bound=False) MUST omit installId when home == platform default!
            unbound_state = root / "unbound-control-state"
            unbound_state.mkdir()
            with (
                mock.patch("pathlib.Path.home", return_value=fake_user_home),
                mock.patch.dict(sys.modules, {"hermes_constants": fake_hc}),
                mock.patch.dict(
                    os.environ,
                    {"LOCALAPPDATA": str(fake_localappdata)},
                    clear=False,
                ),
            ):
                os.environ.pop("HERMES_HOME", None)
                os.environ.pop("HERMES_DATA_DIR_SUFFIX", None)
                unbound_st = get_enrollment_status(unbound_state, active_host_bound=False)
                self.assertNotIn("installId", unbound_st, "unbound control must omit platform-default installId")

            for label, bridge_file in (("checkout", checkout_bridge), ("installed", installed_bridge)):
                state_parent = root / f"unrelated_{label}"
                state_dir = state_parent / "state"
                state_dir.mkdir(parents=True)
                (state_parent / "install_id").write_text("decoy_parent_bridge_999999\n", encoding="utf-8")
                before_get = self._snapshot_dir(state_dir)

                exchanges: list[dict[str, object]] = []

                def fake_cp_exchange(_url: str, *, method: str = "POST", body=None, timeout_sec: int = 15):  # noqa: ARG001
                    exchanges.append(dict(body or {}))
                    return {
                        "ok": True,
                        "instanceId": f"inst_bridge_{label}",
                        "popManifestB64": "bWFuaWZlc3Q=",
                        "rootPubKeyHex": ROOT_VK_A,
                        "sessionToken": "sess_bridge",
                    }

                with (
                    mock.patch("pathlib.Path.home", return_value=fake_user_home),
                    mock.patch.dict(sys.modules, {"hermes_constants": fake_hc}),
                    mock.patch.dict(
                        os.environ,
                        {
                            "HERMES_RELAY_STATE_DIR": str(state_dir),
                            "LOCALAPPDATA": str(fake_localappdata),
                        },
                        clear=False,
                    ),
                ):
                    os.environ.pop("HERMES_HOME", None)
                    os.environ.pop("HERMES_DATA_DIR_SUFFIX", None)
                    os.environ.pop("HERMES_GATEWAY_ADDR", None)
                    router = _load_bridge_router(bridge_file)
                    loaded_enr = sys.modules["hermes_flux_relay_dashboard_pkg.enrollment"]
                    loaded_state = sys.modules["hermes_flux_relay_dashboard_pkg.state"]
                    if not hasattr(loaded_state, "probe_gateway_status_typed"):
                        self.fail("loaded_state.probe_gateway_status_typed missing (Stage 1C required)")

                    app = FastAPI()
                    app.state.auth_required = True

                    @app.middleware("http")
                    async def _inject_session(request, call_next):
                        request.state.session = object()
                        return await call_next(request)

                    app.include_router(router, prefix="/api/plugins/hermes-flux-relay")
                    client = TestClient(app)

                    with mock.patch.object(loaded_state, "probe_gateway_status_typed", side_effect=AssertionError("0 probes")):
                        r_get = client.get("/api/plugins/hermes-flux-relay/status")
                        self.assertEqual(r_get.status_code, 200, f"{label}: {r_get.text}")
                        self.assertEqual(r_get.json().get("installId"), "host_default_bridge_112233")
                        self.assertEqual(self._snapshot_dir(state_dir), before_get)

                        with mock.patch.object(loaded_enr, "_default_http_json", side_effect=fake_cp_exchange):
                            r_post = client.post(
                                "/api/plugins/hermes-flux-relay/enroll",
                                headers={"host": "127.0.0.1:9119", "x-hermes-flux-enroll": "1"},
                                json={"pre_auth_key": "hf_pre_bridge_ok"},
                            )
                        self.assertEqual(r_post.status_code, 200, f"{label}: {r_post.text}")
                        self.assertEqual(len(exchanges), 1)
                        self.assertEqual(exchanges[0].get("install_id"), "host_default_bridge_112233")


if __name__ == "__main__":
    unittest.main()
