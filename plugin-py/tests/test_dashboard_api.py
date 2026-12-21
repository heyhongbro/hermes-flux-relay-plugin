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


if __name__ == "__main__":
    unittest.main()
