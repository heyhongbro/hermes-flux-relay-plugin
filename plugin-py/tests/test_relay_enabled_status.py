import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from hermes_flux_relay.cli import run_cli
from hermes_flux_relay.enrollment import enroll_with_pre_auth_key, get_enrollment_status


class TestRelayEnabledStatus(unittest.TestCase):
    def test_enroll_and_status_persist_relay_enabled_and_quota(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            state_dir = Path(tmp) / "state"
            state_dir.mkdir(parents=True, exist_ok=True)
            root_pk = "aa" * 32

            def fake_http(_url: str, *, method: str = "POST", body=None, headers=None):  # noqa: ANN001
                return {
                    "ok": True,
                    "instanceId": "inst_paused_1",
                    "popManifestB64": "bWFuaWZlc3Q=",
                    "rootPubKeyHex": root_pk,
                    "sessionToken": "sess_1",
                    "gatewayToken": "hf_gw_1",
                    "relayEnabled": False,
                    "relayQuota": {"limit": 2, "admittedCount": 2},
                }

            res = enroll_with_pre_auth_key(
                "hf_pre_test_123456",
                state_dir=state_dir,
                control_plane_url="http://127.0.0.1:18787",
                http_json=fake_http,
            )
            self.assertIs(res["relayEnabled"], False)
            self.assertEqual(res["relayQuota"], {"limit": 2, "admittedCount": 2})

            status = get_enrollment_status(state_dir)
            self.assertIs(status["enrolled"], True)
            self.assertIs(status["relayEnabled"], False)
            self.assertEqual(status["relayQuota"], {"limit": 2, "admittedCount": 2})

            out = io.StringIO()
            rc = run_cli(["--state-dir", str(state_dir), "status"], stdout=out)
            self.assertEqual(rc, 0)
            payload = json.loads(out.getvalue())
            self.assertIs(payload["relayEnabled"], False)
            self.assertEqual(payload["relayQuota"], {"limit": 2, "admittedCount": 2})

    def test_cli_up_outputs_standby_notice_when_paused(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            state_dir = Path(tmp) / "state"
            state_dir.mkdir(parents=True, exist_ok=True)
            root_pk = "bb" * 32

            def fake_http(_url: str, *, method: str = "POST", body=None, headers=None):  # noqa: ANN001
                return {
                    "ok": True,
                    "instanceId": "inst_up_paused",
                    "popManifestB64": "bWFuaWZlc3Q=",
                    "rootPubKeyHex": root_pk,
                    "gatewayToken": "hf_gw_2",
                    "relayEnabled": False,
                    "relayQuota": {"limit": 2, "admittedCount": 2},
                }

            out = io.StringIO()
            err = io.StringIO()
            with (
                mock.patch("hermes_flux_relay.cli.discover_gateway_addr", return_value="127.0.0.1:9119"),
                mock.patch("hermes_flux_relay.cli.probe_gateway_install_id", return_value="install_up_1"),
                mock.patch("sys.stderr", err),
            ):
                rc = run_cli(
                    [
                        "--state-dir",
                        str(state_dir),
                        "--control-plane",
                        "http://127.0.0.1:18787",
                        "up",
                        "--auth-key-stdin",
                        "--no-install-plugin",
                    ],
                    stdin=io.StringIO("hf_pre_up_key\n"),
                    stdout=out,
                    http_json=fake_http,
                )
            self.assertEqual(rc, 0)
            payload = json.loads(out.getvalue())
            self.assertIs(payload["relayEnabled"], False)
            self.assertEqual(payload["relayQuota"], {"limit": 2, "admittedCount": 2})
            self.assertIn("standby", err.getvalue().lower())

    def test_cli_login_persists_relay_enabled_and_clears_stale_quota(self) -> None:
        import threading
        import urllib.request

        from hermes_flux_relay.state import load_config

        with tempfile.TemporaryDirectory() as tmp:
            state_dir = Path(tmp) / "state"
            state_dir.mkdir(parents=True, exist_ok=True)
            root_pk = "cc" * 32

            def run_login(token_response: dict) -> tuple[int, dict, str]:
                out = io.StringIO()
                err = io.StringIO()

                def fake_http(url: str, *, method: str = "POST", body=None, headers=None):  # noqa: ANN001
                    if url.endswith("/v1/oauth/authorize"):
                        cb_url = f"{body['redirect_uri']}?code=auth_code_1&state={body['state']}"

                        def fire_cb() -> None:
                            with urllib.request.urlopen(cb_url, timeout=5) as resp:  # noqa: S310
                                self.assertEqual(resp.status, 200)

                        threading.Thread(target=fire_cb, daemon=True).start()
                        return {"requestId": "req_login_1", "verifyUrl": "/pair?request_id=req_login_1"}
                    if url.endswith("/v1/oauth/token"):
                        return token_response
                    raise AssertionError(f"Unexpected URL: {url}")

                with mock.patch("sys.stderr", err):
                    rc = run_cli(
                        [
                            "--state-dir",
                            str(state_dir),
                            "--control-plane",
                            "http://127.0.0.1:18787",
                            "login",
                            "--gateway-addr",
                            "127.0.0.1:9119",
                            "--no-browser",
                            "--timeout",
                            "10",
                        ],
                        stdout=out,
                        http_json=fake_http,
                    )
                return rc, json.loads(out.getvalue()), err.getvalue()

            rc1, payload1, err1 = run_login(
                {
                    "ok": True,
                    "instanceId": "inst_login_paused",
                    "popManifestB64": "bWFuaWZlc3Q=",
                    "rootPubKeyHex": root_pk,
                    "sessionToken": "sess_pkce_1",
                    "gatewayToken": "hf_gw_pkce_1",
                    "relayEnabled": False,
                    "relayQuota": {"limit": 2, "admittedCount": 2},
                }
            )
            self.assertEqual(rc1, 0)
            self.assertIs(payload1["relayEnabled"], False)
            self.assertEqual(payload1["relayQuota"], {"limit": 2, "admittedCount": 2})
            self.assertIn("standby", err1.lower())
            saved1 = load_config(state_dir)
            self.assertEqual(saved1["session_token"], "sess_pkce_1")
            self.assertEqual(saved1["gateway_token"], "hf_gw_pkce_1")
            self.assertEqual(saved1["relay_quota"], {"limit": 2, "admittedCount": 2})

            # Second login omits relayEnabled & relayQuota -> defaults True and pops stale relay_quota
            rc2, payload2, err2 = run_login(
                {
                    "ok": True,
                    "instanceId": "inst_login_paused",
                    "popManifestB64": "bWFuaWZlc3Q=",
                    "rootPubKeyHex": root_pk,
                }
            )
            self.assertEqual(rc2, 0)
            self.assertIs(payload2["relayEnabled"], True)
            self.assertNotIn("relayQuota", payload2)
            self.assertNotIn("standby", err2.lower())
            saved2 = load_config(state_dir)
            self.assertIs(saved2["relay_enabled"], True)
            self.assertNotIn("relay_quota", saved2)


if __name__ == "__main__":
    unittest.main()
