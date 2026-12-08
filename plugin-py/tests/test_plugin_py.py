import hashlib
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from hermes_flux_relay import SidecarLifecycleManager, register  # noqa: E402
from hermes_flux_relay.bootstrap import (  # noqa: E402
    detect_platform_triple,
    download_sidecar_with_fallback,
    sidecar_asset_name,
    verify_binary_checksum,
    verify_sha256sums_signature,
)
from hermes_flux_relay.cli import redact_secrets, run_cli  # noqa: E402
from hermes_flux_relay.pkce import build_pkce_pop_message, compute_canonical_pkce_challenge, sign_gateway_pop  # noqa: E402
from hermes_flux_relay.state import ensure_gateway_identity, load_config, save_config  # noqa: E402


class PluginPyTests(unittest.TestCase):
    def test_platform_detection_and_asset_name(self) -> None:
        self.assertEqual(detect_platform_triple("Windows", "AMD64"), "x86_64-pc-windows-msvc")
        self.assertEqual(detect_platform_triple("Darwin", "arm64"), "aarch64-apple-darwin")
        self.assertEqual(detect_platform_triple("Linux", "x86_64"), "x86_64-unknown-linux-gnu")
        self.assertEqual(
            sidecar_asset_name("x86_64-pc-windows-msvc"),
            "hermes-flux-relay-sidecar-x86_64-pc-windows-msvc.exe",
        )

    def test_ed25519_sha256sums_sig_and_mirror_fallback(self) -> None:
        sk = Ed25519PrivateKey.generate()
        pk_bytes = sk.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        binary_data = b"fake-sidecar-elf-binary"
        bin_sha = hashlib.sha256(binary_data).hexdigest()
        asset = "hermes-flux-relay-sidecar-x86_64-unknown-linux-gnu"
        sums_bytes = f"{bin_sha}  {asset}\n".encode("utf-8")
        sig_bytes = sk.sign(sums_bytes)

        verify_sha256sums_signature(sums_bytes, sig_bytes, pk_bytes)

        bad_sig = bytearray(sig_bytes)
        bad_sig[0] ^= 0xFF
        with self.assertRaises(ValueError):
            verify_sha256sums_signature(sums_bytes, bytes(bad_sig), pk_bytes)

        with tempfile.TemporaryDirectory() as tmp:
            dest = Path(tmp)

            def fake_fetch(url: str) -> bytes:
                if url.startswith("https://mirror1.invalid"):
                    raise ConnectionError("mirror1 down")
                if url.endswith("/SHA256SUMS"):
                    return sums_bytes
                if url.endswith("/SHA256SUMS.sig"):
                    return sig_bytes
                if url.endswith(f"/{asset}"):
                    return binary_data
                raise FileNotFoundError(url)

            out = download_sidecar_with_fallback(
                dest,
                asset_name=asset,
                mirrors=["https://mirror1.invalid", "https://mirror2.example"],
                ed25519_pub_bytes=pk_bytes,
                fetcher=fake_fetch,
            )
            self.assertTrue(out.exists())
            verify_binary_checksum(out, sums_bytes.decode("utf-8"), asset)

            # Tampered binary fails
            out.write_bytes(b"tampered")
            with self.assertRaises(ValueError):
                verify_binary_checksum(out, sums_bytes.decode("utf-8"), asset)

    def test_pkce_and_pop_match_l1_golden_vectors(self) -> None:
        vec_path = Path(__file__).resolve().parents[2] / "protocol" / "test-vectors" / "vectors-v0.1.0.json"
        v = json.loads(vec_path.read_text(encoding="utf-8"))["pkce_and_pop"]
        gw_pub = bytes.fromhex(v["gw_pub_key_hex"])
        challenge = compute_canonical_pkce_challenge(v["verifier"], gw_pub)
        self.assertEqual(challenge, v["code_challenge"])
        sig = sign_gateway_pop(bytes(32), v["instance_id"], gw_pub, challenge)
        self.assertEqual(len(sig), 64)

    def test_cli_auth_key_stdin_file_unlink_and_redaction(self) -> None:
        self.assertEqual(redact_secrets("token=hf_pre_abc123_XYZ"), "token=[REDACTED]")

        with tempfile.TemporaryDirectory() as tmp:
            key_file = Path(tmp) / "pre.key"
            key_file.write_text("hf_pre_supersecret_999\n", encoding="utf-8")
            out_buf = io.StringIO()
            captured_body = {}

            def fake_http(url: str, method: str = "GET", body=None):
                captured_body["url"] = url
                captured_body["body"] = body
                return {"ok": True, "instanceId": "inst_py_1"}

            rc = run_cli(
                [
                    "--control-plane",
                    "http://127.0.0.1:8787",
                    "up",
                    "--instance-id",
                    "inst_py_1",
                    "--gw-pub-key-hex",
                    "11" * 32,
                    "--gw-identity-pub-key-hex",
                    "22" * 32,
                    "--auth-key-file",
                    str(key_file),
                ],
                stdout=out_buf,
                http_json=fake_http,
            )
            self.assertEqual(rc, 0)
            self.assertFalse(key_file.exists(), "key file must be unlinked immediately")
            self.assertNotIn("hf_pre_supersecret_999", out_buf.getvalue())

        # Refuses missing stdin/file
        with self.assertRaises(ValueError):
            run_cli(
                [
                    "up",
                    "--instance-id",
                    "inst_py_1",
                    "--gw-pub-key-hex",
                    "11" * 32,
                    "--gw-identity-pub-key-hex",
                    "22" * 32,
                ]
            )

    def test_plugin_lifecycle_hooks(self) -> None:
        hooks = {}

        class FakeRegistry:
            def register_hook(self, name: str, fn):
                hooks[name] = fn

        class FakeProc:
            def __init__(self, argv, env=None):
                self.argv = argv
                self.env = env
                self.terminated = False

            def poll(self):
                return 0 if self.terminated else None

            def terminate(self):
                self.terminated = True

            def wait(self, timeout=None):
                return 0

        mgr = SidecarLifecycleManager(popen_fn=FakeProc)
        self.assertIsNotNone(register(FakeRegistry()))
        self.assertIn("gateway:startup", hooks)
        self.assertIn("gateway:shutdown", hooks)

        with tempfile.TemporaryDirectory() as tmp:
            fake_bin = Path(tmp) / "sidecar.exe"
            fake_bin.write_bytes(b"exe")
            proc = mgr.on_gateway_startup({"sidecar_bin": str(fake_bin), "instance_id": "inst_1"})
            self.assertEqual(proc.argv, [str(fake_bin)])
            mgr.on_gateway_shutdown()
            self.assertTrue(proc.terminated)

    def test_state_auto_identity_and_interactive_login_callback(self) -> None:
        import threading
        import urllib.request

        with tempfile.TemporaryDirectory() as tmp:
            sdir = Path(tmp) / "relay-state"
            ident = ensure_gateway_identity(sdir, hostname="gw-test-host")
            self.assertTrue(ident["instance_id"].startswith("inst_"))
            self.assertEqual(len(ident["gw_pub_key_hex"]), 64)
            self.assertEqual(len(ident["gw_identity_pub_key_hex"]), 64)
            # Idempotent reload
            ident2 = ensure_gateway_identity(sdir)
            self.assertEqual(ident["instance_id"], ident2["instance_id"])

            out_buf = io.StringIO()
            token_bodies = []

            def fake_http(url: str, method: str = "GET", body=None, headers=None):
                if url.endswith("/v1/oauth/authorize"):
                    cb_url = f"{body['redirect_uri']}?code=auth_code_999&state={body['state']}"

                    def fire_cb() -> None:
                        with urllib.request.urlopen(cb_url, timeout=5) as r:  # noqa: S310
                            self.assertEqual(r.status, 200)

                    threading.Thread(target=fire_cb, daemon=True).start()
                    return {"requestId": "req_1", "verifyUrl": "/pair?request_id=req_1"}

                if url.endswith("/v1/oauth/token"):
                    token_bodies.append(body)
                    ed_vk = Ed25519PublicKey.from_public_bytes(
                        bytes.fromhex(body["gw_identity_pub_key_hex"])
                    )
                    msg = build_pkce_pop_message(
                        body["instance_id"],
                        bytes.fromhex(body["gw_pub_key_hex"]),
                        compute_canonical_pkce_challenge(
                            body["code_verifier"], bytes.fromhex(body["gw_pub_key_hex"])
                        ),
                    )
                    ed_vk.verify(bytes.fromhex(body["pop_signature_hex"]), msg)
                    return {
                        "ok": True,
                        "instanceId": body["instance_id"],
                        "rootPubKeyHex": "aa" * 32,
                        "popManifestB64": "AQID",
                        "sessionToken": "sess_gw_secret",
                    }
                raise AssertionError(f"Unexpected URL: {url}")

            rc = run_cli(
                [
                    "--control-plane",
                    "https://cloud.hermesflux.com",
                    "--state-dir",
                    str(sdir),
                    "login",
                    "--no-browser",
                    "--timeout",
                    "10",
                ],
                stdout=out_buf,
                http_json=fake_http,
            )
            self.assertEqual(rc, 0)
            self.assertEqual(len(token_bodies), 1)
            self.assertNotIn("sess_gw_secret", out_buf.getvalue())
            saved = load_config(sdir)
            self.assertEqual(saved["control_plane_url"], "https://cloud.hermesflux.com")
            self.assertEqual(saved["session_token"], "sess_gw_secret")
            self.assertEqual(saved["pop_manifest_b64"], "AQID")

            # devices uses saved Bearer session_token
            seen_headers = {}

            def fake_devices(url: str, method: str = "GET", body=None, headers=None):
                seen_headers.update(headers or {})
                return {"devices": []}

            rc_dev = run_cli(["--state-dir", str(sdir), "devices"], stdout=io.StringIO(), http_json=fake_devices)
            self.assertEqual(rc_dev, 0)
            self.assertEqual(seen_headers.get("Authorization"), "Bearer sess_gw_secret")

            # SidecarLifecycleManager loads saved config into child env
            captured_env = {}

            class FakeProc2:
                def __init__(self, argv, env=None):
                    captured_env.update(env or {})
                    self.terminated = False

                def poll(self):
                    return None

                def terminate(self):
                    self.terminated = True

                def wait(self, timeout=None):
                    return 0

            fake_bin = Path(tmp) / "sidecar.exe"
            fake_bin.write_bytes(b"exe")
            mgr = SidecarLifecycleManager(popen_fn=FakeProc2)
            mgr.on_gateway_startup({"sidecar_bin": str(fake_bin), "state_dir": str(sdir)})
            self.assertEqual(captured_env.get("HERMES_RELAY_INSTANCE_ID"), ident["instance_id"])
            self.assertEqual(captured_env.get("HERMES_RELAY_GATEWAY_TOKEN"), "sess_gw_secret")
            self.assertEqual(captured_env.get("HERMES_RELAY_CONTROL_PLANE_URL"), "https://cloud.hermesflux.com")

            # Mismatched rootPubKeyHex on subsequent up/login is rejected
            def fake_rogue_up(url: str, method: str = "GET", body=None, headers=None):
                return {
                    "ok": True,
                    "instanceId": ident["instance_id"],
                    "rootPubKeyHex": "bb" * 32,
                    "popManifestB64": "AQID",
                }

            with self.assertRaises(ValueError):
                run_cli(
                    [
                        "--control-plane",
                        "https://cloud.hermesflux.com",
                        "--state-dir",
                        str(sdir),
                        "up",
                        "--auth-key-stdin",
                    ],
                    stdin=io.StringIO("hf_pre_test\n"),
                    stdout=io.StringIO(),
                    http_json=fake_rogue_up,
                )

            with self.assertRaises(ValueError):
                run_cli(
                    [
                        "--control-plane",
                        "https://cloud.hermesflux.com",
                        "--state-dir",
                        str(sdir),
                        "up",
                        "--auth-key-stdin",
                    ],
                    stdin=io.StringIO("hf_pre_test\n"),
                    stdout=io.StringIO(),
                    http_json=lambda *a, **kw: {"ok": True, "rootPubKeyHex": "not-hex", "popManifestB64": "AQID"},
                )


if __name__ == "__main__":
    unittest.main()
