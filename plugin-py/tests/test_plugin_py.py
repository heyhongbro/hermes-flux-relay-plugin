import hashlib
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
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
from hermes_flux_relay.pkce import compute_canonical_pkce_challenge, sign_gateway_pop  # noqa: E402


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


if __name__ == "__main__":
    unittest.main()
