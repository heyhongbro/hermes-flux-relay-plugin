import hashlib
import io
import json
import os
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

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
from hermes_flux_relay.cli import build_parser, main, redact_secrets, run_cli  # noqa: E402
from hermes_flux_relay.pkce import build_pkce_pop_message, compute_canonical_pkce_challenge, sign_gateway_pop  # noqa: E402
from hermes_flux_relay.state import ensure_gateway_identity, load_config, save_config, validate_loopback_gateway_addr  # noqa: E402


class PluginPyTests(unittest.TestCase):
    def test_platform_detection_and_asset_name(self) -> None:
        self.assertEqual(detect_platform_triple("Windows", "AMD64"), "x86_64-pc-windows-msvc")
        self.assertEqual(detect_platform_triple("Darwin", "arm64"), "aarch64-apple-darwin")
        self.assertEqual(detect_platform_triple("Linux", "x86_64"), "x86_64-unknown-linux-musl")
        self.assertEqual(
            sidecar_asset_name("x86_64-pc-windows-msvc"),
            "hermes-flux-relay-sidecar-x86_64-pc-windows-msvc.exe",
        )

    def test_ed25519_sha256sums_sig_and_mirror_fallback(self) -> None:
        sk = Ed25519PrivateKey.generate()
        pk_bytes = sk.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        binary_data = b"fake-sidecar-elf-binary"
        bin_sha = hashlib.sha256(binary_data).hexdigest()
        asset = "hermes-flux-relay-sidecar-x86_64-unknown-linux-musl"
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
                pinned_checksums={asset: bin_sha},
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
                    "--gateway-addr",
                    "127.0.0.1:9119",
                    "--no-install-plugin",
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
                    "--gateway-addr",
                    "127.0.0.1:9119",
                ]
            )

    def test_plugin_lifecycle_hooks(self) -> None:
        platforms = {}
        hooks = {}
        unload_cbs = []

        class FakeRegistry:
            def register_platform(self, name: str, **kwargs):
                platforms[name] = kwargs

            def register_hook(self, name: str, fn):
                hooks[name] = fn

            def on_unload(self, cb):
                unload_cbs.append(cb)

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
        self.assertIn("flux_relay", platforms)
        self.assertEqual(hooks, {})
        self.assertEqual(len(unload_cbs), 1)

        with tempfile.TemporaryDirectory() as tmp:
            fake_bin = Path(tmp) / "sidecar.exe"
            fake_bin.write_bytes(b"exe")
            proc = mgr.on_gateway_startup({"sidecar_bin": str(fake_bin), "instance_id": "inst_1", "state_dir": tmp})
            self.assertIsNotNone(proc)
            self.assertEqual(proc.argv, [str(fake_bin)])
            mgr.on_gateway_shutdown()
            self.assertTrue(proc.terminated)

    def test_state_dir_hermes_home_and_stable_install_id_identity(self) -> None:
        from hermes_flux_relay.state import (
            PLUGIN_VERSION,
            default_state_dir,
            derive_stable_instance_id,
            probe_gateway_install_id,
        )
        from hermes_flux_relay.bootstrap import resolve_sidecar_binary, sidecar_asset_name

        with tempfile.TemporaryDirectory() as tmp:
            home_dir = Path(tmp) / "home"
            hermes_dir = Path(tmp) / "hermes-home"
            home_dir.mkdir()
            hermes_dir.mkdir()

            with mock.patch("pathlib.Path.home", return_value=home_dir):
                with mock.patch.dict(os.environ, {"HERMES_HOME": str(hermes_dir)}, clear=False):
                    os.environ.pop("HERMES_RELAY_STATE_DIR", None)
                    self.assertEqual(default_state_dir(), hermes_dir / "relay")

                    # Legacy ~/.hermes-flux-relay/config.json is preserved if present
                    legacy_cfg = home_dir / ".hermes-flux-relay" / "config.json"
                    legacy_cfg.parent.mkdir(parents=True)
                    legacy_cfg.write_text('{"instance_id": "inst_old"}\n', encoding="utf-8")
                    self.assertEqual(default_state_dir(), legacy_cfg.parent)
                    legacy_cfg.unlink()

                    # Versioned sidecar binary cache resolves under HERMES_HOME/relay/bin/v<PLUGIN_VERSION>
                    ver_dir = hermes_dir / "relay" / "bin" / f"v{PLUGIN_VERSION}"
                    ver_dir.mkdir(parents=True)
                    asset_name = sidecar_asset_name()
                    cached_bin = ver_dir / asset_name
                    cached_bin.write_bytes(b"v013")
                    from hermes_flux_relay.bootstrap import PINNED_SIDECAR_SHA256
                    with mock.patch.dict(
                        PINNED_SIDECAR_SHA256,
                        {asset_name: hashlib.sha256(b"v013").hexdigest()},
                        clear=False,
                    ):
                        self.assertEqual(resolve_sidecar_binary(), cached_bin)

            # probe_gateway_install_id rejects non-loopback SSRF addresses
            with self.assertRaises(ValueError):
                probe_gateway_install_id("10.0.0.5:9119")

            # Deterministic instance_id binds install_id + gw_pub_key_hex cleanly
            sdir = Path(tmp) / "probe-state"
            ident = ensure_gateway_identity(
                sdir,
                gateway_addr="127.0.0.1:9119",
                probe_fn=lambda _addr: "a5d2a25e8178454589c37ca450b8b66f",
            )
            expected = derive_stable_instance_id("a5d2a25e8178454589c37ca450b8b66f", ident["gw_pub_key_hex"])
            self.assertEqual(ident["instance_id"], expected)
            self.assertEqual(ident["gateway_install_id"], "a5d2a25e8178454589c37ca450b8b66f")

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
                    "--gateway-addr",
                    "127.0.0.1:9119",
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
            self.assertEqual(saved["control_plane_url"], "https://broker.hermesflux.com")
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
            with mock.patch("hermes_flux_relay.state.probe_gateway_status", return_value={"version": "1.0.0", "gateway_running": True}):
                mgr.on_gateway_startup({"sidecar_bin": str(fake_bin), "state_dir": str(sdir)})
            self.assertEqual(captured_env.get("HERMES_RELAY_INSTANCE_ID"), ident["instance_id"])
            self.assertEqual(captured_env.get("HERMES_RELAY_GATEWAY_TOKEN"), "sess_gw_secret")
            self.assertEqual(captured_env.get("HERMES_RELAY_CONTROL_PLANE_URL"), "https://broker.hermesflux.com")
            self.assertEqual(captured_env.get("HERMES_GATEWAY_ADDR"), "127.0.0.1:9119")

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
                        "--gateway-addr",
                        "127.0.0.1:9119",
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
                        "--gateway-addr",
                        "127.0.0.1:9119",
                    ],
                    stdin=io.StringIO("hf_pre_test\n"),
                    stdout=io.StringIO(),
                    http_json=lambda *a, **kw: {"ok": True, "rootPubKeyHex": "not-hex", "popManifestB64": "AQID"},
                )

    def test_default_gateway_port_9119_and_loopback_guard(self) -> None:
        old_env = os.environ.pop("HERMES_GATEWAY_ADDR", None)
        try:
            parser = build_parser()
            self.assertIsNone(parser.parse_args(["serve"]).gateway_addr)
            self.assertIsNone(parser.parse_args(["up", "--auth-key-stdin"]).gateway_addr)
            self.assertIsNone(parser.parse_args(["login"]).gateway_addr)
            self.assertEqual(
                parser.parse_args(["up", "--auth-key-stdin", "--gateway-addr", "[::1]:9333"]).gateway_addr,
                "[::1]:9333",
            )
        finally:
            if old_env is not None:
                os.environ["HERMES_GATEWAY_ADDR"] = old_env
            else:
                os.environ.pop("HERMES_GATEWAY_ADDR", None)

        self.assertEqual(validate_loopback_gateway_addr("127.0.0.1:9119"), "127.0.0.1:9119")
        self.assertEqual(validate_loopback_gateway_addr("[::1]:9119"), "[::1]:9119")
        with self.assertRaises(ValueError):
            validate_loopback_gateway_addr("10.0.0.5:9119")
        with self.assertRaises(ValueError):
            validate_loopback_gateway_addr("0.0.0.0:9119")

    def test_up_auth_key_stdin_ready_for_serve_and_start_mocked_popen(self) -> None:
        self.assertEqual(
            redact_secrets("Bearer tok_abc.123 hf_pre_secret_99"),
            "[REDACTED] [REDACTED]",
        )
        with tempfile.TemporaryDirectory() as tmp:
            sdir = Path(tmp) / "state"
            fake_bin = Path(tmp) / "sidecar.exe"
            fake_bin.write_bytes(b"exe")

            def fake_exchange(url: str, method: str = "GET", body=None, headers=None):
                return {
                    "ok": True,
                    "instanceId": body["instance_id"],
                    "rootPubKeyHex": "aa" * 32,
                    "popManifestB64": "AQID",
                    "sessionToken": "sess_up_secret_123",
                }

            # Without --start: non-blocking, no Popen, outputs gatewayAddr + readyForServe
            out_no_start = io.StringIO()
            with mock.patch.dict(os.environ, {"HERMES_HOME": str(Path(tmp) / "no-hermes")}, clear=False):
                with mock.patch("subprocess.Popen") as popen_mock:
                    rc = run_cli(
                        [
                            "--control-plane",
                            "https://cloud.hermesflux.com",
                            "--state-dir",
                            str(sdir),
                            "up",
                            "--auth-key-stdin",
                            "--gateway-addr",
                            "127.0.0.1:9119",
                        ],
                        stdin=io.StringIO("hf_pre_secret_nonstart\n"),
                        stdout=out_no_start,
                        http_json=fake_exchange,
                    )
                    self.assertEqual(rc, 0)
                    popen_mock.assert_not_called()

            parsed_no_start = json.loads(out_no_start.getvalue())
            self.assertTrue(parsed_no_start["ok"])
            self.assertEqual(parsed_no_start["gatewayAddr"], "127.0.0.1:9119")
            self.assertTrue(parsed_no_start["readyForServe"])
            self.assertNotIn("hf_pre_secret_nonstart", out_no_start.getvalue())
            self.assertNotIn("sess_up_secret_123", out_no_start.getvalue())

            # With --start: spawns sidecar via Popen with HERMES_GATEWAY_ADDR=127.0.0.1:9119
            spawned = []

            class MockProc:
                def __init__(self, argv, env=None):
                    self.pid = 4242
                    self.argv = argv
                    self.env = env or {}
                    spawned.append(self)

            out_start = io.StringIO()
            with mock.patch.dict(os.environ, {"HERMES_HOME": str(Path(tmp) / "no-hermes")}, clear=False):
                with mock.patch("subprocess.Popen", side_effect=MockProc) as popen_mock:
                    rc_start = run_cli(
                        [
                            "--control-plane",
                            "https://cloud.hermesflux.com",
                            "--state-dir",
                            str(sdir),
                            "up",
                            "--auth-key-stdin",
                            "--gateway-addr",
                            "127.0.0.1:9119",
                            "--start",
                            "--sidecar-bin",
                            str(fake_bin),
                        ],
                        stdin=io.StringIO("hf_pre_secret_start\n"),
                        stdout=out_start,
                        http_json=fake_exchange,
                    )
                    self.assertEqual(rc_start, 0)
                    self.assertEqual(popen_mock.call_count, 1)

            self.assertEqual(len(spawned), 1)
            self.assertEqual(spawned[0].argv, [str(fake_bin)])
            self.assertEqual(spawned[0].env.get("HERMES_GATEWAY_ADDR"), "127.0.0.1:9119")
            self.assertEqual(spawned[0].env.get("HERMES_RELAY_POP_MANIFEST_B64"), "AQID")
            self.assertEqual(spawned[0].env.get("HERMES_RELAY_GATEWAY_TOKEN"), "sess_up_secret_123")

            parsed_start = json.loads(out_start.getvalue())
            self.assertTrue(parsed_start["readyForServe"])
            self.assertTrue(parsed_start["started"])
            self.assertEqual(parsed_start["pid"], 4242)
            self.assertEqual(parsed_start["gatewayAddr"], "127.0.0.1:9119")
            self.assertNotIn("hf_pre_secret_start", out_start.getvalue())
            self.assertNotIn("sess_up_secret_123", out_start.getvalue())

    def test_lifecycle_reload_if_configured_after_up_enrollment(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            sdir = Path(tmp) / "state"
            fake_bin = Path(tmp) / "sidecar.exe"
            fake_bin.write_bytes(b"exe")
            spawned = []

            class FakeProc:
                def __init__(self, argv, env=None):
                    self.argv = argv
                    self.env = env or {}
                    self.terminated = False
                    spawned.append(self)

                def poll(self):
                    return 0 if self.terminated else None

                def terminate(self):
                    self.terminated = True

                def wait(self, timeout=None):
                    return 0

            mgr = SidecarLifecycleManager(popen_fn=FakeProc)
            # Unenrolled startup without sidecar_bin does not download or spawn
            self.assertIsNone(mgr.on_gateway_startup({"state_dir": str(sdir)}))
            self.assertIsNone(mgr.process)

            # Unenrolled startup with sidecar_bin (no instance_id yet) stores ctx and defers spawn
            self.assertIsNone(mgr.on_gateway_startup({"state_dir": str(sdir), "sidecar_bin": str(fake_bin)}))
            self.assertFalse(mgr.config_changed())
            self.assertIsNone(mgr.reload_if_configured())
            self.assertEqual(len(spawned), 0)

            # Enroll via `up --auth-key-stdin`
            rc = run_cli(
                [
                    "--control-plane",
                    "https://cloud.hermesflux.com",
                    "--state-dir",
                    str(sdir),
                    "up",
                    "--instance-id",
                    "inst_auto_1",
                    "--auth-key-stdin",
                    "--gateway-addr",
                    "127.0.0.1:9119",
                    "--no-install-plugin",
                ],
                stdin=io.StringIO("hf_pre_auto_online\n"),
                stdout=io.StringIO(),
                http_json=lambda *a, **kw: {
                    "ok": True,
                    "instanceId": "inst_auto_1",
                    "rootPubKeyHex": "aa" * 32,
                    "popManifestB64": "AQID",
                    "sessionToken": "sess_auto_1",
                },
            )
            self.assertEqual(rc, 0)
            self.assertTrue(mgr.config_changed())

            mgr.check_config_and_reload = mgr.check_config_and_reload
            with mock.patch("hermes_flux_relay.state.probe_gateway_status", return_value={"version": "1.0.0", "gateway_running": True}):
                proc = mgr.check_config_and_reload()
            self.assertIsNotNone(proc)
            self.assertEqual(len(spawned), 1)
            self.assertEqual(spawned[0].env.get("HERMES_GATEWAY_ADDR"), "127.0.0.1:9119")
            self.assertEqual(spawned[0].env.get("HERMES_RELAY_INSTANCE_ID"), "inst_auto_1")
            self.assertEqual(spawned[0].env.get("HERMES_RELAY_POP_MANIFEST_B64"), "AQID")

            # Idempotent reload does not spawn a second sidecar
            self.assertIs(mgr.reload_if_configured(), proc)
            self.assertEqual(len(spawned), 1)

            mgr.on_gateway_shutdown()
            self.assertTrue(spawned[0].terminated)

    def test_bootstrap_env_mirrors_precedence_and_fallback(self) -> None:
        from hermes_flux_relay.bootstrap import (
            DEFAULT_MIRRORS,
            download_sidecar_with_fallback,
            resolve_mirrors,
        )
        self.assertEqual(len(DEFAULT_MIRRORS), 2)
        self.assertTrue(DEFAULT_MIRRORS[0].startswith("https://www.hermesflux.com/releases/relay/v"))
        self.assertTrue(DEFAULT_MIRRORS[1].startswith("https://github.com/heyhongbro/hermes-flux-relay-plugin/releases/download/v"))
        self.assertFalse(any("/latest" in m for m in DEFAULT_MIRRORS))
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
        import hashlib

        sk = Ed25519PrivateKey.generate()
        pk = sk.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        bin_bytes = b"fake-sidecar-binary"
        asset = "hermes-flux-relay-sidecar-x86_64-unknown-linux-musl"
        sums_bytes = f"{hashlib.sha256(bin_bytes).hexdigest()}  {asset}\n".encode("utf-8")
        sig_bytes = sk.sign(sums_bytes)

        with mock.patch.dict(os.environ, {"HERMES_RELAY_MIRRORS": "https://mirror1.example.invalid/relay, https://mirror2.example.com/"}, clear=False):
            mirrors = resolve_mirrors()
            self.assertEqual(mirrors[0], "https://mirror1.example.invalid/relay")
            self.assertEqual(mirrors[1], "https://mirror2.example.com")

            seen_urls = []

            def fake_fetch(url: str) -> bytes:
                seen_urls.append(url)
                if url.startswith("https://mirror1.example.invalid/"):
                    raise RuntimeError("mirror1 timeout")
                if url.endswith("/SHA256SUMS"):
                    return sums_bytes
                if url.endswith("/SHA256SUMS.sig"):
                    return sig_bytes
                if url.endswith(f"/{asset}"):
                    return bin_bytes
                raise AssertionError(f"unexpected url: {url}")

            with tempfile.TemporaryDirectory() as tmp:
                out = download_sidecar_with_fallback(
                    Path(tmp),
                    asset_name=asset,
                    ed25519_pub_bytes=pk,
                    pinned_checksums={asset: hashlib.sha256(bin_bytes).hexdigest()},
                    fetcher=fake_fetch,
                )
                self.assertEqual(out.read_bytes(), bin_bytes)
                self.assertTrue(seen_urls[0].startswith("https://mirror1.example.invalid/relay/"))
                self.assertTrue(any(u.startswith("https://mirror2.example.com/") for u in seen_urls))

    def test_cli_main_formats_clean_errors_without_traceback(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            stderr = io.StringIO()
            with mock.patch("sys.stderr", stderr):
                rc = main(["--state-dir", tmp, "serve"])
            self.assertEqual(rc, 1)
            err_out = stderr.getvalue()
            self.assertTrue(err_out.startswith("Error: Relay gateway not enrolled yet"))
            self.assertNotIn("Traceback", err_out)

    def test_pyproject_entrypoint_and_plugin_yaml_parity(self) -> None:
        import tomllib

        repo_root = Path(__file__).resolve().parents[2]
        py_root = repo_root / "plugin-py"
        data = tomllib.loads((py_root / "pyproject.toml").read_text(encoding="utf-8"))
        eps = data["project"]["entry-points"]["hermes_agent.plugins"]
        self.assertEqual(eps["hermes-flux-relay"], "hermes_flux_relay:register")
        self.assertIn("plugin.yaml", data["tool"]["setuptools"]["package-data"]["hermes_flux_relay"])
        self.assertIn("cryptography>=42.0.0,<60.0.0", data["project"]["dependencies"])

        root_yaml = (repo_root / "plugin.yaml").read_text(encoding="utf-8")
        py_yaml = (py_root / "plugin.yaml").read_text(encoding="utf-8")
        pkg_yaml = (py_root / "hermes_flux_relay" / "plugin.yaml").read_text(encoding="utf-8")
        self.assertEqual(root_yaml, py_yaml)
        self.assertEqual(root_yaml, pkg_yaml)
        self.assertIn('version: "0.1.18"', root_yaml)
        self.assertIn('"cryptography>=42.0.0,<60.0.0"', root_yaml)
        self.assertNotIn("entry_point:", root_yaml)
        self.assertIn("name: HERMES_RELAY_CONTROL_PLANE_URL", root_yaml)
        self.assertNotIn("name: HERMES_RELAY_CONTROL_PLANE\n", root_yaml)
        self.assertNotIn("name: HERMES_RELAY_CONTROL_PLANE\r\n", root_yaml)

    def test_control_plane_env_precedence_and_native_hermes_cli_command(self) -> None:
        import argparse
        import importlib.util

        old_url = os.environ.pop("HERMES_RELAY_CONTROL_PLANE_URL", None)
        old_legacy = os.environ.pop("HERMES_RELAY_CONTROL_PLANE", None)
        try:
            with mock.patch.dict(os.environ, {"HERMES_RELAY_CONTROL_PLANE": "https://legacy.example"}, clear=False):
                self.assertEqual(build_parser().parse_args(["status"]).control_plane, "https://legacy.example")
            with mock.patch.dict(
                os.environ,
                {
                    "HERMES_RELAY_CONTROL_PLANE": "https://legacy.example",
                    "HERMES_RELAY_CONTROL_PLANE_URL": "https://canonical.example",
                },
                clear=False,
            ):
                self.assertEqual(build_parser().parse_args(["status"]).control_plane, "https://canonical.example")
        finally:
            if old_url is not None:
                os.environ["HERMES_RELAY_CONTROL_PLANE_URL"] = old_url
            else:
                os.environ.pop("HERMES_RELAY_CONTROL_PLANE_URL", None)
            if old_legacy is not None:
                os.environ["HERMES_RELAY_CONTROL_PLANE"] = old_legacy
            else:
                os.environ.pop("HERMES_RELAY_CONTROL_PLANE", None)

        repo_root = Path(__file__).resolve().parents[2]
        spec = importlib.util.spec_from_file_location(
            "hermes_flux_relay_repo_root_test",
            str(repo_root / "__init__.py"),
            submodule_search_locations=[str(repo_root)],
        )
        mod = importlib.util.module_from_spec(spec)
        assert spec is not None and spec.loader is not None
        sys.modules[spec.name] = mod
        try:
            spec.loader.exec_module(mod)
            self.assertTrue(callable(getattr(mod, "register", None)))
            self.assertTrue(hasattr(mod, "SidecarLifecycleManager"))

            platforms = {}
            cli_cmds = {}

            class FullRegistry:
                def register_platform(self, **kwargs):
                    platforms[kwargs["name"]] = kwargs

                def register_cli_command(self, **kwargs):
                    cli_cmds[kwargs["name"]] = kwargs

                def on_unload(self, _cb):
                    pass

            mgr = mod.register(FullRegistry())
            try:
                self.assertIn("flux_relay", platforms)
                self.assertIn("dashboard_description", platforms["flux_relay"])
                self.assertIn("docs_url", platforms["flux_relay"])
                self.assertIn("install_hint", platforms["flux_relay"])
                self.assertIn("relay", cli_cmds)

                top = argparse.ArgumentParser(prog="hermes")
                top_subs = top.add_subparsers(dest="command", required=True)
                relay_sub = top_subs.add_parser("relay", help=cli_cmds["relay"]["help"])
                cli_cmds["relay"]["setup_fn"](relay_sub)

                with tempfile.TemporaryDirectory() as tmp:
                    parsed = top.parse_args(["relay", "--state-dir", tmp, "status"])
                    self.assertEqual(parsed.command, "relay")
                    self.assertEqual(parsed.relay_command, "status")
                    out_buf = io.StringIO()
                    with mock.patch("sys.stdout", out_buf):
                        rc = cli_cmds["relay"]["handler_fn"](parsed)
                    self.assertEqual(rc, 0)
                    payload = json.loads(out_buf.getvalue())
                    self.assertEqual(payload["version"], "0.1.18")

                    parsed_help = top.parse_args(["relay"])
                    help_buf = io.StringIO()
                    with mock.patch("sys.stdout", help_buf):
                        rc_help = cli_cmds["relay"]["handler_fn"](parsed_help)
                    self.assertEqual(rc_help, 0)
                    self.assertIn("login", help_buf.getvalue())
            finally:
                mgr.on_gateway_shutdown()
        finally:
            sys.modules.pop(spec.name, None)

    def test_install_and_uninstall_plugin_dir_and_up_auto_install(self) -> None:
        import importlib.util
        import types
        from hermes_flux_relay.plugin_install import install_plugin_dir, uninstall_plugin_dir

        with tempfile.TemporaryDirectory() as tmp:
            hermes_home = Path(tmp) / "hermes-home"
            hermes_home.mkdir()
            fake_cli = Path(tmp) / "hermes"
            fake_cli.write_text("#!/bin/sh\n", encoding="utf-8")

            calls = []

            def fake_run(cmd, env=None, capture_output=True, text=True, timeout=30):
                calls.append((list(cmd), dict(env or {})))
                return types.SimpleNamespace(returncode=0, stdout="ok", stderr="")

            res = install_plugin_dir(
                hermes_home=hermes_home,
                enable=True,
                hermes_bin=str(fake_cli),
                run_fn=fake_run,
            )
            self.assertTrue(res["ok"])
            self.assertTrue(res["pluginEnabled"])
            target = hermes_home / "plugins" / "hermes-flux-relay"
            self.assertTrue((target / "plugin.yaml").is_file())
            self.assertTrue((target / "__init__.py").is_file())
            self.assertTrue((target / "hermes_flux_relay" / "platform_adapter.py").is_file())
            self.assertEqual(calls[0][0], [str(fake_cli), "plugins", "enable", "hermes-flux-relay"])
            self.assertEqual(calls[0][1]["HERMES_HOME"], str(hermes_home))

            # Importing installed directory plugin exposes register()
            spec = importlib.util.spec_from_file_location(
                "hermes_flux_relay_dir_plugin_test",
                str(target / "__init__.py"),
                submodule_search_locations=[str(target)],
            )
            mod = importlib.util.module_from_spec(spec)
            assert spec is not None and spec.loader is not None
            sys.modules[spec.name] = mod
            try:
                spec.loader.exec_module(mod)
                self.assertTrue(callable(getattr(mod, "register", None)))
            finally:
                sys.modules.pop(spec.name, None)

            # cli status + install-plugin + uninstall-plugin
            out_status = io.StringIO()
            with mock.patch.dict(os.environ, {"HERMES_HOME": str(hermes_home)}, clear=False):
                rc_s = run_cli(["--state-dir", str(Path(tmp) / "s"), "status"], stdout=out_status)
            self.assertEqual(rc_s, 0)
            st = json.loads(out_status.getvalue())
            self.assertTrue(st["pluginInstalled"])
            self.assertEqual(st["version"], "0.1.18")

            out_uninst = io.StringIO()
            with mock.patch("hermes_flux_relay.plugin_install.find_hermes_cli", return_value=str(fake_cli)):
                with mock.patch("hermes_flux_relay.plugin_install.subprocess.run", side_effect=fake_run):
                    rc_u = run_cli(["uninstall-plugin", "--hermes-home", str(hermes_home)], stdout=out_uninst)
            self.assertEqual(rc_u, 0)
            self.assertFalse(target.exists())

            # `up` auto-installs plugin when HERMES_HOME exists, skips with --no-install-plugin
            def fake_exchange(url: str, method: str = "GET", body=None, headers=None):
                return {
                    "ok": True,
                    "instanceId": body["instance_id"],
                    "rootPubKeyHex": "aa" * 32,
                    "popManifestB64": "AQID",
                    "sessionToken": "sess_auto_plugin",
                }

            out_skip = io.StringIO()
            with mock.patch.dict(os.environ, {"HERMES_HOME": str(hermes_home)}, clear=False):
                rc_skip = run_cli(
                    [
                        "--control-plane",
                        "https://cloud.hermesflux.com",
                        "--state-dir",
                        str(Path(tmp) / "s1"),
                        "up",
                        "--auth-key-stdin",
                        "--gateway-addr",
                        "127.0.0.1:9119",
                        "--no-install-plugin",
                    ],
                    stdin=io.StringIO("hf_pre_skip\n"),
                    stdout=out_skip,
                    http_json=fake_exchange,
                )
            self.assertEqual(rc_skip, 0)
            self.assertFalse(target.exists())

            out_auto = io.StringIO()
            with mock.patch.dict(os.environ, {"HERMES_HOME": str(hermes_home)}, clear=False):
                with mock.patch("hermes_flux_relay.plugin_install.find_hermes_cli", return_value=str(fake_cli)):
                    with mock.patch("hermes_flux_relay.plugin_install.subprocess.run", side_effect=fake_run):
                        rc_auto = run_cli(
                            [
                                "--control-plane",
                                "https://cloud.hermesflux.com",
                                "--state-dir",
                                str(Path(tmp) / "s2"),
                                "up",
                                "--auth-key-stdin",
                                "--gateway-addr",
                                "127.0.0.1:9119",
                            ],
                            stdin=io.StringIO("hf_pre_auto\n"),
                            stdout=out_auto,
                            http_json=fake_exchange,
                        )
            self.assertEqual(rc_auto, 0)
            auto_payload = json.loads(out_auto.getvalue())
            self.assertTrue(auto_payload["pluginInstalled"])
            self.assertTrue(auto_payload["pluginEnabled"])
            self.assertTrue((target / "plugin.yaml").is_file())

    def test_probe_and_verify_gateway_port_discovery_and_cold_boot_retry(self) -> None:
        from hermes_flux_relay.state import GatewayDiscoveryError, collect_gateway_candidates, discover_gateway_addr

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            hermes_home = root / "hermes-home"
            hermes_home.mkdir()
            (hermes_home / "install_id").write_text("real_install_123456\n", encoding="utf-8")

            # spawn-ledger has older 9119 (stale/other) + newer 18789 for this home
            (hermes_home / "spawn-ledger.json").write_text(
                json.dumps(
                    [
                        {
                            "purpose": "serve",
                            "host": "127.0.0.1",
                            "port": 9119,
                            "hermes_home": str(hermes_home),
                            "registered_at": 100.0,
                        },
                        {
                            "purpose": "serve",
                            "host": "0.0.0.0",
                            "port": 18789,
                            "hermes_home": str(hermes_home),
                            "registered_at": 200.0,
                        },
                    ]
                ),
                encoding="utf-8",
            )

            # Fake /proc entry for port 19999 with matching HERMES_HOME environ evidence (R5-05)
            proc_root = root / "proc"
            (proc_root / "12345").mkdir(parents=True)
            (proc_root / "12345" / "cmdline").write_bytes(
                b"python3\x00/root/.local/bin/hermes\x00dashboard\x00--port\x0019999\x00"
            )
            (proc_root / "12345" / "environ").write_bytes(
                f"HERMES_HOME={hermes_home}\x00".encode("utf-8")
            )

            cands = collect_gateway_candidates(
                hermes_home=hermes_home,
                saved_cfg={"gateway_addr": "127.0.0.1:9119"},
                env={"HERMES_DASHBOARD_PORT": "17777"},
                proc_root=proc_root,
            )
            self.assertEqual(cands[0], "127.0.0.1:18789")
            self.assertIn("127.0.0.1:9119", cands)
            self.assertIn("127.0.0.1:17777", cands)
            self.assertIn("127.0.0.1:19999", cands)

            # Wrong install_id on 18789 rejected, matching install_id on 19999 wins
            def fake_probe(addr: str):
                if addr == "127.0.0.1:18789":
                    return {"version": "1.0.0", "install_id": "other_gateway_9999"}
                if addr == "127.0.0.1:19999":
                    return {"version": "1.0.0", "install_id": "real_install_123456"}
                return None

            chosen = discover_gateway_addr(
                hermes_home=hermes_home,
                env={},
                probe_status_fn=fake_probe,
                proc_root=proc_root,
            )
            self.assertEqual(chosen, "127.0.0.1:19999")

            # Explicit HERMES_GATEWAY_ADDR overrides discovery
            override = discover_gateway_addr(
                hermes_home=hermes_home,
                env={"HERMES_GATEWAY_ADDR": "127.0.0.1:15555"},
                probe_status_fn=lambda _addr: None,
                proc_root=proc_root,
            )
            self.assertEqual(override, "127.0.0.1:15555")

            # Failure raises actionable GatewayDiscoveryError
            with self.assertRaises(GatewayDiscoveryError) as ctx:
                discover_gateway_addr(
                    hermes_home=hermes_home,
                    env={},
                    probe_status_fn=lambda _addr: None,
                    proc_root=proc_root,
                )
            self.assertIn("HERMES_GATEWAY_ADDR=127.0.0.1:<port>", str(ctx.exception))

            # SidecarLifecycleManager cold-boot race: delays gracefully and succeeds once gateway responds
            sdir = root / "state"
            save_config(
                sdir,
                {
                    "instance_id": "inst_cold_1",
                    "control_plane_url": "https://cloud.hermesflux.com",
                    "pop_manifest_b64": "AQID",
                    "root_pub_key_hex": "aa" * 32,
                    "ed25519_seed_hex": "11" * 32,
                    "x25519_seed_hex": "22" * 32,
                    "gw_pub_key_hex": "33" * 32,
                    "gateway_install_id": "real_install_123456",
                },
            )
            fake_bin = root / "sidecar.exe"
            fake_bin.write_bytes(b"exe")
            probe_state = {"ready": False}
            spawned_procs = []

            class ColdFakeProc:
                def __init__(self, argv, env=None):
                    self.argv = argv
                    self.env = env or {}
                    self.terminated = False
                    spawned_procs.append(self)

                def poll(self):
                    return 0 if self.terminated else None

                def terminate(self):
                    self.terminated = True

                def wait(self, timeout=None):
                    return 0

            def cold_probe(addr: str):
                if probe_state["ready"] and addr == "127.0.0.1:18789":
                    return {"version": "1.0.0", "install_id": "real_install_123456"}
                return None

            mgr = SidecarLifecycleManager(popen_fn=ColdFakeProc, watch_interval_sec=0, probe_status_fn=cold_probe)
            with mock.patch.dict(os.environ, {"HERMES_HOME": str(hermes_home)}, clear=False):
                os.environ.pop("HERMES_GATEWAY_ADDR", None)
                self.assertIsNone(mgr.on_gateway_startup({"state_dir": str(sdir), "sidecar_bin": str(fake_bin)}))
                self.assertEqual(len(spawned_procs), 0)
                probe_state["ready"] = True
                proc = mgr.check_config_and_reload()
                self.assertIsNotNone(proc)
                self.assertEqual(len(spawned_procs), 1)
                self.assertEqual(spawned_procs[0].env.get("HERMES_GATEWAY_ADDR"), "127.0.0.1:18789")
                mgr.on_gateway_shutdown()

    def test_up_sends_install_id_and_adopts_canonical_instance_id(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            hermes_home = root / "hermes-home"
            hermes_home.mkdir()
            (hermes_home / "install_id").write_text("install_canonical_9876\n", encoding="utf-8")
            sdir = root / "state"
            seen_bodies = []

            def fake_exchange(url: str, method: str = "GET", body=None, headers=None):
                seen_bodies.append(body)
                return {
                    "ok": True,
                    "instanceId": "inst_canonical_existing",
                    "installId": "install_canonical_9876",
                    "keyEpoch": 2,
                    "rootPubKeyHex": "aa" * 32,
                    "popManifestB64": "AQID",
                    "sessionToken": "sess_canon_tok",
                }

            out_buf = io.StringIO()
            with mock.patch.dict(os.environ, {"HERMES_HOME": str(hermes_home)}, clear=False):
                rc = run_cli(
                    [
                        "--control-plane",
                        "https://cloud.hermesflux.com",
                        "--state-dir",
                        str(sdir),
                        "up",
                        "--auth-key-stdin",
                        "--gateway-addr",
                        "127.0.0.1:18789",
                        "--no-install-plugin",
                    ],
                    stdin=io.StringIO("hf_pre_canon\n"),
                    stdout=out_buf,
                    http_json=fake_exchange,
                )
            self.assertEqual(rc, 0)
            self.assertEqual(seen_bodies[0]["install_id"], "install_canonical_9876")
            payload = json.loads(out_buf.getvalue())
            self.assertEqual(payload["instanceId"], "inst_canonical_existing")
            self.assertEqual(payload["installId"], "install_canonical_9876")
            self.assertEqual(payload["keyEpoch"], 2)
            saved = load_config(sdir)
            self.assertEqual(saved["instance_id"], "inst_canonical_existing")
            self.assertEqual(saved["gateway_install_id"], "install_canonical_9876")

    def test_register_platform_compat_drops_unsupported_optional_metadata_on_older_hermes(self) -> None:
        from hermes_flux_relay import _register_platform_compat, register

        captured: dict = {}

        def legacy_platform_entry(
            *,
            name,
            label,
            adapter_factory,
            check_fn,
            validate_config=None,
            is_connected=None,
            env_enablement_fn=None,
            install_hint="",
            platform_hint="",
            emoji="",
        ):
            captured.update(
                {
                    "name": name,
                    "label": label,
                    "adapter_factory": adapter_factory,
                    "check_fn": check_fn,
                    "validate_config": validate_config,
                    "is_connected": is_connected,
                    "env_enablement_fn": env_enablement_fn,
                    "install_hint": install_hint,
                    "platform_hint": platform_hint,
                    "emoji": emoji,
                }
            )

        class LegacyHostRegistry:
            def __init__(self) -> None:
                self.cli_calls = []
                self.unload_cbs = []

            def register_platform(self, **kwargs) -> None:
                legacy_platform_entry(**kwargs)

            def register_cli_command(self, **kwargs) -> None:
                self.cli_calls.append(kwargs)

            def on_unload(self, cb) -> None:
                self.unload_cbs.append(cb)

        reg = LegacyHostRegistry()
        mgr = register(reg)
        self.assertEqual(captured["name"], "flux_relay")
        self.assertTrue(captured["install_hint"])
        self.assertTrue(captured["platform_hint"])
        self.assertEqual(captured["emoji"], "🔐")
        self.assertTrue(callable(captured["is_connected"]))
        self.assertTrue(callable(captured["env_enablement_fn"]))
        self.assertEqual(len(reg.cli_calls), 1)
        self.assertEqual(reg.cli_calls[0]["name"], "relay")
        self.assertEqual(len(reg.unload_cbs), 1)
        mgr.on_gateway_shutdown()

        # Core/unrelated TypeErrors must not be swallowed.
        class BrokenCoreRegistry:
            def register_platform(self, **kwargs) -> None:
                raise TypeError("legacy_platform_entry() got an unexpected keyword argument 'validate_config'")

        with self.assertRaises(TypeError):
            _register_platform_compat(
                BrokenCoreRegistry(),
                {"name": "flux_relay", "validate_config": lambda _cfg: True, "docs_url": "https://example.invalid"},
            )

    def test_root_and_dir_plugin_entrypoints_isolate_and_refresh_on_hot_reload(self) -> None:
        import importlib.util
        import types
        from hermes_flux_relay.plugin_install import install_plugin_dir

        repo_root = Path(__file__).resolve().parents[2]
        stale_sentinel = object()
        fake_stale_pkg = types.ModuleType("hermes_flux_relay")
        fake_stale_pkg.register = stale_sentinel  # type: ignore[attr-defined]
        fake_stale_pkg.SidecarLifecycleManager = object  # type: ignore[attr-defined]

        mod_name = "hermes_flux_relay_hot_reload_root_test"
        sub_prefix = f"{mod_name}._hermes_flux_relay"
        orig_global = sys.modules.get("hermes_flux_relay")
        sys.modules["hermes_flux_relay"] = fake_stale_pkg
        try:
            def _load_root():
                spec = importlib.util.spec_from_file_location(
                    mod_name,
                    str(repo_root / "__init__.py"),
                    submodule_search_locations=[str(repo_root)],
                )
                assert spec is not None and spec.loader is not None
                mod = importlib.util.module_from_spec(spec)
                sys.modules[mod_name] = mod
                spec.loader.exec_module(mod)
                return mod

            mod1 = _load_root()
            self.assertIsNot(mod1.register, stale_sentinel)
            self.assertIs(sys.modules.get("hermes_flux_relay"), fake_stale_pkg)
            loaded_pkg_1 = sys.modules[sub_prefix]

            mod2 = _load_root()
            self.assertIsNot(mod2.register, stale_sentinel)
            loaded_pkg_2 = sys.modules[sub_prefix]
            self.assertIsNot(loaded_pkg_2, loaded_pkg_1)
        finally:
            if orig_global is not None:
                sys.modules["hermes_flux_relay"] = orig_global
            else:
                sys.modules.pop("hermes_flux_relay", None)
            for key in [k for k in list(sys.modules) if k == mod_name or k.startswith(f"{mod_name}.")]:
                sys.modules.pop(key, None)

        with tempfile.TemporaryDirectory() as tmp:
            hermes_home = Path(tmp) / "hermes-home"
            hermes_home.mkdir()
            install_plugin_dir(hermes_home=hermes_home, enable=False)
            target = hermes_home / "plugins" / "hermes-flux-relay"
            dir_mod_name = "hermes_flux_relay_hot_reload_dir_test"
            dir_sub_name = f"{dir_mod_name}.hermes_flux_relay"
            try:
                def _load_dir():
                    spec = importlib.util.spec_from_file_location(
                        dir_mod_name,
                        str(target / "__init__.py"),
                        submodule_search_locations=[str(target)],
                    )
                    assert spec is not None and spec.loader is not None
                    mod = importlib.util.module_from_spec(spec)
                    sys.modules[dir_mod_name] = mod
                    spec.loader.exec_module(mod)
                    return mod

                _load_dir()
                dir_pkg_1 = sys.modules[dir_sub_name]
                _load_dir()
                dir_pkg_2 = sys.modules[dir_sub_name]
                self.assertIsNot(dir_pkg_2, dir_pkg_1)
            finally:
                for key in [k for k in list(sys.modules) if k == dir_mod_name or k.startswith(f"{dir_mod_name}.")]:
                    sys.modules.pop(key, None)

    def test_up_and_install_plugin_preserve_git_and_existing_hermes_installs(self) -> None:
        import argparse
        import types
        from hermes_flux_relay.cli import handle_hermes_cli_args, setup_hermes_cli_parser
        from hermes_flux_relay.plugin_install import find_installed_plugin_dir, install_plugin_dir

        def fake_exchange(url: str, method: str = "GET", body=None, headers=None):  # noqa: ARG001
            return {
                "ok": True,
                "instanceId": body["instance_id"],
                "rootPubKeyHex": "aa" * 32,
                "popManifestB64": "AQID",
                "sessionToken": "sess_preserve_test",
            }

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            hermes_home = root / "hermes-home"
            git_plugin_dir = hermes_home / "plugins" / "hermes-flux-relay-plugin"
            (git_plugin_dir / ".git").mkdir(parents=True)
            (git_plugin_dir / ".git" / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
            (git_plugin_dir / "plugin.yaml").write_text('name: hermes-flux-relay\nversion: "0.1.10"\n', encoding="utf-8")
            marker = git_plugin_dir / "custom_repo_marker.txt"
            marker.write_text("keep-me", encoding="utf-8")

            self.assertEqual(find_installed_plugin_dir(hermes_home), git_plugin_dir)

            calls = []

            def fake_run(cmd, env=None, capture_output=True, text=True, timeout=30):  # noqa: ARG001
                calls.append(list(cmd))
                return types.SimpleNamespace(returncode=0, stdout="ok", stderr="")

            # install_plugin_dir must not overwrite an existing .git checkout (even under repo dir name)
            res = install_plugin_dir(
                hermes_home=hermes_home,
                enable=True,
                hermes_bin="hermes",
                run_fn=fake_run,
            )
            self.assertTrue(res["ok"])
            self.assertTrue(res.get("preservedExisting"))
            self.assertEqual(res["pluginDir"], str(git_plugin_dir))
            self.assertTrue((git_plugin_dir / ".git" / "HEAD").is_file())
            self.assertEqual(marker.read_text(encoding="utf-8"), "keep-me")
            self.assertEqual(calls[0], ["hermes", "plugins", "enable", "hermes-flux-relay"])

            # `status` and standalone `up` (without --no-install-plugin) see & preserve the Git install
            with mock.patch.dict(os.environ, {"HERMES_HOME": str(hermes_home)}, clear=False):
                out_status = io.StringIO()
                self.assertEqual(
                    run_cli(["--state-dir", str(root / "s1"), "status"], stdout=out_status),
                    0,
                )
                st = json.loads(out_status.getvalue())
                self.assertTrue(st["pluginInstalled"])
                self.assertEqual(st["pluginDir"], str(git_plugin_dir))

                calls.clear()
                out_up = io.StringIO()
                with (
                    mock.patch("hermes_flux_relay.plugin_install.find_hermes_cli", return_value="hermes"),
                    mock.patch("hermes_flux_relay.plugin_install.subprocess.run", side_effect=fake_run),
                ):
                    rc = run_cli(
                        [
                            "--control-plane",
                            "https://cloud.hermesflux.com",
                            "--state-dir",
                            str(root / "s1"),
                            "up",
                            "--auth-key-stdin",
                            "--gateway-addr",
                            "127.0.0.1:9119",
                        ],
                        stdin=io.StringIO("hf_pre_git\n"),
                        stdout=out_up,
                        http_json=fake_exchange,
                    )
                self.assertEqual(rc, 0)
                up_payload = json.loads(out_up.getvalue())
                self.assertTrue(up_payload.get("preservedExisting"))
                self.assertEqual(up_payload["pluginDir"], str(git_plugin_dir))
                self.assertEqual(marker.read_text(encoding="utf-8"), "keep-me")
                self.assertTrue((git_plugin_dir / ".git" / "HEAD").is_file())

                # Native `hermes relay up` (without --no-install-plugin) skips nested enable & preserves flat/catalog dir
                flat_home = root / "flat-home"
                flat_dir = flat_home / "plugins" / "hermes-flux-relay"
                flat_dir.mkdir(parents=True)
                (flat_dir / "plugin.yaml").write_text('name: hermes-flux-relay\nversion: "0.1.10"\n', encoding="utf-8")
                catalog_marker = flat_dir / "catalog_stamp.txt"
                catalog_marker.write_text("catalog", encoding="utf-8")

                top = argparse.ArgumentParser(prog="hermes")
                subs = top.add_subparsers(dest="command", required=True)
                relay_sub = subs.add_parser("relay")
                setup_hermes_cli_parser(relay_sub)
                parsed = top.parse_args(
                    [
                        "relay",
                        "--control-plane",
                        "https://cloud.hermesflux.com",
                        "--state-dir",
                        str(root / "s2"),
                        "up",
                        "--auth-key-stdin",
                        "--gateway-addr",
                        "127.0.0.1:9119",
                    ]
                )
                calls.clear()
                out_native = io.StringIO()
                with mock.patch.dict(os.environ, {"HERMES_HOME": str(flat_home)}, clear=False):
                    with mock.patch("hermes_flux_relay.plugin_install.subprocess.run", side_effect=fake_run):
                        rc_native = handle_hermes_cli_args(
                            parsed,
                            stdin=io.StringIO("hf_pre_native\n"),
                            stdout=out_native,
                            http_json=fake_exchange,
                        )
                self.assertEqual(rc_native, 0)
                native_payload = json.loads(out_native.getvalue())
                self.assertTrue(native_payload.get("preservedExisting"))
                self.assertEqual(native_payload["pluginDir"], str(flat_dir))
                self.assertEqual(catalog_marker.read_text(encoding="utf-8"), "catalog")
                self.assertEqual(calls, [])

    def test_telemetry_isolation_and_opt_in_guards(self) -> None:
        from hermes_flux_relay.state import (
            build_sidecar_env,
            is_telemetry_enabled,
            load_or_create_telemetry_state,
            save_telemetry_opt_in,
        )

        with tempfile.TemporaryDirectory() as tmp:
            sdir = Path(tmp) / "tele-state"
            ident = ensure_gateway_identity(sdir, hostname="gw-box")
            t_state = load_or_create_telemetry_state(sdir)
            # Default OFF in standalone/offline mode and strictly isolated from install_id / instance_id
            self.assertFalse(t_state["opt_in"])
            self.assertNotEqual(t_state["anon_plugin_id"], ident["instance_id"])
            self.assertNotEqual(t_state["anon_plugin_id"], ident.get("gateway_install_id"))
            self.assertFalse(is_telemetry_enabled(t_state))

            # Explicit opt-in enables telemetry unless DO_NOT_TRACK=1 or HERMES_TELEMETRY=0
            t_on = save_telemetry_opt_in(sdir, True)
            self.assertTrue(is_telemetry_enabled(t_on, env={}))
            self.assertFalse(is_telemetry_enabled(t_on, env={"DO_NOT_TRACK": "1"}))
            self.assertFalse(is_telemetry_enabled(t_on, env={"HERMES_TELEMETRY": "0"}))

            cfg = {
                "instance_id": ident["instance_id"],
                "control_plane_url": "https://cloud.hermesflux.com",
                "pop_manifest_b64": "AQID",
                "root_pub_key_hex": "aa" * 32,
                "ed25519_seed_hex": "11" * 32,
                "x25519_seed_hex": "22" * 32,
            }
            with mock.patch.dict(os.environ, {}, clear=False):
                os.environ.pop("DO_NOT_TRACK", None)
                os.environ.pop("HERMES_TELEMETRY", None)
                env = build_sidecar_env(cfg, state_dir=sdir)
                self.assertEqual(env["HERMES_RELAY_TELEMETRY_ID"], t_on["anon_plugin_id"])
                self.assertEqual(env["HERMES_RELAY_TELEMETRY_ENABLED"], "1")

    def test_plugin_py_error_telemetry_scrubbing_rate_limit_and_optout(self) -> None:
        from hermes_flux_relay.bootstrap import _default_fetch
        from hermes_flux_relay.state import save_telemetry_opt_in
        from hermes_flux_relay.telemetry import (
            _clear_rate_limit_cache_for_tests,
            report_plugin_error,
            scrub_py_traceback,
            scrub_stderr_code,
        )

        # 1. Traceback scrubber strips user home / absolute paths and caps frames at 32
        try:
            def _boom() -> None:
                raise RuntimeError("secret token sk-live-xyz in message should never appear")

            _boom()
        except RuntimeError as exc:
            frames = scrub_py_traceback(exc=exc, max_frames=32)
            self.assertGreaterEqual(len(frames), 1)
            for f in frames:
                self.assertNotIn("\\Users\\", f["file"])
                self.assertNotIn("/home/", f["file"])
                self.assertNotIn("sk-live-xyz", json.dumps(f))

        self.assertEqual(
            scrub_stderr_code(["ok started", "FATAL ERROR SPKI_PIN_MISMATCH on pop-1"]),
            "SPKI_PIN_MISMATCH",
        )

        # 2. Telemetry opt-in, DO_NOT_TRACK=1, and 10-min per-fingerprint rate limit
        with tempfile.TemporaryDirectory() as tmp:
            sdir = Path(tmp) / "py-tel-state"
            save_telemetry_opt_in(sdir, True)
            posted = []

            def fake_post(url: str, payload: dict, timeout_sec: float) -> None:
                posted.append((url, payload, timeout_sec))

            _clear_rate_limit_cache_for_tests()
            with mock.patch.dict(os.environ, {"DO_NOT_TRACK": "1"}, clear=False):
                sent_blocked = report_plugin_error(
                    sdir,
                    code="SIDECAR_UNEXPECTED_EXIT",
                    stage="plugin_host",
                    cp_url="https://cloud.hermesflux.com",
                    async_send=False,
                    poster_fn=fake_post,
                )
                self.assertFalse(sent_blocked)
                self.assertEqual(posted, [])

            with mock.patch.dict(os.environ, {}, clear=False):
                os.environ.pop("DO_NOT_TRACK", None)
                os.environ.pop("HERMES_TELEMETRY", None)
                ok1 = report_plugin_error(
                    sdir,
                    code="SIDECAR_UNEXPECTED_EXIT",
                    stage="plugin_host",
                    exit_code=137,
                    stderr_lines=["WARN transient", "err: TUF_COMMAND_REJECTED bad epoch"],
                    cp_url="https://cloud.hermesflux.com",
                    async_send=False,
                    poster_fn=fake_post,
                )
                # Duplicate fingerprint inside 10 min window must be rate-limited
                ok2 = report_plugin_error(
                    sdir,
                    code="SIDECAR_UNEXPECTED_EXIT",
                    stage="plugin_host",
                    exit_code=137,
                    stderr_lines=["WARN transient", "err: TUF_COMMAND_REJECTED bad epoch"],
                    cp_url="https://cloud.hermesflux.com",
                    async_send=False,
                    poster_fn=fake_post,
                )
                self.assertTrue(ok1)
                self.assertFalse(ok2)
                self.assertEqual(len(posted), 1)
                url, payload, timeout_val = posted[0]
                self.assertEqual(url, "https://cloud.hermesflux.com/v1/telemetry/ingest")
                self.assertLessEqual(timeout_val, 3.0)
                self.assertEqual(payload["errors"][0]["category"], "plugin_py_error")
                self.assertEqual(payload["errors"][0]["code"], "TUF_COMMAND_REJECTED")
                self.assertEqual(payload["errors"][0]["context"]["exit_code"], 137)

        # 3. Bootstrap _default_fetch uses 60s timeout
        captured_timeouts = []

        class FakeResp:
            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

            def read(self, _n=-1):
                return b"ok"

        def fake_open(_self, _req, timeout=None):
            captured_timeouts.append(timeout)
            return FakeResp()

        with mock.patch("urllib.request.OpenerDirector.open", side_effect=fake_open, autospec=True):
            self.assertEqual(_default_fetch("https://example.invalid/SHA256SUMS"), b"ok")
            self.assertEqual(captured_timeouts, [60])

    def test_sidecar_lifecycle_watcher_captures_stderr_on_nonzero_exit(self) -> None:
        import time
        from hermes_flux_relay import SidecarLifecycleManager
        from hermes_flux_relay.state import save_telemetry_opt_in
        from hermes_flux_relay.telemetry import _clear_rate_limit_cache_for_tests

        _clear_rate_limit_cache_for_tests()
        with tempfile.TemporaryDirectory() as tmp:
            sdir = Path(tmp) / "watch-tel"
            save_telemetry_opt_in(sdir, True)
            fake_bin = Path(tmp) / "fake_sidecar.cmd"
            fake_bin.write_text("@echo off\r\n", encoding="utf-8")
            reported = []
            evt = threading.Event()

            def capture_report(state_dir, **kwargs):
                reported.append((state_dir, kwargs))
                evt.set()
                return True

            class Exit17Child:
                def __init__(self, _cmd, env=None, stderr=None):
                    self._proc = subprocess.Popen(
                        [sys.executable, "-c", "import sys; sys.stderr.write('ERR SPKI_PIN_MISMATCH\\n'); sys.stderr.flush(); sys.exit(17)"],
                        env=env,
                        stderr=stderr,
                    )
                    self.stderr = self._proc.stderr

                def poll(self):
                    return self._proc.poll()

                def wait(self, timeout=None):
                    return self._proc.wait(timeout=timeout)

                def terminate(self):
                    self._proc.terminate()

                def kill(self):
                    self._proc.kill()

            mgr = SidecarLifecycleManager(popen_fn=Exit17Child, watch_interval_sec=0.05)
            try:
                with mock.patch("hermes_flux_relay.report_plugin_error", side_effect=capture_report):
                    mgr.on_gateway_startup({
                        "state_dir": str(sdir),
                        "sidecar_bin": str(fake_bin),
                        "instance_id": "inst-watch-err",
                        "gateway_addr": "127.0.0.1:9119",
                        "watch_interval_sec": 0.05,
                    })
                    self.assertTrue(evt.wait(timeout=4.0), "watcher must capture non-zero child exit and call report_plugin_error")
            finally:
                mgr.on_gateway_shutdown()

            self.assertGreaterEqual(len(reported), 1)
            _, kw = reported[0]
            self.assertEqual(kw["exit_code"], 17)
            self.assertTrue(any("SPKI_PIN_MISMATCH" in line for line in kw.get("stderr_lines", [])))

    def test_sidecar_pid_registry_rejects_recycled_unrelated_pid(self) -> None:
        from hermes_flux_relay.state import (
            clear_sidecar_pid_record,
            read_sidecar_pid_record,
            terminate_existing_sidecar,
            write_sidecar_pid_record,
        )

        with tempfile.TemporaryDirectory() as tmp:
            sdir = Path(tmp) / "relay"
            proc = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])
            try:
                write_sidecar_pid_record(
                    sdir,
                    pid=proc.pid,
                    bin_path="/tmp/hermes-flux-relay-sidecar",
                    instance_id="inst_recycled_pid",
                )
                rec = read_sidecar_pid_record(sdir)
                self.assertIsNotNone(rec)
                self.assertEqual(rec["pid"], proc.pid)

                killed = terminate_existing_sidecar(sdir)
                self.assertIsNone(killed)
                self.assertIsNone(proc.poll(), "unrelated live process must not be killed on PID reuse")
                self.assertIsNone(read_sidecar_pid_record(sdir))

                # expected_pid guard prevents old gateway from deleting a newer gateway's PID file
                write_sidecar_pid_record(sdir, pid=999991, bin_path="/tmp/hermes-flux-relay-sidecar")
                self.assertFalse(clear_sidecar_pid_record(sdir, expected_pid=proc.pid))
                self.assertEqual(read_sidecar_pid_record(sdir)["pid"], 999991)
                self.assertTrue(clear_sidecar_pid_record(sdir, expected_pid=999991))
                self.assertIsNone(read_sidecar_pid_record(sdir))
            finally:
                if proc.poll() is None:
                    proc.terminate()
                    proc.wait(timeout=3)

    def test_sidecar_terminal_stop_exit_78_latches_until_config_change(self) -> None:
        import time
        from hermes_flux_relay import (
            SIDECAR_TERMINAL_STOP_EXIT_CODE,
            SidecarLifecycleManager,
        )
        from hermes_flux_relay.state import save_config

        self.assertEqual(SIDECAR_TERMINAL_STOP_EXIT_CODE, 78)
        with tempfile.TemporaryDirectory() as tmp:
            sdir = Path(tmp) / "relay"
            cfg_data = {
                "instance_id": "inst_term_latch",
                "control_plane_url": "https://cloud.hermesflux.com",
                "gateway_addr": "127.0.0.1:9119",
                "pop_manifest_b64": "AQID",
                "root_pub_key_hex": "11" * 32,
                "ed25519_seed_hex": "22" * 32,
                "x25519_seed_hex": "33" * 32,
            }
            save_config(sdir, cfg_data)
            fake_bin = Path(tmp) / "hermes-flux-relay-sidecar"
            fake_bin.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")

            spawn_count = 0

            class Exit78OrAliveProc:
                def __init__(self, _cmd, env=None, stdin=None, stderr=None):  # noqa: ARG002
                    nonlocal spawn_count
                    spawn_count += 1
                    self.pid = 40000 + spawn_count
                    self._rc = SIDECAR_TERMINAL_STOP_EXIT_CODE if spawn_count == 1 else None
                    self.stdin = stdin
                    self.stderr = stderr

                def poll(self):
                    return self._rc

                def wait(self, timeout=None):  # noqa: ARG002
                    return 0 if self._rc is None else self._rc

                def terminate(self):
                    self._rc = 0

                def kill(self):
                    self._rc = -9

            mgr = SidecarLifecycleManager(popen_fn=Exit78OrAliveProc, watch_interval_sec=0.05)
            try:
                mgr.on_gateway_startup({
                    "state_dir": str(sdir),
                    "sidecar_bin": str(fake_bin),
                    "instance_id": "inst_term_latch",
                    "gateway_addr": "127.0.0.1:9119",
                    "watch_interval_sec": 0.05,
                })
                deadline = time.monotonic() + 2.0
                while time.monotonic() < deadline and not getattr(mgr, "_terminal_stop_latched", False):
                    time.sleep(0.02)
                self.assertTrue(getattr(mgr, "_terminal_stop_latched", False))
                self.assertEqual(spawn_count, 1)

                # Must NOT thrash / respawn while latched
                time.sleep(0.18)
                self.assertEqual(spawn_count, 1)

                # Updating config.json clears latch and resumes sidecar
                cfg_data["pop_manifest_b64"] = "BAUG"
                time.sleep(0.02)
                save_config(sdir, cfg_data)
                deadline = time.monotonic() + 2.0
                while time.monotonic() < deadline and spawn_count < 2:
                    time.sleep(0.02)
                self.assertEqual(spawn_count, 2)
                self.assertFalse(getattr(mgr, "_terminal_stop_latched", True))
            finally:
                mgr.on_gateway_shutdown()

    def test_status_reports_duplicate_plugin_dirs_and_sidecar_pid(self) -> None:
        from hermes_flux_relay.plugin_install import find_all_installed_plugin_dirs
        from hermes_flux_relay.state import write_sidecar_pid_record

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            hermes_home = tmp_path / ".hermes"
            plugins_dir = hermes_home / "plugins"
            dir_a = plugins_dir / "hermes-flux-relay"
            dir_b = plugins_dir / "hermes-flux-relay-plugin"
            dir_a.mkdir(parents=True)
            dir_b.mkdir(parents=True)
            (dir_a / "plugin.yaml").write_text('name: hermes-flux-relay\nversion: "0.1.10"\n', encoding="utf-8")
            (dir_b / "plugin.yaml").write_text('name: hermes-flux-relay\nversion: "0.1.9"\n', encoding="utf-8")

            found = find_all_installed_plugin_dirs(hermes_home)
            self.assertEqual(len(found), 2)

            state_dir = tmp_path / "relay"
            fake_bin = tmp_path / "hermes-flux-relay-sidecar"
            fake_bin.write_text("import time; time.sleep(30)\n", encoding="utf-8")
            proc = subprocess.Popen([sys.executable, str(fake_bin)])
            try:
                write_sidecar_pid_record(
                    state_dir,
                    pid=proc.pid,
                    bin_path=str(fake_bin),
                )
                buf = io.StringIO()
                with mock.patch.dict(os.environ, {"HERMES_HOME": str(hermes_home)}, clear=False):
                    rc = run_cli(["--state-dir", str(state_dir), "status"], stdout=buf)
                self.assertEqual(rc, 0)
                st = json.loads(buf.getvalue())
                self.assertEqual(len(st["duplicatePluginDirs"]), 2)
                self.assertEqual(st["sidecarPid"], proc.pid)
                self.assertTrue(st["sidecarRunning"])
            finally:
                if proc.poll() is None:
                    proc.terminate()
                    proc.wait(timeout=3)

    def test_windows_nt_pid_cmdline_resolves_full_argv(self) -> None:
        from hermes_flux_relay import state as state_mod

        fake_stdout = '"C:\\\\Tools\\\\hermes-flux-relay-sidecar.exe" --mode relay\r\n'
        fake_res = mock.Mock(returncode=0, stdout=fake_stdout)
        with (
            mock.patch.object(state_mod.sys, "platform", "win32"),
            mock.patch.object(state_mod.os, "name", "nt"),
            mock.patch.object(state_mod.os, "getpid", return_value=111),
            mock.patch.object(state_mod.subprocess, "run", return_value=fake_res) as run_mock,
        ):
            argv = state_mod._read_pid_cmdline(222)
            self.assertEqual(argv, ["C:\\\\Tools\\\\hermes-flux-relay-sidecar.exe", "--mode", "relay"])
            self.assertTrue(
                state_mod._pid_matches_sidecar(222, "C:\\\\Tools\\\\hermes-flux-relay-sidecar.exe")
            )
            self.assertEqual(run_mock.call_count, 2)

    def test_windows_handover_and_native_win32_cmdline_without_powershell(self) -> None:
        import ctypes
        from hermes_flux_relay import state as state_mod

        if os.name == "nt":
            with tempfile.TemporaryDirectory() as tmp:
                sdir = Path(tmp) / "relay"
                fake_bin = Path(tmp) / "hermes-flux-relay-sidecar"
                fake_bin.write_text("import time; time.sleep(60)\n", encoding="utf-8")
                proc = subprocess.Popen([sys.executable, str(fake_bin)])
                try:
                    state_mod.write_sidecar_pid_record(
                        sdir,
                        pid=proc.pid,
                        bin_path=str(fake_bin),
                        instance_id="inst_win_native",
                    )

                    def _ps_timeout(cmd, *args, **kwargs):
                        if cmd and str(cmd[0]).lower() == "powershell":
                            raise subprocess.TimeoutExpired(cmd, kwargs.get("timeout", 3.0))
                        return mock.Mock(returncode=0, stdout='"python.exe","123","Console","1","10,000 K"\r\n')

                    with mock.patch.object(state_mod.subprocess, "run", side_effect=_ps_timeout) as run_mock:
                        killed = state_mod.terminate_existing_sidecar(sdir)
                    self.assertEqual(
                        killed,
                        proc.pid,
                        "native Win32 handover must terminate sidecar even if PowerShell times out",
                    )
                    self.assertIsNotNone(proc.wait(timeout=4))
                    self.assertIsNone(state_mod.read_sidecar_pid_record(sdir))
                    self.assertEqual(run_mock.call_count, 0, "native Win32 lookup must not spawn powershell/tasklist")
                finally:
                    if proc.poll() is None:
                        proc.kill()
                        proc.wait(timeout=2)

            # Live Windows child exact-argv fidelity against real CreateProcessW / MSVC CRT encoding
            tricky_args = [
                "",
                "C:\\data root\\",
                'x "y z" end',
                "'hermes-flux-relay-sidecar",
                "C:\\Users\\O'Brien #1\\file.txt",
                'a""b',
                "x" * 500,
            ]
            child = subprocess.Popen(
                [sys.executable, "-c", "import sys; sys.stdin.read()", *tricky_args],
                stdin=subprocess.PIPE,
            )
            try:
                with mock.patch.object(
                    state_mod.subprocess, "run", side_effect=AssertionError("must not shell out")
                ) as run_mock:
                    live_argv = state_mod._read_pid_cmdline(child.pid)
                self.assertIsNotNone(live_argv)
                self.assertEqual(live_argv[1:3], ["-c", "import sys; sys.stdin.read()"])
                self.assertEqual(live_argv[3:], tricky_args)
                self.assertEqual(run_mock.call_count, 0)
            finally:
                if child.stdin is not None:
                    child.stdin.close()
                try:
                    child.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    child.kill()
                    child.wait(timeout=2)

        # Cross-platform MSVC command-line parsing fidelity (exact full argv assertions)
        self.assertEqual(
            state_mod._split_windows_cmdline(
                '  "C:\\Users\\O\'Brien #1\\hermes-flux-relay-sidecar.exe" '
                '"" "C:\\data root\\\\" "x \\"y z\\" end" "a""b" a\\\\b "c\\\\\\d"   \r\n'
            ),
            [
                "C:\\Users\\O'Brien #1\\hermes-flux-relay-sidecar.exe",
                "",
                "C:\\data root\\",
                'x "y z" end',
                'a"b',
                "a\\\\b",
                "c\\\\\\d",
            ],
        )
        self.assertEqual(
            state_mod._split_windows_cmdline("C:\\bin\\app.exe 'arg #1'"),
            ["C:\\bin\\app.exe", "'arg", "#1'"],
        )
        self.assertEqual(state_mod._split_windows_cmdline('"C:\\bin\\unclosed.exe'), ["C:\\bin\\unclosed.exe"])
        self.assertIsNone(state_mod._split_windows_cmdline("   \t\r\n"))
        self.assertIsNone(state_mod._split_windows_cmdline('"" extra'))

        # Cross-platform verification of Win32 NtQueryInformationProcess path, all resize statuses,
        # exact-end/out-of-range pointer bounds, excessive return_length, fallback, and CloseHandle count.
        class _FakeUnicodeString(ctypes.Structure):
            _fields_ = [
                ("Length", ctypes.c_uint16),
                ("MaximumLength", ctypes.c_uint16),
                ("Buffer", ctypes.c_void_p),
            ]

        class _FakeFn:
            def __init__(self, impl):
                self._impl = impl
                self.argtypes = None
                self.restype = None

            def __call__(self, *args):
                return self._impl(*args)

        def _make_win_dll(open_handle, query_impl, close_log):
            def _factory(name, **_kwargs):
                dll = mock.Mock()
                if name == "kernel32":
                    dll.OpenProcess = _FakeFn(lambda _acc, _inh, _pid: open_handle)
                    dll.CloseHandle = _FakeFn(lambda h: close_log.append(h) or 1)
                elif name == "ntdll":
                    dll.NtQueryInformationProcess = _FakeFn(query_impl)
                return dll

            return _factory

        # 1. All three resize NTSTATUS codes (0xC0000004, 0xC0000023, 0x80000005) retry and parse exact argv
        long_pad = "x" * 300
        cmd_str = (
            '"C:\\Users\\O\'Brien #1\\hermes-flux-relay-sidecar.exe" '
            f'"" "C:\\data root\\\\" "x \\"y z\\" end" "{long_pad}"'
        )
        encoded = cmd_str.encode("utf-16-le")
        expected_parsed = [
            "C:\\Users\\O'Brien #1\\hermes-flux-relay-sidecar.exe",
            "",
            "C:\\data root\\",
            'x "y z" end',
            long_pad,
        ]
        for resize_code in (0xC0000004, 0xC0000023, 0x80000005):
            calls = {"n": 0}

            def _resize_then_ok(_handle, _cls, buf_ref, buf_len, ret_len_ref, _code=resize_code, _calls=calls):
                _calls["n"] += 1
                needed = ctypes.sizeof(_FakeUnicodeString) + len(encoded) + 2
                ret_len_ref._obj.value = needed
                if buf_len < needed:
                    return _code
                buf = buf_ref._obj
                offset = ctypes.sizeof(_FakeUnicodeString)
                us = _FakeUnicodeString(len(encoded), len(encoded) + 2, ctypes.addressof(buf) + offset)
                ctypes.memmove(ctypes.addressof(buf), ctypes.byref(us), ctypes.sizeof(us))
                ctypes.memmove(ctypes.addressof(buf) + offset, encoded, len(encoded))
                return 0

            closed: list[int] = []
            with (
                mock.patch.object(state_mod.sys, "platform", "win32"),
                mock.patch.object(state_mod.os, "name", "nt"),
                mock.patch.object(state_mod.os, "getpid", return_value=111),
                mock.patch.object(ctypes, "WinDLL", _make_win_dll(0x1_0000_1234, _resize_then_ok, closed), create=True),
                mock.patch.object(
                    state_mod.subprocess, "run", side_effect=AssertionError("must not shell out")
                ) as run_mock,
            ):
                argv = state_mod._read_pid_cmdline(224)
                self.assertEqual(argv, expected_parsed, hex(resize_code))
                self.assertEqual(calls["n"], 2, hex(resize_code))
                self.assertEqual(run_mock.call_count, 0, hex(resize_code))
                self.assertEqual(closed, [0x1_0000_1234], hex(resize_code))

        # 2. Exact-end boundary (offset + Length == buf_size) succeeds with 1 CloseHandle
        def _exact_end(_handle, _cls, buf_ref, buf_len, _ret_len_ref):
            buf = buf_ref._obj
            char_bytes = "a".encode("utf-16-le")
            offset = buf_len - len(char_bytes)
            us = _FakeUnicodeString(len(char_bytes), len(char_bytes), ctypes.addressof(buf) + offset)
            ctypes.memmove(ctypes.addressof(buf), ctypes.byref(us), ctypes.sizeof(us))
            ctypes.memmove(ctypes.addressof(buf) + offset, char_bytes, len(char_bytes))
            return 0

        exact_closed: list[int] = []
        with (
            mock.patch.object(state_mod.sys, "platform", "win32"),
            mock.patch.object(state_mod.os, "name", "nt"),
            mock.patch.object(ctypes, "WinDLL", _make_win_dll(0x3001, _exact_end, exact_closed), create=True),
            mock.patch.object(state_mod.subprocess, "run", side_effect=AssertionError("must not shell out")),
        ):
            self.assertEqual(state_mod._read_pid_cmdline(224), ["a"])
            self.assertEqual(exact_closed, [0x3001])

        # 3. Native error & bounds failures fall back cleanly and close opened handle exactly once
        def _bad_ptr_before(_h, _c, buf_ref, buf_len, _rl):
            buf = buf_ref._obj
            # Populate tail bytes at buf[-4:-2] so removing `offset < 0` reads "z" instead of failing
            tail = "z".encode("utf-16-le")
            ctypes.memmove(ctypes.addressof(buf) + buf_len - 4, tail, len(tail))
            us = _FakeUnicodeString(len(tail), len(tail), ctypes.addressof(buf) - 4)
            ctypes.memmove(ctypes.addressof(buf), ctypes.byref(us), ctypes.sizeof(us))
            return 0

        def _bad_ptr_past_end(_h, _c, buf_ref, buf_len, _rl):
            buf = buf_ref._obj
            us = _FakeUnicodeString(4, 4, ctypes.addressof(buf) + buf_len - 2)
            ctypes.memmove(ctypes.addressof(buf), ctypes.byref(us), ctypes.sizeof(us))
            return 0

        excessive_sizes: list[int] = []

        def _excessive_ret_len(_h, _c, _b, buf_len, ret_len_ref):
            excessive_sizes.append(buf_len)
            self.assertEqual(
                len(excessive_sizes),
                1,
                "excessive return_length (> 262_144) must NOT trigger a second oversized query",
            )
            self.assertEqual(buf_len, 512)
            ret_len_ref._obj.value = 300_000
            return 0xC0000004

        for label, open_h, q_impl in [
            ("open_failed", 0, lambda *a: 0),
            ("access_denied", 0x2001, lambda *a: 0xC0000022),
            ("always_resize", 0x2002, lambda _h, _c, _b, bl, rl: (setattr(rl._obj, "value", bl + 128) or 0xC0000004)),
            ("empty_unicode_string", 0x2003, lambda *a: 0),
            ("non_null_before_buf", 0x2004, _bad_ptr_before),
            ("non_null_past_end", 0x2005, _bad_ptr_past_end),
            ("excessive_return_len", 0x2006, _excessive_ret_len),
        ]:
            close_hits: list[int] = []
            with (
                mock.patch.object(state_mod.sys, "platform", "win32"),
                mock.patch.object(state_mod.os, "name", "nt"),
                mock.patch.object(ctypes, "WinDLL", _make_win_dll(open_h, q_impl, close_hits), create=True),
                mock.patch.object(
                    state_mod.subprocess,
                    "run",
                    side_effect=[
                        mock.Mock(returncode=1, stdout=""),
                        mock.Mock(returncode=0, stdout='"hermes-flux-relay-sidecar.exe","224"\r\n'),
                    ],
                ),
            ):
                argv_fb = state_mod._read_pid_cmdline(224)
                self.assertEqual(argv_fb, ["hermes-flux-relay-sidecar.exe"], label)
                self.assertEqual(close_hits, [open_h] if open_h else [], label)
        self.assertEqual(excessive_sizes, [512])

        # 4. CloseHandle still runs exactly once when NtQueryInformationProcess raises
        exc_closed: list[int] = []
        with (
            mock.patch.object(state_mod.sys, "platform", "win32"),
            mock.patch.object(state_mod.os, "name", "nt"),
            mock.patch.object(
                ctypes,
                "WinDLL",
                _make_win_dll(0x1_0000_9999, mock.Mock(side_effect=RuntimeError("boom")), exc_closed),
                create=True,
            ),
        ):
            with self.assertRaises(RuntimeError):
                state_mod._read_pid_cmdline(224)
            self.assertEqual(exc_closed, [0x1_0000_9999])

        # 5. Missing or failing WinDLL + blank PowerShell stdout fall back without crashing
        for dll_val in [None, mock.Mock(side_effect=OSError("dll unavailable"))]:
            with (
                mock.patch.object(state_mod.sys, "platform", "win32"),
                mock.patch.object(state_mod.os, "name", "nt"),
                mock.patch.object(ctypes, "WinDLL", dll_val, create=True),
                mock.patch.object(
                    state_mod.subprocess,
                    "run",
                    side_effect=[
                        mock.Mock(returncode=0, stdout="   \r\n"),
                        mock.Mock(returncode=0, stdout="INFO: No tasks are running\r\n"),
                    ],
                ),
            ):
                self.assertIsNone(state_mod._read_pid_cmdline(224))

    def test_recycled_pid_rejects_sidecar_substrings_and_log_paths(self) -> None:
        from hermes_flux_relay import state as state_mod

        if os.name == "nt":
            # Real Windows child tests for both Codex P1 cases: search term with leading apostrophe
            # and log path containing the sidecar name must NEVER receive SIGTERM on PID reuse.
            for label, arg in (
                ("apostrophe_search_term", "'hermes-flux-relay-sidecar"),
                ("log_path_argument", r"C:\Logs\hermes-flux-relay-sidecar.log"),
            ):
                with tempfile.TemporaryDirectory() as tmp:
                    sdir = Path(tmp) / "relay"
                    child = subprocess.Popen(
                        [
                            sys.executable,
                            "-B",
                            "-c",
                            "import sys; print(sys.stdin.read().count(sys.argv[1]))",
                            arg,
                        ],
                        stdin=subprocess.PIPE,
                        stdout=subprocess.PIPE,
                    )
                    try:
                        state_mod.write_sidecar_pid_record(
                            sdir,
                            pid=child.pid,
                            bin_path=r"C:\Tools\hermes-flux-relay-sidecar.exe",
                            instance_id=f"inst_reused_{label}",
                        )
                        rec = state_mod.read_sidecar_pid_record(sdir)
                        self.assertFalse(state_mod.is_recorded_sidecar_running(rec), label)
                        with mock.patch.object(state_mod.os, "kill") as kill_mock:
                            killed = state_mod.terminate_existing_sidecar(sdir, wait_timeout=0.1)
                        self.assertIsNone(killed, label)
                        kill_mock.assert_not_called()
                        self.assertIsNone(state_mod.read_sidecar_pid_record(sdir), label)
                        self.assertIsNone(child.poll(), f"{label}: unrelated child must remain alive")
                    finally:
                        if child.stdin is not None:
                            child.stdin.close()
                        try:
                            child.wait(timeout=3)
                        except subprocess.TimeoutExpired:
                            child.kill()
                            child.wait(timeout=2)
                        if child.stdout is not None:
                            child.stdout.close()

        # Cross-platform executable-identity contract for _pid_matches_sidecar
        cases = [
            # Positive executable matches
            (["C:\\Tools\\hermes-flux-relay-sidecar.exe"], "C:\\Tools\\hermes-flux-relay-sidecar.exe", True),
            (["hermes-flux-relay-sidecar.exe"], "C:\\Tools\\hermes-flux-relay-sidecar.exe", True),
            (["C:\\Tools\\hermes-flux-relay-sidecar"], "C:\\Tools\\hermes-flux-relay-sidecar.exe", True),
            (["/usr/bin/python3.12", "/opt/relay/hermes-flux-relay-sidecar"], "/opt/relay/hermes-flux-relay-sidecar", True),
            (["/bin/sh", "/tmp/hermes-flux-relay-sidecar"], "/tmp/hermes-flux-relay-sidecar", True),
            (["/opt/bin/hermes-flux-relay-sidecar"], None, True),
            (["C:\\bin\\hermes-flux-relay-sidecar-x86_64-pc-windows-msvc.exe"], None, True),
            (["/opt/bin/hermes-flux-relay-sidecar-x86_64-unknown-linux-musl"], "C:\\Python312\\python.exe", True),
            # Negative recycled-PID cases (must NEVER match substrings/arguments/non-executables)
            (
                ["C:\\Python312\\python.exe", "-B", "-c", "print(1)", "'hermes-flux-relay-sidecar"],
                "C:\\Tools\\hermes-flux-relay-sidecar.exe",
                False,
            ),
            (
                ["C:\\Python312\\python.exe", "-B", "-c", "print(1)", "C:\\Logs\\hermes-flux-relay-sidecar.log"],
                "C:\\Tools\\hermes-flux-relay-sidecar.exe",
                False,
            ),
            (
                ["C:\\Windows\\notepad.exe", "C:\\Tools\\hermes-flux-relay-sidecar.exe"],
                "C:\\Tools\\hermes-flux-relay-sidecar.exe",
                False,
            ),
            (
                ["C:\\Python312\\python.exe", "C:\\Tools\\hermes-flux-relay-sidecar.exe"],
                "C:\\Tools\\hermes-flux-relay-sidecar.exe",
                False,
            ),
            (
                ["C:\\Python312\\python.exe", "C:\\Logs\\hermes-flux-relay-sidecar.log"],
                "/opt/relay/hermes-flux-relay-sidecar",
                False,
            ),
            (["C:\\Logs\\hermes-flux-relay-sidecar-2026.log"], None, False),
            (["C:\\Python312\\python.exe", "-c", "print(1)", "hermes-flux-relay-sidecar"], None, False),
        ]
        with mock.patch.object(state_mod.os, "getpid", return_value=111):
            for argv_val, rec_bin, expected in cases:
                with mock.patch.object(state_mod, "_read_pid_cmdline", return_value=argv_val):
                    self.assertEqual(
                        state_mod._pid_matches_sidecar(224, rec_bin),
                        expected,
                        f"argv={argv_val!r} rec_bin={rec_bin!r}",
                    )
            # Verify POSIX case-sensitive path normalization branch cleanly
            with (
                mock.patch.object(state_mod.os, "name", "posix"),
                mock.patch.object(
                    state_mod,
                    "_read_pid_cmdline",
                    return_value=["/usr/bin/python3", "/Opt/Relay/hermes-flux-relay-sidecar"],
                ),
            ):
                self.assertTrue(
                    state_mod._pid_matches_sidecar(224, "/Opt/Relay/hermes-flux-relay-sidecar")
                )
                self.assertFalse(
                    state_mod._pid_matches_sidecar(224, "/opt/relay/hermes-flux-relay-sidecar")
                )

    def test_darwin_space_path_handover_positive_and_negative_data_args(self) -> None:
        import ctypes
        from hermes_flux_relay import state as state_mod

        spaced_bin = (
            "/Users/alex/Library/Application Support/Hermes/relay/bin/v0.2.0/"
            "hermes-flux-relay-sidecar-aarch64-apple-darwin"
        )
        custom_bin = "/Users/alex/Library/Application Support/Hermes/relay/bin/v0.2.0/Local Relay"
        spaced_script = "/Users/alex/Library/Application Support/Hermes/relay/bin/hermes-flux-relay-sidecar"
        staging_script = (
            "/Users/alex/Library/Application Support/Hermes - staging/relay/bin/hermes-flux-relay-sidecar"
        )

        def _build_procargs2(exec_path: str, argv: list[str], *, pad_nuls: int = 3) -> bytes:
            argc_bytes = len(argv).to_bytes(4, byteorder=sys.byteorder, signed=True)
            body = exec_path.encode("utf-8") + (b"\x00" * pad_nuls)
            for arg in argv:
                body += arg.encode("utf-8") + b"\x00"
            return argc_bytes + body

        class _FakeLibSystem:
            def __init__(
                self,
                *,
                pidpath_bytes: bytes | None = None,
                procargs2_payload: bytes | None = None,
                sysctl_impl=None,
            ) -> None:
                class _ProcPidPath:
                    argtypes = None
                    restype = None

                    def __call__(_self, _pid: int, buf, buf_size: int) -> int:
                        if pidpath_bytes is None:
                            return 0
                        n = min(len(pidpath_bytes), buf_size - 1)
                        ctypes.memmove(ctypes.addressof(buf), pidpath_bytes, n)
                        buf[n] = b"\x00"
                        return n

                class _Sysctl:
                    argtypes = None
                    restype = None

                    def __call__(_self, mib, namelen: int, oldp, oldlenp, _newp, _newlen: int) -> int:
                        if sysctl_impl is not None:
                            return sysctl_impl(mib, namelen, oldp, oldlenp)
                        if procargs2_payload is None:
                            return -1
                        assert namelen == 3 and mib[0] == 1 and mib[1] == 49
                        if oldp is None:
                            oldlenp._obj.value = len(procargs2_payload)
                            return 0
                        cap = oldlenp._obj.value
                        if cap < len(procargs2_payload):
                            return -1
                        ctypes.memmove(ctypes.addressof(oldp), procargs2_payload, len(procargs2_payload))
                        oldlenp._obj.value = len(procargs2_payload)
                        return 0

                self.proc_pidpath = _ProcPidPath()
                self.sysctl = _Sysctl()

        def _run_handover(
            *,
            bin_path: str,
            cdll_side_effect,
            ps_side_effect,
            expect_killed: bool,
        ):
            with tempfile.TemporaryDirectory() as tmp:
                sdir = Path(tmp) / "relay"
                state_mod.write_sidecar_pid_record(sdir, pid=224, bin_path=bin_path, instance_id="inst_darwin")
                kill_mock = mock.Mock()
                alive_state = {"alive": True}

                def _fake_kill(pid: int, sig: int) -> None:
                    kill_mock(pid, sig)
                    alive_state["alive"] = False

                with (
                    mock.patch.object(state_mod.sys, "platform", "darwin"),
                    mock.patch.object(state_mod.os, "name", "posix"),
                    mock.patch.object(state_mod.os, "getpid", return_value=111),
                    mock.patch.object(state_mod, "is_pid_alive", side_effect=lambda _p: alive_state["alive"]),
                    mock.patch.object(state_mod.os, "kill", side_effect=_fake_kill),
                    mock.patch.object(ctypes, "CDLL", side_effect=cdll_side_effect),
                    mock.patch.object(state_mod.subprocess, "run", side_effect=ps_side_effect) as run_mock,
                ):
                    res = state_mod.terminate_existing_sidecar(sdir, wait_timeout=0.1)

                if expect_killed:
                    self.assertEqual(res, 224)
                    kill_mock.assert_called_once_with(224, state_mod.signal.SIGTERM)
                else:
                    self.assertIsNone(res)
                    kill_mock.assert_not_called()
                self.assertIsNone(state_mod.read_sidecar_pid_record(sdir))
                return run_mock

        # 1. Primary Darwin path: native KERN_PROCARGS2 preserves exact boundaries for spaces, hyphens,
        #    interpreters, and rejects space-containing venv running inspect.py P --json (zero ps calls).
        for label, target_bin, payload, should_kill in (
            (
                "procargs2_app_support_bin",
                spaced_bin,
                _build_procargs2(spaced_bin, [spaced_bin, "--mode", "relay"]),
                True,
            ),
            (
                "procargs2_staging_hyphen_bin",
                staging_script,
                _build_procargs2(staging_script, [staging_script, "--wait-stdin"]),
                True,
            ),
            (
                "procargs2_interpreter_staging_script",
                staging_script,
                _build_procargs2(
                    "/opt/homebrew/bin/python3.12",
                    ["/Users/alex/My Venv/bin/python3", staging_script, "--wait-stdin"],
                ),
                True,
            ),
            (
                "procargs2_space_venv_inspect_data_arg",
                spaced_bin,
                _build_procargs2(
                    "/opt/homebrew/bin/python3.12",
                    ["/Users/alex/My Venv/bin/python3", "inspect.py", spaced_bin, "--json"],
                ),
                False,
            ),
            (
                "procargs2_custom_binary_inspect_data_arg",
                custom_bin,
                _build_procargs2(
                    "/opt/homebrew/bin/python3.12",
                    ["python3", "inspect.py", custom_bin, "--json"],
                ),
                False,
            ),
        ):
            run_m = _run_handover(
                bin_path=target_bin,
                cdll_side_effect=lambda _name, _pl=payload: _FakeLibSystem(procargs2_payload=_pl),
                ps_side_effect=AssertionError(f"{label}: must not invoke ps when KERN_PROCARGS2 succeeds"),
                expect_killed=should_kill,
            )
            self.assertEqual(run_m.call_count, 0, label)

        # 2. Fallback 1 & 2 (KERN_PROCARGS2 fails): proc_pidpath / ps -o comm= resolves intact non-interpreter
        run_m = _run_handover(
            bin_path=spaced_bin,
            cdll_side_effect=lambda _name: _FakeLibSystem(pidpath_bytes=spaced_bin.encode("utf-8")),
            ps_side_effect=AssertionError("must not invoke ps when proc_pidpath resolves non-interpreter"),
            expect_killed=True,
        )
        self.assertEqual(run_m.call_count, 0)

        def _ps_comm_only(cmd, **_kw):
            if "comm=" in cmd:
                return mock.Mock(returncode=0, stdout=spaced_bin + "\n")
            raise AssertionError(f"unexpected ps call: {cmd}")

        _run_handover(
            bin_path=spaced_bin,
            cdll_side_effect=OSError("libSystem unavailable"),
            ps_side_effect=_ps_comm_only,
            expect_killed=True,
        )

        # 3. Round 3 P1 negative regressions via anchored ps -o command= fallback (KERN_PROCARGS2 fails):
        #    relative script or venv python3 passing recorded path as data must NEVER receive SIGTERM.
        for label, target_bin, cmd_out in (
            ("r3_p1_std_rel_inspect", spaced_bin, f"python3 inspect.py {spaced_bin} --json\n"),
            ("r3_p1_std_venv_inspect", spaced_bin, f"/Users/alex/venv/bin/python3 inspect.py {spaced_bin} --json\n"),
            ("r3_p1_custom_rel_inspect", custom_bin, f"python3 inspect.py {custom_bin} --json\n"),
            ("r3_p1_custom_venv_inspect", custom_bin, f"/Users/alex/venv/bin/python3 inspect.py {custom_bin} --json\n"),
            (
                "r3_p1_space_venv_inspect",
                spaced_bin,
                f"/Users/alex/My Venv/bin/python3 inspect.py {spaced_bin} --json\n",
            ),
            (
                "r3_p1_python_c_data",
                spaced_bin,
                f"/opt/homebrew/bin/python3.12 -c 'import time; time.sleep(60)' {spaced_bin}\n",
            ),
            ("space_suffix", custom_bin, f"python3 {custom_bin} Helper.py --json\n"),
            ("space_hyphen_continuation", custom_bin, f"python3 {custom_bin} - Helper.py --json\n"),
            ("dot_extension_flag", custom_bin, f"python3 {custom_bin} --helper.py\n"),
        ):
            _run_handover(
                bin_path=target_bin,
                cdll_side_effect=lambda _name: _FakeLibSystem(pidpath_bytes=b"/opt/homebrew/bin/python3.12"),
                ps_side_effect=lambda _cmd, _out=cmd_out, **_kw: mock.Mock(returncode=0, stdout=_out),
                expect_killed=False,
            )

        # Round 4 P1: native KERN_PROCARGS2 payload exceeding 4,096 args falls back to ps -o command=
        # and must STILL reject a space-suffixed sibling script ("Local Relay Helper.py").
        pa2_4097 = _build_procargs2(
            "/opt/homebrew/bin/python3.12",
            ["python3", f"{custom_bin} Helper.py"] + ["x"] * 4095,
        )
        _run_handover(
            bin_path=custom_bin,
            cdll_side_effect=lambda _name: _FakeLibSystem(
                pidpath_bytes=b"/opt/homebrew/bin/python3.12",
                procargs2_payload=pa2_4097,
            ),
            ps_side_effect=lambda _cmd, **_kw: mock.Mock(
                returncode=0,
                stdout=f"python3 {custom_bin} Helper.py " + " ".join(["x"] * 10) + "\n",
            ),
            expect_killed=False,
        )

        # Unrelated grep via proc_pidpath, command=-only fallback, and prefix/word/space-hyphen collisions
        _run_handover(
            bin_path=spaced_bin,
            cdll_side_effect=lambda _name: _FakeLibSystem(pidpath_bytes=b"/usr/bin/grep"),
            ps_side_effect=AssertionError("grep resolved via proc_pidpath needs no ps"),
            expect_killed=False,
        )
        for neg_bin, neg_cmd in (
            (spaced_bin, f"/usr/bin/grep {spaced_bin} /tmp/a.log\n"),
            (spaced_script, f"{spaced_script}-other --wait-stdin\n"),
            (spaced_script, f"/usr/bin/python3 {spaced_script}-other --wait-stdin\n"),
            (custom_bin, f"{custom_bin} Helper --json\n"),
            (custom_bin, f"{custom_bin} - Helper --json\n"),
            (custom_bin, f"{custom_bin} v2\n"),
        ):
            _run_handover(
                bin_path=neg_bin,
                cdll_side_effect=OSError("no libSystem"),
                ps_side_effect=lambda cmd, _out=neg_cmd, **_kw: (
                    mock.Mock(returncode=1, stdout="")
                    if "comm=" in cmd
                    else mock.Mock(returncode=0, stdout=_out)
                ),
                expect_killed=False,
            )

        # 4. Round 3 P2 positive regressions: space-and-hyphen directory ("Hermes - staging") plus
        #    Application Support bare/flagged/normpath forms in anchored ps -o command= fallback.
        for target_bin, cmd_stdout in (
            (spaced_bin, spaced_bin + "\n"),
            (spaced_bin, f"{spaced_bin} --mode relay\n"),
            (spaced_bin, f"{spaced_bin} --host=127.0.0.1\n"),
            (spaced_bin, f"{spaced_bin} -v\n"),
            (staging_script, f"{staging_script} --wait-stdin\n"),
            (spaced_bin.replace("/Hermes/", "/Hermes//"), f"{spaced_bin} --mode relay\n"),
        ):
            _run_handover(
                bin_path=target_bin,
                cdll_side_effect=lambda _name: _FakeLibSystem(),
                ps_side_effect=lambda cmd, _out=cmd_stdout, **_kw: (
                    mock.Mock(returncode=1, stdout="")
                    if "comm=" in cmd
                    else mock.Mock(returncode=0, stdout=_out)
                ),
                expect_killed=True,
            )

        # Interpreter running recorded script under "Hermes - staging" and "Application Support"
        for target_script, py_cmd in (
            (spaced_script, f"/usr/bin/python3 {spaced_script}\n"),
            (staging_script, f"/usr/bin/python3 {staging_script} --wait-stdin\n"),
            (staging_script, f"/Library/Frameworks/Python.framework/Versions/3.12/bin/python3 {staging_script} --wait-stdin\n"),
        ):
            _run_handover(
                bin_path=target_script,
                cdll_side_effect=lambda _name: _FakeLibSystem(pidpath_bytes=b"/usr/bin/python3"),
                ps_side_effect=lambda _cmd, _out=py_cmd, **_kw: mock.Mock(returncode=0, stdout=_out),
                expect_killed=True,
            )

        # Interpreter script via command=-only fallback (proc_pidpath & comm= both unavailable)
        _run_handover(
            bin_path=staging_script,
            cdll_side_effect=OSError("no libSystem"),
            ps_side_effect=lambda cmd, **_kw: (
                mock.Mock(returncode=1, stdout="")
                if "comm=" in cmd
                else mock.Mock(returncode=0, stdout=f"/usr/bin/python3 {staging_script} --wait-stdin\n")
            ),
            expect_killed=True,
        )

        # 5. Direct unit tests for _parse_darwin_procargs2 and _read_darwin_procargs2 sysctl bounds
        self.assertEqual(
            state_mod._parse_darwin_procargs2(_build_procargs2("/bin/app", ["app", "", "end"])),
            ["/bin/app", "", "end"],
        )
        self.assertEqual(
            state_mod._parse_darwin_procargs2(_build_procargs2("", ["/bin/app", "--flag"])),
            ["/bin/app", "--flag"],
        )
        for bad_raw in (
            b"",
            b"\x01\x00",
            (0).to_bytes(4, sys.byteorder, signed=True) + b"/bin/app\x00app\x00",
            (4097).to_bytes(4, sys.byteorder, signed=True) + b"/bin/app\x00app\x00",
            (1).to_bytes(4, sys.byteorder, signed=True) + b"/bin/app_no_nul",
            (2).to_bytes(4, sys.byteorder, signed=True) + b"/bin/app\x00\x00app\x00",
            (2).to_bytes(4, sys.byteorder, signed=True) + b"/bin/app\x00\x00app\x00unterminated",
            (1).to_bytes(4, sys.byteorder, signed=True) + b"\x00\x00\x00",
        ):
            self.assertIsNone(state_mod._parse_darwin_procargs2(bad_raw), repr(bad_raw))

        # Oversized KERN_PROCARGS2 size (> 262_144) must NOT trigger a second query
        oversized_calls: list[int] = []

        def _sysctl_oversized(_mib, _nl, oldp, oldlenp):
            oversized_calls.append(0 if oldp is None else oldlenp._obj.value)
            self.assertIsNone(oldp, "oversized KERN_PROCARGS2 must NOT allocate or issue second query")
            oldlenp._obj.value = 300_000
            return 0

        with mock.patch.object(ctypes, "CDLL", return_value=_FakeLibSystem(sysctl_impl=_sysctl_oversized)):
            self.assertIsNone(state_mod._read_darwin_procargs2(224))
        self.assertEqual(oversized_calls, [0])

        # sysctl ENOMEM growth retry -> succeeds on resized fetch
        grow_payload = _build_procargs2(staging_script, [staging_script, "--wait-stdin"])
        grow_state = {"calls": 0}

        def _sysctl_grow(_mib, _nl, oldp, oldlenp):
            grow_state["calls"] += 1
            if oldp is None:
                oldlenp._obj.value = 8 if grow_state["calls"] == 1 else len(grow_payload)
                return 0
            if oldlenp._obj.value < len(grow_payload):
                return -1
            ctypes.memmove(ctypes.addressof(oldp), grow_payload, len(grow_payload))
            oldlenp._obj.value = len(grow_payload)
            return 0

        with mock.patch.object(ctypes, "CDLL", return_value=_FakeLibSystem(sysctl_impl=_sysctl_grow)):
            self.assertEqual(state_mod._read_darwin_procargs2(224), [staging_script, "--wait-stdin"])
        self.assertEqual(grow_state["calls"], 4)

        # sysctl edge failures: short out_size, oversized out_size, re-probe failure, non-growing retry, and retry exhaustion
        def _sysctl_short_out(_mib, _nl, oldp, oldlenp):
            if oldp is None:
                oldlenp._obj.value = 32
                return 0
            oldlenp._obj.value = 2
            return 0

        def _sysctl_oversized_out(_mib, _nl, oldp, oldlenp):
            if oldp is None:
                oldlenp._obj.value = 32
                return 0
            oldlenp._obj.value = 999
            return 0

        reprobe_fail_n = {"n": 0}

        def _sysctl_reprobe_fail(_mib, _nl, oldp, oldlenp):
            reprobe_fail_n["n"] += 1
            if reprobe_fail_n["n"] == 1:
                oldlenp._obj.value = 16
                return 0
            return -1

        def _sysctl_non_growing(_mib, _nl, oldp, oldlenp):
            if oldp is None:
                oldlenp._obj.value = 16
                return 0
            return -1

        exhaust_sz = {"sz": 16}

        def _sysctl_always_grow(_mib, _nl, oldp, oldlenp):
            if oldp is None:
                exhaust_sz["sz"] += 16
                oldlenp._obj.value = exhaust_sz["sz"]
                return 0
            return -1

        for impl in (_sysctl_short_out, _sysctl_oversized_out, _sysctl_reprobe_fail, _sysctl_non_growing, _sysctl_always_grow):
            with mock.patch.object(ctypes, "CDLL", return_value=_FakeLibSystem(sysctl_impl=impl)):
                self.assertIsNone(state_mod._read_darwin_procargs2(224))

        # 6. Fallback edge cases: ps errors/empty outputs and empty expected_bin_path
        with (
            mock.patch.object(state_mod.sys, "platform", "darwin"),
            mock.patch.object(ctypes, "CDLL", side_effect=OSError("no libSystem")),
            mock.patch.object(state_mod.subprocess, "run", side_effect=OSError("ps missing")),
        ):
            self.assertIsNone(state_mod._read_pid_cmdline(224))

        with (
            mock.patch.object(state_mod.sys, "platform", "darwin"),
            mock.patch.object(ctypes, "CDLL", return_value=_FakeLibSystem(pidpath_bytes=b"/usr/bin/python3")),
            mock.patch.object(
                state_mod.subprocess,
                "run",
                side_effect=[
                    mock.Mock(returncode=0, stdout="/usr/bin/python3\n"),
                    mock.Mock(returncode=1, stdout=""),
                ],
            ),
        ):
            self.assertEqual(state_mod._read_pid_cmdline(224, expected_bin_path=staging_script), ["/usr/bin/python3"])
            self.assertEqual(state_mod._read_pid_cmdline(224, expected_bin_path=staging_script), ["/usr/bin/python3"])

        self.assertIsNone(state_mod._match_darwin_anchored_command("   ", exe_path=None, expected_bin_path=spaced_bin))
        self.assertIsNone(state_mod._match_darwin_anchored_command(spaced_bin, exe_path=None, expected_bin_path=""))
        self.assertFalse(state_mod._starts_with_path_token(spaced_bin, ""))
        self.assertFalse(state_mod._matches_darwin_target_prefix(spaced_bin, ""))


    def test_devices_and_revoke_pop_refresh_without_mutating_config(self) -> None:
        import urllib.error
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        from hermes_flux_relay.cli import redact_secrets
        from hermes_flux_relay.pkce import build_gw_auth_pop_message
        from hermes_flux_relay.state import build_sidecar_env, ensure_gateway_identity, save_config

        with tempfile.TemporaryDirectory() as tmp:
            sdir = Path(tmp) / "relay"
            ident = ensure_gateway_identity(sdir, instance_id="inst_pop_py_1", gateway_addr="127.0.0.1:9119")
            ident["control_plane_url"] = "https://saved-cp.example"
            ident["pop_manifest_b64"] = "AQID"
            ident["root_pub_key_hex"] = "aa" * 32
            ident["session_token"] = "expired_sess_tok"
            ident["gateway_token"] = "hf_gw_old.sig"
            save_config(sdir, ident)
            cfg_path = sdir / "config.json"
            before_bytes = cfg_path.read_bytes()
            before_mtime_ns = cfg_path.stat().st_mtime_ns

            # build_sidecar_env prefers gateway_token over session_token and falls back
            env_gw = build_sidecar_env(ident, gateway_addr="127.0.0.1:9119", state_dir=sdir)
            self.assertEqual(env_gw["HERMES_RELAY_GATEWAY_TOKEN"], "hf_gw_old.sig")
            only_sess = dict(ident)
            del only_sess["gateway_token"]
            env_sess = build_sidecar_env(only_sess, gateway_addr="127.0.0.1:9119", state_dir=sdir)
            self.assertEqual(env_sess["HERMES_RELAY_GATEWAY_TOKEN"], "expired_sess_tok")

            # Redaction masks hf_gw_ tokens
            self.assertNotIn("hf_gw_secret123.sig456", redact_secrets("err hf_gw_secret123.sig456"))

            calls: list[tuple[str, str, dict | None, dict | None]] = []
            gw_id_pk = Ed25519PublicKey.from_public_bytes(bytes.fromhex(ident["gw_identity_pub_key_hex"]))

            def fake_http(url: str, method: str = "GET", body=None, headers=None):
                calls.append((method, url, body, headers))
                if url.endswith("/v1/auth/gateway/token"):
                    self.assertEqual(method, "POST")
                    self.assertIsNone(headers)
                    msg = build_gw_auth_pop_message(
                        body["instanceId"],
                        bytes.fromhex(body["gwPubKeyHex"]),
                        body["timestampMs"],
                        body["nonce"],
                    )
                    gw_id_pk.verify(bytes.fromhex(body["signatureHex"]), msg)
                    return {"ok": True, "gatewayToken": "hf_gw_fresh.tok", "ttlSec": 3600}
                if (headers or {}).get("Authorization") == "Bearer hf_gw_old.sig":
                    raise urllib.error.HTTPError(url, 401, "Unauthorized", {}, None)
                self.assertEqual((headers or {}).get("Authorization"), "Bearer hf_gw_fresh.tok")
                if url.endswith("/devices"):
                    return {"devices": [{"deviceId": "d1"}]}
                return {"ok": True, "deviceId": "d1"}

            out_dev = io.StringIO()
            rc_dev = run_cli(["--state-dir", str(sdir), "devices"], stdout=out_dev, http_json=fake_http)
            self.assertEqual(rc_dev, 0)
            self.assertEqual(json.loads(out_dev.getvalue()), {"devices": [{"deviceId": "d1"}]})
            self.assertEqual(calls[0][1], "https://saved-cp.example/v1/instances/inst_pop_py_1/devices")
            self.assertEqual(calls[1][1], "https://saved-cp.example/v1/auth/gateway/token")
            self.assertEqual(calls[2][1], "https://saved-cp.example/v1/instances/inst_pop_py_1/devices")

            # revoke with explicit --control-plane overrides saved URL
            calls.clear()
            out_rev = io.StringIO()
            rc_rev = run_cli(
                ["--control-plane", "https://override-cp.example", "--state-dir", str(sdir), "revoke", "--device-id", "d1"],
                stdout=out_rev,
                http_json=fake_http,
            )
            self.assertEqual(rc_rev, 0)
            self.assertEqual(calls[0][1], "https://override-cp.example/v1/instances/inst_pop_py_1/devices/d1/revoke")
            self.assertEqual(calls[1][1], "https://override-cp.example/v1/auth/gateway/token")
            self.assertEqual(calls[2][1], "https://override-cp.example/v1/instances/inst_pop_py_1/devices/d1/revoke")

            # config.json must NOT be modified (mtime and bytes identical)
            self.assertEqual(cfg_path.read_bytes(), before_bytes)
            self.assertEqual(cfg_path.stat().st_mtime_ns, before_mtime_ns)

            # When /v1/auth/gateway/token returns 404, original 401 is re-raised
            def fake_http_404_mint(url: str, method: str = "GET", body=None, headers=None):
                if url.endswith("/v1/auth/gateway/token"):
                    raise urllib.error.HTTPError(url, 404, "Not Found", {}, None)
                raise urllib.error.HTTPError(url, 401, "Unauthorized", {}, None)

            with self.assertRaises(urllib.error.HTTPError) as ctx:
                run_cli(["--state-dir", str(sdir), "devices"], stdout=io.StringIO(), http_json=fake_http_404_mint)
            self.assertEqual(ctx.exception.code, 401)

    def test_up_and_login_persist_gateway_token_when_returned(self) -> None:
        from hermes_flux_relay.state import load_config

        with tempfile.TemporaryDirectory() as tmp:
            sdir = Path(tmp) / "relay-up"
            fake_gw = mock.patch(
                "hermes_flux_relay.cli.discover_gateway_addr",
                return_value="127.0.0.1:9119",
            )
            fake_inst = mock.patch(
                "hermes_flux_relay.cli.probe_gateway_install_id",
                return_value="inst_local_12345678",
            )

            def fake_up_http(url: str, method: str = "GET", body=None, headers=None):
                return {
                    "ok": True,
                    "instanceId": "inst_up_gt_1",
                    "rootPubKeyHex": "aa" * 32,
                    "popManifestB64": "AQID",
                    "sessionToken": "sess_up_tok",
                    "gatewayToken": "hf_gw_up_payload.sig",
                }

            out = io.StringIO()
            with fake_gw, fake_inst:
                rc = run_cli(
                    ["--control-plane", "https://cp.example", "--state-dir", str(sdir), "up", "--auth-key-stdin", "--no-install-plugin"],
                    stdin=io.StringIO("hf_pre_abc123\n"),
                    stdout=out,
                    http_json=fake_up_http,
                )
            self.assertEqual(rc, 0)
            self.assertNotIn("hf_gw_up_payload", out.getvalue())
            saved = load_config(sdir)
            self.assertEqual(saved["gateway_token"], "hf_gw_up_payload.sig")
            self.assertEqual(saved["session_token"], "sess_up_tok")

    def test_legacy_cloud_control_plane_url_migrates_to_broker(self) -> None:
        from hermes_flux_relay.state import build_sidecar_env, migrate_legacy_control_plane_url

        self.assertEqual(
            migrate_legacy_control_plane_url("https://cloud.hermesflux.com"),
            "https://broker.hermesflux.com",
        )
        self.assertEqual(
            migrate_legacy_control_plane_url("https://cloud.hermesflux.com/"),
            "https://broker.hermesflux.com",
        )
        self.assertEqual(
            migrate_legacy_control_plane_url("http://127.0.0.1:4100"),
            "http://127.0.0.1:4100",
        )
        self.assertEqual(
            migrate_legacy_control_plane_url("https://saved-cp.example"),
            "https://saved-cp.example",
        )
        with tempfile.TemporaryDirectory() as tmp:
            sdir = Path(tmp) / "relay"
            base_cfg = {
                "instance_id": "inst_mig_1",
                "control_plane_url": "https://cloud.hermesflux.com/",
                "pop_manifest_b64": "AQID",
                "root_pub_key_hex": "aa" * 32,
                "ed25519_seed_hex": "11" * 32,
                "x25519_seed_hex": "22" * 32,
            }
            save_config(sdir, base_cfg)
            loaded = load_config(sdir)
            self.assertEqual(loaded["control_plane_url"], "https://broker.hermesflux.com")
            env_migrated = build_sidecar_env(base_cfg, gateway_addr="127.0.0.1:9119", state_dir=sdir)
            self.assertEqual(env_migrated["HERMES_RELAY_CONTROL_PLANE_URL"], "https://broker.hermesflux.com")
            custom_cfg = dict(base_cfg, control_plane_url="http://127.0.0.1:4100")
            env_custom = build_sidecar_env(custom_cfg, gateway_addr="127.0.0.1:9119", state_dir=sdir)
            self.assertEqual(env_custom["HERMES_RELAY_CONTROL_PLANE_URL"], "http://127.0.0.1:4100")


if __name__ == "__main__":
    unittest.main()
