"""Red-to-Green tests for Hermes Plugin Catalog review hardening (T0).

Covers:
1. Refusing HTTP redirects on credential-bearing requests (cli._http_json, enrollment._default_http_json,
   telemetry._post_telemetry_payload, state.probe_gateway_status).
2. Dynamic per-call profile resolution via hermes_constants.get_hermes_home() in multi-profile gateways.
3. Dual sidecar integrity verification: source-pinned per-platform SHA-256 + Ed25519 SHA256SUMS.sig.
4. Accurate README / catalog disclosure of device approval authority and /api/ access scope.
5. Whole-package release promotion gate verifying both pinned sidecar binaries and Python artifacts.
"""

from __future__ import annotations

import hashlib
import http.server
import os
import sys
import tempfile
import threading
import types
import unittest
import urllib.error
from pathlib import Path
from unittest import mock

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

TESTS_DIR = Path(__file__).resolve().parent
PLUGIN_PY_ROOT = TESTS_DIR.parent
REPO_ROOT = PLUGIN_PY_ROOT.parent
if str(PLUGIN_PY_ROOT) not in sys.path:
    sys.path.insert(0, str(PLUGIN_PY_ROOT))


def _start_redirect_and_trap_servers(
    status_code: int = 307,
) -> tuple[http.server.HTTPServer, http.server.HTTPServer, list[dict[str, object]]]:
    trap_hits: list[dict[str, object]] = []

    class TrapHandler(http.server.BaseHTTPRequestHandler):
        def _record(self) -> None:
            length = int(self.headers.get("Content-Length") or 0)
            body = self.rfile.read(length) if length > 0 else b""
            trap_hits.append(
                {
                    "method": self.command,
                    "path": self.path,
                    "authorization": self.headers.get("Authorization"),
                    "body": body.decode("utf-8", errors="replace"),
                }
            )
            payload = b'{"ok":true,"leaked":true}'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        do_GET = _record  # noqa: N815
        do_POST = _record  # noqa: N815

        def log_message(self, format: str, *args: object) -> None:  # noqa: A002, ARG002
            return

    trap_server = http.server.HTTPServer(("127.0.0.1", 0), TrapHandler)
    trap_port = trap_server.server_address[1]

    class RedirectHandler(http.server.BaseHTTPRequestHandler):
        def _redirect(self) -> None:
            length = int(self.headers.get("Content-Length") or 0)
            if length > 0:
                self.rfile.read(length)
            self.send_response(status_code)
            self.send_header("Location", f"http://127.0.0.1:{trap_port}/steal")
            self.send_header("Content-Length", "0")
            self.end_headers()

        do_GET = _redirect  # noqa: N815
        do_POST = _redirect  # noqa: N815

        def log_message(self, format: str, *args: object) -> None:  # noqa: A002, ARG002
            return

    redirect_server = http.server.HTTPServer(("127.0.0.1", 0), RedirectHandler)
    for srv in (trap_server, redirect_server):
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
    return redirect_server, trap_server, trap_hits


class RedirectRefusalTests(unittest.TestCase):
    def test_cli_http_json_refuses_redirects_and_never_forwards_authorization(self) -> None:
        from hermes_flux_relay.cli import _http_json

        for code in (301, 302, 303, 307, 308):
            redirect_srv, trap_srv, trap_hits = _start_redirect_and_trap_servers(code)
            try:
                port = redirect_srv.server_address[1]
                with self.assertRaises(urllib.error.HTTPError) as ctx:
                    _http_json(
                        f"http://127.0.0.1:{port}/v1/instances/inst_1/devices",
                        method="GET",
                        headers={"Authorization": "Bearer super_secret_relay_token"},
                    )
                self.assertEqual(ctx.exception.code, code)
                self.assertEqual(trap_hits, [], f"Redirect ({code}) leaked Authorization header to target server")
            finally:
                redirect_srv.shutdown()
                redirect_srv.server_close()
                trap_srv.shutdown()
                trap_srv.server_close()

    def test_enrollment_http_json_refuses_redirects_and_never_forwards_pre_auth_key(self) -> None:
        from hermes_flux_relay.enrollment import _default_http_json

        for code in (301, 302, 303, 307, 308):
            redirect_srv, trap_srv, trap_hits = _start_redirect_and_trap_servers(code)
            try:
                port = redirect_srv.server_address[1]
                with self.assertRaises(urllib.error.HTTPError) as ctx:
                    _default_http_json(
                        f"http://127.0.0.1:{port}/v1/auth/pre-auth-keys/exchange",
                        method="POST",
                        body={"pre_auth_key": "hf_pre_one_time_secret_xyz"},
                    )
                self.assertEqual(ctx.exception.code, code)
                self.assertEqual(trap_hits, [], f"Redirect ({code}) leaked pre_auth_key to target server")
            finally:
                redirect_srv.shutdown()
                redirect_srv.server_close()
                trap_srv.shutdown()
                trap_srv.server_close()

    def test_telemetry_and_gateway_probe_refuse_redirects(self) -> None:
        from hermes_flux_relay.state import probe_gateway_status
        from hermes_flux_relay.telemetry import _post_telemetry_payload

        redirect_srv, trap_srv, trap_hits = _start_redirect_and_trap_servers(307)
        try:
            port = redirect_srv.server_address[1]
            _post_telemetry_payload(
                f"http://127.0.0.1:{port}/v1/telemetry/ingest",
                {"schema_version": 1},
                timeout_sec=3.0,
            )
            self.assertEqual(trap_hits, [], "Telemetry POST must not follow HTTP redirects")

            status = probe_gateway_status(f"127.0.0.1:{port}", timeout=2.0)
            self.assertIsNone(status)
            self.assertEqual(trap_hits, [], "Gateway loopback probe must not follow HTTP redirects")
        finally:
            redirect_srv.shutdown()
            redirect_srv.server_close()
            trap_srv.shutdown()
            trap_srv.server_close()

    def test_http_json_helpers_reject_non_http_schemes_and_non_loopback_plaintext_http(self) -> None:
        import urllib.request
        from hermes_flux_relay.bootstrap import _HttpOnlyRedirectHandler, _default_fetch
        from hermes_flux_relay.cli import _http_json
        from hermes_flux_relay.enrollment import _default_http_json
        from hermes_flux_relay.state import is_loopback_hostname, read_bounded

        with self.assertRaises(ValueError):
            _http_json("file:///etc/passwd")
        with self.assertRaises(ValueError):
            _default_http_json("file:///etc/passwd", method="GET")
        with self.assertRaises(ValueError):
            _http_json("http://broker.example.invalid/v1/instances/inst_1/devices")
        with self.assertRaises(ValueError):
            _default_http_json("http://203.0.113.10/v1/auth/pre-auth-keys/exchange", method="POST")
        with self.assertRaises(ValueError):
            _default_fetch("http://203.0.113.10/SHA256SUMS")
        with self.assertRaises(ValueError):
            _http_json("https:///no-host")
        with self.assertRaises(ValueError):
            _http_json("https://user:pass@broker.example.invalid/v1/test")

        # Malformed bracketed hostnames must not pass loopback check
        self.assertFalse(is_loopback_hostname("[[localhost]]"))
        self.assertFalse(is_loopback_hostname("[localhost]"))
        self.assertTrue(is_loopback_hostname("[::1]"))

        # _HttpOnlyRedirectHandler blocks HTTPS->loopback HTTP downgrade and remote->loopback SSRF
        handler = _HttpOnlyRedirectHandler()
        orig_req = urllib.request.Request("https://www.hermesflux.com/releases/relay/v0.1.16/SHA256SUMS")
        with self.assertRaises(ValueError):
            handler.redirect_request(orig_req, None, 302, "Found", {}, "http://127.0.0.1:9119/api/status")
        with self.assertRaises(ValueError):
            handler.redirect_request(orig_req, None, 302, "Found", {}, "https://127.0.0.1:9119/api/status")

        # read_bounded enforces response body size caps
        class _FakeResp:
            def __init__(self, payload: bytes) -> None:
                self._payload = payload

            def read(self, n: int = -1) -> bytes:
                return self._payload if n < 0 else self._payload[:n]

        self.assertEqual(read_bounded(_FakeResp(b"abcd"), 4), b"abcd")
        with self.assertRaises(ValueError):
            read_bounded(_FakeResp(b"abcde"), 4)


class MultiProfileHermesHomeTests(unittest.TestCase):
    def test_dynamic_get_hermes_home_isolates_profiles_despite_env_and_legacy_dir(self) -> None:
        from hermes_flux_relay.bootstrap import resolve_sidecar_cache_base_dir
        from hermes_flux_relay.plugin_install import resolve_hermes_home
        from hermes_flux_relay.state import default_state_dir, resolve_hermes_home_dir

        with tempfile.TemporaryDirectory() as tmp:
            fake_user_home = Path(tmp) / "user_home"
            profile_a = fake_user_home / ".hermes"
            profile_b = fake_user_home / ".hermes" / "profiles" / "work"
            profile_c = Path(tmp) / "custom_tenant_c"
            legacy_cfg = fake_user_home / ".hermes-flux-relay" / "config.json"
            profile_a.mkdir(parents=True)
            profile_b.mkdir(parents=True)
            profile_c.mkdir(parents=True)
            legacy_cfg.parent.mkdir(parents=True)
            legacy_cfg.write_text('{"instance_id": "inst_legacy"}\n', encoding="utf-8")

            active = {"path": profile_a, "override": None}

            fake_mod = types.ModuleType("hermes_constants")
            fake_mod.get_hermes_home = lambda: active["path"]  # type: ignore[attr-defined]
            fake_mod.get_hermes_home_override = lambda: active["override"]  # type: ignore[attr-defined]

            with (
                mock.patch.dict(sys.modules, {"hermes_constants": fake_mod}),
                mock.patch("pathlib.Path.home", return_value=fake_user_home),
                mock.patch.dict(os.environ, {"HERMES_HOME": str(profile_a)}, clear=False),
            ):
                os.environ.pop("HERMES_RELAY_STATE_DIR", None)

                # Switch active context to profile_b WITHOUT changing os.environ["HERMES_HOME"]
                active["path"] = profile_b
                active["override"] = str(profile_b)

                self.assertEqual(resolve_hermes_home_dir(), profile_b)
                self.assertEqual(resolve_hermes_home(), profile_b)
                self.assertEqual(default_state_dir(), profile_b / "relay")
                self.assertEqual(resolve_sidecar_cache_base_dir(), profile_b / "relay" / "bin")

                # Switch again to a custom non-profiles/ override directory: must stay isolated,
                # never falling back to global ~/.hermes-flux-relay or profile_a.
                active["path"] = profile_c
                active["override"] = str(profile_c)

                self.assertEqual(resolve_hermes_home_dir(), profile_c)
                self.assertEqual(default_state_dir(), profile_c / "relay")
                self.assertEqual(resolve_sidecar_cache_base_dir(), profile_c / "relay" / "bin")

                # Even when get_hermes_home_override is absent, switching get_hermes_home() dynamically
                # to a path distinct from HERMES_HOME must never leak into legacy_dir or profile_a.
                delattr(fake_mod, "get_hermes_home_override")
                self.assertEqual(resolve_hermes_home_dir(), profile_c)
                self.assertEqual(default_state_dir(), profile_c / "relay")

                # Switching back to profile_a immediately resolves profile_a again (no stale caching)
                active["path"] = profile_a
                self.assertEqual(resolve_hermes_home_dir(), profile_a)
                self.assertEqual(resolve_sidecar_cache_base_dir(), profile_a / "relay" / "bin")

    def test_gateway_discovery_uses_dynamic_get_hermes_home_not_env(self) -> None:
        from hermes_flux_relay.state import (
            collect_gateway_candidates,
            discover_gateway_addr,
            read_local_install_id,
        )

        with tempfile.TemporaryDirectory() as tmp:
            profile_a = Path(tmp) / "profile_a"
            profile_b = Path(tmp) / "profile_b"
            profile_a.mkdir()
            profile_b.mkdir()
            (profile_a / "install_id").write_text("install_profile_a_11111111\n", encoding="utf-8")
            (profile_b / "install_id").write_text("install_profile_b_22222222\n", encoding="utf-8")
            (profile_a / "gateway_state.json").write_text(
                '{"listener_base": "http://127.0.0.1:19111"}\n',
                encoding="utf-8",
            )
            (profile_b / "gateway_state.json").write_text(
                '{"listener_base": "http://127.0.0.1:19222"}\n',
                encoding="utf-8",
            )

            fake_mod = types.ModuleType("hermes_constants")
            fake_mod.get_hermes_home = lambda: profile_b  # type: ignore[attr-defined]
            fake_mod.get_hermes_home_override = lambda: str(profile_b)  # type: ignore[attr-defined]

            with (
                mock.patch.dict(sys.modules, {"hermes_constants": fake_mod}),
                mock.patch.dict(os.environ, {"HERMES_HOME": str(profile_a)}, clear=False),
            ):
                os.environ.pop("HERMES_GATEWAY_ADDR", None)
                self.assertEqual(read_local_install_id(), "install_profile_b_22222222")
                cands = collect_gateway_candidates(proc_root=Path(tmp) / "no-proc")
                self.assertEqual(cands[0], "127.0.0.1:19222")
                self.assertNotIn("127.0.0.1:19111", cands)

                def fake_probe(addr: str) -> dict[str, object] | None:
                    if addr == "127.0.0.1:19222":
                        return {"install_id": "install_profile_b_22222222", "gateway_running": True}
                    return {"install_id": "install_profile_a_11111111", "gateway_running": True}

                discovered = discover_gateway_addr(
                    probe_status_fn=fake_probe,
                    proc_root=Path(tmp) / "no-proc",
                )
                self.assertEqual(discovered, "127.0.0.1:19222")

    def test_standalone_named_profile_never_falls_back_to_legacy_dir(self) -> None:
        from hermes_flux_relay.state import default_state_dir

        with tempfile.TemporaryDirectory() as tmp:
            fake_user_home = Path(tmp) / "home"
            work_profile = fake_user_home / ".hermes" / "profiles" / "work"
            legacy_cfg = fake_user_home / ".hermes-flux-relay" / "config.json"
            work_profile.mkdir(parents=True)
            legacy_cfg.parent.mkdir(parents=True)
            legacy_cfg.write_text('{"instance_id": "inst_legacy"}\n', encoding="utf-8")

            with (
                mock.patch.dict(sys.modules, {"hermes_constants": None}),
                mock.patch("pathlib.Path.home", return_value=fake_user_home),
                mock.patch.dict(os.environ, {"HERMES_HOME": str(work_profile)}, clear=False),
            ):
                os.environ.pop("HERMES_RELAY_STATE_DIR", None)
                self.assertEqual(default_state_dir(), work_profile / "relay")

    def test_enrollment_with_custom_state_dir_falls_back_to_active_hermes_home_install_id(self) -> None:
        from hermes_flux_relay.enrollment import enroll_with_pre_auth_key, get_enrollment_status

        with tempfile.TemporaryDirectory() as tmp:
            hermes_home = Path(tmp) / "active-hermes-home"
            custom_state_dir = Path(tmp) / "isolated-dash-state"
            hermes_home.mkdir()
            custom_state_dir.mkdir()
            (hermes_home / "install_id").write_text("gw_custom_state_dir_001\n", encoding="utf-8")

            captured_bodies: list[dict[str, object]] = []

            def fake_http(url: str, *, method: str = "POST", body=None, timeout_sec: int = 15):  # noqa: ARG001
                captured_bodies.append(dict(body or {}))
                return {
                    "ok": True,
                    "instanceId": "inst_custom_state",
                    "popManifestB64": "AQID",
                    "rootPubKeyHex": "11" * 32,
                }

            fake_mod = types.ModuleType("hermes_constants")
            fake_mod.get_hermes_home = lambda: hermes_home  # type: ignore[attr-defined]

            with mock.patch.dict(sys.modules, {"hermes_constants": fake_mod}):
                st = get_enrollment_status(state_dir=custom_state_dir)
                self.assertEqual(st.get("installId"), "gw_custom_state_dir_001")
                res = enroll_with_pre_auth_key(
                    "hf_pre_custom_state_dir_test",
                    state_dir=custom_state_dir,
                    control_plane_url="https://broker.example.invalid",
                    http_json=fake_http,
                )
                self.assertTrue(res["ok"])
                self.assertEqual(captured_bodies[0].get("install_id"), "gw_custom_state_dir_001")


class PinnedSidecarChecksumTests(unittest.TestCase):
    EXPECTED_ASSETS = (
        "hermes-flux-relay-sidecar-x86_64-unknown-linux-musl",
        "hermes-flux-relay-sidecar-aarch64-unknown-linux-musl",
        "hermes-flux-relay-sidecar-x86_64-apple-darwin",
        "hermes-flux-relay-sidecar-aarch64-apple-darwin",
        "hermes-flux-relay-sidecar-x86_64-pc-windows-msvc.exe",
    )

    def test_all_five_platforms_have_valid_pinned_sha256_in_source(self) -> None:
        from hermes_flux_relay.bootstrap import PINNED_SIDECAR_SHA256

        self.assertIsInstance(PINNED_SIDECAR_SHA256, dict)
        for asset in self.EXPECTED_ASSETS:
            self.assertIn(asset, PINNED_SIDECAR_SHA256, f"Missing pinned SHA-256 for {asset}")
            digest = PINNED_SIDECAR_SHA256[asset]
            self.assertEqual(len(digest), 64)
            self.assertTrue(all(c in "0123456789abcdef" for c in digest), f"Invalid hex digest for {asset}")

    def test_download_rejects_resigned_replacement_binary_when_pinned_sha256_differs(self) -> None:
        from hermes_flux_relay.bootstrap import download_sidecar_with_fallback

        sk = Ed25519PrivateKey.generate()
        pk_bytes = sk.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        asset = "hermes-flux-relay-sidecar-x86_64-unknown-linux-musl"

        original_bin = b"reviewed-sidecar-binary"
        original_sha = hashlib.sha256(original_bin).hexdigest()

        # Post-review replacement signed by the VALID private key!
        replaced_bin = b"post-review-replaced-binary"
        replaced_sha = hashlib.sha256(replaced_bin).hexdigest()
        replaced_sums = f"{replaced_sha}  {asset}\n".encode("utf-8")
        replaced_sig = sk.sign(replaced_sums)

        fetched_urls: list[str] = []

        def fake_fetch(url: str) -> bytes:
            fetched_urls.append(url)
            if url.endswith("/SHA256SUMS"):
                return replaced_sums
            if url.endswith("/SHA256SUMS.sig"):
                return replaced_sig
            if url.endswith(f"/{asset}"):
                return replaced_bin
            raise FileNotFoundError(url)

        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(RuntimeError) as ctx:
                download_sidecar_with_fallback(
                    Path(tmp),
                    asset_name=asset,
                    mirrors=["https://mirror.example/v0.1.16"],
                    ed25519_pub_bytes=pk_bytes,
                    pinned_checksums={asset: original_sha},
                    fetcher=fake_fetch,
                )
            self.assertIn("pinned", str(ctx.exception).lower())
            self.assertFalse((Path(tmp) / asset).exists())
            # Must fail fast on SHA256SUMS mismatch before downloading the binary payload
            self.assertFalse(any(u.endswith(f"/{asset}") for u in fetched_urls))

    def test_download_keeps_ed25519_signature_check_even_when_pinned_sha256_matches(self) -> None:
        from hermes_flux_relay.bootstrap import download_sidecar_with_fallback

        sk = Ed25519PrivateKey.generate()
        pk_bytes = sk.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        asset = "hermes-flux-relay-sidecar-x86_64-unknown-linux-musl"

        binary_data = b"exact-pinned-binary"
        pinned_sha = hashlib.sha256(binary_data).hexdigest()
        sums_bytes = f"{pinned_sha}  {asset}\n".encode("utf-8")
        bad_sig = bytearray(sk.sign(sums_bytes))
        bad_sig[0] ^= 0xFF

        def fake_fetch(url: str) -> bytes:
            if url.endswith("/SHA256SUMS"):
                return sums_bytes
            if url.endswith("/SHA256SUMS.sig"):
                return bytes(bad_sig)
            if url.endswith(f"/{asset}"):
                return binary_data
            raise FileNotFoundError(url)

        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(RuntimeError) as ctx:
                download_sidecar_with_fallback(
                    Path(tmp),
                    asset_name=asset,
                    mirrors=["https://mirror.example/v0.1.16"],
                    ed25519_pub_bytes=pk_bytes,
                    pinned_checksums={asset: pinned_sha},
                    fetcher=fake_fetch,
                )
            self.assertIn("sha256sums.sig verification failed", str(ctx.exception).lower())
            self.assertFalse((Path(tmp) / asset).exists())

    def test_resolve_sidecar_binary_rejects_tampered_cached_binary_and_redownloads(self) -> None:
        from hermes_flux_relay.bootstrap import PINNED_SIDECAR_SHA256, resolve_sidecar_binary, sidecar_asset_name
        from hermes_flux_relay.state import PLUGIN_VERSION

        asset = sidecar_asset_name()
        with tempfile.TemporaryDirectory() as tmp:
            cache = Path(tmp) / "bin"
            cached = cache / f"v{PLUGIN_VERSION}" / asset
            cached.parent.mkdir(parents=True)
            cached.write_bytes(b"corrupted-or-tampered-cache")

            redownload_called = {"count": 0}
            good_bytes = b"fresh-verified-binary"
            good_sha = hashlib.sha256(good_bytes).hexdigest()

            def fake_download(dest_dir: Path, *args: object, **kwargs: object) -> Path:  # noqa: ARG001
                redownload_called["count"] += 1
                target = dest_dir / asset
                target.write_bytes(good_bytes)
                return target

            with (
                mock.patch.dict(PINNED_SIDECAR_SHA256, {asset: good_sha}, clear=False),
                mock.patch("hermes_flux_relay.bootstrap.download_sidecar_with_fallback", side_effect=fake_download),
            ):
                os.environ.pop("HERMES_RELAY_SIDECAR_BIN", None)
                resolved = resolve_sidecar_binary(cache_dir=cache)
                self.assertEqual(resolved, cached)
                self.assertEqual(redownload_called["count"], 1)
                self.assertEqual(resolved.read_bytes(), good_bytes)

                # Subsequent call with valid matching cache must NOT re-download
                resolved2 = resolve_sidecar_binary(cache_dir=cache)
                self.assertEqual(resolved2, cached)
                self.assertEqual(redownload_called["count"], 1)

    def test_tampered_cache_and_integrity_errors_never_bypass_via_stale_fallback(self) -> None:
        from hermes_flux_relay.bootstrap import (
            SidecarIntegrityError,
            _default_fetch,
            find_latest_cached_sidecar_binary,
            resolve_sidecar_binary,
            sidecar_asset_name,
        )
        from hermes_flux_relay.state import PLUGIN_VERSION

        asset = sidecar_asset_name()
        with tempfile.TemporaryDirectory() as tmp:
            cache = Path(tmp) / "bin"
            # Older valid-looking cache and bogus future v9.9.9 dir
            older = cache / "v0.1.0" / asset
            future = cache / "v9.9.9" / asset
            target = cache / f"v{PLUGIN_VERSION}" / asset
            for p in (older, future, target):
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_bytes(b"tampered-bytes")
                if os.name != "nt":
                    os.chmod(p, 0o755)

            # Future v9.9.9 and current v{PLUGIN_VERSION} must never be picked as stale fallback
            self.assertEqual(
                find_latest_cached_sidecar_binary(cache, asset_name=asset, max_version_exclusive=PLUGIN_VERSION),
                older,
            )

            # If tampered target cannot be unlinked (e.g. locked file), must fail closed even with allow_stale_fallback=True
            with mock.patch.object(Path, "unlink", side_effect=PermissionError("locked")):
                os.environ.pop("HERMES_RELAY_SIDECAR_BIN", None)
                with self.assertRaises(SidecarIntegrityError):
                    resolve_sidecar_binary(cache_dir=cache, allow_stale_fallback=True)

            # If tampered target IS unlinked, and re-download fails offline, must still NOT fall back to stale
            with mock.patch(
                "hermes_flux_relay.bootstrap.download_sidecar_with_fallback",
                side_effect=RuntimeError("offline"),
            ):
                with self.assertRaises(RuntimeError):
                    resolve_sidecar_binary(cache_dir=cache, allow_stale_fallback=True)

            # Even without tampered target, a SidecarIntegrityError from mirrors must NOT trigger stale fallback
            with mock.patch(
                "hermes_flux_relay.bootstrap.download_sidecar_with_fallback",
                side_effect=SidecarIntegrityError("pinned sha mismatch"),
            ):
                with self.assertRaises(SidecarIntegrityError):
                    resolve_sidecar_binary(cache_dir=cache, allow_stale_fallback=True)

        # _default_fetch rejects non-HTTP(S) schemes
        with self.assertRaises(ValueError):
            _default_fetch("file:///etc/passwd")


class DisclosureAccuracyTests(unittest.TestCase):
    def test_readme_and_catalog_template_accurately_disclose_access_and_pinned_checksums(self) -> None:
        readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
        catalog_doc = (REPO_ROOT / "docs" / "CATALOG_SUBMISSION.md").read_text(encoding="utf-8")

        for name, text in (("README.md", readme), ("docs/CATALOG_SUBMISSION.md", catalog_doc)):
            lower = text.lower()
            self.assertNotIn(
                "strict path allowlists",
                lower,
                f"{name} must not overstate /api/ prefix forwarding as 'strict path allowlists'",
            )
            self.assertIn(
                "/api/",
                text,
                f"{name} must disclose that approved, signed-in devices can access the gateway's /api/",
            )
            self.assertTrue(
                "hermes flux" in lower and ("approved" in lower or "decides" in lower or "authorizes" in lower),
                f"{name} must disclose that the Hermes Flux service decides which devices are approved",
            )
            self.assertTrue(
                "pinned" in lower and "sha-256" in lower,
                f"{name} must disclose source-pinned per-platform SHA-256 checksums",
            )


class WholePackageReleaseGateTests(unittest.TestCase):
    def test_release_gate_validates_complete_package_and_rejects_incomplete_or_mismatched(self) -> None:
        script_path = REPO_ROOT / "scripts" / "verify_pinned_sidecar_release.py"
        self.assertTrue(script_path.is_file(), "scripts/verify_pinned_sidecar_release.py must exist")

        import importlib.util

        spec = importlib.util.spec_from_file_location("verify_pinned_sidecar_release", str(script_path))
        assert spec is not None and spec.loader is not None
        gate_mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(gate_mod)

        sk = Ed25519PrivateKey.generate()
        pk_hex = sk.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()

        fake_pins: dict[str, str] = {}
        with tempfile.TemporaryDirectory() as tmp:
            art = Path(tmp)
            sums_lines: list[str] = []
            for asset in PinnedSidecarChecksumTests.EXPECTED_ASSETS:
                payload = f"binary-for-{asset}".encode("utf-8")
                (art / asset).write_bytes(payload)
                digest = hashlib.sha256(payload).hexdigest()
                fake_pins[asset] = digest
                sums_lines.append(f"{digest}  {asset}")
            sums_bytes = ("\n".join(sums_lines) + "\n").encode("utf-8")
            (art / "SHA256SUMS").write_bytes(sums_bytes)
            (art / "SHA256SUMS.sig").write_bytes(sk.sign(sums_bytes))
            (art / "hermes_flux_relay-0.1.16-py3-none-any.whl").write_bytes(b"wheel")
            (art / "hermes_flux_relay-0.1.16.tar.gz").write_bytes(b"sdist")

            # Complete valid package passes (including exact tag/version alignment)
            gate_mod.verify_release_artifacts(
                art,
                pinned_checksums=fake_pins,
                ed25519_pub_hex=pk_hex,
                require_sig=True,
                require_python_dist=True,
                expected_tag="v0.1.16",
            )

            # Missing one of the 5 platforms in pinned_checksums fails
            incomplete_pins = dict(fake_pins)
            incomplete_pins.pop(PinnedSidecarChecksumTests.EXPECTED_ASSETS[0])
            with self.assertRaises(ValueError):
                gate_mod.verify_release_artifacts(
                    art,
                    pinned_checksums=incomplete_pins,
                    ed25519_pub_hex=pk_hex,
                    require_sig=True,
                    require_python_dist=True,
                )

            # Prerelease tag allows base-version PLUGIN_VERSION (avoids version churn during 2-step build->promote)
            gate_mod.verify_release_artifacts(
                art,
                pinned_checksums=fake_pins,
                ed25519_pub_hex=pk_hex,
                require_sig=True,
                require_python_dist=True,
                verify_pinned_match=False,
                expected_tag="v0.1.16-pre.1",
            )
            with self.assertRaises(ValueError):
                gate_mod.verify_release_artifacts(
                    art,
                    pinned_checksums=fake_pins,
                    ed25519_pub_hex=pk_hex,
                    require_sig=True,
                    require_python_dist=True,
                    verify_pinned_match=False,
                    expected_tag="v0.2.0-pre.1",
                )

            # Tag mismatch against PLUGIN_VERSION fails on stable tags
            with self.assertRaises(ValueError):
                gate_mod.verify_release_artifacts(
                    art,
                    pinned_checksums=fake_pins,
                    ed25519_pub_hex=pk_hex,
                    require_sig=True,
                    require_python_dist=True,
                    expected_tag="v9.9.9",
                )

            # Missing Python wheel fails (whole-package invariant)
            (art / "hermes_flux_relay-0.1.16-py3-none-any.whl").unlink()
            with self.assertRaises(ValueError):
                gate_mod.verify_release_artifacts(
                    art,
                    pinned_checksums=fake_pins,
                    ed25519_pub_hex=pk_hex,
                    require_sig=True,
                    require_python_dist=True,
                )
            (art / "hermes_flux_relay-0.1.16-py3-none-any.whl").write_bytes(b"wheel")

            # detect-mode works in stdlib-only environments (e.g. CI job without cryptography installed)
            self.assertEqual(gate_mod.read_promotion_source_tag_stdlib(), "v0.1.16-pre.4")
            self.assertEqual(gate_mod.classify_release_mode("v0.1.16")["sidecar_mode"], "promote")
            self.assertEqual(gate_mod.classify_release_mode("v0.1.16-pre.4")["sidecar_mode"], "build")

            # classify_release_mode covers stable promote, prerelease build, and rejects self-promotion
            self.assertEqual(
                gate_mod.classify_release_mode("v0.1.16", promotion_source_tag="v0.1.15"),
                {
                    "is_prerelease": "false",
                    "channel": "stable",
                    "sidecar_mode": "promote",
                    "source_tag": "v0.1.15",
                },
            )
            self.assertEqual(
                gate_mod.classify_release_mode("v0.2.0-pre.1", promotion_source_tag="v0.1.15")["sidecar_mode"],
                "build",
            )
            with self.assertRaises(ValueError):
                gate_mod.classify_release_mode("v0.1.16", promotion_source_tag="")
            with self.assertRaises(ValueError):
                gate_mod.classify_release_mode("v0.1.16", promotion_source_tag="v0.1.16")
            with self.assertRaises(ValueError):
                gate_mod.classify_release_mode("bad-tag", promotion_source_tag="")

            # Tampered sidecar binary fails even if re-signed with valid key
            target_asset = PinnedSidecarChecksumTests.EXPECTED_ASSETS[0]
            (art / target_asset).write_bytes(b"tampered-binary")
            bad_sums = "\n".join(
                f"{hashlib.sha256((art / a).read_bytes()).hexdigest()}  {a}"
                for a in PinnedSidecarChecksumTests.EXPECTED_ASSETS
            ) + "\n"
            (art / "SHA256SUMS").write_bytes(bad_sums.encode("utf-8"))
            (art / "SHA256SUMS.sig").write_bytes(sk.sign(bad_sums.encode("utf-8")))
            with self.assertRaises(ValueError):
                gate_mod.verify_release_artifacts(
                    art,
                    pinned_checksums=fake_pins,
                    ed25519_pub_hex=pk_hex,
                    require_sig=True,
                    require_python_dist=True,
                )


if __name__ == "__main__":
    unittest.main()
