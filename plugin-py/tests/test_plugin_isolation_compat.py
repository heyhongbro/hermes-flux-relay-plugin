"""Stage 1C tests (PY-1C-24..PY-1C-34): plugins.isolation, recovery CLI, and doctor diagnostics."""

from __future__ import annotations

import atexit
import io
import json
import os
import subprocess
import sys
import tempfile
import threading
import types
import unittest
from pathlib import Path
from typing import Any, Dict, List
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import hermes_flux_relay
from hermes_flux_relay import _register_platform_compat, register
from hermes_flux_relay.cli import (
    build_parser,
    handle_hermes_cli_args,
    run_cli,
    setup_hermes_cli_parser,
)
from hermes_flux_relay.plugin_install import install_plugin_dir
from hermes_flux_relay.state import config_path, save_config


def _require_isolation_mod(tc: unittest.TestCase) -> Any:
    try:
        from hermes_flux_relay import isolation as iso_mod

        return iso_mod
    except ImportError as exc:
        tc.fail(f"hermes_flux_relay.isolation module missing (expected Stage 1C implementation): {exc}")
        raise AssertionError("unreachable")


def _snapshot_tree(root: Path) -> Dict[str, bytes]:
    snap: Dict[str, bytes] = {}
    for dirpath, _dirnames, filenames in os.walk(root):
        for fn in sorted(filenames):
            p = Path(dirpath) / fn
            snap[str(p.relative_to(root))] = p.read_bytes()
    return snap


class Stage1CPluginIsolationTests(unittest.TestCase):
    # PY-1C-24: PluginHostUnsupported stub path (env ABSENT)
    def test_py_1c_24_plugin_host_unsupported_aborts_register_with_zero_side_effects(self) -> None:
        iso_mod = _require_isolation_mod(self)

        class PluginHostUnsupported(RuntimeError):
            pass

        class SubPluginHostUnsupported(PluginHostUnsupported):
            pass

        class FailingRegistry:
            def __init__(self, exc: BaseException) -> None:
                self._exc = exc
                self.cli_calls: List[Any] = []
                self.unload_calls: List[Any] = []

            def register_platform(self, **_kwargs: Any) -> None:
                raise self._exc

            def register_cli_command(self, **kwargs: Any) -> None:
                self.cli_calls.append(kwargs)

            def on_unload(self, cb: Any) -> None:
                self.unload_calls.append(cb)

        for exc in (
            PluginHostUnsupported("register_platform is not supported in plugin-host mode"),
            SubPluginHostUnsupported("subclass host unsupported"),
            RuntimeError("register_platform is not supported in host isolation mode"),
        ):
            reg = FailingRegistry(exc)
            atexit_calls: List[Any] = []
            fallback_calls: List[Any] = []
            with (
                mock.patch.dict(os.environ, {}, clear=False),
                mock.patch.object(hermes_flux_relay, "_is_running_inside_live_gateway_process", return_value=True),
                mock.patch.object(
                    hermes_flux_relay.SidecarLifecycleManager,
                    "schedule_live_gateway_fallback",
                    side_effect=lambda *a, **kw: fallback_calls.append((a, kw)),
                ),
                mock.patch.object(atexit, "register", side_effect=atexit_calls.append),
                self.assertLogs("hermes_flux_relay", level="ERROR") as logs,
            ):
                os.environ.pop("HERMES_PLUGIN_HOST_PROCESS", None)
                with self.assertRaises(iso_mod.PluginHostIsolationError) as ctx:
                    register(reg)
            msg = str(ctx.exception)
            self.assertIn("plugins.isolation: in_process", msg)
            self.assertIn("hermes-flux-relay doctor", msg)
            self.assertTrue(any("plugins.isolation: in_process" in m for m in logs.output))
            self.assertEqual(reg.cli_calls, [])
            self.assertEqual(reg.unload_calls, [])
            self.assertEqual(atexit_calls, [])
            self.assertEqual(fallback_calls, [])

    # PY-1C-25: Env preflight path (no register_platform) & unrelated error propagation
    def test_py_1c_25_env_preflight_and_unrelated_error_propagation(self) -> None:
        iso_mod = _require_isolation_mod(self)

        class NoPlatformRegistry:
            def __init__(self) -> None:
                self.cli_calls: List[Any] = []
                self.unload_calls: List[Any] = []

            def register_cli_command(self, **kwargs: Any) -> None:
                self.cli_calls.append(kwargs)

            def on_unload(self, cb: Any) -> None:
                self.unload_calls.append(cb)

        reg = NoPlatformRegistry()
        atexit_calls: List[Any] = []
        with (
            mock.patch.dict(os.environ, {"HERMES_PLUGIN_HOST_PROCESS": "1"}, clear=False),
            mock.patch.object(atexit, "register", side_effect=atexit_calls.append),
            self.assertLogs("hermes_flux_relay", level="ERROR"),
        ):
            with self.assertRaises(iso_mod.PluginHostIsolationError):
                register(reg)
        self.assertEqual(reg.cli_calls, [])
        self.assertEqual(reg.unload_calls, [])
        self.assertEqual(atexit_calls, [])

        class BrokenRegistry:
            def __init__(self, exc: BaseException) -> None:
                self._exc = exc

            def register_platform(self, **_kw: Any) -> None:
                raise self._exc

        with self.assertRaises(RuntimeError) as rt_ctx:
            register(BrokenRegistry(RuntimeError("totally unrelated crash")))
        self.assertNotIsInstance(rt_ctx.exception, iso_mod.PluginHostIsolationError)
        self.assertIn("totally unrelated crash", str(rt_ctx.exception))

        with self.assertRaises(TypeError):
            register(BrokenRegistry(TypeError("unexpected keyword argument 'required_core_arg'")))

    # PY-1C-26: In-process register() & legacy v0.22.5 TypeError filtering (Regression)
    def test_py_1c_26_in_process_register_and_legacy_optional_kwarg_filtering(self) -> None:
        captured_plat: Dict[str, Any] = {}
        captured_cli: Dict[str, Any] = {}
        unload_cbs: List[Any] = []

        class LegacyRegistry:
            def register_platform(
                self,
                *,
                name: str,
                label: str,
                adapter_factory: Any,
                check_fn: Any,
                validate_config: Any = None,
                is_connected: Any = None,
                env_enablement_fn: Any = None,
                install_hint: str = "",
            ) -> None:
                captured_plat.update(
                    {
                        "name": name,
                        "label": label,
                        "adapter_factory": adapter_factory,
                        "check_fn": check_fn,
                        "validate_config": validate_config,
                        "is_connected": is_connected,
                        "env_enablement_fn": env_enablement_fn,
                        "install_hint": install_hint,
                    }
                )

            def register_cli_command(self, **kwargs: Any) -> None:
                captured_cli.update(kwargs)

            def on_unload(self, cb: Any) -> None:
                unload_cbs.append(cb)

        with (
            mock.patch.dict(os.environ, {}, clear=False),
            mock.patch.object(hermes_flux_relay, "_is_running_inside_live_gateway_process", return_value=False),
        ):
            os.environ.pop("HERMES_PLUGIN_HOST_PROCESS", None)
            mgr = register(LegacyRegistry())
        self.assertEqual(captured_plat["name"], "flux_relay")
        self.assertEqual(captured_cli["name"], "relay")
        self.assertEqual(len(unload_cbs), 1)
        self.assertIsNotNone(mgr)

        # Direct _register_platform_compat check
        seen: Dict[str, Any] = {}

        class StrictReg:
            def register_platform(self, *, name: str) -> None:
                seen["name"] = name

        _register_platform_compat(
            StrictReg(),
            {"name": "flux_relay", "emoji": "x", "docs_url": "y", "platform_hint": "z", "dashboard_description": "d"},
        )
        self.assertEqual(seen["name"], "flux_relay")

    # PY-1C-27a: Pre-collapse real safe-YAML run (mandatory in host CI jobs)
    def test_py_1c_27a_real_pyyaml_pre_collapse_safe_loader(self) -> None:
        iso_mod = _require_isolation_mod(self)
        require_host = os.environ.get("HERMES_REQUIRE_HOST_TESTS") == "1"
        try:
            import yaml  # noqa: F401
        except ImportError:
            if require_host:
                self.fail("PyYAML is mandatory in host CI lanes (HERMES_REQUIRE_HOST_TESTS=1)")
            self.skipTest("PyYAML not installed in stdlib-only environment")

        with tempfile.TemporaryDirectory() as td:
            home = Path(td) / "home"
            home.mkdir()
            if os.name != "nt":
                os.chmod(home, 0o700)

            def _check(content: str | None) -> Dict[str, Any]:
                cfg = home / "config.yaml"
                if content is None:
                    cfg.unlink(missing_ok=True)
                else:
                    cfg.write_text(content, encoding="utf-8")
                    if os.name != "nt":
                        os.chmod(cfg, 0o600)
                return iso_mod.inspect_plugins_isolation(hermes_home=home, env={}, force_stdlib=False)

            # Absent config -> in_process
            self.assertEqual(_check(None)["configuredMode"], "in_process")
            # Flow map -> host
            res_flow = _check("plugins: {isolation: host}\n")
            self.assertEqual(res_flow["configuredMode"], "host")
            self.assertEqual(res_flow["parserUsed"], "pyyaml")
            # Valid YAML alias & block scalar
            self.assertEqual(_check("defaults: &m host\nplugins:\n  isolation: *m\n")["configuredMode"], "host")
            self.assertEqual(_check("plugins:\n  isolation: |-\n    host\n")["configuredMode"], "host")
            # Pre-collapse duplicate outer plugins key -> indeterminate
            self.assertEqual(
                _check("plugins:\n  isolation: host\nplugins:\n  isolation: in_process\n")["configuredMode"],
                "indeterminate",
            )
            # Pre-collapse duplicate nested isolation key -> indeterminate
            self.assertEqual(
                _check("plugins:\n  isolation: host\n  isolation: in_process\n")["configuredMode"],
                "indeterminate",
            )
            # Unresolved ${VAR} -> indeterminate
            self.assertEqual(_check("plugins:\n  isolation: ${HERMES_ISOLATION}\n")["configuredMode"], "indeterminate")
            # Literal unknown mode ('sandbox') -> warns and defaults to in_process (C plugin_isolation.py:150-154)
            with self.assertLogs("hermes_flux_relay.isolation", level="WARNING"):
                res_unk = _check("plugins:\n  isolation: sandbox\n")
            self.assertEqual(res_unk["configuredMode"], "in_process")
            self.assertIsNotNone(res_unk["warning"])
            # Multi-doc, non-mapping root, non-mapping plugins, non-string isolation, malformed, empty, unhashable -> indeterminate / in_process
            self.assertEqual(_check("plugins:\n  isolation: in_process\n---\nplugins:\n  isolation: host\n")["configuredMode"], "indeterminate")
            self.assertEqual(_check("- list-root\n")["configuredMode"], "indeterminate")
            self.assertEqual(_check("plugins: [1, 2]\n")["configuredMode"], "indeterminate")
            self.assertEqual(_check("plugins:\n  isolation: 123\n")["configuredMode"], "indeterminate")
            self.assertEqual(_check("plugins: [\n")["configuredMode"], "indeterminate")
            self.assertEqual(_check("plugins: null\n")["configuredMode"], "in_process")
            self.assertEqual(_check("   \n# comment only\n")["configuredMode"], "in_process")
            self.assertEqual(_check("? [1, 2]\n: bad\n")["configuredMode"], "indeterminate")
            self.assertEqual(_check("plugins:\n  isolation: ''\n")["configuredMode"], "in_process")
            # D07 parity fixtures: indented root & deeper scalar continuation
            self.assertEqual(_check("  plugins:\n    isolation: host\n")["configuredMode"], "host")
            self.assertEqual(_check("plugins:\n  isolation:\n    host\n")["configuredMode"], "host")

    # PY-1C-27b: Forced stdlib YAML subset + independent runtimeHosted
    def test_py_1c_27b_forced_stdlib_yaml_and_runtime_hosted(self) -> None:
        iso_mod = _require_isolation_mod(self)
        with tempfile.TemporaryDirectory() as td:
            home = Path(td) / "home"
            home.mkdir()
            if os.name != "nt":
                os.chmod(home, 0o700)

            def _check(content: str | None, env: Dict[str, str] | None = None) -> Dict[str, Any]:
                cfg = home / "config.yaml"
                if content is None:
                    cfg.unlink(missing_ok=True)
                else:
                    cfg.write_text(content, encoding="utf-8")
                    if os.name != "nt":
                        os.chmod(cfg, 0o600)
                return iso_mod.inspect_plugins_isolation(
                    hermes_home=home,
                    env={} if env is None else env,
                    force_stdlib=True,
                )

            self.assertEqual(_check(None)["configuredMode"], "in_process")
            self.assertEqual(_check("plugins:\n  isolation: host # inline\n")["configuredMode"], "host")
            self.assertEqual(_check("plugins:\n  isolation: 'in_process'\n")["configuredMode"], "in_process")
            self.assertEqual(_check('plugins:\n  isolation: "host"\n')["configuredMode"], "host")
            # D07: indented root & deeper scalar continuation match PyYAML (NEVER silently in_process!)
            self.assertEqual(_check("  plugins:\n    isolation: host\n")["configuredMode"], "host")
            self.assertEqual(_check("plugins:\n  isolation:\n    host\n")["configuredMode"], "host")
            # Also verify doctor & status under forced stdlib match PyYAML on both D07 forms
            for d07_yaml in ("  plugins:\n    isolation: host\n", "plugins:\n  isolation:\n    host\n"):
                (home / "config.yaml").write_text(d07_yaml, encoding="utf-8")
                if os.name != "nt":
                    os.chmod(home / "config.yaml", 0o600)
                with mock.patch.dict(sys.modules, {"yaml": None}), mock.patch.dict(os.environ, {"HERMES_HOME": str(home)}, clear=False):  # type: ignore[dict-item]
                    os.environ.pop("HERMES_GATEWAY_ADDR", None)
                    buf_d = io.StringIO()
                    rc_d = run_cli(["--state-dir", str(home / "st"), "doctor", "--hermes-home", str(home)], stdout=buf_d)
                    self.assertEqual(rc_d, 1)
                    dj = json.loads(buf_d.getvalue())
                    self.assertFalse(dj["ok"])
                    self.assertEqual(dj["pluginsIsolation"], "host")
                    self.assertFalse(dj["pluginsIsolationSupported"])
                    buf_s = io.StringIO()
                    rc_s = run_cli(["--state-dir", str(home / "st"), "status"], stdout=buf_s)
                    self.assertEqual(rc_s, 0)
                    sj = json.loads(buf_s.getvalue())
                    self.assertEqual(sj["pluginsIsolation"], "host")
                    self.assertFalse(sj["pluginsIsolationSupported"])
            # Ambiguous multi-line scalar continuation / inconsistent root indent -> indeterminate
            self.assertEqual(_check("plugins:\n  isolation:\n    host\n    extra\n")["configuredMode"], "indeterminate")
            self.assertEqual(_check("plugins:\n  isolation:\n    nested: true\n")["configuredMode"], "indeterminate")
            self.assertEqual(_check("  plugins:\n    isolation: host\nother: 1\n")["configuredMode"], "indeterminate")
            self.assertEqual(_check("plugins:\n  isolation:\n    null\n")["configuredMode"], "in_process")
            self.assertEqual(_check("---\nplugins:\n  nested:\n    key: 1\n  isolation: host\n...\n")["configuredMode"], "host")
            self.assertEqual(_check("plugins:\n  isolation: # empty comment\n")["configuredMode"], "in_process")
            self.assertEqual(_check('plugins:\n  isolation: "in\\_process"\n')["configuredMode"], "in_process")
            with self.assertLogs("hermes_flux_relay.isolation", level="WARNING"):
                self.assertEqual(_check("plugins:\n  isolation: 'can''t'\n")["configuredMode"], "in_process")
            # Quoted '#' inside unrelated literal -> unknown mode warns & defaults in_process
            with self.assertLogs("hermes_flux_relay.isolation", level="WARNING"):
                self.assertEqual(_check('plugins:\n  isolation: "sandbox#1"\n')["configuredMode"], "in_process")
            # Unrelated terminal.isolation: host does NOT trigger plugins.isolation
            self.assertEqual(_check("terminal:\n  isolation: host\n")["configuredMode"], "in_process")
            # Null/tilde isolation -> in_process
            self.assertEqual(_check("plugins:\n  isolation: null\n")["configuredMode"], "in_process")
            self.assertEqual(_check("plugins: null\n")["configuredMode"], "in_process")
            # Conservative rejections -> indeterminate
            for bad_yaml in (
                "plugins: {isolation: host}\n",
                "plugins:\n\tisolation: host\n",
                "plugins:\n  isolation: |\n    host\n",
                "plugins:\n  isolation: foo [bar]\n",
                'plugins:\n  isolation: "host" extra_tok\n',
                "a: &ref host\nplugins:\n  isolation: *ref\n",
                "plugins:\n  enabled: *ref\n  isolation: host\n",
                "plugins: bad_inline\n",
                "plugins:\n    a: 1\n  isolation: host\n",
                "plugins:\n  not_a_key_value\n",
                "not_a_root_key_value\n",
                "plugins:\n  isolation: host\nplugins:\n  isolation: in_process\n",
                "plugins:\n  isolation: host\n  isolation: in_process\n",
                "---\nplugins:\n  isolation: host\n---\nplugins:\n  isolation: in_process\n",
                "plugins:\n  isolation: ${HERMES_ISOLATION}\n",
                'plugins:\n  isolation: "unclosed\n',
                "- list-item\n",
            ):
                self.assertEqual(
                    _check(bad_yaml)["configuredMode"],
                    "indeterminate",
                    f"expected indeterminate for stdlib YAML: {bad_yaml!r}",
                )

            # Unsafe trusted-reader result -> indeterminate
            res_unsafe = iso_mod.inspect_plugins_isolation(
                hermes_home=home,
                env={},
                force_stdlib=True,
                read_trusted_fn=lambda _h, _r: types.SimpleNamespace(status="unsafe", data=None, reason="leaf_symlink"),
            )
            self.assertEqual(res_unsafe["configuredMode"], "indeterminate")
            self.assertIn("leaf_symlink", str(res_unsafe["reason"]))

            # Invalid UTF-8 -> indeterminate
            (home / "config.yaml").write_bytes(b"\xff\xfe\xfd")
            self.assertEqual(
                iso_mod.inspect_plugins_isolation(hermes_home=home, env={}, force_stdlib=True)["configuredMode"],
                "indeterminate",
            )

            # runtimeHosted is strictly independent of configuredMode
            res_rt = _check("plugins:\n  isolation: in_process\n", env={"HERMES_PLUGIN_HOST_PROCESS": "1"})
            self.assertEqual(res_rt["configuredMode"], "in_process")
            self.assertTrue(res_rt["runtimeHosted"])
            self.assertFalse(res_rt["supported"])
            self.assertFalse(iso_mod.is_running_in_plugin_host(env={}))
            self.assertTrue(iso_mod.is_running_in_plugin_host(env={"HERMES_PLUGIN_HOST_PROCESS": "1"}))
            self.assertEqual(
                iso_mod.detect_configured_plugins_isolation(hermes_home=home, env={}, force_stdlib=True),
                "in_process",
            )

    # PY-1C-28: Host-mode recovery on standalone CLI & directory module for BOTH doctor & status
    def test_py_1c_28_host_mode_recovery_cli_and_directory_module_read_only(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            home = root / "hermes-home"
            home.mkdir()
            state_dir = root / "state"
            state_dir.mkdir()
            if os.name != "nt":
                os.chmod(home, 0o700)
            (home / "config.yaml").write_text("plugins:\n  isolation: host\n", encoding="utf-8")
            if os.name != "nt":
                os.chmod(home / "config.yaml", 0o600)

            res_inst = install_plugin_dir(hermes_home=home, enable=False, force=True)
            plugin_dir = Path(res_inst["pluginDir"])
            before = _snapshot_tree(root)

            # 1. In-process run_cli check for doctor & status
            with mock.patch.dict(os.environ, {"HERMES_HOME": str(home)}, clear=False):
                os.environ.pop("HERMES_GATEWAY_ADDR", None)
                buf_doc = io.StringIO()
                try:
                    rc_doc = run_cli(
                        ["--state-dir", str(state_dir), "doctor", "--hermes-home", str(home)],
                        stdout=buf_doc,
                    )
                except SystemExit as exc:
                    self.fail(f"doctor subcommand missing or rejected (exit={exc.code})")
                self.assertEqual(rc_doc, 1)
                doc_json = json.loads(buf_doc.getvalue())
                self.assertFalse(doc_json["ok"])
                self.assertEqual(doc_json["pluginsIsolation"], "host")
                self.assertFalse(doc_json["checks"]["plugins_isolation"]["ok"])
                self.assertTrue(doc_json["checks"]["plugins_isolation"]["blocking"])
                self.assertTrue(Path(doc_json["packagePath"]).is_dir())

                buf_st = io.StringIO()
                rc_st = run_cli(["--state-dir", str(state_dir), "status"], stdout=buf_st)
                self.assertEqual(rc_st, 0)
                st_json = json.loads(buf_st.getvalue())
                self.assertEqual(st_json["pluginsIsolation"], "host")
                self.assertFalse(st_json["pluginsIsolationSupported"])

            # 2. Directory-only module subprocess (`python -m hermes_flux_relay.cli`)
            sub_env = dict(os.environ)
            sub_env["PYTHONDONTWRITEBYTECODE"] = "1"
            sub_env["PYTHONPATH"] = str(plugin_dir)
            sub_env["HERMES_HOME"] = str(home)
            sub_env["HERMES_RELAY_STATE_DIR"] = str(state_dir)
            sub_env.pop("HERMES_GATEWAY_ADDR", None)

            proc_doc = subprocess.run(
                [
                    sys.executable,
                    "-W",
                    "ignore::RuntimeWarning:runpy",
                    "-m",
                    "hermes_flux_relay.cli",
                    "--state-dir",
                    str(state_dir),
                    "doctor",
                    "--hermes-home",
                    str(home),
                ],
                cwd=str(root),
                env=sub_env,
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
            self.assertEqual(proc_doc.returncode, 1, proc_doc.stderr)
            mod_doc_json = json.loads(proc_doc.stdout)
            self.assertEqual(Path(mod_doc_json["packagePath"]).resolve(), (plugin_dir / "hermes_flux_relay").resolve())

            proc_st = subprocess.run(
                [
                    sys.executable,
                    "-W",
                    "ignore::RuntimeWarning:runpy",
                    "-m",
                    "hermes_flux_relay.cli",
                    "--state-dir",
                    str(state_dir),
                    "status",
                ],
                cwd=str(root),
                env=sub_env,
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
            self.assertEqual(proc_st.returncode, 0, proc_st.stderr)
            mod_st_json = json.loads(proc_st.stdout)
            self.assertEqual(mod_st_json["pluginsIsolation"], "host")
            self.assertFalse(mod_st_json["pluginsIsolationSupported"])
            self.assertEqual(Path(mod_st_json["packagePath"]).resolve(), (plugin_dir / "hermes_flux_relay").resolve())

            # Strictly read-only: temp dir tree is byte-identical
            self.assertEqual(_snapshot_tree(root), before)

    # PY-1C-29: doctor named checks & minimal passing fixture under in_process
    def test_py_1c_29_doctor_named_checks_both_parsers_and_non_blocking_warnings(self) -> None:
        from hermes_flux_relay import cli as cli_mod
        from hermes_flux_relay import state as state_mod

        if not hasattr(state_mod, "GatewayDiscoveryResult"):
            self.fail("GatewayDiscoveryResult missing (Stage 1C required)")

        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            home = root / "hermes-home"
            home.mkdir()
            state_dir = root / "state"
            state_dir.mkdir()
            if os.name != "nt":
                os.chmod(home, 0o700)
            (home / "config.yaml").write_text("plugins:\n  isolation: in_process\n", encoding="utf-8")
            if os.name != "nt":
                os.chmod(home / "config.yaml", 0o600)
            install_plugin_dir(hermes_home=home, enable=False, force=True)

            # 1. Real live Hermes-shaped subprocess + real live verified sidecar PID control (ancillary PY-1C-29)
            #    FastHTTPServer skips socket.getfqdn() reverse-DNS stalls on macOS CI runners (CI-3b).
            helper_code = (
                "import http.server, json, os, socketserver, sys\n"
                "class FastHTTPServer(http.server.HTTPServer):\n"
                "    def server_bind(self):\n"
                "        socketserver.TCPServer.server_bind(self)\n"
                "        self.server_name, self.server_port = '127.0.0.1', self.server_address[1]\n"
                "class H(http.server.BaseHTTPRequestHandler):\n"
                "    def do_GET(self):\n"
                "        body = json.dumps({'auth_required': True, 'gateway_running': True, 'version': '1.1.2'}).encode()\n"
                "        self.send_response(200); self.send_header('Content-Type','application/json')\n"
                "        self.send_header('Content-Length', str(len(body))); self.end_headers(); self.wfile.write(body)\n"
                "    def log_message(self, *a): pass\n"
                "srv = FastHTTPServer(('127.0.0.1', 0), H)\n"
                "sys.stdout.write(json.dumps({'pid': os.getpid(), 'port': srv.server_address[1]}) + '\\n')\n"
                "sys.stdout.flush()\n"
                "srv.serve_forever()\n"
            )
            script = root / "hermes_cli" / "web_server.py"
            script.parent.mkdir(parents=True)
            script.write_text(helper_code, encoding="utf-8")
            gw_proc = subprocess.Popen(
                [sys.executable, "-u", str(script), "serve", "--port", "0"],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            fake_sidecar_script = root / "hermes-flux-relay-sidecar.py"
            fake_sidecar_script.write_text("import time; time.sleep(30)\n", encoding="utf-8")
            sidecar_proc = subprocess.Popen(
                [sys.executable, str(fake_sidecar_script)],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            try:
                assert gw_proc.stdout is not None
                # Bounded readiness-pipe read (15s deadline + stderr/rc diagnostics, matching PY-1C-19 / CI-3b)
                ready_box: List[str] = []
                ready_ev = threading.Event()

                def _read_ready() -> None:
                    assert gw_proc.stdout is not None
                    ready_box.append(gw_proc.stdout.readline())
                    ready_ev.set()

                rt = threading.Thread(target=_read_ready, daemon=True)
                rt.start()
                if not ready_ev.wait(timeout=15.0):
                    rc_now = gw_proc.poll()
                    gw_proc.terminate()
                    err_diag = ""
                    try:
                        _, err_diag = gw_proc.communicate(timeout=3.0)
                    except subprocess.TimeoutExpired:
                        gw_proc.kill()
                        _, err_diag = gw_proc.communicate(timeout=2.0)
                    self.fail(
                        f"timed out waiting for PY-1C-29 subprocess readiness line "
                        f"(returncode={rc_now}, ready={ready_box!r}, stderr={err_diag!r})"
                    )
                ready_line = ready_box[0] if ready_box else ""
                self.assertTrue(ready_line.strip())
                ready = json.loads(ready_line)
                child_pid = int(ready["pid"])
                child_port = int(ready["port"])
                inspector = state_mod._DefaultOSInspector()
                live_child = inspector.inspect_process(child_pid)
                self.assertTrue(live_child.alive)
                start_val = int(live_child.start_ticks or 0) if sys.platform.startswith("linux") else round(float(live_child.create_time or 0.0) * 100.0)
                gpid: Dict[str, Any] = {"pid": child_pid, "kind": "hermes-gateway", "hermes_home": str(home), "start_time": start_val}
                if live_child.pidns:
                    gpid["pidns"] = live_child.pidns
                (home / "gateway.pid").write_text(json.dumps(gpid), encoding="utf-8")
                if os.name != "nt":
                    os.chmod(home / "gateway.pid", 0o600)
                # Write live verified sidecar.pid pointing to our running child
                (state_dir / "sidecar.pid").write_text(
                    json.dumps({"pid": sidecar_proc.pid, "bin_path": str(fake_sidecar_script)}),
                    encoding="utf-8",
                )

                with mock.patch.dict(os.environ, {"HERMES_HOME": str(home)}, clear=False):
                    os.environ.pop("HERMES_GATEWAY_ADDR", None)
                    # Standalone parser (dest="command") against REAL discovered child
                    buf1 = io.StringIO()
                    rc1 = run_cli(["--state-dir", str(state_dir), "doctor", "--hermes-home", str(home)], stdout=buf1)
                    self.assertEqual(rc1, 0, buf1.getvalue())
                    d1 = json.loads(buf1.getvalue())
                    self.assertTrue(d1["ok"])
                    self.assertEqual(set(d1["checks"].keys()), {"plugins_isolation", "gateway_discovery", "plugin_install", "local_state"})
                    for chk in d1["checks"].values():
                        self.assertTrue(chk["ok"])
                    gw_chk = d1["checks"]["gateway_discovery"]
                    self.assertEqual(gw_chk["gatewayAddr"], f"127.0.0.1:{child_port}")
                    self.assertEqual(gw_chk["discoveryMethod"], "gated_local_verified")
                    self.assertTrue(gw_chk["authRequired"])
                    self.assertFalse(gw_chk["installIdPresent"])
                    self.assertTrue(d1["checks"]["local_state"]["sidecarRunning"])
                    self.assertFalse(d1["checks"]["local_state"]["sidecarStalePid"])
                    self.assertTrue(any("not enrolled" in w.lower() for w in d1["warnings"]))

                    # Nested `hermes relay` parser (dest="relay_command")
                    import argparse

                    top = argparse.ArgumentParser(prog="hermes")
                    sub = top.add_subparsers(dest="top_cmd")
                    relay_sp = sub.add_parser("relay")
                    setup_hermes_cli_parser(relay_sp)
                    ns = top.parse_args(["relay", "--state-dir", str(state_dir), "doctor", "--hermes-home", str(home)])
                    buf2 = io.StringIO()
                    rc2 = handle_hermes_cli_args(ns, stdout=buf2)
                    self.assertEqual(rc2, 0)
                    self.assertTrue(json.loads(buf2.getvalue())["ok"])

                    # Missing plugin install produces non-blocking warning while keeping ok == True, exit 0
                    home_no_plugin = root / "home-no-plugin"
                    home_no_plugin.mkdir()
                    if os.name != "nt":
                        os.chmod(home_no_plugin, 0o700)
                    (home_no_plugin / "config.yaml").write_text("plugins:\n  isolation: in_process\n", encoding="utf-8")
                    if os.name != "nt":
                        os.chmod(home_no_plugin / "config.yaml", 0o600)
                    buf3 = io.StringIO()
                    rc3 = run_cli(
                        ["--state-dir", str(state_dir), "doctor", "--hermes-home", str(home_no_plugin), "--gateway-addr", f"127.0.0.1:{child_port}"],
                        stdout=buf3,
                    )
                    self.assertEqual(rc3, 0)
                    d3 = json.loads(buf3.getvalue())
                    self.assertTrue(d3["ok"])
                    self.assertFalse(d3["checks"]["plugin_install"]["blocking"])
                    self.assertFalse(d3["checks"]["plugin_install"]["installed"])
                    self.assertTrue(any("not installed" in w.lower() for w in d3["warnings"]))

                    # Unknown literal plugins.isolation produces non-blocking warning while ok == True
                    (home_no_plugin / "config.yaml").write_text("plugins:\n  isolation: sandbox_future\n", encoding="utf-8")
                    buf4 = io.StringIO()
                    rc4 = run_cli(
                        ["--state-dir", str(state_dir), "doctor", "--hermes-home", str(home_no_plugin), "--gateway-addr", f"127.0.0.1:{child_port}"],
                        stdout=buf4,
                    )
                    self.assertEqual(rc4, 0)
                    d4 = json.loads(buf4.getvalue())
                    self.assertTrue(d4["ok"])
                    self.assertTrue(any("sandbox_future" in w for w in d4["warnings"]))
            finally:
                for p in (gw_proc, sidecar_proc):
                    p.terminate()
                    try:
                        p.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        p.kill()
                        p.wait(timeout=2)
                    if p.stdout:
                        p.stdout.close()
                    if p.stderr:
                        p.stderr.close()

    # PY-1C-30: doctor blocking failure modes vs warnings
    def test_py_1c_30_doctor_blocking_failures_and_stale_pid_warnings(self) -> None:
        from hermes_flux_relay import cli as cli_mod
        from hermes_flux_relay import state as state_mod

        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            home = root / "hermes-home"
            home.mkdir()
            state_dir = root / "state"
            state_dir.mkdir()
            if os.name != "nt":
                os.chmod(home, 0o700)
            (home / "config.yaml").write_text("plugins:\n  isolation: in_process\n", encoding="utf-8")
            if os.name != "nt":
                os.chmod(home / "config.yaml", 0o600)
            # Duplicate plugin directories
            for dirname in ("hermes-flux-relay", "hermes-flux-relay-copy"):
                d = home / "plugins" / dirname
                d.mkdir(parents=True)
                (d / "plugin.yaml").write_text("name: hermes-flux-relay\nversion: 0.1.18\n", encoding="utf-8")

            # 1. Invalid --gateway-addr -> INVALID_GATEWAY_ADDR, exit 1
            buf1 = io.StringIO()
            try:
                rc1 = run_cli(
                    ["--state-dir", str(state_dir), "doctor", "--hermes-home", str(home), "--gateway-addr", "10.0.0.1:9119"],
                    stdout=buf1,
                )
            except SystemExit as exc:
                self.fail(f"doctor subcommand missing (exit={exc.code})")
            self.assertEqual(rc1, 1)
            j1 = json.loads(buf1.getvalue())
            self.assertEqual(j1["checks"]["gateway_discovery"]["code"], "INVALID_GATEWAY_ADDR")
            self.assertEqual(len(j1["checks"]["plugin_install"]["duplicatePluginDirs"]), 2)

            # 2. Unreachable explicit loopback --gateway-addr -> reachable: false, exit 1
            with mock.patch.object(
                cli_mod,
                "probe_gateway_status_typed",
                return_value=state_mod.StatusProbeResult(status="unreachable", install_id_state="omitted"),
            ):
                buf2 = io.StringIO()
                rc2 = run_cli(
                    ["--state-dir", str(state_dir), "doctor", "--hermes-home", str(home), "--gateway-addr", "127.0.0.1:19991"],
                    stdout=buf2,
                )
                self.assertEqual(rc2, 1)
                j2 = json.loads(buf2.getvalue())
                self.assertFalse(j2["checks"]["gateway_discovery"]["reachable"])
                self.assertEqual(j2["checks"]["gateway_discovery"]["code"], "GATEWAY_UNREACHABLE")

            # 2b. D06: Unlistened real loopback socket in HERMES_GATEWAY_ADDR == symmetric GATEWAY_UNREACHABLE with source="env"
            import socket as _sock

            s_un = _sock.socket(_sock.AF_INET, _sock.SOCK_STREAM)
            try:
                s_un.bind(("127.0.0.1", 0))
                unlistened_addr = f"127.0.0.1:{s_un.getsockname()[1]}"
                with mock.patch.dict(os.environ, {"HERMES_GATEWAY_ADDR": unlistened_addr}, clear=False):
                    buf_env = io.StringIO()
                    rc_env = run_cli(["--state-dir", str(state_dir), "doctor", "--hermes-home", str(home)], stdout=buf_env)
                    self.assertEqual(rc_env, 1)
                    j_env = json.loads(buf_env.getvalue())
                    self.assertFalse(j_env["ok"])
                    self.assertEqual(j_env["checks"]["gateway_discovery"]["discoveryMethod"], "env")
                    self.assertFalse(j_env["checks"]["gateway_discovery"]["reachable"])
                    self.assertEqual(j_env["checks"]["gateway_discovery"]["code"], "GATEWAY_UNREACHABLE")

                    buf_flg = io.StringIO()
                    rc_flg = run_cli(
                        ["--state-dir", str(state_dir), "doctor", "--hermes-home", str(home), "--gateway-addr", unlistened_addr],
                        stdout=buf_flg,
                    )
                    self.assertEqual(rc_flg, 1)
                    j_flg = json.loads(buf_flg.getvalue())
                    self.assertEqual(j_flg["checks"]["gateway_discovery"]["discoveryMethod"], "explicit")
                    self.assertEqual(j_flg["checks"]["gateway_discovery"]["code"], "GATEWAY_UNREACHABLE")

                # Invalid HERMES_GATEWAY_ADDR -> INVALID_GATEWAY_ADDR with source="env"
                with mock.patch.dict(os.environ, {"HERMES_GATEWAY_ADDR": "10.0.0.9:9119"}, clear=False):
                    buf_badenv = io.StringIO()
                    rc_badenv = run_cli(["--state-dir", str(state_dir), "doctor", "--hermes-home", str(home)], stdout=buf_badenv)
                    self.assertEqual(rc_badenv, 1)
                    self.assertEqual(json.loads(buf_badenv.getvalue())["checks"]["gateway_discovery"]["code"], "INVALID_GATEWAY_ADDR")
            finally:
                s_un.close()

            # 3. Ambiguous discovery failure includes HERMES_GATEWAY_ADDR hint
            with mock.patch.object(
                cli_mod,
                "discover_gateway_with_evidence",
                side_effect=state_mod.GatewayDiscoveryError(
                    "Multiple gated gateways; set HERMES_GATEWAY_ADDR=127.0.0.1:<port>",
                    code="DISCOVERY_AMBIGUOUS_GATED",
                ),
            ):
                buf3 = io.StringIO()
                rc3 = run_cli(["--state-dir", str(state_dir), "doctor", "--hermes-home", str(home)], stdout=buf3)
                self.assertEqual(rc3, 1)
                j3 = json.loads(buf3.getvalue())
                self.assertIn("HERMES_GATEWAY_ADDR", j3["checks"]["gateway_discovery"]["detail"])

            # 4. Corrupt config.json -> local_state.configValid == False, blocking == True, exit 1
            config_path(state_dir).write_text("{corrupt-json", encoding="utf-8")
            with mock.patch.object(
                cli_mod,
                "probe_gateway_status_typed",
                return_value=state_mod.StatusProbeResult(status="ok", install_id_state="valid", install_id="abcd1234"),
            ):
                buf4 = io.StringIO()
                rc4 = run_cli(
                    ["--state-dir", str(state_dir), "doctor", "--hermes-home", str(home), "--gateway-addr", "127.0.0.1:18712"],
                    stdout=buf4,
                )
                self.assertEqual(rc4, 1)
                j4 = json.loads(buf4.getvalue())
                self.assertFalse(j4["checks"]["local_state"]["configValid"])
                self.assertTrue(j4["checks"]["local_state"]["blocking"])

                # Non-object JSON config.json -> configValid == False, exit 1
                config_path(state_dir).write_text("[]", encoding="utf-8")
                buf4b = io.StringIO()
                rc4b = run_cli(
                    ["--state-dir", str(state_dir), "doctor", "--hermes-home", str(home), "--gateway-addr", "127.0.0.1:18712"],
                    stdout=buf4b,
                )
                self.assertEqual(rc4b, 1)
                self.assertFalse(json.loads(buf4b.getvalue())["checks"]["local_state"]["configValid"])

            # 5. Valid config + stale sidecar.pid -> sidecarStalePid: True (non-blocking warning, exit 0)
            save_config(state_dir, {"instance_id": "inst_ok", "pop_manifest_b64": "AQID"})
            (state_dir / "sidecar.pid").write_text(json.dumps({"pid": 999999, "bin_path": "hermes-flux-relay-sidecar"}), encoding="utf-8")
            with mock.patch.object(
                cli_mod,
                "probe_gateway_status_typed",
                return_value=state_mod.StatusProbeResult(status="ok", install_id_state="valid", install_id="abcd1234"),
            ):
                buf5 = io.StringIO()
                rc5 = run_cli(
                    ["--state-dir", str(state_dir), "doctor", "--hermes-home", str(home), "--gateway-addr", "127.0.0.1:18712"],
                    stdout=buf5,
                )
                self.assertEqual(rc5, 0)
                j5 = json.loads(buf5.getvalue())
                self.assertTrue(j5["checks"]["local_state"]["sidecarStalePid"])
                self.assertTrue(any("stale sidecar.pid" in w.lower() for w in j5["warnings"]))

    # PY-1C-31: status & doctor deterministic secret redaction
    def test_py_1c_31_status_and_doctor_deterministic_secret_redaction(self) -> None:
        from hermes_flux_relay import cli as cli_mod
        from hermes_flux_relay import state as state_mod

        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            home = root / "hermes-home"
            home.mkdir()
            state_dir = root / "state"
            state_dir.mkdir()
            if os.name != "nt":
                os.chmod(home, 0o700)
            (home / "config.yaml").write_text("plugins:\n  isolation: in_process\n", encoding="utf-8")
            if os.name != "nt":
                os.chmod(home / "config.yaml", 0o600)
            save_config(
                state_dir,
                {
                    "control_plane_url": "https://cp.example/hf_pre_sentinel_999",
                    "instance_id": "inst_redact_1",
                    "pop_manifest_b64": "AQID",
                },
            )

            # status redacts hf_pre_ sentinel and preserves all baseline keys
            buf_st = io.StringIO()
            err_st = io.StringIO()
            with (
                mock.patch.dict(os.environ, {"HERMES_HOME": str(home)}, clear=False),
                mock.patch.object(sys, "stderr", err_st),
            ):
                rc_st = run_cli(["--state-dir", str(state_dir), "status"], stdout=buf_st)
            self.assertEqual(rc_st, 0)
            st_raw = buf_st.getvalue()
            st_json = json.loads(st_raw)
            self.assertIn("[REDACTED]", st_json["controlPlaneUrl"])
            self.assertNotIn("hf_pre_sentinel_999", st_raw)
            self.assertNotIn("hf_pre_sentinel_999", err_st.getvalue())
            for baseline_key in ("version", "platform", "asset", "stateDir", "pluginDir", "configured", "detectedGatewayAddr"):
                self.assertIn(baseline_key, st_json)

            # doctor redacts BOTH hf_pre_sentinel_999 and Bearer tok_sentinel_888 in error detail
            buf_doc = io.StringIO()
            err_doc = io.StringIO()
            with (
                mock.patch.dict(os.environ, {"HERMES_HOME": str(home)}, clear=False),
                mock.patch.object(
                    cli_mod,
                    "discover_gateway_with_evidence",
                    side_effect=state_mod.GatewayDiscoveryError(
                        "failed with hf_pre_sentinel_999 and Bearer tok_sentinel_888"
                    ),
                ),
                mock.patch.object(sys, "stderr", err_doc),
            ):
                try:
                    rc_doc = run_cli(["--state-dir", str(state_dir), "doctor", "--hermes-home", str(home)], stdout=buf_doc)
                except SystemExit as exc:
                    self.fail(f"doctor subcommand missing (exit={exc.code})")
            self.assertEqual(rc_doc, 1)
            doc_raw = buf_doc.getvalue()
            doc_json = json.loads(doc_raw)
            self.assertIn("[REDACTED]", doc_json["checks"]["gateway_discovery"]["detail"])
            self.assertNotIn("hf_pre_sentinel_999", doc_raw)
            self.assertNotIn("tok_sentinel_888", doc_raw)
            self.assertNotIn("hf_pre_sentinel_999", err_doc.getvalue())
            self.assertNotIn("tok_sentinel_888", err_doc.getvalue())

    # PY-1C-32: Setup commands warning under plugins.isolation: host (incl. early up failure)
    def test_py_1c_32_setup_commands_warn_under_host_isolation(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            home = root / "hermes-home"
            home.mkdir()
            state_dir = root / "state"
            state_dir.mkdir()
            if os.name != "nt":
                os.chmod(home, 0o700)
            (home / "config.yaml").write_text("plugins:\n  isolation: host\n", encoding="utf-8")
            if os.name != "nt":
                os.chmod(home / "config.yaml", 0o600)

            # 1. install-plugin --no-enable emits pluginsIsolation + warning on stdout & stderr
            buf_inst = io.StringIO()
            err_inst = io.StringIO()
            with mock.patch.object(sys, "stderr", err_inst):
                rc_inst = run_cli(
                    ["install-plugin", "--hermes-home", str(home), "--no-enable"],
                    stdout=buf_inst,
                )
            self.assertEqual(rc_inst, 0)
            inst_json = json.loads(buf_inst.getvalue())
            self.assertEqual(inst_json.get("pluginsIsolation"), "host")
            self.assertIn("pluginsIsolationWarning", inst_json)
            self.assertIn("in_process", err_inst.getvalue())

            # 2. up --auth-key-stdin --no-install-plugin emits host warning on stdout & stderr
            fake_bin = root / "hermes-flux-relay-sidecar"
            fake_bin.write_bytes(b"bin")
            spawned: List[Any] = []

            class _DummyProc:
                pid = 43210

            def fake_exchange(_url: str, **_kw: Any) -> Dict[str, Any]:
                return {
                    "ok": True,
                    "instanceId": "inst_host_warn_1",
                    "popManifestB64": "AQID",
                    "rootPubKeyHex": "aa" * 32,
                    "sessionToken": "sess_1",
                }

            buf_up = io.StringIO()
            err_up = io.StringIO()
            with (
                mock.patch.dict(os.environ, {"HERMES_HOME": str(home)}, clear=False),
                mock.patch.object(sys, "stderr", err_up),
            ):
                rc_up = run_cli(
                    [
                        "--state-dir",
                        str(state_dir),
                        "up",
                        "--auth-key-stdin",
                        "--gateway-addr",
                        "127.0.0.1:18712",
                        "--no-install-plugin",
                        "--start",
                        "--sidecar-bin",
                        str(fake_bin),
                    ],
                    stdin=io.StringIO("hf_pre_key_123\n"),
                    stdout=buf_up,
                    http_json=fake_exchange,
                    popen_fn=lambda argv, env=None, **_kw: (spawned.append((argv, env)), _DummyProc())[1],
                )
            self.assertEqual(rc_up, 0)
            up_json = json.loads(buf_up.getvalue())
            self.assertEqual(up_json.get("pluginsIsolation"), "host")
            self.assertIn("pluginsIsolationWarning", up_json)
            self.assertIn("in_process", err_up.getvalue())
            self.assertEqual(len(spawned), 1)

            # 3. Early discovery failure in `up` STILL emits host warning on stderr before failing
            err_early = io.StringIO()
            with (
                mock.patch.dict(os.environ, {"HERMES_HOME": str(home)}, clear=False),
                mock.patch.object(sys, "stderr", err_early),
            ):
                os.environ.pop("HERMES_GATEWAY_ADDR", None)
                from hermes_flux_relay import cli as cli_mod
                from hermes_flux_relay import state as state_mod

                with mock.patch.object(
                    cli_mod,
                    "discover_gateway_with_evidence",
                    side_effect=state_mod.GatewayDiscoveryError("no gateway"),
                ):
                    with self.assertRaises(state_mod.GatewayDiscoveryError):
                        run_cli(
                            ["--state-dir", str(state_dir), "up", "--auth-key-stdin", "--no-install-plugin"],
                            stdin=io.StringIO("hf_pre_early\n"),
                            stdout=io.StringIO(),
                        )
            self.assertIn("in_process", err_early.getvalue())

            # 4. Ancillary PY-1C-32: Host-mode Git & directory preservation with installation ENABLED (no --no-install-plugin)
            for kind in ("git", "dir"):
                pres_home = root / f"preserve-{kind}"
                pres_state = root / f"preserve-state-{kind}"
                pres_home.mkdir()
                pres_state.mkdir()
                if os.name != "nt":
                    os.chmod(pres_home, 0o700)
                (pres_home / "config.yaml").write_text("plugins:\n  isolation: host\n", encoding="utf-8")
                if os.name != "nt":
                    os.chmod(pres_home / "config.yaml", 0o600)
                existing_plugin = pres_home / "plugins" / "hermes-flux-relay"
                existing_plugin.mkdir(parents=True)
                (existing_plugin / "plugin.yaml").write_text("name: hermes-flux-relay\nversion: 0.1.18\n", encoding="utf-8")
                (existing_plugin / "custom_marker.txt").write_text(f"keep-{kind}\n", encoding="utf-8")
                if kind == "git":
                    (existing_plugin / ".git").mkdir()
                    (existing_plugin / ".git" / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
                before_plugin = _snapshot_tree(existing_plugin)

                buf_p = io.StringIO()
                err_p = io.StringIO()
                with (
                    mock.patch.dict(os.environ, {"HERMES_HOME": str(pres_home)}, clear=False),
                    mock.patch("hermes_flux_relay.plugin_install.find_hermes_cli", return_value=None),
                    mock.patch.object(sys, "stderr", err_p),
                ):
                    rc_p = run_cli(
                        [
                            "--state-dir",
                            str(pres_state),
                            "up",
                            "--auth-key-stdin",
                            "--gateway-addr",
                            "127.0.0.1:18712",
                        ],
                        stdin=io.StringIO("hf_pre_preserve\n"),
                        stdout=buf_p,
                        http_json=fake_exchange,
                    )
                self.assertEqual(rc_p, 0, buf_p.getvalue())
                pj = json.loads(buf_p.getvalue())
                self.assertEqual(pj.get("pluginsIsolation"), "host")
                self.assertIn("in_process", err_p.getvalue())
                self.assertEqual(_snapshot_tree(existing_plugin), before_plugin, f"{kind} install must be preserved byte-for-byte")

    # PY-1C-33: indeterminate YAML blocking verdict in doctor & warning in status
    def test_py_1c_33_indeterminate_yaml_blocks_doctor_and_warns_status(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            home = root / "hermes-home"
            home.mkdir()
            state_dir = root / "state"
            state_dir.mkdir()
            if os.name != "nt":
                os.chmod(home, 0o700)
            (home / "config.yaml").write_text(
                "plugins:\n  isolation: ${HERMES_ISOLATION}\n",
                encoding="utf-8",
            )
            if os.name != "nt":
                os.chmod(home / "config.yaml", 0o600)

            with mock.patch.dict(os.environ, {"HERMES_HOME": str(home)}, clear=False):
                buf_doc = io.StringIO()
                try:
                    rc_doc = run_cli(
                        ["--state-dir", str(state_dir), "doctor", "--hermes-home", str(home)],
                        stdout=buf_doc,
                    )
                except SystemExit as exc:
                    self.fail(f"doctor subcommand missing (exit={exc.code})")
                self.assertEqual(rc_doc, 1)
                doc_j = json.loads(buf_doc.getvalue())
                self.assertEqual(doc_j["pluginsIsolation"], "indeterminate")
                self.assertFalse(doc_j["pluginsIsolationSupported"])
                self.assertFalse(doc_j["checks"]["plugins_isolation"]["ok"])
                self.assertTrue(doc_j["checks"]["plugins_isolation"]["blocking"])

                buf_st = io.StringIO()
                rc_st = run_cli(["--state-dir", str(state_dir), "status"], stdout=buf_st)
                self.assertEqual(rc_st, 0)
                st_j = json.loads(buf_st.getvalue())
                self.assertEqual(st_j["pluginsIsolation"], "indeterminate")
                self.assertFalse(st_j["pluginsIsolationSupported"])
                self.assertIn("pluginsIsolationWarning", st_j)

    # PY-1C-34: Deployment docs accuracy
    def test_py_1c_34_deployment_docs_document_isolation_recovery_and_gateway_addr(self) -> None:
        repo_root = Path(__file__).resolve().parent.parent.parent
        for rel_path in ("README.md", "plugin-py/README.md", "docs/CATALOG_SUBMISSION.md"):
            text = (repo_root / rel_path).read_text(encoding="utf-8")
            self.assertIn("plugins.isolation: in_process", text, f"{rel_path} missing plugins.isolation: in_process")
            self.assertIn("hermes-flux-relay doctor", text, f"{rel_path} missing standalone recovery doctor CLI")
            self.assertIn("hermes_flux_relay.cli", text, f"{rel_path} missing directory-module recovery CLI")
            self.assertIn("HERMES_GATEWAY_ADDR", text, f"{rel_path} missing HERMES_GATEWAY_ADDR guidance")


if __name__ == "__main__":
    unittest.main()
