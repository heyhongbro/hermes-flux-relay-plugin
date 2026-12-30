"""Stage 1C tests (PY-1C-01..PY-1C-23): gated local trusted discovery, file trust, OS sockets & DT-ID."""

from __future__ import annotations

import contextlib
import errno
import io
import json
import math
import os
import socket
import stat
import struct
import subprocess
import sys
import tempfile
import threading
import time
import types
import unittest
from pathlib import Path, PureWindowsPath
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import hermes_flux_relay
from hermes_flux_relay import SidecarLifecycleManager, _read_pid_from_file
from hermes_flux_relay.cli import run_cli
from hermes_flux_relay.enrollment import (
    EnrollmentError,
    enroll_with_pre_auth_key,
    get_enrollment_status,
)
from hermes_flux_relay import state as state_mod
from hermes_flux_relay.state import (
    GatewayDiscoveryError,
    collect_gateway_candidates,
    config_path,
    derive_stable_instance_id,
    discover_gateway_addr,
    ensure_gateway_identity,
    load_config,
    save_config,
    validate_loopback_gateway_addr,
)


def _require_state_attr(tc: unittest.TestCase, name: str) -> Any:
    val = getattr(state_mod, name, None)
    if val is None:
        tc.fail(f"hermes_flux_relay.state.{name} missing (Stage 1C required)")
    return val


class _MockOSInspector:
    """Deterministic OS inspector for unit-testing birth, pidns, UID/SID & socket snapshots."""

    def __init__(
        self,
        *,
        listeners_seq: Optional[List[Optional[List[Any]]]] = None,
        processes: Optional[Dict[int, Any]] = None,
        uid: Optional[int] = 1000,
        owner_sid: Optional[str] = "S-1-5-21-1000",
    ) -> None:
        self._listeners_seq = list(listeners_seq) if listeners_seq is not None else [[]]
        self._idx = 0
        self.processes = dict(processes or {})
        self._uid = uid
        self._owner_sid = owner_sid
        self.collect_calls = 0

    def current_uid(self) -> Optional[int]:
        return self._uid

    def current_owner_sid(self) -> Optional[str]:
        return self._owner_sid

    def collect_listeners(self) -> Optional[List[Any]]:
        self.collect_calls += 1
        if not self._listeners_seq:
            return []
        cur = self._listeners_seq[min(self._idx, len(self._listeners_seq) - 1)]
        if self._idx + 1 < len(self._listeners_seq):
            self._idx += 1
        return list(cur) if cur is not None else None

    def inspect_process(self, pid: int) -> Any:
        live_cls = state_mod.LiveProcessInfo
        return self.processes.get(pid, live_cls(pid=pid, alive=False))


def _make_fake_posix_ops(
    files: Dict[Tuple[str, ...], Dict[str, Any]],
    *,
    root_path: str = "/real/hermes",
    euid: int = 1000,
) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    """Build deterministic POSIX open/fstat/read/close ops with fd-leak tracking."""
    tracker: Dict[str, Any] = {"opened": [], "closed": []}
    next_fd = {"n": 100}
    fd_map: Dict[int, Tuple[str, ...]] = {}
    fd_pos: Dict[int, int] = {}

    def _stat_obj(meta: Dict[str, Any]) -> Any:
        return types.SimpleNamespace(
            st_mode=meta["mode"],
            st_uid=meta.get("uid", euid),
            st_dev=meta.get("dev", 1),
            st_ino=meta.get("ino", 1),
            st_size=len(meta.get("data", b"")),
        )

    def _open(path: str, flags: int, dir_fd: Optional[int] = None) -> int:
        if dir_fd is None:
            key: Tuple[str, ...] = ()
        else:
            key = fd_map[dir_fd] + (str(path),)
        if key not in files:
            raise FileNotFoundError(errno.ENOENT, "No such file", path)
        meta = files[key]
        if meta.get("raise_errno") is not None:
            raise OSError(meta["raise_errno"], "injected error", path)
        if meta.get("is_symlink") and (flags & 0x20000):
            raise OSError(errno.ELOOP, "symlink", path)
        next_fd["n"] += 1
        fd = next_fd["n"]
        fd_map[fd] = key
        fd_pos[fd] = 0
        tracker["opened"].append(fd)
        return fd

    def _fstat(fd: int) -> Any:
        return _stat_obj(files[fd_map[fd]])

    def _stat(p: Path) -> Any:
        s = str(p).replace("\\", "/")
        for key, meta in files.items():
            if meta.get("logical_match") == s:
                return _stat_obj(meta)
        # Default match last dir entry
        for key, meta in sorted(files.items(), key=lambda kv: len(kv[0]), reverse=True):
            if stat.S_ISDIR(meta["mode"]):
                return _stat_obj(meta)
        raise FileNotFoundError(s)

    def _read(fd: int, n: int) -> bytes:
        data = files[fd_map[fd]].get("data", b"")
        pos = fd_pos[fd]
        chunk = data[pos : pos + n]
        fd_pos[fd] = pos + len(chunk)
        return chunk

    def _close(fd: int) -> None:
        tracker["closed"].append(fd)
        fd_map.pop(fd, None)

    ops = {
        "open": _open,
        "fstat": _fstat,
        "stat": _stat,
        "read": _read,
        "close": _close,
        "geteuid": lambda: euid,
        "resolve": lambda _p: Path(root_path),
        "O_DIRECTORY": 0x10000,
        "O_NOFOLLOW": 0x20000,
        "O_NONBLOCK": 0x40000,
    }
    return ops, tracker


def _make_fake_win_ops(
    entries: Dict[str, Dict[str, Any]],
    *,
    user_sid: str = "S-1-5-21-1000",
    root_resolve: Optional[Callable[[Path], Path]] = None,
) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    """Build deterministic Win32 handle/ACL ops tracking exact CloseHandle & LocalFree calls."""
    invalid_h = int(state_mod._WIN_INVALID_HANDLE_VALUE)
    tracker: Dict[str, Any] = {
        "valid_handles_opened": [],
        "closed_handles": [],
        "sd_allocated": [],
        "sd_freed": [],
        "parent_id_checks": 0,
    }
    next_h = {"n": 500}
    next_sd = {"n": 9000}
    handle_map: Dict[int, Dict[str, Any]] = {}
    open_counts: Dict[str, int] = {}

    def _norm(p: str) -> str:
        return str(p).replace("/", "\\").rstrip("\\").lower()

    norm_entries = {_norm(k): v for k, v in entries.items()}

    def _create_file(path: str, is_dir: bool, open_reparse: bool) -> Tuple[int, int]:  # noqa: ARG001
        nk = _norm(path)
        open_counts[nk] = open_counts.get(nk, 0) + 1
        call_idx = open_counts[nk]
        if nk not in norm_entries:
            return (invalid_h, 2)
        meta = norm_entries[nk]
        if meta.get("fail_open_err") is not None:
            return (invalid_h, int(meta["fail_open_err"]))
        next_h["n"] += 1
        h = next_h["n"]
        # Support mutating parent identity on every recheck open (even call_idx = recheck)
        inst_meta = dict(meta)
        if call_idx % 2 == 0 and "identity_on_recheck" in meta:
            inst_meta["identity"] = meta["identity_on_recheck"]
            tracker["parent_id_checks"] += 1
        elif call_idx >= 2:
            tracker["parent_id_checks"] += 1
        handle_map[h] = inst_meta
        tracker["valid_handles_opened"].append(h)
        return (h, 0)

    def _get_file_info(h: int) -> Optional[Dict[str, Any]]:
        meta = handle_map.get(h)
        if not meta or meta.get("fail_info"):
            return None
        return {
            "attributes": int(meta.get("attributes", 0x10 if meta.get("is_dir") else 0x80)),
            "identity": tuple(meta["identity"]),
            "size": len(meta.get("data", b"")),
        }

    def _get_security_info(h: int) -> Tuple[int, Optional[str], Optional[List[Tuple[int, str, int]]], int]:
        meta = handle_map[h]
        if meta.get("fail_sec_rc") is not None:
            return (int(meta["fail_sec_rc"]), None, None, 0)
        next_sd["n"] += 1
        sd_ptr = next_sd["n"]
        tracker["sd_allocated"].append(sd_ptr)
        owner = meta.get("owner_sid", user_sid)
        dacl = meta.get(
            "dacl",
            [
                (0, user_sid, 0x001F01FF),
                (0, "S-1-5-18", 0x001F01FF),
                (0, "S-1-5-32-544", 0x001F01FF),
            ],
        )
        return (0, owner, dacl, sd_ptr)

    def _read_handle(h: int, max_read: int) -> bytes:
        meta = handle_map[h]
        if meta.get("fail_read"):
            raise OSError("injected read failure")
        return bytes(meta.get("data", b""))[:max_read]

    def _close_handle(h: int) -> bool:
        tracker["closed_handles"].append(h)
        handle_map.pop(h, None)
        return True

    def _local_free(ptr: int) -> None:
        tracker["sd_freed"].append(ptr)

    ops = {
        "create_file": _create_file,
        "get_file_info": _get_file_info,
        "get_security_info": _get_security_info,
        "read_handle": _read_handle,
        "close_handle": _close_handle,
        "local_free": _local_free,
        "current_user_sid": lambda: user_sid,
        "resolve_root": root_resolve or (lambda p: p),
    }
    return ops, tracker


class Stage1CGatedGatewayDiscoveryTests(unittest.TestCase):
    # PY-1C-01: Explicit/env override & exact canonical loopback
    def test_py_1c_01_explicit_env_override_and_exact_canonical_loopback(self) -> None:
        probes: List[str] = []

        def _fail_probe(addr: str) -> None:
            probes.append(addr)
            return None

        for valid in ("127.0.0.1:1", "127.0.0.1:18712", "127.0.0.1:65535", "[::1]:1", "[::1]:65535"):
            self.assertEqual(validate_loopback_gateway_addr(valid), valid)
            self.assertEqual(
                discover_gateway_addr(
                    explicit_addr=valid,
                    env={"HERMES_GATEWAY_ADDR": "127.0.0.1:9999"},
                    probe_status_fn=_fail_probe,
                ),
                valid,
            )
        self.assertEqual(probes, [])

        # Env override wins when explicit_addr is None
        self.assertEqual(
            discover_gateway_addr(
                explicit_addr=None,
                env={"HERMES_GATEWAY_ADDR": "127.0.0.1:18707"},
                probe_status_fn=_fail_probe,
            ),
            "127.0.0.1:18707",
        )
        self.assertEqual(probes, [])

        # Invalid addresses MUST raise ValueError (including 127.0.0.2, :0, :65536, wildcards, blank)
        for bad in (
            "127.0.0.1:0",
            "[::1]:0",
            "127.0.0.1:65536",
            "127.0.0.2:9119",
            "0.0.0.0:9119",
            "[::]:9119",
            "localhost:9119",
            "10.0.0.1:9119",
            "",
            "   ",
        ):
            with self.assertRaises(ValueError, msg=f"expected ValueError for {bad!r}"):
                validate_loopback_gateway_addr(bad)

        # Blank non-None explicit_addr must raise ValueError instead of falling through to discovery
        with self.assertRaises(ValueError):
            discover_gateway_addr(explicit_addr="   ", env={}, probe_status_fn=_fail_probe)

    # PY-1C-02: Status validation, gated & ungated standalone serve/dashboard, isolated exclusion vs matching_id_stopped
    def test_py_1c_02_status_validation_standalone_webapp_and_diagnostics(self) -> None:
        disc_ev = _require_state_attr(self, "discover_gateway_with_evidence")
        ls_cls = _require_state_attr(self, "ListenerSocket")
        lp_cls = _require_state_attr(self, "LiveProcessInfo")

        with tempfile.TemporaryDirectory() as td:
            home = Path(td) / "hermes"
            home.mkdir()
            if os.name != "nt":
                os.chmod(home, 0o700)
            (home / "install_id").write_text("install_standalone_0001\n", encoding="utf-8")
            if os.name != "nt":
                os.chmod(home / "install_id", 0o600)

            # (a) PID-less IPv4 wildcard 0.0.0.0:18789 ledger hint regression
            (home / "spawn-ledger.json").write_text(
                json.dumps(
                    [
                        {
                            "purpose": "serve",
                            "host": "0.0.0.0",
                            "port": 18789,
                            "hermes_home": str(home),
                            "registered_at": 200.0,
                        }
                    ]
                ),
                encoding="utf-8",
            )
            cands = collect_gateway_candidates(hermes_home=home, env={}, proc_root=Path(td) / "noproc")
            self.assertEqual(cands[0], "127.0.0.1:18789")
            res_match = disc_ev(
                hermes_home=home,
                env={},
                proc_root=Path(td) / "noproc",
                probe_status_fn=lambda a: {"install_id": "install_standalone_0001", "gateway_running": True}
                if a == "127.0.0.1:18789"
                else None,
            )
            self.assertEqual(res_match.addr, "127.0.0.1:18789")

            # (b) Standalone serve/dashboard Webapp with gateway_running: false + matching install_id (NO messaging daemon)
            live_pid = 4242
            boot_id = "boot-uuid-1"
            (home / "spawn-ledger.json").write_text(
                json.dumps(
                    [
                        {
                            "pid": live_pid,
                            "purpose": "serve",
                            "host": "127.0.0.1",
                            "port": 18725,
                            "hermes_home": str(home),
                            "boot_start": 123.45,
                            "boot_id": boot_id,
                            "create_time": 1700000000.0,
                            "isolated": False,
                            "registered_at": 300.0,
                        }
                    ]
                ),
                encoding="utf-8",
            )
            inspector = _MockOSInspector(
                listeners_seq=[
                    [ls_cls("ipv4", "127.0.0.1", "127.0.0.1:18725", 18725, live_pid, "socket:[1001]")],
                    [ls_cls("ipv4", "127.0.0.1", "127.0.0.1:18725", 18725, live_pid, "socket:[1001]")],
                ],
                processes={
                    live_pid: lp_cls(
                        pid=live_pid,
                        alive=True,
                        state="S",
                        argv=("python3", "-m", "hermes_cli", "serve"),
                        uid=1000,
                        pidns="4026532534",
                        self_pidns="4026532534",
                        boot_id=boot_id,
                        start_ticks=12345,
                        clk_tck=100,
                        create_time=1700000000.0,
                    )
                },
            )
            # (b1) Ordinary gated A (gateway_running=False) AND (b2) Ungated standalone Webapp (auth_required=False, gateway_running=False)
            for auth_flag in (True, False):
                inspector._idx = 0
                res_sa = disc_ev(
                    hermes_home=home,
                    env={},
                    proc_root=Path(td) / "noproc",
                    os_inspector=inspector,
                    platform_name="linux",
                    posix_ops=None,
                    probe_status_fn=lambda a, af=auth_flag: {
                        "install_id": "install_standalone_0001",
                        "auth_required": af,
                        "gateway_running": False,
                    }
                    if a == "127.0.0.1:18725"
                    else None,
                    win_ops=None,
                ) if sys.platform.startswith("linux") else disc_ev(
                    hermes_home=home,
                    env={},
                    proc_root=Path(td) / "noproc",
                    os_inspector=_MockOSInspector(
                        listeners_seq=[
                            [ls_cls("ipv4", "127.0.0.1", "127.0.0.1:18725", 18725, live_pid, "socket:[1001]")],
                            [ls_cls("ipv4", "127.0.0.1", "127.0.0.1:18725", 18725, live_pid, "socket:[1001]")],
                        ],
                        processes={
                            live_pid: lp_cls(
                                pid=live_pid,
                                alive=True,
                                argv=("hermes", "serve"),
                                uid=os.geteuid() if hasattr(os, "geteuid") else 1000,
                                owner_sid=state_mod._read_win32_process_owner_sid(os.getpid()) if os.name == "nt" else "S-1-5-21-1000",
                                boot_id=boot_id,
                                start_ticks=12345,
                                clk_tck=100,
                                create_time=1700000000.0,
                            )
                        },
                        uid=os.geteuid() if hasattr(os, "geteuid") else 1000,
                        owner_sid=state_mod._read_win32_process_owner_sid(os.getpid()) if os.name == "nt" else "S-1-5-21-1000",
                    ),
                    probe_status_fn=lambda a, af=auth_flag: {
                        "install_id": "install_standalone_0001",
                        "auth_required": af,
                        "gateway_running": False,
                    }
                    if a == "127.0.0.1:18725"
                    else None,
                )
                self.assertEqual(res_sa.addr, "127.0.0.1:18725")
                self.assertEqual(res_sa.method, "standalone_webapp_verified")

            # (b3) Isolated standalone A: excluded when allow_isolated=False (exact 0 probes, DISCOVERY_ISOLATED_EXCLUDED, NEVER matching_id_stopped!),
            #      succeeds when allow_isolated=True!
            (home / "spawn-ledger.json").write_text(
                json.dumps(
                    [
                        {
                            "pid": live_pid,
                            "purpose": "serve",
                            "host": "127.0.0.1",
                            "port": 18725,
                            "hermes_home": str(home),
                            "boot_start": 123.45,
                            "boot_id": boot_id,
                            "create_time": 1700000000.0,
                            "isolated": True,
                            "registered_at": 300.0,
                        }
                    ]
                ),
                encoding="utf-8",
            )
            probed_iso: List[str] = []
            with self.assertRaises(GatewayDiscoveryError) as iso_ctx:
                disc_ev(
                    hermes_home=home,
                    env={},
                    proc_root=Path(td) / "noproc",
                    include_default_hint=False,
                    probe_status_fn=lambda a: (probed_iso.append(a), None)[1],
                )
            self.assertEqual(iso_ctx.exception.code, "DISCOVERY_ISOLATED_EXCLUDED")
            self.assertNotEqual(iso_ctx.exception.code, "matching_id_stopped")
            self.assertEqual(probed_iso, [])

            # Opted-in allow_isolated=True succeeds
            cur_sid = state_mod._read_win32_process_owner_sid(os.getpid()) if os.name == "nt" else "S-1-5-21-1000"
            cur_uid = os.geteuid() if hasattr(os, "geteuid") else 1000
            iso_insp = _MockOSInspector(
                listeners_seq=[
                    [ls_cls("ipv4", "127.0.0.1", "127.0.0.1:18725", 18725, live_pid, "socket:[1001]")],
                    [ls_cls("ipv4", "127.0.0.1", "127.0.0.1:18725", 18725, live_pid, "socket:[1001]")],
                ],
                processes={
                    live_pid: lp_cls(
                        pid=live_pid,
                        alive=True,
                        state="S",
                        argv=("hermes", "serve", "--isolated"),
                        uid=cur_uid,
                        owner_sid=cur_sid,
                        pidns="4026532534",
                        self_pidns="4026532534",
                        boot_id=boot_id,
                        start_ticks=12345,
                        clk_tck=100,
                        create_time=1700000000.0,
                    )
                },
                uid=cur_uid,
                owner_sid=cur_sid,
            )
            res_iso_ok = disc_ev(
                hermes_home=home,
                env={},
                allow_isolated=True,
                proc_root=Path(td) / "noproc",
                os_inspector=iso_insp,
                probe_status_fn=lambda a: {
                    "install_id": "install_standalone_0001",
                    "auth_required": True,
                    "gateway_running": False,
                }
                if a == "127.0.0.1:18725"
                else None,
            )
            self.assertEqual(res_iso_ok.addr, "127.0.0.1:18725")
            self.assertEqual(res_iso_ok.method, "standalone_webapp_verified")

            # (c) Eligible probed endpoint with matching ID + gateway_running=False and NO standalone proof -> matching_id_stopped
            (home / "spawn-ledger.json").unlink()
            with self.assertRaises(GatewayDiscoveryError) as stop_ctx:
                disc_ev(
                    hermes_home=home,
                    env={},
                    proc_root=Path(td) / "noproc",
                    extra_hints=["127.0.0.1:18725", "127.0.0.1:9119"],
                    os_inspector=_MockOSInspector(listeners_seq=[[], []]),
                    probe_status_fn=lambda a: {
                        "install_id": "install_standalone_0001",
                        "gateway_running": False,
                    }
                    if a == "127.0.0.1:18725"
                    else ({"gateway_running": True} if a == "127.0.0.1:9119" else None),
                )
            self.assertEqual(stop_ctx.exception.code, "matching_id_stopped")

            # (d) Duplicate matching expected_id across 2 endpoints fails closed
            with self.assertRaises(GatewayDiscoveryError) as dup_ctx:
                disc_ev(
                    hermes_home=home,
                    env={},
                    proc_root=Path(td) / "noproc",
                    extra_hints=["127.0.0.1:18725", "127.0.0.1:18726"],
                    probe_status_fn=lambda a: {"install_id": "install_standalone_0001", "gateway_running": True}
                    if a in ("127.0.0.1:18725", "127.0.0.1:18726")
                    else None,
                )
            self.assertEqual(dup_ctx.exception.code, "DISCOVERY_DUPLICATE_MATCH")

            # (e) Rejected payloads (version-only, {}, malformed install_id, wrong types, ungated false w/o expected_id)
            (home / "install_id").unlink()
            for bad_payload in (
                {"version": "1.0"},
                {},
                {"install_id": "short"},
                {"auth_required": "yes"},
                {"gateway_running": "true"},
                {"gateway_running": False},
            ):
                with self.assertRaises(GatewayDiscoveryError, msg=f"expected rejection for {bad_payload!r}"):
                    disc_ev(
                        hermes_home=home,
                        env={},
                        proc_root=Path(td) / "noproc",
                        extra_hints=["127.0.0.1:9119"],
                        probe_status_fn=lambda a, bp=bad_payload: bp if a == "127.0.0.1:9119" else None,
                    )

            # (e2) Exact 262_143 / 262_144 ok vs 262_145 B oversized status rejection via real HTTP socket
            def _serve_status_bytes(status_line: str, body: bytes) -> str:
                srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                srv.bind(("127.0.0.1", 0))
                srv.listen(1)
                port = srv.getsockname()[1]

                def _run() -> None:
                    try:
                        conn, _ = srv.accept()
                        conn.recv(4096)
                        raw_resp = (
                            f"HTTP/1.1 {status_line}\r\nContent-Type: application/json\r\n"
                            f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n"
                        ).encode("utf-8") + body
                        conn.sendall(raw_resp)
                        conn.close()
                    finally:
                        srv.close()

                threading.Thread(target=_run, daemon=True).start()
                return f"127.0.0.1:{port}"

            prefix = b'{"auth_required":true,"pad":"'
            suffix = b'"}'
            for sz, exp_status in ((262_143, "ok"), (262_144, "ok"), (262_145, "malformed")):
                body_b = prefix + (b"x" * (sz - len(prefix) - len(suffix))) + suffix
                self.assertEqual(len(body_b), sz)
                addr_b = _serve_status_bytes("200 OK", body_b)
                self.assertEqual(state_mod.probe_gateway_status_typed(addr_b).status, exp_status)
            self.assertEqual(state_mod.probe_gateway_status_typed(_serve_status_bytes("302 Found", b"")).status, "unreachable")
            self.assertEqual(state_mod.probe_gateway_status_typed(_serve_status_bytes("500 Error", b"{}")).status, "unreachable")

            # (f) Stopped gated-omission suppresses legacy fallback
            with self.assertRaises(GatewayDiscoveryError) as gstop_ctx:
                disc_ev(
                    hermes_home=home,
                    env={},
                    proc_root=Path(td) / "noproc",
                    extra_hints=["127.0.0.1:18712", "127.0.0.1:9119"],
                    probe_status_fn=lambda a: {"auth_required": True, "gateway_running": False}
                    if a == "127.0.0.1:18712"
                    else ({"gateway_running": True} if a == "127.0.0.1:9119" else None),
                )
            self.assertEqual(gstop_ctx.exception.code, "DISCOVERY_UNVERIFIED_GATED")

            # (g) Bounded <=1 reread of install_root/install_id when minted during /api/status
            def _mint_on_probe(addr: str) -> Optional[Dict[str, Any]]:
                if addr == "127.0.0.1:9119":
                    (home / "install_id").write_text("minted_on_status_123456\n", encoding="utf-8")
                    if os.name != "nt":
                        os.chmod(home / "install_id", 0o600)
                    return {"install_id": "minted_on_status_123456", "gateway_running": True}
                return None

            res_mint = disc_ev(
                hermes_home=home,
                env={},
                proc_root=Path(td) / "noproc",
                extra_hints=["127.0.0.1:9119"],
                probe_status_fn=_mint_on_probe,
            )
            self.assertEqual(res_mint.addr, "127.0.0.1:9119")
            self.assertEqual(res_mint.method, "install_id_match")

    # PY-1C-03: Independent source 1 (spawn-ledger.json alone: Linux boot & B/C serialized null non-Linux row)
    def test_py_1c_03_spawn_ledger_linux_boot_and_bc_null_boot_rows(self) -> None:
        disc_ev = _require_state_attr(self, "discover_gateway_with_evidence")
        ls_cls = _require_state_attr(self, "ListenerSocket")
        lp_cls = _require_state_attr(self, "LiveProcessInfo")

        with tempfile.TemporaryDirectory() as td:
            home = Path(td) / "hermes"
            home.mkdir()
            pid = 5150
            # (a) Linux boot_id + exact boot_start = ticks / CLK_TCK
            ledger_linux = json.dumps(
                [
                    {
                        "pid": pid,
                        "purpose": "serve",
                        "host": "127.0.0.1",
                        "port": 18712,
                        "hermes_home": str(home),
                        "boot_start": 456.78,
                        "boot_id": "boot-abc-123",
                        "create_time": 1700000000.0,
                        "registered_at": 1700000010.0,
                    }
                ]
            ).encode("utf-8")
            posix_ops, _ = _make_fake_posix_ops(
                {
                    (): {"mode": stat.S_IFDIR | 0o700, "ino": 1, "logical_match": str(home).replace("\\", "/")},
                    ("spawn-ledger.json",): {"mode": stat.S_IFREG | 0o600, "ino": 2, "data": ledger_linux},
                },
                root_path=str(home),
            )
            insp_linux = _MockOSInspector(
                listeners_seq=[
                    [ls_cls("ipv4", "127.0.0.1", "127.0.0.1:18712", 18712, pid, "socket:[777]")],
                    [ls_cls("ipv4", "127.0.0.1", "127.0.0.1:18712", 18712, pid, "socket:[777]")],
                ],
                processes={
                    pid: lp_cls(
                        pid=pid,
                        alive=True,
                        state="S",
                        argv=("hermes", "serve"),
                        uid=1000,
                        pidns="4026532534",
                        self_pidns="4026532534",
                        boot_id="boot-abc-123",
                        start_ticks=45678,
                        clk_tck=100,
                        create_time=1700000000.0,
                    )
                },
            )
            res_l = disc_ev(
                hermes_home=home,
                env={},
                platform_name="linux",
                posix_ops=posix_ops,
                os_inspector=insp_linux,
                proc_root=Path(td) / "noproc",
                probe_status_fn=lambda a: {"auth_required": True, "gateway_running": True} if a == "127.0.0.1:18712" else None,
            )
            self.assertEqual(res_l.addr, "127.0.0.1:18712")
            self.assertEqual(res_l.method, "gated_local_verified")
            self.assertEqual(res_l.proof_source, "spawn-ledger")

            # (b) Literal B/C serialized non-Linux row (boot_start=None, boot_id=None -> epoch path)
            ledger_bc_null = json.dumps(
                [
                    {
                        "pid": pid,
                        "purpose": "serve",
                        "host": "127.0.0.1",
                        "port": 18712,
                        "hermes_home": str(home),
                        "boot_start": None,
                        "boot_id": None,
                        "create_time": 1700000000.5,
                        "registered_at": 1700000010.0,
                    }
                ]
            ).encode("utf-8")
            win_ops, _ = _make_fake_win_ops(
                {
                    str(home): {"is_dir": True, "identity": (1, 0, 1)},
                    str(home / "spawn-ledger.json"): {"is_dir": False, "identity": (1, 0, 2), "data": ledger_bc_null},
                },
                user_sid="S-1-5-21-1000",
            )
            insp_win = _MockOSInspector(
                listeners_seq=[
                    [ls_cls("ipv4", "127.0.0.1", "127.0.0.1:18712", 18712, pid, None)],
                    [ls_cls("ipv4", "127.0.0.1", "127.0.0.1:18712", 18712, pid, None)],
                ],
                processes={
                    pid: lp_cls(
                        pid=pid,
                        alive=True,
                        argv=("hermes.exe", "serve"),
                        owner_sid="S-1-5-21-1000",
                        create_time=1700000001.0,
                    )
                },
                owner_sid="S-1-5-21-1000",
            )
            res_w = disc_ev(
                hermes_home=home,
                env={},
                platform_name="win32",
                win_ops=win_ops,
                os_inspector=insp_win,
                proc_root=Path(td) / "noproc",
                probe_status_fn=lambda a: {"auth_required": True, "gateway_running": True} if a == "127.0.0.1:18712" else None,
            )
            self.assertEqual(res_w.addr, "127.0.0.1:18712")
            self.assertEqual(res_w.method, "gated_local_verified")
            self.assertEqual(res_w.proof_source, "spawn-ledger")

    # PY-1C-04: Independent PID-only source 2 (gateway.pid alone & port-less gateway ledger — Phase A OS port join)
    def test_py_1c_04_gateway_pid_and_portless_ledger_phase_a_os_join(self) -> None:
        disc_ev = _require_state_attr(self, "discover_gateway_with_evidence")
        ls_cls = _require_state_attr(self, "ListenerSocket")
        lp_cls = _require_state_attr(self, "LiveProcessInfo")

        with tempfile.TemporaryDirectory() as td:
            home = Path(td) / "hermes"
            home.mkdir()
            pid = 6160
            gpid_bytes = json.dumps(
                {
                    "pid": pid,
                    "kind": "hermes-gateway",
                    "hermes_home": str(home),
                    "pidns": "4026532534",
                    "start_time": 98765,
                }
            ).encode("utf-8")
            posix_ops, _ = _make_fake_posix_ops(
                {
                    (): {"mode": stat.S_IFDIR | 0o700, "ino": 1, "logical_match": str(home).replace("\\", "/")},
                    ("gateway.pid",): {"mode": stat.S_IFREG | 0o600, "ino": 2, "data": gpid_bytes},
                },
                root_path=str(home),
            )
            for fam, bind, canon in (
                ("ipv4", "127.0.0.1", "127.0.0.1:24707"),
                ("ipv4", "0.0.0.0", "127.0.0.1:24707"),
                ("ipv6", "::1", "[::1]:24707"),
            ):
                insp = _MockOSInspector(
                    listeners_seq=[
                        [ls_cls(fam, bind, canon, 24707, pid, "socket:[9001]")],
                        [ls_cls(fam, bind, canon, 24707, pid, "socket:[9001]")],
                    ],
                    processes={
                        pid: lp_cls(
                            pid=pid,
                            alive=True,
                            state="S",
                            argv=("hermes", "gateway", "run"),
                            uid=1000,
                            pidns="4026532534",
                            self_pidns="4026532534",
                            start_ticks=98765,
                            clk_tck=100,
                        )
                    },
                )
                res = disc_ev(
                    hermes_home=home,
                    env={},
                    platform_name="linux",
                    posix_ops=posix_ops,
                    os_inspector=insp,
                    proc_root=Path(td) / "noproc",
                    probe_status_fn=lambda a, c=canon: {"auth_required": True, "gateway_running": True} if a == c else None,
                )
                self.assertEqual(res.addr, canon)
                self.assertEqual(res.method, "gated_local_verified")
                self.assertEqual(res.proof_source, "gateway.pid")

            # Also port-less spawn-ledger purpose="gateway" via Phase A OS join
            ledger_gw = json.dumps(
                [
                    {
                        "pid": pid,
                        "purpose": "gateway",
                        "hermes_home": str(home),
                        "create_time": 1700000000.0,
                        "boot_start": None,
                        "boot_id": None,
                    }
                ]
            ).encode("utf-8")
            win_ops, _ = _make_fake_win_ops(
                {
                    str(home): {"is_dir": True, "identity": (1, 0, 1)},
                    str(home / "spawn-ledger.json"): {"is_dir": False, "identity": (1, 0, 2), "data": ledger_gw},
                },
            )
            insp_w = _MockOSInspector(
                listeners_seq=[
                    [ls_cls("ipv4", "127.0.0.1", "127.0.0.1:24708", 24708, pid, None)],
                    [ls_cls("ipv4", "127.0.0.1", "127.0.0.1:24708", 24708, pid, None)],
                ],
                processes={
                    pid: lp_cls(pid=pid, alive=True, argv=("hermes.exe", "gateway", "run"), owner_sid="S-1-5-21-1000", create_time=1700000000.2)
                },
            )
            res_gw = disc_ev(
                hermes_home=home,
                env={},
                platform_name="win32",
                win_ops=win_ops,
                os_inspector=insp_w,
                proc_root=Path(td) / "noproc",
                probe_status_fn=lambda a: {"auth_required": True, "gateway_running": True} if a == "127.0.0.1:24708" else None,
            )
            self.assertEqual(res_gw.addr, "127.0.0.1:24708")
            self.assertEqual(res_gw.proof_source, "spawn-ledger")

    # PY-1C-05: Independent source 3 (gateway_state.json fresh <=120s), raw .., multi-profile/alias/multiplexer
    def test_py_1c_05_gateway_state_pardir_profiles_alias_and_multiplexer(self) -> None:
        disc_ev = _require_state_attr(self, "discover_gateway_with_evidence")
        decomp_fn = _require_state_attr(self, "decompose_hermes_home_layout")
        ls_cls = _require_state_attr(self, "ListenerSocket")
        lp_cls = _require_state_attr(self, "LiveProcessInfo")

        from pathlib import PurePosixPath

        # (a) Layout decomposition: native & custom named home, permitted root alias, ordinary POSIX .., Windows lexical .., unsupported nested
        d1, e1 = decomp_fn("/custom/profiles/work", platform_name="linux")
        self.assertIsNone(e1)
        self.assertEqual((d1.anchor_root, d1.profile_rel_parts, d1.profile_name), (PurePosixPath("/custom"), ("profiles", "work"), "work"))

        # Ordinary non-symlink POSIX '..' succeeds
        d2, e2 = decomp_fn(
            "/custom/profiles/real_dir/../work",
            platform_name="linux",
            lstat_fn=lambda _p: types.SimpleNamespace(st_mode=stat.S_IFDIR | 0o700),
        )
        self.assertIsNone(e2)
        self.assertEqual(d2.profile_rel_parts, ("profiles", "work"))

        # Windows lexical '..' collapses cleanly via PureWindowsPath on ALL host OSes (D02)
        d3, e3 = decomp_fn("C:\\Users\\me\\.hermes\\profiles\\sub\\..\\work", platform_name="win32")
        self.assertIsNone(e3)
        self.assertEqual(d3.profile_rel_parts, ("profiles", "work"))
        # Simulate POSIX host OS (sys.platform == 'linux') parsing the exact Windows path string (D02)
        with mock.patch.object(state_mod.sys, "platform", "linux"):
            d3_posix_host, e3_posix_host = decomp_fn("C:\\Users\\me\\.hermes\\profiles\\sub\\..\\work", platform_name="win32")
            self.assertIsNone(e3_posix_host)
            self.assertEqual(d3_posix_host.profile_rel_parts, ("profiles", "work"))
            self.assertEqual(d3_posix_host.profile_name, "work")

        # Unsupported nested layout <root>/profiles/a/b rejected explicitly
        d_bad, e_bad = decomp_fn("/custom/profiles/a/b", platform_name="linux")
        self.assertIsNone(d_bad)
        self.assertEqual(e_bad, "unsupported_profile_layout")

        # (b) Permitted root alias + URL-less fresh gateway_state.json + multiplexer served_profiles (D02/D03)
        root_posix = PurePosixPath("/real_hermes")
        alias_prof_posix = PurePosixPath("/alias_hermes/profiles/work")
        pid = 7070
        now_ts = 1700000100.0
        gst_bytes = json.dumps(
            {
                "pid": pid,
                "start_time": 55555,
                "pidns": "4026532534",
                "updated_at": now_ts - 30.0,
                "served_profiles": ["work"],
            }
        ).encode("utf-8")
        # Permitted operator-managed root alias `/alias_hermes` resolves to `/real_hermes`,
        # whose default launch home serves named profile `work` via fresh multiplexer gateway_state.json!
        posix_ops, _ = _make_fake_posix_ops(
            {
                (): {"mode": stat.S_IFDIR | 0o700, "ino": 1, "logical_match": "/alias_hermes"},
                ("profiles",): {"mode": stat.S_IFDIR | 0o700, "ino": 2},
                ("profiles", "work"): {"mode": stat.S_IFDIR | 0o700, "ino": 3, "logical_match": "/alias_hermes/profiles/work"},
                ("gateway_state.json",): {"mode": stat.S_IFREG | 0o600, "ino": 4, "data": gst_bytes},
            },
            root_path=str(root_posix),
        )
        insp = _MockOSInspector(
            listeners_seq=[
                [ls_cls("ipv4", "127.0.0.1", "127.0.0.1:25100", 25100, pid, "socket:[555]")],
                [ls_cls("ipv4", "127.0.0.1", "127.0.0.1:25100", 25100, pid, "socket:[555]")],
            ],
            processes={
                pid: lp_cls(
                    pid=pid,
                    alive=True,
                    state="S",
                    argv=("hermes", "gateway", "run"),
                    uid=1000,
                    pidns="4026532534",
                    self_pidns="4026532534",
                    start_ticks=55555,
                    clk_tck=100,
                )
            },
        )
        res = disc_ev(
            hermes_home=alias_prof_posix,
            env={},
            now=now_ts,
            platform_name="linux",
            posix_ops=posix_ops,
            os_inspector=insp,
            proc_root=Path("/nonexistent-noproc"),
            probe_status_fn=lambda a: {"auth_required": True, "gateway_running": True} if a == "127.0.0.1:25100" else None,
        )
        self.assertEqual(res.addr, "127.0.0.1:25100")
        self.assertEqual(res.proof_source, "gateway_state")

        # (c) D03 + ancillary PY-1C-05: cross-profile PID attribution strictly gated on fresh correlated roster
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "real_hermes"
            prof_work = root / "profiles" / "work"
            prof_alpha = root / "profiles" / "alpha"
            prof_other = root / "profiles" / "other"
            for p in (root, prof_work, prof_alpha, prof_other):
                p.mkdir(parents=True)
                if os.name != "nt":
                    os.chmod(p, 0o700)
            now_ts = 1700000100.0
            st_val = 55555 if sys.platform.startswith("linux") else 170000000000
            cur_uid = os.geteuid() if hasattr(os, "geteuid") else 1000
            cur_sid = state_mod._read_win32_process_owner_sid(os.getpid()) if os.name == "nt" else "S-1-5-21-1000"

            # 1. Default-only gateway.pid with NO gateway_state.json roster MUST NEVER be admitted for profiles/work!
            (root / "gateway.pid").write_text(
                json.dumps({"pid": 3000, "kind": "hermes-gateway", "hermes_home": str(root), "start_time": st_val}),
                encoding="utf-8",
            )
            if os.name != "nt":
                os.chmod(root / "gateway.pid", 0o600)
            recs_root, _, _, _ = state_mod._collect_scoped_runtime_records(root, now=now_ts)
            recs_work, _, _, _ = state_mod._collect_scoped_runtime_records(prof_work, now=now_ts)
            self.assertEqual([(r.source, r.pid) for r in recs_root], [("gateway.pid", 3000)])
            self.assertEqual(recs_work, [], "missing roster must admit ZERO cross-home records for profiles/work")

            # 2. Stale (>120s), nonmember, and PID-mismatched rosters must ALL refuse cross-home attribution!
            for label, gst_payload in (
                ("stale", {"pid": 3000, "start_time": st_val, "updated_at": now_ts - 121.0, "served_profiles": ["work"]}),
                ("nonmember", {"pid": 3000, "start_time": st_val, "updated_at": now_ts - 10.0, "served_profiles": ["alpha"]}),
                ("pid_mismatch", {"pid": 3001, "start_time": st_val, "updated_at": now_ts - 10.0, "served_profiles": ["work"]}),
            ):
                (root / "gateway_state.json").write_text(json.dumps(gst_payload), encoding="utf-8")
                if os.name != "nt":
                    os.chmod(root / "gateway_state.json", 0o600)
                recs_bad, _, _, _ = state_mod._collect_scoped_runtime_records(prof_work, now=now_ts)
                if label == "pid_mismatch":
                    # gateway_state for pid 3001 is allowed, but gateway.pid for pid 3000 MUST NOT be correlated!
                    self.assertFalse(any(r.source == "gateway.pid" and r.pid == 3000 for r in recs_bad), label)
                else:
                    self.assertEqual(recs_bad, [], f"{label} roster must admit ZERO cross-home records")

            # 3. Copied tenant (different install root) never leaks across roots
            copied_root = Path(td) / "copied_tenant"
            copied_root.mkdir()
            if os.name != "nt":
                os.chmod(copied_root, 0o700)
            (copied_root / "gateway.pid").write_text(
                json.dumps({"pid": 3000, "kind": "hermes-gateway", "hermes_home": str(root), "start_time": st_val}),
                encoding="utf-8",
            )
            if os.name != "nt":
                os.chmod(copied_root / "gateway.pid", 0o600)
            recs_copied, _, _, _ = state_mod._collect_scoped_runtime_records(copied_root, now=now_ts)
            self.assertEqual(recs_copied, [], "copied gateway.pid with foreign hermes_home must be rejected")

            # 4. Valid reverse-launch: named profile `profiles/alpha` serves BOTH `default` AND sibling `work`!
            (root / "gateway.pid").unlink()
            (root / "gateway_state.json").unlink()
            (prof_alpha / "gateway_state.json").write_text(
                json.dumps({"pid": 7171, "start_time": st_val, "updated_at": now_ts - 15.0, "served_profiles": ["default", "work"]}),
                encoding="utf-8",
            )
            (prof_alpha / "gateway.pid").write_text(
                json.dumps({"pid": 7171, "kind": "hermes-gateway", "hermes_home": str(prof_alpha), "start_time": st_val}),
                encoding="utf-8",
            )
            if os.name != "nt":
                os.chmod(prof_alpha / "gateway_state.json", 0o600)
                os.chmod(prof_alpha / "gateway.pid", 0o600)
            for target_p in (root, prof_work):
                insp_rev = _MockOSInspector(
                    listeners_seq=[
                        [ls_cls("ipv4", "127.0.0.1", "127.0.0.1:25101", 25101, 7171, "socket:[7171]")],
                        [ls_cls("ipv4", "127.0.0.1", "127.0.0.1:25101", 25101, 7171, "socket:[7171]")],
                    ],
                    processes={
                        7171: lp_cls(
                            pid=7171,
                            alive=True,
                            state="S",
                            argv=("hermes", "gateway", "run"),
                            uid=cur_uid,
                            owner_sid=cur_sid,
                            pidns="4026532534",
                            self_pidns="4026532534",
                            start_ticks=55555,
                            create_time=1700000000.0,
                        )
                    },
                    uid=cur_uid,
                    owner_sid=cur_sid,
                )
                res_rev = disc_ev(
                    hermes_home=target_p,
                    env={},
                    now=now_ts,
                    os_inspector=insp_rev,
                    proc_root=Path(td) / "noproc",
                    probe_status_fn=lambda a: {"auth_required": True, "gateway_running": True} if a == "127.0.0.1:25101" else None,
                )
                self.assertEqual(res_rev.addr, "127.0.0.1:25101")
                self.assertEqual(res_rev.method, "gated_local_verified")
            # Nonmember sibling `other` still rejected!
            with self.assertRaises(GatewayDiscoveryError):
                disc_ev(
                    hermes_home=prof_other,
                    env={},
                    now=now_ts,
                    os_inspector=_MockOSInspector(listeners_seq=[[], []], uid=cur_uid, owner_sid=cur_sid),
                    proc_root=Path(td) / "noproc",
                    probe_status_fn=lambda a: {"auth_required": True, "gateway_running": True} if a == "127.0.0.1:25101" else None,
                )

    # PY-1C-06: Independent PID-only source 4 (.webapp-isolated-owner.json alone) + webapp config hint-only
    def test_py_1c_06_webapp_isolated_owner_phase_a_join_and_config_hint_only(self) -> None:
        disc_ev = _require_state_attr(self, "discover_gateway_with_evidence")
        ls_cls = _require_state_attr(self, "ListenerSocket")
        lp_cls = _require_state_attr(self, "LiveProcessInfo")

        with tempfile.TemporaryDirectory() as td:
            home = Path(td) / "hermes"
            home.mkdir()
            pid = 8080
            iso_bytes = json.dumps({"pid": pid, "ct": 77777}).encode("utf-8")
            posix_ops, _ = _make_fake_posix_ops(
                {
                    (): {"mode": stat.S_IFDIR | 0o700, "ino": 1, "logical_match": str(home).replace("\\", "/")},
                    (".webapp-isolated-owner.json",): {"mode": stat.S_IFREG | 0o600, "ino": 2, "data": iso_bytes},
                },
                root_path=str(home),
            )
            insp = _MockOSInspector(
                listeners_seq=[
                    [ls_cls("ipv4", "127.0.0.1", "127.0.0.1:24812", 24812, pid, "socket:[8812]")],
                    [ls_cls("ipv4", "127.0.0.1", "127.0.0.1:24812", 24812, pid, "socket:[8812]")],
                ],
                processes={
                    pid: lp_cls(
                        pid=pid,
                        alive=True,
                        state="S",
                        argv=("hermes", "gateway", "run"),
                        uid=1000,
                        pidns="4026532534",
                        self_pidns="4026532534",
                        start_ticks=77777,
                        clk_tck=100,
                    )
                },
            )
            # R5-02 default-denial control: .webapp-isolated-owner.json is ALWAYS isolated=True and
            # excluded by default (allow_isolated=False) with ZERO probes and DISCOVERY_ISOLATED_EXCLUDED.
            self.assertEqual(
                collect_gateway_candidates(
                    hermes_home=home,
                    env={},
                    platform_name="linux",
                    posix_ops=posix_ops,
                    os_inspector=_MockOSInspector(
                        listeners_seq=[[ls_cls("ipv4", "127.0.0.1", "127.0.0.1:24812", 24812, pid, "socket:[8812]")]],
                        processes=insp.processes,
                    ),
                    proc_root=Path(td) / "noproc",
                ),
                [],
            )
            probed_default_iso: List[str] = []
            with self.assertRaises(GatewayDiscoveryError) as iso_def_ctx:
                disc_ev(
                    hermes_home=home,
                    env={},
                    platform_name="linux",
                    posix_ops=posix_ops,
                    os_inspector=_MockOSInspector(
                        listeners_seq=[
                            [ls_cls("ipv4", "127.0.0.1", "127.0.0.1:24812", 24812, pid, "socket:[8812]")],
                            [ls_cls("ipv4", "127.0.0.1", "127.0.0.1:24812", 24812, pid, "socket:[8812]")],
                        ],
                        processes=insp.processes,
                    ),
                    proc_root=Path(td) / "noproc",
                    probe_status_fn=lambda a: (
                        probed_default_iso.append(a),
                        {"auth_required": True, "gateway_running": True} if a == "127.0.0.1:24812" else None,
                    )[1],
                )
            self.assertEqual(iso_def_ctx.exception.code, "DISCOVERY_ISOLATED_EXCLUDED")
            self.assertEqual(probed_default_iso, [])

            # Explicit opt-in (allow_isolated=True): verifies via .webapp-isolated-owner.json (P:259)
            res = disc_ev(
                hermes_home=home,
                env={},
                allow_isolated=True,
                platform_name="linux",
                posix_ops=posix_ops,
                os_inspector=insp,
                proc_root=Path(td) / "noproc",
                probe_status_fn=lambda a: {"auth_required": True, "gateway_running": True} if a == "127.0.0.1:24812" else None,
            )
            self.assertEqual(res.addr, "127.0.0.1:24812")
            self.assertEqual(res.proof_source, "webapp-isolated-owner")

            # webapp config.yaml hint alone is NEVER ownership proof for gated gateway
            cfg_yaml = b"webapp:\n  enabled: true\n  host: 127.0.0.1\n  port: 24813\n"
            posix_hint, _ = _make_fake_posix_ops(
                {
                    (): {"mode": stat.S_IFDIR | 0o700, "ino": 1, "logical_match": str(home).replace("\\", "/")},
                    ("config.yaml",): {"mode": stat.S_IFREG | 0o600, "ino": 2, "data": cfg_yaml},
                },
                root_path=str(home),
            )
            cands = collect_gateway_candidates(
                hermes_home=home, env={}, platform_name="linux", posix_ops=posix_hint, proc_root=Path(td) / "noproc"
            )
            self.assertIn("127.0.0.1:24813", cands)
            with self.assertRaises(GatewayDiscoveryError):
                disc_ev(
                    hermes_home=home,
                    env={},
                    platform_name="linux",
                    posix_ops=posix_hint,
                    os_inspector=_MockOSInspector(listeners_seq=[[], []]),
                    proc_root=Path(td) / "noproc",
                    probe_status_fn=lambda a: {"auth_required": True, "gateway_running": True} if a == "127.0.0.1:24813" else None,
                )

    # PY-1C-07: Cross-hint isolated propagation & same-PID birth conflicts
    def test_py_1c_07_cross_hint_isolated_propagation_and_same_pid_conflicts(self) -> None:
        disc_ev = _require_state_attr(self, "discover_gateway_with_evidence")
        ls_cls = _require_state_attr(self, "ListenerSocket")
        lp_cls = _require_state_attr(self, "LiveProcessInfo")

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            home = root / "hermes"
            home.mkdir()
            # Isolated endpoint duplicated in spawn-ledger, saved_cfg, gateway_state, HERMES_DASHBOARD_PORT, webapp config, AND default 9119!
            (home / "spawn-ledger.json").write_text(
                json.dumps(
                    [
                        {
                            "pid": 9001,
                            "purpose": "serve",
                            "host": "127.0.0.1",
                            "port": 9119,
                            "hermes_home": str(home),
                            "isolated": True,
                            "create_time": 1700000000.0,
                        }
                    ]
                ),
                encoding="utf-8",
            )
            (home / "gateway_state.json").write_text(
                json.dumps({"listener_base": "http://127.0.0.1:9119"}),
                encoding="utf-8",
            )
            (home / "config.yaml").write_text("webapp:\n  enabled: true\n  port: 9119\n", encoding="utf-8")
            proc_root = root / "proc"
            (proc_root / "9001").mkdir(parents=True)
            (proc_root / "9001" / "cmdline").write_bytes(b"hermes\x00serve\x00--port\x009119\x00--isolated\x00")
            (proc_root / "9001" / "environ").write_bytes(f"HERMES_HOME={home}\x00".encode("utf-8"))

            probed: List[str] = []
            with self.assertRaises(GatewayDiscoveryError) as ctx:
                disc_ev(
                    hermes_home=home,
                    saved_cfg={"gateway_addr": "127.0.0.1:9119"},
                    env={"HERMES_DASHBOARD_PORT": "9119"},
                    proc_root=proc_root,
                    probe_status_fn=lambda a: (probed.append(a), {"gateway_running": True})[1],
                )
            self.assertEqual(ctx.exception.code, "DISCOVERY_ISOLATED_EXCLUDED")
            self.assertEqual(probed, [])

            # Same-PID conflicting birth records fail closed with ZERO probes (R5-01, R5-02)
            posix_conf, _ = _make_fake_posix_ops(
                {
                    (): {"mode": stat.S_IFDIR | 0o700, "ino": 1, "logical_match": str(home).replace("\\", "/")},
                    ("gateway.pid",): {
                        "mode": stat.S_IFREG | 0o600,
                        "ino": 2,
                        "data": json.dumps({"pid": 9002, "start_time": 11111}).encode("utf-8"),
                    },
                    (".webapp-isolated-owner.json",): {
                        "mode": stat.S_IFREG | 0o600,
                        "ino": 3,
                        "data": json.dumps({"pid": 9002, "ct": 22222}).encode("utf-8"),
                    },
                },
                root_path=str(home),
            )
            insp_conf = _MockOSInspector(
                listeners_seq=[
                    [ls_cls("ipv4", "127.0.0.1", "127.0.0.1:18712", 18712, 9002, "socket:[1]")],
                    [ls_cls("ipv4", "127.0.0.1", "127.0.0.1:18712", 18712, 9002, "socket:[1]")],
                ],
                processes={
                    9002: lp_cls(pid=9002, alive=True, state="S", argv=("hermes", "gateway", "run"), uid=1000, pidns="1", self_pidns="1", start_ticks=11111)
                },
            )
            probed_conf: List[str] = []
            with self.assertRaises(GatewayDiscoveryError):
                disc_ev(
                    hermes_home=home,
                    env={},
                    platform_name="linux",
                    posix_ops=posix_conf,
                    os_inspector=insp_conf,
                    proc_root=root / "noproc",
                    extra_hints=["127.0.0.1:18712"],
                    probe_status_fn=lambda a: (
                        probed_conf.append(a),
                        {"auth_required": True, "gateway_running": True} if a == "127.0.0.1:18712" else None,
                    )[1],
                )
            self.assertEqual(probed_conf, [])

            # Conflicting comparable isolated births in spawn-ledger MUST keep primary & secondary
            # ports strictly excluded across ALL hints with ZERO probes (R5-01).
            conf_iso_home = "/mock_matrix/conf_iso"
            conf_iso_ledger = json.dumps(
                [
                    {
                        "pid": 9003,
                        "purpose": "serve",
                        "host": "127.0.0.1",
                        "port": 18725,
                        "hermes_home": conf_iso_home,
                        "boot_id": "boot-vps-1",
                        "boot_start": 10.0,
                        "isolated": True,
                    },
                    {
                        "pid": 9003,
                        "purpose": "serve",
                        "host": "127.0.0.1",
                        "port": 18725,
                        "hermes_home": conf_iso_home,
                        "boot_id": "boot-vps-1",
                        "boot_start": 20.0,
                        "isolated": True,
                    },
                ]
            ).encode("utf-8")
            posix_conf_iso, _ = _make_fake_posix_ops(
                {
                    (): {"mode": stat.S_IFDIR | 0o700, "ino": 1, "logical_match": conf_iso_home},
                    ("spawn-ledger.json",): {"mode": stat.S_IFREG | 0o600, "ino": 2, "data": conf_iso_ledger},
                },
                root_path=conf_iso_home,
            )
            insp_conf_iso = _MockOSInspector(
                listeners_seq=[
                    [
                        ls_cls("ipv4", "127.0.0.1", "127.0.0.1:18725", 18725, 9003, "socket:[9003a]"),
                        ls_cls("ipv4", "127.0.0.1", "127.0.0.1:18726", 18726, 9003, "socket:[9003b]"),
                    ],
                    [
                        ls_cls("ipv4", "127.0.0.1", "127.0.0.1:18725", 18725, 9003, "socket:[9003a]"),
                        ls_cls("ipv4", "127.0.0.1", "127.0.0.1:18726", 18726, 9003, "socket:[9003b]"),
                    ],
                ],
                processes={
                    9003: lp_cls(
                        pid=9003,
                        alive=True,
                        state="S",
                        argv=("hermes", "serve", "--isolated"),
                        uid=1000,
                        pidns="1",
                        self_pidns="1",
                        boot_id="boot-vps-1",
                        start_ticks=2000,
                        clk_tck=100,
                    )
                },
            )
            probed_conf_iso: List[str] = []
            with self.assertRaises(GatewayDiscoveryError) as ci_ctx:
                disc_ev(
                    env={"HERMES_HOME": conf_iso_home},
                    saved_cfg={"gateway_addr": "127.0.0.1:18726"},
                    extra_hints=["127.0.0.1:18725", "127.0.0.1:18726"],
                    platform_name="linux",
                    posix_ops=posix_conf_iso,
                    os_inspector=insp_conf_iso,
                    proc_root=root / "noproc",
                    probe_status_fn=lambda a: (probed_conf_iso.append(a), {"gateway_running": True})[1],
                )
            self.assertEqual(ci_ctx.exception.code, "DISCOVERY_ISOLATED_EXCLUDED")
            self.assertEqual(probed_conf_iso, [])
            self.assertEqual(
                collect_gateway_candidates(
                    env={"HERMES_HOME": conf_iso_home},
                    saved_cfg={"gateway_addr": "127.0.0.1:18726"},
                    platform_name="linux",
                    posix_ops=posix_conf_iso,
                    os_inspector=insp_conf_iso,
                    proc_root=root / "noproc",
                ),
                [],
            )

    # PY-1C-08: Symlink/junction/divergent-.. attacks, Windows parent identity check & exact resource tracking
    def test_py_1c_08_symlink_junction_pardir_identity_and_handle_cleanup(self) -> None:
        read_trusted = _require_state_attr(self, "read_trusted_local_file")
        disc_ev = _require_state_attr(self, "discover_gateway_with_evidence")
        ls_cls = _require_state_attr(self, "ListenerSocket")
        lp_cls = _require_state_attr(self, "LiveProcessInfo")

        now_ts = 1_700_000_000.0
        fresh_iso = "2023-11-14T22:13:00Z"

        def _live_linux_insp() -> _MockOSInspector:
            return _MockOSInspector(
                listeners_seq=[
                    [ls_cls("ipv4", "127.0.0.1", "127.0.0.1:18712", 18712, 500, "socket:[800]")],
                    [ls_cls("ipv4", "127.0.0.1", "127.0.0.1:18712", 18712, 500, "socket:[800]")],
                ],
                processes={
                    500: lp_cls(
                        pid=500,
                        alive=True,
                        state="S",
                        uid=1000,
                        argv=("hermes", "serve"),
                        start_ticks=100,
                        boot_id="boot-8",
                        pidns="4026532534",
                        self_pidns="4026532534",
                        create_time=1_700_000_000.0,
                    )
                },
                uid=1000,
            )

        def _live_win_insp() -> _MockOSInspector:
            return _MockOSInspector(
                listeners_seq=[
                    [ls_cls("ipv4", "127.0.0.1", "127.0.0.1:18712", 18712, 500, None)],
                    [ls_cls("ipv4", "127.0.0.1", "127.0.0.1:18712", 18712, 500, None)],
                ],
                processes={
                    500: lp_cls(
                        pid=500,
                        alive=True,
                        state="R",
                        owner_sid="S-1-5-21-1000",
                        argv=("hermes", "serve"),
                        create_time=1_700_000_000.0,
                    )
                },
                owner_sid="S-1-5-21-1000",
            )

        # 1. Paired full-discovery fixtures for ALL SIX P:261 sources through real home resolver & discovery (R2-03):
        #    FIRST assert successful discovery, THEN vary ONLY the target file to symlink -> unsafe & GatewayDiscoveryError!
        six_sources = [
            (
                "spawn-ledger.json",
                json.dumps(
                    [
                        {
                            "pid": 500,
                            "purpose": "serve",
                            "host": "127.0.0.1",
                            "port": 18712,
                            "hermes_home": "/real/hermes",
                            "boot_id": "boot-8",
                            "boot_start": 1.0,
                            "create_time": 1_700_000_000.0,
                            "isolated": False,
                        }
                    ]
                ).encode("utf-8"),
                {},
                {},
                {"auth_required": True, "gateway_running": True},
                "spawn-ledger",
            ),
            (
                "gateway.pid",
                json.dumps(
                    {
                        "pid": 500,
                        "kind": "hermes-gateway",
                        "hermes_home": "/real/hermes",
                        "start_time": 100,
                        "pidns": "4026532534",
                    }
                ).encode("utf-8"),
                {},
                {},
                {"auth_required": True, "gateway_running": True},
                "gateway.pid",
            ),
            (
                "gateway_state.json",
                json.dumps(
                    {
                        "pid": 500,
                        "start_time": 100,
                        "pidns": "4026532534",
                        "updated_at": fresh_iso,
                        "dashboard_url": "http://127.0.0.1:18712",
                    }
                ).encode("utf-8"),
                {},
                {},
                {"auth_required": True, "gateway_running": True},
                "gateway_state",
            ),
            (
                ".webapp-isolated-owner.json",
                json.dumps({"pid": 500, "ct": 100}).encode("utf-8"),
                {},
                {},
                {"auth_required": True, "gateway_running": True},
                "webapp-isolated-owner",
            ),
            (
                "install_id",
                b"inst_src_trust_1234\n",
                {},
                {"HERMES_DASHBOARD_PORT": "18712"},
                {"auth_required": True, "gateway_running": True, "install_id": "inst_src_trust_1234"},
                None,
            ),
            (
                "config.yaml",
                b"webapp:\n  enabled: true\n  host: 127.0.0.1\n  port: 18712\n",
                {("install_id",): {"mode": stat.S_IFREG | 0o600, "ino": 50, "data": b"inst_cfg_hint_1234\n"}},
                {},
                {"auth_required": True, "gateway_running": True, "install_id": "inst_cfg_hint_1234"},
                None,
            ),
        ]
        for fname, payload, aux_files, extra_env, status_body, exp_proof in six_sources:
            base_tree: Dict[Tuple[str, ...], Dict[str, Any]] = {
                (): {"mode": stat.S_IFDIR | 0o700, "ino": 1, "logical_match": "/real/hermes"},
                (fname,): {"mode": stat.S_IFREG | 0o600, "ino": 2, "data": payload},
            }
            base_tree.update(aux_files)
            ops_ok, tr_ok = _make_fake_posix_ops(base_tree, root_path="/real/hermes")
            env_call = {"HERMES_HOME": "/real/hermes", **extra_env}
            use_allow_iso = fname == ".webapp-isolated-owner.json"
            res_ok = disc_ev(
                env=env_call,
                allow_isolated=use_allow_iso,
                platform_name="linux",
                posix_ops=ops_ok,
                os_inspector=_live_linux_insp(),
                now=now_ts,
                probe_status_fn=lambda a, sb=status_body: sb if a == "127.0.0.1:18712" else None,
            )
            self.assertEqual(res_ok.addr, "127.0.0.1:18712", f"control discovery failed for {fname}")
            if exp_proof is not None:
                self.assertEqual(res_ok.proof_source, exp_proof, fname)
            self.assertEqual(sorted(tr_ok["opened"]), sorted(tr_ok["closed"]), fname)

            # Attack: vary ONLY this source to a symlink -> unsafe & discovery fails closed!
            bad_tree = {k: dict(v) for k, v in base_tree.items()}
            bad_tree[(fname,)]["is_symlink"] = True
            ops_bad, tr_bad = _make_fake_posix_ops(bad_tree, root_path="/real/hermes")
            self.assertEqual(
                read_trusted("/real/hermes", (fname,), platform_name="linux", posix_ops=ops_bad).status,
                "unsafe",
                fname,
            )
            with self.assertRaises(GatewayDiscoveryError, msg=f"symlinked {fname} must fail closed"):
                disc_ev(
                    env=env_call,
                    allow_isolated=use_allow_iso,
                    platform_name="linux",
                    posix_ops=ops_bad,
                    os_inspector=_live_linux_insp(),
                    now=now_ts,
                    probe_status_fn=lambda a, sb=status_body: sb if a == "127.0.0.1:18712" else None,
                )
            self.assertEqual(sorted(tr_bad["opened"]), sorted(tr_bad["closed"]), fname)

        # Independent valid evidence control: unsafe symlinked config.yaml (hint-only) STILL lets separate valid gateway.pid succeed!
        ops_indep, tr_indep = _make_fake_posix_ops(
            {
                (): {"mode": stat.S_IFDIR | 0o700, "ino": 1, "logical_match": "/real/hermes"},
                ("config.yaml",): {"mode": stat.S_IFREG | 0o600, "ino": 2, "is_symlink": True, "data": b"webapp:\n  port: 19999\n"},
                ("gateway.pid",): {
                    "mode": stat.S_IFREG | 0o600,
                    "ino": 3,
                    "data": json.dumps(
                        {
                            "pid": 500,
                            "kind": "hermes-gateway",
                            "hermes_home": "/real/hermes",
                            "start_time": 100,
                            "pidns": "4026532534",
                        }
                    ).encode("utf-8"),
                },
            },
            root_path="/real/hermes",
        )
        res_indep = disc_ev(
            env={"HERMES_HOME": "/real/hermes"},
            platform_name="linux",
            posix_ops=ops_indep,
            os_inspector=_live_linux_insp(),
            now=now_ts,
            probe_status_fn=lambda a: {"auth_required": True, "gateway_running": True} if a == "127.0.0.1:18712" else None,
        )
        self.assertEqual((res_indep.addr, res_indep.proof_source), ("127.0.0.1:18712", "gateway.pid"))
        self.assertEqual(sorted(tr_indep["opened"]), sorted(tr_indep["closed"]))

        # 2. Paired divergent POSIX symlink + '..' traversal through real home resolver & discovery (checked BEFORE collapse)
        prof_gpid = json.dumps(
            {
                "pid": 500,
                "kind": "hermes-gateway",
                "hermes_home": "/mock_hermes_root/profiles/work",
                "start_time": 100,
                "pidns": "4026532534",
            }
        ).encode("utf-8")
        ops_prof_ok, tr_prof_ok = _make_fake_posix_ops(
            {
                (): {"mode": stat.S_IFDIR | 0o700, "ino": 1},
                ("profiles",): {"mode": stat.S_IFDIR | 0o700, "ino": 2},
                ("profiles", "work"): {"mode": stat.S_IFDIR | 0o700, "ino": 3, "logical_match": "/mock_hermes_root/profiles/work"},
                ("profiles", "work", "gateway.pid"): {"mode": stat.S_IFREG | 0o600, "ino": 4, "data": prof_gpid},
            },
            root_path="/mock_hermes_root",
        )
        res_pardir_ok = disc_ev(
            env={"HERMES_HOME": "/mock_hermes_root/profiles/real_dir/../work"},
            platform_name="linux",
            posix_ops=ops_prof_ok,
            lstat_fn=lambda _p: types.SimpleNamespace(st_mode=stat.S_IFDIR | 0o700),
            os_inspector=_live_linux_insp(),
            now=now_ts,
            probe_status_fn=lambda a: {"auth_required": True, "gateway_running": True} if a == "127.0.0.1:18712" else None,
        )
        self.assertEqual(res_pardir_ok.addr, "127.0.0.1:18712")
        self.assertEqual(sorted(tr_prof_ok["opened"]), sorted(tr_prof_ok["closed"]))

        # Vary ONLY real_dir -> symlink link_x before '..': reader returns unsafe AND discovery fails closed!
        link_lstat = lambda p: types.SimpleNamespace(  # noqa: E731
            st_mode=(stat.S_IFLNK | 0o777) if p.name == "link_x" else (stat.S_IFDIR | 0o700)
        )
        res_div = read_trusted("/mock_hermes_root/profiles/link_x/../work", ("gateway.pid",), platform_name="linux", lstat_fn=link_lstat)
        self.assertEqual((res_div.status, res_div.reason), ("unsafe", "ambiguous_pardir_traversal"))
        with self.assertRaises(GatewayDiscoveryError):
            disc_ev(
                env={"HERMES_HOME": "/mock_hermes_root/profiles/link_x/../work"},
                platform_name="linux",
                posix_ops=ops_prof_ok,
                lstat_fn=link_lstat,
                os_inspector=_live_linux_insp(),
                now=now_ts,
                probe_status_fn=lambda a: {"auth_required": True, "gateway_running": True} if a == "127.0.0.1:18712" else None,
            )

        # 3. Paired POSIX linked intermediate `profiles` dir through real home resolver & discovery
        posix_sym_dir, tr_dir = _make_fake_posix_ops(
            {
                (): {"mode": stat.S_IFDIR | 0o700, "ino": 1},
                ("profiles",): {"mode": stat.S_IFDIR | 0o700, "ino": 2, "is_symlink": True},
                ("profiles", "work"): {"mode": stat.S_IFDIR | 0o700, "ino": 3, "logical_match": "/mock_hermes_root/profiles/work"},
                ("profiles", "work", "gateway.pid"): {"mode": stat.S_IFREG | 0o600, "ino": 4, "data": prof_gpid},
            },
            root_path="/mock_hermes_root",
        )
        self.assertEqual(
            read_trusted("/mock_hermes_root/profiles/work", ("gateway.pid",), platform_name="linux", posix_ops=posix_sym_dir).status,
            "unsafe",
        )
        with self.assertRaises(GatewayDiscoveryError):
            disc_ev(
                env={"HERMES_HOME": "/mock_hermes_root/profiles/work"},
                platform_name="linux",
                posix_ops=posix_sym_dir,
                os_inspector=_live_linux_insp(),
                now=now_ts,
                probe_status_fn=lambda a: {"auth_required": True, "gateway_running": True} if a == "127.0.0.1:18712" else None,
            )
        self.assertEqual(sorted(tr_dir["opened"]), sorted(tr_dir["closed"]))

        # 4. Paired Windows named-home junction, intermediate junction, same-path parent identity swap, & failed CreateFileW
        win_prof_gpid = json.dumps(
            {
                "pid": 500,
                "kind": "hermes-gateway",
                "hermes_home": "C:\\hermes\\profiles\\work",
                "start_time": round(1_700_000_000.0 * 100.0),
            }
        ).encode("utf-8")
        win_prof_ok, tr_wpok = _make_fake_win_ops(
            {
                "C:\\hermes": {"is_dir": True, "identity": (1, 0, 1)},
                "C:\\hermes\\profiles": {"is_dir": True, "identity": (1, 0, 2)},
                "C:\\hermes\\profiles\\work": {"is_dir": True, "identity": (1, 0, 3)},
                "C:\\hermes\\profiles\\work\\gateway.pid": {"is_dir": False, "identity": (1, 0, 4), "data": win_prof_gpid},
            }
        )
        res_wpok = disc_ev(
            env={"HERMES_HOME": "C:\\hermes\\profiles\\work"},
            platform_name="win32",
            win_ops=win_prof_ok,
            os_inspector=_live_win_insp(),
            now=now_ts,
            probe_status_fn=lambda a: {"auth_required": True, "gateway_running": True} if a == "127.0.0.1:18712" else None,
        )
        self.assertEqual(res_wpok.addr, "127.0.0.1:18712")
        self.assertEqual(sorted(tr_wpok["valid_handles_opened"]), sorted(tr_wpok["closed_handles"]))
        self.assertEqual(sorted(tr_wpok["sd_allocated"]), sorted(tr_wpok["sd_freed"]))

        # (a) Reparse point on intermediate `profiles` OR named-home `work` dir -> unsafe & discovery fails closed + 1:1 cleanup
        for bad_dir in ("C:\\hermes\\profiles", "C:\\hermes\\profiles\\work"):
            j_entries = {
                "C:\\hermes": {"is_dir": True, "identity": (1, 0, 1)},
                "C:\\hermes\\profiles": {"is_dir": True, "identity": (1, 0, 2)},
                "C:\\hermes\\profiles\\work": {"is_dir": True, "identity": (1, 0, 3)},
                "C:\\hermes\\profiles\\work\\gateway.pid": {"is_dir": False, "identity": (1, 0, 4), "data": win_prof_gpid},
            }
            j_entries[bad_dir]["attributes"] = 0x410
            win_junc, tr_j = _make_fake_win_ops(j_entries)
            r_wj = read_trusted("C:\\hermes\\profiles\\work", ("gateway.pid",), platform_name="win32", win_ops=win_junc)
            self.assertEqual(r_wj.status, "unsafe", bad_dir)
            self.assertIn("reparse_point", r_wj.reason or "", bad_dir)
            with self.assertRaises(GatewayDiscoveryError, msg=bad_dir):
                disc_ev(
                    env={"HERMES_HOME": "C:\\hermes\\profiles\\work"},
                    platform_name="win32",
                    win_ops=win_junc,
                    os_inspector=_live_win_insp(),
                    now=now_ts,
                    probe_status_fn=lambda a: {"auth_required": True, "gateway_running": True} if a == "127.0.0.1:18712" else None,
                )
            self.assertEqual(sorted(tr_j["valid_handles_opened"]), sorted(tr_j["closed_handles"]), bad_dir)
            self.assertEqual(sorted(tr_j["sd_allocated"]), sorted(tr_j["sd_freed"]), bad_dir)

        # (b) Paired Windows same-path parent identity replacement: valid root succeeds FIRST, mutated identity fails closed!
        win_root_gpid = json.dumps(
            {
                "pid": 500,
                "kind": "hermes-gateway",
                "hermes_home": "C:\\hermes",
                "start_time": round(1_700_000_000.0 * 100.0),
            }
        ).encode("utf-8")
        win_root_ok, tr_rok = _make_fake_win_ops(
            {
                "C:\\hermes": {"is_dir": True, "identity": (1, 0, 1)},
                "C:\\hermes\\gateway.pid": {"is_dir": False, "identity": (1, 0, 2), "data": win_root_gpid},
            }
        )
        res_rok = disc_ev(
            env={"HERMES_HOME": "C:\\hermes"},
            platform_name="win32",
            win_ops=win_root_ok,
            os_inspector=_live_win_insp(),
            now=now_ts,
            probe_status_fn=lambda a: {"auth_required": True, "gateway_running": True} if a == "127.0.0.1:18712" else None,
        )
        self.assertEqual(res_rok.addr, "127.0.0.1:18712")
        self.assertEqual(sorted(tr_rok["valid_handles_opened"]), sorted(tr_rok["closed_handles"]))
        self.assertEqual(sorted(tr_rok["sd_allocated"]), sorted(tr_rok["sd_freed"]))

        win_swap, tr_sw = _make_fake_win_ops(
            {
                "C:\\hermes": {"is_dir": True, "identity": (1, 0, 1), "identity_on_recheck": (1, 0, 999)},
                "C:\\hermes\\gateway.pid": {"is_dir": False, "identity": (1, 0, 2), "data": win_root_gpid},
            }
        )
        r_sw = read_trusted("C:\\hermes", ("gateway.pid",), platform_name="win32", win_ops=win_swap)
        self.assertEqual(r_sw.status, "unsafe")
        self.assertIn("parent_identity_changed", r_sw.reason or "")
        self.assertGreaterEqual(tr_sw["parent_id_checks"], 1)
        with self.assertRaises(GatewayDiscoveryError):
            disc_ev(
                env={"HERMES_HOME": "C:\\hermes"},
                platform_name="win32",
                win_ops=win_swap,
                os_inspector=_live_win_insp(),
                now=now_ts,
                probe_status_fn=lambda a: {"auth_required": True, "gateway_running": True} if a == "127.0.0.1:18712" else None,
            )
        self.assertEqual(sorted(tr_sw["valid_handles_opened"]), sorted(tr_sw["closed_handles"]))
        self.assertEqual(sorted(tr_sw["sd_allocated"]), sorted(tr_sw["sd_freed"]))

        # (c) Failed CreateFileW returning INVALID_HANDLE_VALUE after earlier handles succeeded -> 0 invalid-handle closes!
        win_fail, tr_f = _make_fake_win_ops(
            {
                "C:\\hermes": {"is_dir": True, "identity": (1, 0, 1)},
                "C:\\hermes\\gateway.pid": {"fail_open_err": 5},  # ERROR_ACCESS_DENIED
            }
        )
        r_wf = read_trusted("C:\\hermes", ("gateway.pid",), platform_name="win32", win_ops=win_fail)
        self.assertEqual(r_wf.status, "unsafe")
        self.assertEqual(sorted(tr_f["valid_handles_opened"]), sorted(tr_f["closed_handles"]))
        self.assertNotIn(int(state_mod._WIN_INVALID_HANDLE_VALUE), tr_f["closed_handles"])
        self.assertEqual(sorted(tr_f["sd_allocated"]), sorted(tr_f["sd_freed"]))

        # 5. Shared __init__._read_pid_from_file exercised through its REAL I/O boundary (NO mocking read_trusted_local_file! R2-03)
        with tempfile.TemporaryDirectory() as td:
            real_home = Path(td) / "real-pid-home"
            real_home.mkdir()
            if os.name != "nt":
                os.chmod(real_home, 0o700)
            real_gpid = real_home / "gateway.pid"
            real_gpid.write_text('{"pid": 4321}', encoding="utf-8")
            if os.name != "nt":
                os.chmod(real_gpid, 0o600)
            self.assertEqual(_read_pid_from_file(real_gpid), 4321)

            if os.name != "nt":
                target_file = real_home / "target.pid"
                target_file.write_text('{"pid": 9876}', encoding="utf-8")
                os.chmod(target_file, 0o600)
                sym_gpid = real_home / "sym_gateway.pid"
                os.symlink(target_file, sym_gpid)
                self.assertIsNone(_read_pid_from_file(sym_gpid))
            else:
                # Windows real I/O boundary: inject ONLY low-level Win32 handle table with leaf reparse point
                win_leaf_rp, tr_rp = _make_fake_win_ops(
                    {
                        str(real_home): {"is_dir": True, "identity": (1, 0, 1)},
                        str(real_gpid): {"is_dir": False, "attributes": 0x480, "identity": (1, 0, 2), "data": b'{"pid": 4321}'},
                    },
                    root_resolve=lambda p: p,
                )
                with mock.patch.object(state_mod, "_make_default_win32_trust_ops", return_value=win_leaf_rp):
                    self.assertIsNone(_read_pid_from_file(real_gpid))
                self.assertEqual(sorted(tr_rp["valid_handles_opened"]), sorted(tr_rp["closed_handles"]))
                self.assertEqual(sorted(tr_rp["sd_allocated"]), sorted(tr_rp["sd_freed"]))

    # PY-1C-09: POSIX/Windows ROOT & parent permissions, FILE_DELETE_CHILD & failed GetSecurityInfo resource tracking
    def test_py_1c_09_permissions_root_file_delete_child_and_get_security_info_cleanup(self) -> None:
        read_trusted = _require_state_attr(self, "read_trusted_local_file")
        disc_ev = _require_state_attr(self, "discover_gateway_with_evidence")
        ls_cls = _require_state_attr(self, "ListenerSocket")
        lp_cls = _require_state_attr(self, "LiveProcessInfo")

        now_ts = 1_700_000_000.0
        posix_gpid = json.dumps(
            {
                "pid": 500,
                "kind": "hermes-gateway",
                "hermes_home": "/mock_hermes_root",
                "start_time": 100,
                "pidns": "4026532534",
            }
        ).encode("utf-8")

        def _lin_insp(uid: int = 1000) -> _MockOSInspector:
            return _MockOSInspector(
                listeners_seq=[
                    [ls_cls("ipv4", "127.0.0.1", "127.0.0.1:18712", 18712, 500, "socket:[900]")],
                    [ls_cls("ipv4", "127.0.0.1", "127.0.0.1:18712", 18712, 500, "socket:[900]")],
                ],
                processes={
                    500: lp_cls(
                        pid=500,
                        alive=True,
                        state="S",
                        uid=uid,
                        argv=("hermes", "serve"),
                        start_ticks=100,
                        pidns="4026532534",
                        self_pidns="4026532534",
                    )
                },
                uid=uid,
            )

        def _win_insp() -> _MockOSInspector:
            return _MockOSInspector(
                listeners_seq=[
                    [ls_cls("ipv4", "127.0.0.1", "127.0.0.1:18712", 18712, 500, None)],
                    [ls_cls("ipv4", "127.0.0.1", "127.0.0.1:18712", 18712, 500, None)],
                ],
                processes={
                    500: lp_cls(
                        pid=500,
                        alive=True,
                        state="R",
                        owner_sid="S-1-5-21-1000",
                        argv=("hermes", "serve"),
                        create_time=1_700_000_000.0,
                    )
                },
                owner_sid="S-1-5-21-1000",
            )

        # (a) Paired POSIX discovery fixtures: 0o600/0o640/0o644 succeed through real home resolver & discovery;
        #     varying ONLY leaf mode (0o620/0o602/0o666), root mode (0o770/0o777), foreign UID, or EACCES fails closed!
        for ok_mode in (0o600, 0o640, 0o644):
            ops, _ = _make_fake_posix_ops(
                {
                    (): {"mode": stat.S_IFDIR | 0o700, "ino": 1, "logical_match": "/mock_hermes_root"},
                    ("gateway.pid",): {"mode": stat.S_IFREG | ok_mode, "ino": 2, "data": posix_gpid},
                },
                root_path="/mock_hermes_root",
            )
            self.assertEqual(read_trusted("/mock_hermes_root", ("gateway.pid",), platform_name="linux", posix_ops=ops).status, "ok")
            res_ok = disc_ev(
                env={"HERMES_HOME": "/mock_hermes_root"},
                platform_name="linux",
                posix_ops=ops,
                os_inspector=_lin_insp(),
                now=now_ts,
                probe_status_fn=lambda a: {"auth_required": True, "gateway_running": True} if a == "127.0.0.1:18712" else None,
            )
            self.assertEqual(res_ok.addr, "127.0.0.1:18712")

        for bad_mode in (0o620, 0o602, 0o666):
            ops, _ = _make_fake_posix_ops(
                {
                    (): {"mode": stat.S_IFDIR | 0o700, "ino": 1, "logical_match": "/mock_hermes_root"},
                    ("gateway.pid",): {"mode": stat.S_IFREG | bad_mode, "ino": 2, "data": posix_gpid},
                },
                root_path="/mock_hermes_root",
            )
            self.assertEqual(read_trusted("/mock_hermes_root", ("gateway.pid",), platform_name="linux", posix_ops=ops).status, "unsafe")
            with self.assertRaises(GatewayDiscoveryError):
                disc_ev(
                    env={"HERMES_HOME": "/mock_hermes_root"},
                    platform_name="linux",
                    posix_ops=ops,
                    os_inspector=_lin_insp(),
                    now=now_ts,
                    probe_status_fn=lambda a: {"auth_required": True, "gateway_running": True} if a == "127.0.0.1:18712" else None,
                )

        for ok_root_mode in (0o700, 0o755):
            ops_r, _ = _make_fake_posix_ops(
                {
                    (): {"mode": stat.S_IFDIR | ok_root_mode, "ino": 1, "logical_match": "/mock_hermes_root"},
                    ("gateway.pid",): {"mode": stat.S_IFREG | 0o600, "ino": 2, "data": posix_gpid},
                },
                root_path="/mock_hermes_root",
            )
            self.assertEqual(read_trusted("/mock_hermes_root", ("gateway.pid",), platform_name="linux", posix_ops=ops_r).status, "ok")

        for bad_root_mode in (0o770, 0o775, 0o777):
            ops, _ = _make_fake_posix_ops(
                {
                    (): {"mode": stat.S_IFDIR | bad_root_mode, "ino": 1, "logical_match": "/mock_hermes_root"},
                    ("gateway.pid",): {"mode": stat.S_IFREG | 0o600, "ino": 2, "data": posix_gpid},
                },
                root_path="/mock_hermes_root",
            )
            res_bad_r = read_trusted("/mock_hermes_root", ("gateway.pid",), platform_name="linux", posix_ops=ops)
            self.assertEqual((res_bad_r.status, res_bad_r.reason), ("unsafe", "root_unsafe_mode"))
            with self.assertRaises(GatewayDiscoveryError):
                disc_ev(
                    env={"HERMES_HOME": "/mock_hermes_root"},
                    platform_name="linux",
                    posix_ops=ops,
                    os_inspector=_lin_insp(),
                    now=now_ts,
                    probe_status_fn=lambda a: {"auth_required": True, "gateway_running": True} if a == "127.0.0.1:18712" else None,
                )

        # CI-1 regression: unreadable `<anchor_root>/profiles` raising PermissionError must NOT crash discovery
        with tempfile.TemporaryDirectory() as td_perm:
            perm_home = Path(td_perm) / "perm-home"
            perm_home.mkdir()
            if os.name != "nt":
                os.chmod(perm_home, 0o700)
            perm_hits = {"n": 0}
            orig_is_symlink = Path.is_symlink
            orig_is_dir = Path.is_dir

            def _eacces_is_symlink(self_p: Path) -> bool:
                if self_p.name == "profiles":
                    perm_hits["n"] += 1
                    raise PermissionError(errno.EACCES, "Permission denied", str(self_p))
                return orig_is_symlink(self_p)

            def _eacces_is_dir(self_p: Path, *, follow_symlinks: bool = True) -> bool:
                if self_p.name == "profiles":
                    perm_hits["n"] += 1
                    raise PermissionError(errno.EACCES, "Permission denied", str(self_p))
                return orig_is_dir(self_p, follow_symlinks=follow_symlinks)

            with (
                mock.patch.object(Path, "is_symlink", _eacces_is_symlink),
                mock.patch.object(Path, "is_dir", _eacces_is_dir),
            ):
                recs_p, hints_p, _, _ = state_mod._collect_scoped_runtime_records(perm_home)
                self.assertEqual((recs_p, hints_p), ([], []))
            self.assertGreaterEqual(perm_hits["n"], 1, "CI-1 regression must hit PermissionError in _scan_bounded_profile_launchers")

        # Foreign UID (including privileged euid==0 vs owner uid==2000) & EACCES fail closed through discovery!
        ops_uid, _ = _make_fake_posix_ops(
            {
                (): {"mode": stat.S_IFDIR | 0o700, "ino": 1, "uid": 2000, "logical_match": "/mock_hermes_root"},
                ("gateway.pid",): {"mode": stat.S_IFREG | 0o600, "ino": 2, "uid": 2000, "data": posix_gpid},
            },
            root_path="/mock_hermes_root",
            euid=0,
        )
        self.assertEqual(read_trusted("/mock_hermes_root", ("gateway.pid",), platform_name="linux", posix_ops=ops_uid).status, "unsafe")
        with self.assertRaises(GatewayDiscoveryError):
            disc_ev(
                env={"HERMES_HOME": "/mock_hermes_root"},
                platform_name="linux",
                posix_ops=ops_uid,
                os_inspector=_lin_insp(uid=0),
                now=now_ts,
                probe_status_fn=lambda a: {"auth_required": True, "gateway_running": True} if a == "127.0.0.1:18712" else None,
            )

        ops_eacces, _ = _make_fake_posix_ops(
            {
                (): {"mode": stat.S_IFDIR | 0o700, "ino": 1, "logical_match": "/mock_hermes_root"},
                ("gateway.pid",): {"mode": stat.S_IFREG | 0o600, "ino": 2, "raise_errno": errno.EACCES},
            },
            root_path="/mock_hermes_root",
        )
        self.assertEqual(read_trusted("/mock_hermes_root", ("gateway.pid",), platform_name="linux", posix_ops=ops_eacces).status, "unsafe")
        with self.assertRaises(GatewayDiscoveryError):
            disc_ev(
                env={"HERMES_HOME": "/mock_hermes_root"},
                platform_name="linux",
                posix_ops=ops_eacces,
                os_inspector=_lin_insp(),
                now=now_ts,
                probe_status_fn=lambda a: {"auth_required": True, "gateway_running": True} if a == "127.0.0.1:18712" else None,
            )

        # Independent valid evidence control: world-writable gateway_state.json (0o666) STILL allows valid 0o600 gateway.pid!
        ops_indep9, _ = _make_fake_posix_ops(
            {
                (): {"mode": stat.S_IFDIR | 0o700, "ino": 1, "logical_match": "/mock_hermes_root"},
                ("gateway_state.json",): {"mode": stat.S_IFREG | 0o666, "ino": 2, "data": b"{}"},
                ("gateway.pid",): {"mode": stat.S_IFREG | 0o600, "ino": 3, "data": posix_gpid},
            },
            root_path="/mock_hermes_root",
        )
        res_indep9 = disc_ev(
            env={"HERMES_HOME": "/mock_hermes_root"},
            platform_name="linux",
            posix_ops=ops_indep9,
            os_inspector=_lin_insp(),
            now=now_ts,
            probe_status_fn=lambda a: {"auth_required": True, "gateway_running": True} if a == "127.0.0.1:18712" else None,
        )
        self.assertEqual((res_indep9.addr, res_indep9.proof_source), ("127.0.0.1:18712", "gateway.pid"))

        # (b1) Paired Windows normal inherited {user, SYSTEM, Administrators} profile succeeds through real discovery!
        win_prof_gpid = json.dumps(
            {
                "pid": 500,
                "kind": "hermes-gateway",
                "hermes_home": "C:\\hermes\\profiles\\work",
                "start_time": round(1_700_000_000.0 * 100.0),
            }
        ).encode("utf-8")
        win_root_gpid = json.dumps(
            {
                "pid": 500,
                "kind": "hermes-gateway",
                "hermes_home": "C:\\hermes",
                "start_time": round(1_700_000_000.0 * 100.0),
            }
        ).encode("utf-8")
        win_ok, tr_ok = _make_fake_win_ops(
            {
                "C:\\hermes": {"is_dir": True, "identity": (1, 0, 1)},
                "C:\\hermes\\profiles": {"is_dir": True, "identity": (1, 0, 2)},
                "C:\\hermes\\profiles\\work": {"is_dir": True, "identity": (1, 0, 3)},
                "C:\\hermes\\profiles\\work\\gateway.pid": {"is_dir": False, "identity": (1, 0, 4), "data": win_prof_gpid},
            }
        )
        self.assertEqual(read_trusted("C:\\hermes\\profiles\\work", ("gateway.pid",), platform_name="win32", win_ops=win_ok).status, "ok")
        res_wok = disc_ev(
            env={"HERMES_HOME": "C:\\hermes\\profiles\\work"},
            platform_name="win32",
            win_ops=win_ok,
            os_inspector=_win_insp(),
            now=now_ts,
            probe_status_fn=lambda a: {"auth_required": True, "gateway_running": True} if a == "127.0.0.1:18712" else None,
        )
        self.assertEqual(res_wok.addr, "127.0.0.1:18712")
        self.assertEqual(sorted(tr_ok["valid_handles_opened"]), sorted(tr_ok["closed_handles"]))
        self.assertEqual(sorted(tr_ok["sd_allocated"]), sorted(tr_ok["sd_freed"]))

        # (b2) Paired Windows ROOT directly containing leaf (FILE_DELETE_CHILD alone for BUILTIN\Users) rejected BEFORE opening children
        win_root_ctrl, _ = _make_fake_win_ops(
            {
                "C:\\hermes": {"is_dir": True, "identity": (1, 0, 1)},
                "C:\\hermes\\gateway.pid": {"is_dir": False, "identity": (1, 0, 2), "data": win_root_gpid},
            }
        )
        self.assertEqual(
            disc_ev(
                env={"HERMES_HOME": "C:\\hermes"},
                platform_name="win32",
                win_ops=win_root_ctrl,
                os_inspector=_win_insp(),
                now=now_ts,
                probe_status_fn=lambda a: {"auth_required": True, "gateway_running": True} if a == "127.0.0.1:18712" else None,
            ).addr,
            "127.0.0.1:18712",
        )
        win_bad_root, tr_br = _make_fake_win_ops(
            {
                "C:\\hermes": {
                    "is_dir": True,
                    "identity": (1, 0, 1),
                    "dacl": [(0, "S-1-5-21-1000", 0x001F01FF), (0, "S-1-5-32-545", 0x0040)],  # FILE_DELETE_CHILD alone
                },
                "C:\\hermes\\gateway.pid": {"is_dir": False, "identity": (1, 0, 2), "data": win_root_gpid},
                "C:\\hermes\\install_id": {"is_dir": False, "identity": (1, 0, 3), "data": b"abcd1234"},
            }
        )
        r_br = read_trusted("C:\\hermes", ("install_id",), platform_name="win32", win_ops=win_bad_root)
        self.assertEqual(r_br.status, "unsafe")
        self.assertIn("file_delete_child", r_br.reason or "")
        # Only 1 handle (ROOT) was ever opened -> rejected BEFORE opening child leaf!
        self.assertEqual(len(tr_br["valid_handles_opened"]), 1)
        with self.assertRaises(GatewayDiscoveryError):
            disc_ev(
                env={"HERMES_HOME": "C:\\hermes"},
                platform_name="win32",
                win_ops=win_bad_root,
                os_inspector=_win_insp(),
                now=now_ts,
                probe_status_fn=lambda a: {"auth_required": True, "gateway_running": True} if a == "127.0.0.1:18712" else None,
            )
        self.assertEqual(sorted(tr_br["valid_handles_opened"]), sorted(tr_br["closed_handles"]))
        self.assertEqual(sorted(tr_br["sd_allocated"]), sorted(tr_br["sd_freed"]))

        # (b3) Windows intermediate parent with FILE_DELETE_CHILD alone rejected through discovery
        win_bad_par, tr_bp = _make_fake_win_ops(
            {
                "C:\\hermes": {"is_dir": True, "identity": (1, 0, 1)},
                "C:\\hermes\\profiles": {
                    "is_dir": True,
                    "identity": (1, 0, 2),
                    "dacl": [(0, "S-1-5-21-1000", 0x001F01FF), (0, "S-1-1-0", 0x0040)],
                },
                "C:\\hermes\\profiles\\work": {"is_dir": True, "identity": (1, 0, 3)},
                "C:\\hermes\\profiles\\work\\gateway.pid": {"is_dir": False, "identity": (1, 0, 4), "data": win_prof_gpid},
            }
        )
        r_bp = read_trusted("C:\\hermes\\profiles\\work", ("gateway.pid",), platform_name="win32", win_ops=win_bad_par)
        self.assertEqual(r_bp.status, "unsafe")
        self.assertIn("file_delete_child", r_bp.reason or "")
        with self.assertRaises(GatewayDiscoveryError):
            disc_ev(
                env={"HERMES_HOME": "C:\\hermes\\profiles\\work"},
                platform_name="win32",
                win_ops=win_bad_par,
                os_inspector=_win_insp(),
                now=now_ts,
                probe_status_fn=lambda a: {"auth_required": True, "gateway_running": True} if a == "127.0.0.1:18712" else None,
            )
        self.assertEqual(sorted(tr_bp["valid_handles_opened"]), sorted(tr_bp["closed_handles"]))
        self.assertEqual(sorted(tr_bp["sd_allocated"]), sorted(tr_bp["sd_freed"]))

        # (b4) Injected failed GetSecurityInfo (rc=5, sd_ptr=0) -> 0 LocalFree(0) & fails closed through discovery!
        win_sec_fail, tr_sf = _make_fake_win_ops(
            {
                "C:\\hermes": {"is_dir": True, "identity": (1, 0, 1)},
                "C:\\hermes\\gateway.pid": {"is_dir": False, "identity": (1, 0, 2), "fail_sec_rc": 5, "data": win_root_gpid},
            }
        )
        r_sf = read_trusted("C:\\hermes", ("gateway.pid",), platform_name="win32", win_ops=win_sec_fail)
        self.assertEqual(r_sf.status, "unsafe")
        with self.assertRaises(GatewayDiscoveryError):
            disc_ev(
                env={"HERMES_HOME": "C:\\hermes"},
                platform_name="win32",
                win_ops=win_sec_fail,
                os_inspector=_win_insp(),
                now=now_ts,
                probe_status_fn=lambda a: {"auth_required": True, "gateway_running": True} if a == "127.0.0.1:18712" else None,
            )
        self.assertNotIn(0, tr_sf["sd_freed"])
        self.assertEqual(sorted(tr_sf["sd_allocated"]), sorted(tr_sf["sd_freed"]))
        self.assertEqual(sorted(tr_sf["valid_handles_opened"]), sorted(tr_sf["closed_handles"]))

        # (b5) D08: Secondary failure AFTER GetSecurityInfo acquired sd_ptr != 0 MUST still call LocalFree exactly once!
        sec_freed: List[int] = []
        sec_err_1 = state_mod._verify_win_handle_security(
            10,
            is_dir=True,
            permitted_sids={"S-1-5-18", "S-1-5-32-544", "S-1-5-21-1000"},
            get_security_info_fn=lambda _h: (1, "S-1-5-21-1000", None, 7777),
            local_free_fn=lambda ptr: sec_freed.append(ptr),
        )
        self.assertEqual(sec_err_1, "security_info_failed:1")
        self.assertEqual(sec_freed, [7777], "acquired descriptor must be freed once even on secondary parse error")
        # Initial acquisition failure (sd_ptr == 0) must call LocalFree 0 times
        sec_freed.clear()
        sec_err_0 = state_mod._verify_win_handle_security(
            10,
            is_dir=True,
            permitted_sids={"S-1-5-18", "S-1-5-32-544", "S-1-5-21-1000"},
            get_security_info_fn=lambda _h: (5, None, None, 0),
            local_free_fn=lambda ptr: sec_freed.append(ptr),
        )
        self.assertEqual(sec_err_0, "security_info_failed:5")
        self.assertEqual(sec_freed, [])

        # (b6) D08: Exact 3 permitted principal categories (current user, SYSTEM, Administrators);
        #      INHERIT_ONLY_ACE skipped; effective S-1-3-0 (CREATOR OWNER) rejected; S-1-3-4 rejected if owner untrusted!
        self.assertEqual(state_mod._WIN_TRUSTED_SYSTEM_SIDS, frozenset({"S-1-5-18", "S-1-5-32-544"}))
        # Effective (non-inherit-only) S-1-3-0 write ACE -> REJECTED!
        self.assertEqual(
            state_mod._verify_win_handle_security(
                10,
                is_dir=True,
                permitted_sids={"S-1-5-18", "S-1-5-32-544", "S-1-5-21-1000"},
                get_security_info_fn=lambda _h: (0, "S-1-5-21-1000", [(0, "S-1-3-0", 0x001F01FF, 0x00)], 501),
                local_free_fn=lambda _p: None,
            ),
            "untrusted_file_delete_child_ace",
        )
        # Inherit-only (0x08) S-1-3-0 ACE + OWNER RIGHTS (S-1-3-4) under trusted owner -> ALLOWED!
        self.assertIsNone(
            state_mod._verify_win_handle_security(
                10,
                is_dir=True,
                permitted_sids={"S-1-5-18", "S-1-5-32-544", "S-1-5-21-1000"},
                get_security_info_fn=lambda _h: (
                    0,
                    "S-1-5-21-1000",
                    [(0, "S-1-3-0", 0x001F01FF, 0x08), (0, "S-1-3-4", 0x001F01FF, 0x00)],
                    502,
                ),
                local_free_fn=lambda _p: None,
            )
        )
        # Untrusted owner with S-1-3-4 -> REJECTED!
        self.assertEqual(
            state_mod._verify_win_handle_security(
                10,
                is_dir=True,
                permitted_sids={"S-1-5-18", "S-1-5-32-544", "S-1-5-21-1000"},
                get_security_info_fn=lambda _h: (0, "S-1-5-21-OTHER", [(0, "S-1-3-4", 0x001F01FF, 0x00)], 503),
                local_free_fn=lambda _p: None,
            ),
            "untrusted_owner_sid",
        )

    # PY-1C-10: Exact file-size 5-point bounds, schema rejection for 0/1-byte files & non-regular files
    def test_py_1c_10_file_size_five_point_bounds_and_non_regular_files(self) -> None:
        read_trusted = _require_state_attr(self, "read_trusted_local_file")

        for sz, exp_st in ((0, "ok"), (1, "ok"), (512, "ok"), (1_048_576, "ok"), (1_048_577, "unsafe")):
            ops, _ = _make_fake_posix_ops(
                {
                    (): {"mode": stat.S_IFDIR | 0o700, "ino": 1, "logical_match": "/mock_hermes_root"},
                    ("f.json",): {"mode": stat.S_IFREG | 0o600, "ino": 2, "data": b"1" * sz},
                }
            )
            res = read_trusted(Path("/mock_hermes_root"), ("f.json",), platform_name="linux", posix_ops=ops)
            self.assertEqual(res.status, exp_st, f"size={sz}")
            if exp_st == "unsafe":
                self.assertEqual(res.reason, "oversized")

        # Ancillary PY-1C-10: 0-byte & 1-byte files fail schema validation cleanly during record ingestion (0 records!)
        for bad_bytes in (b"", b"1"):
            ops_s, _ = _make_fake_posix_ops(
                {
                    (): {"mode": stat.S_IFDIR | 0o700, "ino": 1, "logical_match": "/mock_hermes_root"},
                    ("gateway.pid",): {"mode": stat.S_IFREG | 0o600, "ino": 2, "data": bad_bytes},
                    ("spawn-ledger.json",): {"mode": stat.S_IFREG | 0o600, "ino": 3, "data": bad_bytes},
                }
            )
            recs_s, hints_s, _, _ = state_mod._collect_scoped_runtime_records(
                Path("/mock_hermes_root"), platform_name="linux", posix_ops=ops_s
            )
            self.assertEqual(recs_s, [])
            self.assertEqual(hints_s, [])

        # Directory & FIFO at leaf path rejected cleanly (non-blocking)
        for non_reg_mode in (stat.S_IFDIR | 0o700, stat.S_IFIFO | 0o600):
            ops, _ = _make_fake_posix_ops(
                {
                    (): {"mode": stat.S_IFDIR | 0o700, "ino": 1, "logical_match": "/mock_hermes_root"},
                    ("leaf",): {"mode": non_reg_mode, "ino": 2},
                }
            )
            res = read_trusted(Path("/mock_hermes_root"), ("leaf",), platform_name="linux", posix_ops=ops)
            self.assertEqual(res.status, "unsafe")
            self.assertEqual(res.reason, "leaf_not_regular")

    # PY-1C-11: PID recycling, zombie, bare PID, None birth & oversized PID
    def test_py_1c_11_pid_recycling_zombie_bare_pid_none_birth_and_oversized_pid(self) -> None:
        disc_ev = _require_state_attr(self, "discover_gateway_with_evidence")
        valid_pid_fn = _require_state_attr(self, "_is_valid_pid_value")
        is_hermes_fn = _require_state_attr(self, "_pid_is_hermes_process")
        ls_cls = _require_state_attr(self, "ListenerSocket")
        lp_cls = _require_state_attr(self, "LiveProcessInfo")

        for bad_pid in (-1, 0, True, False, None, 2**31, 2**63, "123"):
            self.assertIsNone(valid_pid_fn(bad_pid))

        for bad_argv in (
            ("nginx", "-g", "daemon off;"),
            ("python3", "-m", "http.server", "18712"),
            ("hermes-flux-relay-sidecar",),
            ("python3", "-m", "unittest", "discover"),
        ):
            self.assertFalse(is_hermes_fn(bad_argv))

        # Zombie, dead, bare int gateway.pid, start_time=None, wrong-birth Hermes PID all fail closed
        for label, gpid_data, live_proc in (
            ("bare_pid", b"5000\n", lp_cls(pid=5000, alive=True, state="S", argv=("hermes", "gateway", "run"), uid=1000, pidns="1", self_pidns="1", start_ticks=100)),
            ("none_birth", json.dumps({"pid": 5000, "start_time": None}).encode(), lp_cls(pid=5000, alive=True, state="S", argv=("hermes", "gateway", "run"), uid=1000, pidns="1", self_pidns="1", start_ticks=100)),
            ("zombie", json.dumps({"pid": 5000, "start_time": 100}).encode(), lp_cls(pid=5000, alive=False, state="Z", argv=("hermes", "gateway", "run"), uid=1000, pidns="1", self_pidns="1", start_ticks=100)),
            ("recycled_birth", json.dumps({"pid": 5000, "start_time": 100}).encode(), lp_cls(pid=5000, alive=True, state="S", argv=("hermes", "gateway", "run"), uid=1000, pidns="1", self_pidns="1", start_ticks=999)),
        ):
            ops, _ = _make_fake_posix_ops(
                {
                    (): {"mode": stat.S_IFDIR | 0o700, "ino": 1, "logical_match": "/mock_hermes_root"},
                    ("gateway.pid",): {"mode": stat.S_IFREG | 0o600, "ino": 2, "data": gpid_data},
                }
            )
            insp = _MockOSInspector(
                listeners_seq=[
                    [ls_cls("ipv4", "127.0.0.1", "127.0.0.1:18712", 18712, 5000, "socket:[1]")],
                    [ls_cls("ipv4", "127.0.0.1", "127.0.0.1:18712", 18712, 5000, "socket:[1]")],
                ],
                processes={5000: live_proc},
            )
            with self.assertRaises(GatewayDiscoveryError, msg=label):
                disc_ev(
                    hermes_home=Path("/mock_hermes_root"),
                    env={},
                    platform_name="linux",
                    posix_ops=ops,
                    os_inspector=insp,
                    extra_hints=["127.0.0.1:18712"],
                    probe_status_fn=lambda a: {"auth_required": True, "gateway_running": True} if a == "127.0.0.1:18712" else None,
                )

    # PY-1C-12: Typed birth boundaries (skew vs absolute invalid), partial/foreign boot, pidns & unified 0<=age<=120 TTL
    def test_py_1c_12_typed_birth_boundaries_boot_precedence_pidns_and_ttl(self) -> None:
        fp_cls = _require_state_attr(self, "ProcessBirthFingerprint")
        lp_cls = _require_state_attr(self, "LiveProcessInfo")
        verify_birth = _require_state_attr(self, "verify_process_birth")
        parse_ledger_birth = _require_state_attr(self, "_parse_ledger_birth")
        parse_pidns = _require_state_attr(self, "_parse_linux_pidns_link")
        is_fresh = _require_state_attr(self, "is_gateway_state_fresh")

        base_t = 1_700_000_000.0
        live = lp_cls(
            pid=100,
            alive=True,
            state="S",
            boot_id="boot-current",
            start_ticks=12345,
            clk_tck=100,
            create_time=base_t,
        )

        # (a) Signed ledger_epoch_seconds skew around positive baseline
        for delta in (0.0, -1.0, 1.0, -1.99, 1.99):
            self.assertTrue(verify_birth(fp_cls("ledger_epoch_seconds", base_t + delta), live), f"delta={delta}")
        for delta in (-2.0, 2.0, -2.01, 2.01):
            self.assertFalse(verify_birth(fp_cls("ledger_epoch_seconds", base_t + delta), live), f"delta={delta}")

        # (b) Absolute invalid recorded births (separate!)
        for bad_val in (None, 0, 0.0, -1, -1.0, float("nan"), float("inf"), float("-inf"), True, False, "1700000000"):
            self.assertFalse(verify_birth(fp_cls("ledger_epoch_seconds", bad_val), live), f"bad_val={bad_val!r}")  # type: ignore[arg-type]

        # (c) Exact neighbors for linux_ticks, epoch_centiseconds, ledger_boot_seconds
        self.assertTrue(verify_birth(fp_cls("linux_ticks", 12345), live))
        self.assertFalse(verify_birth(fp_cls("linux_ticks", 12344), live))
        self.assertFalse(verify_birth(fp_cls("linux_ticks", 12346), live))

        cs = round(base_t * 100)
        self.assertTrue(verify_birth(fp_cls("epoch_centiseconds", cs), live))
        self.assertFalse(verify_birth(fp_cls("epoch_centiseconds", cs - 1), live))
        self.assertFalse(verify_birth(fp_cls("epoch_centiseconds", cs + 1), live))

        self.assertTrue(verify_birth(fp_cls("ledger_boot_seconds", 123.45, boot_id="boot-current"), live))
        self.assertFalse(verify_birth(fp_cls("ledger_boot_seconds", 123.44, boot_id="boot-current"), live))
        self.assertFalse(verify_birth(fp_cls("ledger_boot_seconds", 123.46, boot_id="boot-current"), live))

        # (d) Foreign boot_id rejected BEFORE epoch fallback; partial/malformed boot claim rejected even with populated create_time
        self.assertFalse(verify_birth(fp_cls("ledger_epoch_seconds", base_t, boot_id="boot-foreign"), live))
        b_part1, bad1 = parse_ledger_birth({"boot_id": "boot-current", "boot_start": None, "create_time": base_t})
        self.assertTrue(bad1 and b_part1 is None)
        b_part2, bad2 = parse_ledger_birth({"boot_id": None, "boot_start": 123.45, "create_time": base_t})
        self.assertTrue(bad2 and b_part2 is None)
        b_both_none, bad_none = parse_ledger_birth({"boot_id": None, "boot_start": None, "create_time": base_t})
        self.assertFalse(bad_none)
        self.assertEqual(b_both_none.kind, "ledger_epoch_seconds")

        # (e) Literal pidns parsing
        self.assertEqual(parse_pidns("pid:[4026532534]"), "4026532534")
        self.assertIsNone(parse_pidns("pid:[not-a-num]"))
        self.assertIsNone(parse_pidns(""))

        # (f) Unified relay TTL 0.0 <= age <= 120.0
        now = 1_700_000_200.0
        for age in (0.0, 1.0, 60.0, 120.0):
            self.assertTrue(is_fresh(now - age, now=now), f"age={age}")
        for age in (-1.0, 120.01, 121.0):
            self.assertFalse(is_fresh(now - age, now=now), f"age={age}")
        self.assertFalse(is_fresh(None, now=now))
        self.assertFalse(is_fresh("not-an-iso-timestamp", now=now))
        self.assertTrue(is_fresh("2023-11-14T22:15:40Z", now=1_700_000_200.0))

    # PY-1C-13: Owner UID / Windows SID & unprovable OS socket table fail closed
    def test_py_1c_13_owner_uid_sid_and_unprovable_socket_table_fail_closed(self) -> None:
        disc_ev = _require_state_attr(self, "discover_gateway_with_evidence")
        ls_cls = _require_state_attr(self, "ListenerSocket")
        lp_cls = _require_state_attr(self, "LiveProcessInfo")

        ops, _ = _make_fake_posix_ops(
            {
                (): {"mode": stat.S_IFDIR | 0o700, "ino": 1, "logical_match": "/mock_hermes_root"},
                ("gateway.pid",): {"mode": stat.S_IFREG | 0o600, "ino": 2, "data": json.dumps({"pid": 444, "start_time": 100}).encode()},
            }
        )
        # Foreign POSIX UID
        insp_uid = _MockOSInspector(
            listeners_seq=[
                [ls_cls("ipv4", "127.0.0.1", "127.0.0.1:18712", 18712, 444, "socket:[1]")],
                [ls_cls("ipv4", "127.0.0.1", "127.0.0.1:18712", 18712, 444, "socket:[1]")],
            ],
            processes={444: lp_cls(pid=444, alive=True, state="S", argv=("hermes", "gateway", "run"), uid=2000, pidns="1", self_pidns="1", start_ticks=100)},
            uid=1000,
        )
        with self.assertRaises(GatewayDiscoveryError):
            disc_ev(
                hermes_home=Path("/mock_hermes_root"),
                env={},
                platform_name="linux",
                posix_ops=ops,
                os_inspector=insp_uid,
                extra_hints=["127.0.0.1:18712"],
                probe_status_fn=lambda a: {"auth_required": True, "gateway_running": True} if a == "127.0.0.1:18712" else None,
            )

        # Unprovable OS listener lookup (returns None)
        insp_none = _MockOSInspector(listeners_seq=[None, None])
        with self.assertRaises(GatewayDiscoveryError):
            disc_ev(
                hermes_home=Path("/mock_hermes_root"),
                env={},
                platform_name="linux",
                posix_ops=ops,
                os_inspector=insp_none,
                extra_hints=["127.0.0.1:18712"],
                probe_status_fn=lambda a: {"auth_required": True, "gateway_running": True} if a == "127.0.0.1:18712" else None,
            )

        # Windows mismatched SID
        win_ops, _ = _make_fake_win_ops(
            {
                "C:\\h": {"is_dir": True, "identity": (1, 0, 1)},
                "C:\\h\\gateway.pid": {"is_dir": False, "identity": (1, 0, 2), "data": json.dumps({"pid": 444, "start_time": 170000000000}).encode()},
            }
        )
        insp_sid = _MockOSInspector(
            listeners_seq=[
                [ls_cls("ipv4", "127.0.0.1", "127.0.0.1:18712", 18712, 444, None)],
                [ls_cls("ipv4", "127.0.0.1", "127.0.0.1:18712", 18712, 444, None)],
            ],
            processes={444: lp_cls(pid=444, alive=True, argv=("hermes.exe", "gateway", "run"), owner_sid="S-1-5-21-OTHER", create_time=1700000000.0)},
            owner_sid="S-1-5-21-1000",
        )
        with self.assertRaises(GatewayDiscoveryError):
            disc_ev(
                hermes_home=Path("C:\\h"),
                env={},
                platform_name="win32",
                win_ops=win_ops,
                os_inspector=insp_sid,
                extra_hints=["127.0.0.1:18712"],
                probe_status_fn=lambda a: {"auth_required": True, "gateway_running": True} if a == "127.0.0.1:18712" else None,
            )

        # Ancillary PY-1C-13: Unreadable process token ownership (owner_sid=None) fails closed at discovery boundary
        insp_unreadable_sid = _MockOSInspector(
            listeners_seq=[
                [ls_cls("ipv4", "127.0.0.1", "127.0.0.1:18712", 18712, 444, None)],
                [ls_cls("ipv4", "127.0.0.1", "127.0.0.1:18712", 18712, 444, None)],
            ],
            processes={444: lp_cls(pid=444, alive=True, argv=("hermes.exe", "gateway", "run"), owner_sid=None, create_time=1700000000.0)},
            owner_sid="S-1-5-21-1000",
        )
        with self.assertRaises(GatewayDiscoveryError):
            disc_ev(
                hermes_home=Path("C:\\h"),
                env={},
                platform_name="win32",
                win_ops=win_ops,
                os_inspector=insp_unreadable_sid,
                extra_hints=["127.0.0.1:18712"],
                probe_status_fn=lambda a: {"auth_required": True, "gateway_running": True} if a == "127.0.0.1:18712" else None,
            )

    # PY-1C-14: Rogue decoy, competing owner, no IPv6 wildcard promotion & gated-stopped legacy suppression
    def test_py_1c_14_rogue_decoy_competing_owner_no_ipv6_promotion_and_legacy_suppression(self) -> None:
        disc_ev = _require_state_attr(self, "discover_gateway_with_evidence")
        ls_cls = _require_state_attr(self, "ListenerSocket")
        lp_cls = _require_state_attr(self, "LiveProcessInfo")

        ops, _ = _make_fake_posix_ops(
            {
                (): {"mode": stat.S_IFDIR | 0o700, "ino": 1, "logical_match": "/mock_hermes_root"},
                ("gateway.pid",): {"mode": stat.S_IFREG | 0o600, "ino": 2, "data": json.dumps({"pid": 700, "start_time": 100}).encode()},
            }
        )
        live_700 = lp_cls(pid=700, alive=True, state="S", argv=("hermes", "gateway", "run"), uid=1000, pidns="1", self_pidns="1", start_ticks=100)

        # 1. Rogue gated 9119 skipped while verified 18712 wins
        insp_win = _MockOSInspector(
            listeners_seq=[
                [
                    ls_cls("ipv4", "127.0.0.1", "127.0.0.1:9119", 9119, 999, "socket:[9]"),
                    ls_cls("ipv4", "127.0.0.1", "127.0.0.1:18712", 18712, 700, "socket:[7]"),
                ],
                [
                    ls_cls("ipv4", "127.0.0.1", "127.0.0.1:9119", 9119, 999, "socket:[9]"),
                    ls_cls("ipv4", "127.0.0.1", "127.0.0.1:18712", 18712, 700, "socket:[7]"),
                ],
            ],
            processes={700: live_700},
        )
        res = disc_ev(
            hermes_home=Path("/mock_hermes_root"),
            env={},
            platform_name="linux",
            posix_ops=ops,
            os_inspector=insp_win,
            extra_hints=["127.0.0.1:9119"],
            probe_status_fn=lambda a: {"auth_required": True, "gateway_running": True} if a in ("127.0.0.1:9119", "127.0.0.1:18712") else None,
        )
        self.assertEqual(res.addr, "127.0.0.1:18712")

        # 2. Competing PID holding 127.0.0.1:18712 beside our PID holding 0.0.0.0:18712 fails closed
        insp_comp = _MockOSInspector(
            listeners_seq=[
                [
                    ls_cls("ipv4", "0.0.0.0", "127.0.0.1:18712", 18712, 700, "socket:[7]"),
                    ls_cls("ipv4", "127.0.0.1", "127.0.0.1:18712", 18712, 888, "socket:[8]"),
                ],
                [
                    ls_cls("ipv4", "0.0.0.0", "127.0.0.1:18712", 18712, 700, "socket:[7]"),
                    ls_cls("ipv4", "127.0.0.1", "127.0.0.1:18712", 18712, 888, "socket:[8]"),
                ],
            ],
            processes={700: live_700},
        )
        with self.assertRaises(GatewayDiscoveryError):
            disc_ev(
                hermes_home=Path("/mock_hermes_root"),
                env={},
                platform_name="linux",
                posix_ops=ops,
                os_inspector=insp_comp,
                probe_status_fn=lambda a: {"auth_required": True, "gateway_running": True} if a == "127.0.0.1:18712" else None,
            )

        # 3. IPv6 :: listener is NEVER promoted to IPv4 127.0.0.1
        insp_v6 = _MockOSInspector(
            listeners_seq=[
                [ls_cls("ipv6", "::", "[::1]:18712", 18712, 700, "socket:[6]")],
                [ls_cls("ipv6", "::", "[::1]:18712", 18712, 700, "socket:[6]")],
            ],
            processes={700: live_700},
        )
        with self.assertRaises(GatewayDiscoveryError):
            disc_ev(
                hermes_home=Path("/mock_hermes_root"),
                env={},
                platform_name="linux",
                posix_ops=ops,
                os_inspector=insp_v6,
                extra_hints=["127.0.0.1:18712"],
                probe_status_fn=lambda a: {"auth_required": True, "gateway_running": True} if a == "127.0.0.1:18712" else None,
            )

    # PY-1C-15: Deduplication, OS-joined competitor, reducible flood vs zero-probe cap overflow (31/32/33)
    def test_py_1c_15_dedup_reducible_flood_and_zero_probe_cap_overflow_31_32_33(self) -> None:
        disc_ev = _require_state_attr(self, "discover_gateway_with_evidence")
        ls_cls = _require_state_attr(self, "ListenerSocket")
        lp_cls = _require_state_attr(self, "LiveProcessInfo")

        # (a) Reducible flood of 50 hints with duplicates collapsing to <= 32 succeeds in forward & reversed order
        unique_31 = [f"127.0.0.1:{20000 + i}" for i in range(31)]
        flood_50 = unique_31 + unique_31[:19]
        for order in (flood_50, list(reversed(flood_50))):
            probed: List[str] = []
            res = disc_ev(
                hermes_home=Path("/nonexistent-1c-15"),
                env={},
                extra_hints=order,
                include_default_hint=False,
                probe_status_fn=lambda a, p=probed: (p.append(a), {"gateway_running": True} if a == unique_31[0] else None)[1],
            )
            self.assertEqual(res.addr, unique_31[0])
            self.assertLessEqual(len(probed), 32)

        # (b) Exact 31 and 32 unique eligible endpoints succeed
        unique_32 = [f"127.0.0.1:{20000 + i}" for i in range(32)]
        res32 = disc_ev(
            hermes_home=Path("/nonexistent-1c-15"),
            env={},
            extra_hints=unique_32,
            include_default_hint=False,
            probe_status_fn=lambda a: {"gateway_running": True} if a == unique_32[-1] else None,
        )
        self.assertEqual(res32.addr, unique_32[-1])

        # (c) 33 unique eligible endpoints (incl. competing match supplied ONLY via Phase A OS PID-join) -> FAIL CLOSED w/ 0 probes!
        ops, _ = _make_fake_posix_ops(
            {
                (): {"mode": stat.S_IFDIR | 0o700, "ino": 1, "logical_match": "/mock_hermes_root"},
                ("gateway.pid",): {"mode": stat.S_IFREG | 0o600, "ino": 2, "data": json.dumps({"pid": 333, "start_time": 100}).encode()},
            }
        )
        insp33 = _MockOSInspector(
            listeners_seq=[[ls_cls("ipv4", "127.0.0.1", "127.0.0.1:20999", 20999, 333, "socket:[33]")]],
            processes={333: lp_cls(pid=333, alive=True, state="S", argv=("hermes", "gateway", "run"), uid=1000, pidns="1", self_pidns="1", start_ticks=100)},
        )
        for hints32 in (unique_32, list(reversed(unique_32))):
            probed_ov: List[str] = []
            with self.assertRaises(GatewayDiscoveryError) as ov_ctx:
                disc_ev(
                    hermes_home=Path("/mock_hermes_root"),
                    env={},
                    platform_name="linux",
                    posix_ops=ops,
                    os_inspector=insp33,
                    extra_hints=hints32,
                    include_default_hint=False,
                    probe_status_fn=lambda a, p=probed_ov: (p.append(a), {"gateway_running": True})[1],
                )
            self.assertEqual(ov_ctx.exception.code, "DISCOVERY_CANDIDATE_OVERFLOW")
            self.assertIn("HERMES_GATEWAY_ADDR", str(ov_ctx.exception))
            self.assertEqual(probed_ov, [])

    # PY-1C-16: Multi-instance ambiguity & SidecarLifecycleManager default
    def test_py_1c_16_multi_instance_ambiguity_and_lifecycle_default(self) -> None:
        disc_ev = _require_state_attr(self, "discover_gateway_with_evidence")
        ls_cls = _require_state_attr(self, "ListenerSocket")
        lp_cls = _require_state_attr(self, "LiveProcessInfo")

        # 2-way ordinary non-isolated ambiguity (gateway.pid + non-isolated spawn-ledger.json)
        ledger_222 = json.dumps(
            [
                {
                    "pid": 222,
                    "purpose": "serve",
                    "host": "127.0.0.1",
                    "port": 18712,
                    "hermes_home": "/mock_hermes_root",
                    "boot_id": "boot-amb-1",
                    "boot_start": 2.0,
                    "isolated": False,
                }
            ]
        ).encode()
        ops, _ = _make_fake_posix_ops(
            {
                (): {"mode": stat.S_IFDIR | 0o700, "ino": 1, "logical_match": "/mock_hermes_root"},
                ("gateway.pid",): {"mode": stat.S_IFREG | 0o600, "ino": 2, "data": json.dumps({"pid": 111, "start_time": 100}).encode()},
                ("spawn-ledger.json",): {"mode": stat.S_IFREG | 0o600, "ino": 3, "data": ledger_222},
            }
        )
        insp = _MockOSInspector(
            listeners_seq=[
                [
                    ls_cls("ipv4", "127.0.0.1", "127.0.0.1:18707", 18707, 111, "socket:[1]"),
                    ls_cls("ipv4", "127.0.0.1", "127.0.0.1:18712", 18712, 222, "socket:[2]"),
                ],
                [
                    ls_cls("ipv4", "127.0.0.1", "127.0.0.1:18707", 18707, 111, "socket:[1]"),
                    ls_cls("ipv4", "127.0.0.1", "127.0.0.1:18712", 18712, 222, "socket:[2]"),
                ],
            ],
            processes={
                111: lp_cls(pid=111, alive=True, state="S", argv=("hermes", "gateway", "run"), uid=1000, pidns="1", self_pidns="1", start_ticks=100),
                222: lp_cls(pid=222, alive=True, state="S", argv=("hermes", "serve"), uid=1000, pidns="1", self_pidns="1", boot_id="boot-amb-1", start_ticks=200, clk_tck=100),
            },
        )
        with self.assertRaises(GatewayDiscoveryError) as amb_ctx:
            disc_ev(
                hermes_home=Path("/mock_hermes_root"),
                env={},
                platform_name="linux",
                posix_ops=ops,
                os_inspector=insp,
                probe_status_fn=lambda a: {"auth_required": True, "gateway_running": True} if a in ("127.0.0.1:18707", "127.0.0.1:18712") else None,
            )
        self.assertEqual(amb_ctx.exception.code, "DISCOVERY_AMBIGUOUS_GATED")
        self.assertIn("127.0.0.1:18707", str(amb_ctx.exception))
        self.assertIn("127.0.0.1:18712", str(amb_ctx.exception))
        self.assertIn("HERMES_GATEWAY_ADDR", str(amb_ctx.exception))

        # Ancillary PY-1C-16: 3-way verified ordinary gated ambiguity lists ALL 3 addresses!
        ops3, _ = _make_fake_posix_ops(
            {
                (): {"mode": stat.S_IFDIR | 0o700, "ino": 1, "logical_match": "/mock_hermes_root"},
                ("gateway.pid",): {"mode": stat.S_IFREG | 0o600, "ino": 2, "data": json.dumps({"pid": 111, "start_time": 100}).encode()},
                ("spawn-ledger.json",): {"mode": stat.S_IFREG | 0o600, "ino": 3, "data": ledger_222},
                ("gateway_state.json",): {
                    "mode": stat.S_IFREG | 0o600,
                    "ino": 4,
                    "data": json.dumps({"pid": 333, "start_time": 300, "updated_at": 1700000000.0}).encode(),
                },
            }
        )
        insp3 = _MockOSInspector(
            listeners_seq=[
                [
                    ls_cls("ipv4", "127.0.0.1", "127.0.0.1:18707", 18707, 111, "socket:[1]"),
                    ls_cls("ipv4", "127.0.0.1", "127.0.0.1:18712", 18712, 222, "socket:[2]"),
                    ls_cls("ipv4", "127.0.0.1", "127.0.0.1:18719", 18719, 333, "socket:[3]"),
                ],
                [
                    ls_cls("ipv4", "127.0.0.1", "127.0.0.1:18707", 18707, 111, "socket:[1]"),
                    ls_cls("ipv4", "127.0.0.1", "127.0.0.1:18712", 18712, 222, "socket:[2]"),
                    ls_cls("ipv4", "127.0.0.1", "127.0.0.1:18719", 18719, 333, "socket:[3]"),
                ],
            ],
            processes={
                111: lp_cls(pid=111, alive=True, state="S", argv=("hermes", "gateway", "run"), uid=1000, pidns="1", self_pidns="1", start_ticks=100),
                222: lp_cls(pid=222, alive=True, state="S", argv=("hermes", "serve"), uid=1000, pidns="1", self_pidns="1", boot_id="boot-amb-1", start_ticks=200, clk_tck=100),
                333: lp_cls(pid=333, alive=True, state="S", argv=("hermes", "gateway", "run"), uid=1000, pidns="1", self_pidns="1", start_ticks=300),
            },
        )
        with self.assertRaises(GatewayDiscoveryError) as amb3:
            disc_ev(
                hermes_home=Path("/mock_hermes_root"),
                env={},
                now=1700000010.0,
                platform_name="linux",
                posix_ops=ops3,
                os_inspector=insp3,
                probe_status_fn=lambda a: {"auth_required": True, "gateway_running": True}
                if a in ("127.0.0.1:18707", "127.0.0.1:18712", "127.0.0.1:18719")
                else None,
            )
        self.assertEqual(amb3.exception.code, "DISCOVERY_AMBIGUOUS_GATED")
        for addr3 in ("127.0.0.1:18707", "127.0.0.1:18712", "127.0.0.1:18719"):
            self.assertIn(addr3, str(amb3.exception))

        # R5-02 control: gateway.pid (18707) + live .webapp-isolated-owner.json (18712) excludes 18712
        # with 0 probes under allow_isolated=False (18707 wins) and becomes ambiguous ONLY under allow_isolated=True.
        ops_iso_mix, _ = _make_fake_posix_ops(
            {
                (): {"mode": stat.S_IFDIR | 0o700, "ino": 1, "logical_match": "/mock_hermes_root"},
                ("gateway.pid",): {"mode": stat.S_IFREG | 0o600, "ino": 2, "data": json.dumps({"pid": 111, "start_time": 100}).encode()},
                (".webapp-isolated-owner.json",): {"mode": stat.S_IFREG | 0o600, "ino": 3, "data": json.dumps({"pid": 222, "ct": 200}).encode()},
            }
        )
        iso_mix_procs = {
            111: lp_cls(pid=111, alive=True, state="S", argv=("hermes", "gateway", "run"), uid=1000, pidns="1", self_pidns="1", start_ticks=100),
            222: lp_cls(pid=222, alive=True, state="S", argv=("hermes", "gateway", "run"), uid=1000, pidns="1", self_pidns="1", start_ticks=200),
        }
        iso_mix_socks = [
            ls_cls("ipv4", "127.0.0.1", "127.0.0.1:18707", 18707, 111, "socket:[1]"),
            ls_cls("ipv4", "127.0.0.1", "127.0.0.1:18712", 18712, 222, "socket:[2]"),
        ]
        probed_mix_def: List[str] = []
        res_mix_def = disc_ev(
            hermes_home=Path("/mock_hermes_root"),
            env={},
            platform_name="linux",
            posix_ops=ops_iso_mix,
            os_inspector=_MockOSInspector(listeners_seq=[iso_mix_socks, iso_mix_socks], processes=iso_mix_procs),
            probe_status_fn=lambda a: (
                probed_mix_def.append(a),
                {"auth_required": True, "gateway_running": True} if a in ("127.0.0.1:18707", "127.0.0.1:18712") else None,
            )[1],
        )
        self.assertEqual(res_mix_def.addr, "127.0.0.1:18707")
        self.assertEqual(probed_mix_def, ["127.0.0.1:18707"])
        with self.assertRaises(GatewayDiscoveryError) as amb_iso_ctx:
            disc_ev(
                hermes_home=Path("/mock_hermes_root"),
                env={},
                allow_isolated=True,
                platform_name="linux",
                posix_ops=ops_iso_mix,
                os_inspector=_MockOSInspector(listeners_seq=[iso_mix_socks, iso_mix_socks], processes=iso_mix_procs),
                probe_status_fn=lambda a: {"auth_required": True, "gateway_running": True}
                if a in ("127.0.0.1:18707", "127.0.0.1:18712")
                else None,
            )
        self.assertEqual(amb_iso_ctx.exception.code, "DISCOVERY_AMBIGUOUS_GATED")

        # SidecarLifecycleManager preserves L178-179 default when sidecar_bin+instance_id without saved_cfg
        mgr = SidecarLifecycleManager(watch_interval_sec=0)
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("HERMES_GATEWAY_ADDR", None)
            self.assertEqual(
                mgr._resolve_gateway_addr({"sidecar_bin": "/bin/sidecar", "instance_id": "inst_1"}, {}),
                "127.0.0.1:9119",
            )

    # PY-1C-17: Linux pure /proc/net/tcp{,6} parser + socket inode identity + same-pidns FD join
    def test_py_1c_17_linux_proc_net_tcp_parser_and_pidns_fd_join(self) -> None:
        parse_tcp = _require_state_attr(self, "_parse_proc_net_tcp_text")
        parse_stat = _require_state_attr(self, "_parse_linux_proc_stat")
        collect_linux = _require_state_attr(self, "_collect_linux_tcp_listeners")

        # Native little-endian IPv4: 127.0.0.1 = 0100007F, 0.0.0.0 = 00000000, 127.0.0.2 = 0200007F (excluded!)
        tcp4_sample = (
            "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
            "   0: 0100007F:4918 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 10001 1 0\n"
            "   1: 00000000:4919 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 10002 1 0\n"
            "   2: 0200007F:491A 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 10003 1 0\n"
            "   3: 0100007F:491B 0100007F:9999 01 00000000:00000000 00:00000000 00000000  1000        0 10004 1 0\n"
        )
        v4 = parse_tcp(tcp4_sample, is_ipv6=False, byteorder="little")
        self.assertEqual(
            v4,
            [
                ("ipv4", "127.0.0.1", 0x4918, "socket:[10001]"),
                ("ipv4", "0.0.0.0", 0x4919, "socket:[10002]"),
            ],
        )

        # IPv6: ::1 = 00000000000000000000000001000000 (little-endian words), :: = 32 zeros
        tcp6_sample = (
            "  sl  local_address                         remote_address                        st tx rx tr tm retrnsmt uid timeout inode\n"
            "   0: 00000000000000000000000001000000:4918 00000000000000000000000000000000:0000 0A 0:0 0:0 0 1000 0 20001\n"
            "   1: 00000000000000000000000000000000:4919 00000000000000000000000000000000:0000 0A 0:0 0:0 0 1000 0 20002\n"
        )
        v6 = parse_tcp(tcp6_sample, is_ipv6=True, byteorder="little")
        self.assertEqual(
            v6,
            [
                ("ipv6", "::1", 0x4918, "socket:[20001]"),
                ("ipv6", "::", 0x4919, "socket:[20002]"),
            ],
        )

        # /proc/<pid>/stat parser handles spaces & parens inside comm
        stat_line = "1234 (hermes (gw) v1) S " + " ".join(["0"] * 18) + " 987654 0 0"
        self.assertEqual(parse_stat(stat_line), ("S", 987654))
        self.assertIsNone(parse_stat("malformed"))

        # Same-pidns FD join skips foreign pidns
        with tempfile.TemporaryDirectory() as td:
            proc_root = Path(td) / "proc"
            (proc_root / "net").mkdir(parents=True)
            (proc_root / "net" / "tcp").write_text(tcp4_sample, encoding="utf-8")
            (proc_root / "net" / "tcp6").write_text("", encoding="utf-8")
            (proc_root / "100" / "fd").mkdir(parents=True)
            (proc_root / "100" / "fd" / "3").write_text("", encoding="utf-8")
            (proc_root / "100" / "fd" / "4").write_text("", encoding="utf-8")  # unreadable fd (partial EACCES)
            (proc_root / "200" / "fd").mkdir(parents=True)
            (proc_root / "200" / "fd" / "3").write_text("", encoding="utf-8")

            def _fake_readlink(p: Path) -> str:
                s = str(p).replace("\\", "/")
                if s.endswith("/self/ns/pid") or s.endswith("/100/ns/pid"):
                    return "pid:[4026532534]"
                if s.endswith("/200/ns/pid"):
                    return "pid:[4026539999]"
                if s.endswith("/100/fd/3"):
                    return "socket:[10001]"
                if s.endswith("/100/fd/4"):
                    raise PermissionError(errno.EACCES, "denied")
                if s.endswith("/200/fd/3"):
                    return "socket:[10002]"
                raise OSError("no link")

            with mock.patch("os.readlink", side_effect=_fake_readlink):
                found = collect_linux(proc_root=proc_root)
            self.assertEqual(len(found), 1)
            self.assertEqual((found[0].pid, found[0].port, found[0].socket_identity), (100, 0x4918, "socket:[10001]"))

    # PY-1C-18: Windows & macOS pure parsers + unified 3 total attempts + zero psutil import
    def test_py_1c_18_windows_and_macos_pure_parsers_and_no_psutil(self) -> None:
        parse_win = _require_state_attr(self, "_parse_windows_tcp_table_buffer")
        collect_win = _require_state_attr(self, "_collect_windows_tcp_listeners")
        parse_lsof = _require_state_attr(self, "_parse_lsof_listen_output")
        collect_mac = _require_state_attr(self, "_collect_macos_tcp_listeners")
        ft_to_unix = _require_state_attr(self, "_filetime_to_unix_seconds")
        parse_kinfo = _require_state_attr(self, "_parse_darwin_kinfo_proc_create_time")

        # 1. Windows MIB_TCPTABLE_OWNER_PID (IPv4) & MIB_TCP6TABLE_OWNER_PID (IPv6) + exact 3 attempts
        ip4_le = int.from_bytes(bytes([127, 0, 0, 1]), "little")
        ip4_bad = int.from_bytes(bytes([127, 0, 0, 2]), "little")
        port_net = socket.htons(18712)
        buf4 = struct.pack("<I", 2) + struct.pack("<IIIIII", 2, ip4_le, port_net, 0, 0, 4242) + struct.pack("<IIIIII", 2, ip4_bad, port_net, 0, 0, 4243)
        rows4 = parse_win(buf4, is_ipv6=False)
        self.assertEqual(len(rows4), 1)
        self.assertEqual((rows4[0].canonical_addr, rows4[0].pid, rows4[0].socket_identity), ("127.0.0.1:18712", 4242, None))

        v6_loop = bytes([0] * 15 + [1])
        buf6 = struct.pack("<I", 1) + v6_loop + struct.pack("<II", 0, port_net) + (b"\x00" * 24) + struct.pack("<II", 2, 4244)
        rows6 = parse_win(buf6, is_ipv6=True)
        self.assertEqual(len(rows6), 1)
        self.assertEqual((rows6[0].canonical_addr, rows6[0].pid), ("[::1]:18712", 4244))

        # Unified max 3 total attempts on ERROR_INSUFFICIENT_BUFFER (122)
        attempts: List[int] = []

        def _grow_then_succeed(af: int, sz: int) -> Tuple[int, bytes, int]:
            attempts.append(af)
            if attempts.count(af) < 3:
                return (122, b"", sz * 2)
            return (0, buf4 if af == 2 else buf6, len(buf4 if af == 2 else buf6))

        got_win = collect_win(get_table_fn=_grow_then_succeed)
        self.assertEqual(len(got_win), 2)
        self.assertEqual(attempts.count(2), 3)
        self.assertEqual(attempts.count(23), 3)

        # Exceeding 3 attempts fails closed (None)
        self.assertIsNone(collect_win(get_table_fn=lambda _af, sz: (122, b"", sz * 2)))

        # FILETIME -> unix seconds -> exact centiseconds (ancillary PY-1C-18)
        ft_secs = ft_to_unix(0xD53E8000, 0x01D985C1)
        self.assertIsNotNone(ft_secs)
        self.assertEqual(round(float(ft_secs) * 100.0), 168399955370)
        self.assertIsNone(ft_to_unix(0, 0))

        # 2. macOS lsof -Fptnf family-strict parser + timeout fail-closed + kinfo_proc microsecond birth
        lsof_txt = "p505\nf12\ntIPv4\nn*:18712\nf13\ntIPv6\nn[::1]:18713\nf14\ntIPv4\nn127.0.0.2:18714\n"
        mac_rows = parse_lsof(lsof_txt)
        self.assertEqual(len(mac_rows), 2)
        self.assertEqual((mac_rows[0].family, mac_rows[0].bind_addr, mac_rows[0].canonical_addr), ("ipv4", "0.0.0.0", "127.0.0.1:18712"))
        self.assertEqual((mac_rows[1].family, mac_rows[1].bind_addr, mac_rows[1].canonical_addr), ("ipv6", "::1", "[::1]:18713"))

        self.assertIsNone(
            collect_mac(run_fn=lambda *a, **kw: (_ for _ in ()).throw(subprocess.TimeoutExpired("lsof", 2.0)))
        )
        self.assertAlmostEqual(parse_kinfo(struct.pack("<qq", 1700000000, 250000)), 1700000000.25)
        self.assertIsNone(parse_kinfo(b"short"))
        self.assertNotIn("psutil", sys.modules)

    # PY-1C-19: Real OS socket L3 test with readiness-pipe PID-only Hermes subprocess
    def test_py_1c_19_real_os_socket_readiness_pipe_pid_only_hermes_subprocess(self) -> None:
        disc_ev = _require_state_attr(self, "discover_gateway_with_evidence")
        is_hermes_fn = _require_state_attr(self, "_pid_is_hermes_process")

        # Real current unittest runner argv fails Hermes cmdline check (ancillary PY-1C-19)
        self.assertFalse(is_hermes_fn([sys.executable, *sys.argv]))
        self.assertFalse(is_hermes_fn(["python3", "-m", "unittest", "discover"]))

        # FastHTTPServer skips socket.getfqdn() reverse-DNS stalls on macOS CI runners (CI-3b).
        helper_code = (
            "import http.server, json, os, socketserver, sys, threading\n"
            "req_log = sys.argv[1]\n"
            "class FastHTTPServer(http.server.HTTPServer):\n"
            "    def server_bind(self):\n"
            "        socketserver.TCPServer.server_bind(self)\n"
            "        self.server_name, self.server_port = '127.0.0.1', self.server_address[1]\n"
            "class H(http.server.BaseHTTPRequestHandler):\n"
            "    def do_GET(self):\n"
            "        with open(req_log, 'a', encoding='utf-8') as f: f.write(self.path + '\\n')\n"
            "        if self.path == '/api/status':\n"
            "            body = json.dumps({'auth_required': True, 'gateway_running': True, 'version': '1.1.2'}).encode()\n"
            "            self.send_response(200); self.send_header('Content-Type','application/json')\n"
            "            self.send_header('Content-Length', str(len(body))); self.end_headers(); self.wfile.write(body)\n"
            "        else:\n"
            "            self.send_response(404); self.end_headers()\n"
            "    def log_message(self, *a): pass\n"
            "srv = FastHTTPServer(('127.0.0.1', 0), H)\n"
            "sys.stdout.write(json.dumps({'pid': os.getpid(), 'port': srv.server_address[1]}) + '\\n')\n"
            "sys.stdout.flush()\n"
            "srv.serve_forever()\n"
        )
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            home = root / "hermes"
            home.mkdir()
            if os.name != "nt":
                os.chmod(home, 0o700)
            script = root / "hermes_cli" / "web_server.py"
            script.parent.mkdir(parents=True)
            script.write_text(helper_code, encoding="utf-8")
            req_log = root / "requests.log"

            # Spawn real Hermes-shaped subprocess with --port 0 (NO usable argv port!)
            proc = subprocess.Popen(
                [sys.executable, "-u", str(script), str(req_log), "serve", "--port", "0"],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            try:
                assert proc.stdout is not None
                # Bounded readiness read with 15s deadline + stderr/rc diagnostics (D09 / CI-3b)
                ready_box: List[str] = []
                ready_ev = threading.Event()

                def _read_ready() -> None:
                    assert proc.stdout is not None
                    ready_box.append(proc.stdout.readline())
                    ready_ev.set()

                rt = threading.Thread(target=_read_ready, daemon=True)
                rt.start()
                if not ready_ev.wait(timeout=15.0):
                    rc_now = proc.poll()
                    proc.terminate()
                    err_diag = ""
                    try:
                        _, err_diag = proc.communicate(timeout=3.0)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                        _, err_diag = proc.communicate(timeout=2.0)
                    self.fail(
                        f"timed out waiting for PY-1C-19 subprocess readiness line "
                        f"(returncode={rc_now}, ready={ready_box!r}, stderr={err_diag!r})"
                    )
                ready_line = ready_box[0] if ready_box else ""
                if not ready_line.strip():
                    err_txt = proc.stderr.read() if proc.stderr else ""
                    self.fail(f"subprocess failed: {err_txt}")
                ready = json.loads(ready_line)
                child_pid = int(ready["pid"])
                child_port = int(ready["port"])

                # Inspect real OS birth & pidns of child to write authentic trusted gateway.pid ONLY (NO port!)
                inspector = state_mod._DefaultOSInspector()
                live_child = inspector.inspect_process(child_pid)
                self.assertTrue(live_child.alive)
                if sys.platform.startswith("linux"):
                    start_val = int(live_child.start_ticks or 0)
                else:
                    start_val = round(float(live_child.create_time or 0.0) * 100.0)
                self.assertGreater(start_val, 0)
                gpid_payload: Dict[str, Any] = {
                    "pid": child_pid,
                    "kind": "hermes-gateway",
                    "hermes_home": str(home),
                    "start_time": start_val,
                }
                if live_child.pidns:
                    gpid_payload["pidns"] = live_child.pidns
                (home / "gateway.pid").write_text(json.dumps(gpid_payload), encoding="utf-8")
                if os.name != "nt":
                    os.chmod(home / "gateway.pid", 0o600)

                res = disc_ev(hermes_home=home, env={})
                self.assertEqual(res.addr, f"127.0.0.1:{child_port}")
                self.assertEqual(res.method, "gated_local_verified")
                self.assertEqual(res.proof_source, "gateway.pid")

                seen_paths = [l.strip() for l in req_log.read_text(encoding="utf-8").splitlines() if l.strip()]
                self.assertIn("/api/status", seen_paths)
                self.assertNotIn("/api/host/identity", seen_paths)
                self.assertTrue(all(p == "/api/status" for p in seen_paths))
            finally:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=2)
                if proc.stdout:
                    proc.stdout.close()
                if proc.stderr:
                    proc.stderr.close()

    # PY-1C-20: Deterministic barriers across ALL 6 commit/replacement/spawn sites
    def test_py_1c_20_deterministic_barriers_across_all_six_adoption_sites(self) -> None:
        reval_fn = _require_state_attr(self, "revalidate_discovered_gateway")
        disc_cls = _require_state_attr(self, "GatewayDiscoveryResult")
        snap_cls = _require_state_attr(self, "ListenerOwnerSnapshot")
        ls_cls = _require_state_attr(self, "ListenerSocket")
        lp_cls = _require_state_attr(self, "LiveProcessInfo")
        fp_cls = _require_state_attr(self, "ProcessBirthFingerprint")

        from hermes_flux_relay import cli as cli_mod

        snap1 = snap_cls("ipv4", "127.0.0.1", "127.0.0.1:18712", 18712, frozenset({500}), frozenset({"socket:[1]"}), ((500, 100, None),))
        disc = disc_cls(
            addr="127.0.0.1:18712",
            method="gated_local_verified",
            proof_source="gateway.pid",
            owner_snapshot=snap1,
            verified_pid=500,
            verified_birth=fp_cls("linux_ticks", 100),
        )

        # Linux same-PID close+reopen (new socket inode) & competing owner rejected by revalidate_discovered_gateway
        insp_rebind = _MockOSInspector(
            listeners_seq=[[ls_cls("ipv4", "127.0.0.1", "127.0.0.1:18712", 18712, 500, "socket:[999]")]],
            processes={500: lp_cls(pid=500, alive=True, state="S", start_ticks=100)},
        )
        self.assertFalse(reval_fn(disc, os_inspector=insp_rebind, platform_name="linux"))

        insp_comp = _MockOSInspector(
            listeners_seq=[
                [
                    ls_cls("ipv4", "127.0.0.1", "127.0.0.1:18712", 18712, 500, "socket:[1]"),
                    ls_cls("ipv4", "0.0.0.0", "127.0.0.1:18712", 18712, 501, "socket:[2]"),
                ]
            ],
            processes={500: lp_cls(pid=500, alive=True, state="S", start_ticks=100)},
        )
        self.assertFalse(reval_fn(disc, os_inspector=insp_comp, platform_name="linux"))

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            state_dir = root / "state"
            save_config(state_dir, {"hostname": "initial"})
            fake_bin = root / "sidecar"
            fake_bin.write_bytes(b"bin")

            # Mutable real OS inspector driven through REAL revalidate_discovered_gateway (NOT mocked!) across ALL 6 sites (D09)
            cur_sock_id = {"id": "socket:[1]"}

            class _MutableInspector:
                def current_uid(self) -> int:
                    return 1000

                def current_owner_sid(self) -> str:
                    return "S-1-5-21-1000"

                def collect_listeners(self) -> List[Any]:
                    return [ls_cls("ipv4", "127.0.0.1", "127.0.0.1:18712", 18712, 500, cur_sock_id["id"])]

                def inspect_process(self, pid: int) -> Any:
                    if pid == 500:
                        return lp_cls(pid=500, alive=True, state="S", start_ticks=100)
                    return lp_cls(pid=pid, alive=False)

            mut_insp = _MutableInspector()

            def _real_reval(d: Any, **_kw: Any) -> bool:
                return reval_fn(d, os_inspector=mut_insp, platform_name="linux")

            # Site 1: Non-starting `up` — listener socket inode swaps during CP exchange -> real revalidation fails, exact post-identity bytes unchanged
            cur_sock_id["id"] = "socket:[1]"
            cp_entered = threading.Event()
            cp_release = threading.Event()
            up_post_identity_bytes: Dict[str, bytes] = {}

            def _blocking_cp(_url: str, **_kw: Any) -> Dict[str, Any]:
                up_post_identity_bytes["raw"] = config_path(state_dir).read_bytes()
                cp_entered.set()
                cp_release.wait(timeout=3.0)
                return {
                    "ok": True,
                    "instanceId": "inst_bar_1",
                    "popManifestB64": "AQID",
                    "rootPubKeyHex": "aa" * 32,
                }

            def _flip_during_cp() -> None:
                cp_entered.wait(timeout=3.0)
                cur_sock_id["id"] = "socket:[999]"
                cp_release.set()

            t = threading.Thread(target=_flip_during_cp, daemon=True)
            t.start()
            with (
                mock.patch.object(cli_mod, "_cli_discover_gateway", return_value=disc),
                mock.patch.object(state_mod, "_DefaultOSInspector", return_value=mut_insp),
            ):
                with self.assertRaises(GatewayDiscoveryError) as up_ctx:
                    run_cli(
                        ["--state-dir", str(state_dir), "up", "--auth-key-stdin", "--no-install-plugin"],
                        stdin=io.StringIO("hf_pre_bar\n"),
                        stdout=io.StringIO(),
                        http_json=_blocking_cp,
                    )
            t.join(timeout=3.0)
            self.assertEqual(up_ctx.exception.code, "DISCOVERY_REVALIDATION_FAILED")
            self.assertIn("raw", up_post_identity_bytes)
            self.assertEqual(config_path(state_dir).read_bytes(), up_post_identity_bytes["raw"])
            saved_after_up = load_config(state_dir)
            self.assertNotIn("gateway_addr", saved_after_up)
            self.assertNotIn("pop_manifest_b64", saved_after_up)

            # Site 2: `login` — listener inode swaps during OAuth token exchange -> exact post-identity bytes unchanged, 0 commit! (R2-04)
            login_state = root / "login_state"
            save_config(login_state, {"hostname": "login-init", "ed25519_seed_hex": "11" * 32, "x25519_seed_hex": "22" * 32})
            login_post_identity_bytes: Dict[str, bytes] = {}
            cur_sock_id["id"] = "socket:[1]"

            def _login_http(url: str, *, method: str = "POST", body: Optional[Dict[str, Any]] = None, **_kw: Any) -> Dict[str, Any]:
                if url.endswith("/v1/oauth/authorize"):
                    # Capture exact post-identity / pre-exchange snapshot on disk
                    login_post_identity_bytes["raw"] = config_path(login_state).read_bytes()
                    redir = str((body or {}).get("redirect_uri") or "")
                    st_tok = str((body or {}).get("state") or "")

                    def _hit_cb() -> None:
                        import urllib.request as _ur

                        with _ur.urlopen(f"{redir}?code=code_123&state={st_tok}", timeout=3.0):
                            pass

                    threading.Thread(target=_hit_cb, daemon=True).start()
                    return {"verifyUrl": "/pair?req=1", "requestId": "req_1"}
                # Flip socket inode during /v1/oauth/token
                cur_sock_id["id"] = "socket:[888]"
                return {
                    "ok": True,
                    "instanceId": "inst_login_1",
                    "popManifestB64": "AQID",
                    "rootPubKeyHex": "aa" * 32,
                    "sessionToken": "sess_login",
                }

            with (
                mock.patch.object(cli_mod, "_cli_discover_gateway", return_value=disc),
                mock.patch.object(state_mod, "_DefaultOSInspector", return_value=mut_insp),
            ):
                with self.assertRaises(GatewayDiscoveryError) as login_ctx:
                    run_cli(
                        ["--state-dir", str(login_state), "login", "--no-browser", "--timeout", "5"],
                        stdout=io.StringIO(),
                        http_json=_login_http,
                    )
            self.assertEqual(login_ctx.exception.code, "DISCOVERY_REVALIDATION_FAILED")
            self.assertIn("raw", login_post_identity_bytes)
            self.assertEqual(config_path(login_state).read_bytes(), login_post_identity_bytes["raw"])
            login_after = load_config(login_state)
            self.assertEqual(login_after.get("hostname"), "login-init")
            self.assertNotEqual(login_after.get("instance_id"), "inst_login_1")
            self.assertNotIn("gateway_addr", login_after)
            self.assertNotIn("pop_manifest_b64", login_after)
            self.assertNotIn("session_token", login_after)
            self.assertNotIn("root_pub_key_hex", login_after)

            # Site 3 & Site 4: `serve` & `up --start` — listener inode swaps before launch -> 0 terminate & 0 spawn!
            enrolled_cfg = {
                "instance_id": "inst_srv_1",
                "control_plane_url": "https://broker.hermesflux.com",
                "pop_manifest_b64": "AQID",
                "root_pub_key_hex": "aa" * 32,
                "ed25519_seed_hex": "11" * 32,
                "x25519_seed_hex": "22" * 32,
                "gateway_addr": "127.0.0.1:18707",
            }
            save_config(state_dir, enrolled_cfg)
            enrolled_before = config_path(state_dir).read_bytes()
            term_calls: List[Any] = []
            spawn_calls: List[Any] = []
            cur_sock_id["id"] = "socket:[777]"
            with (
                mock.patch.object(cli_mod, "_cli_discover_gateway", return_value=disc),
                mock.patch.object(state_mod, "_DefaultOSInspector", return_value=mut_insp),
                mock.patch.object(cli_mod, "terminate_existing_sidecar", side_effect=lambda *a, **kw: term_calls.append(1)),
            ):
                with self.assertRaises(GatewayDiscoveryError):
                    run_cli(
                        ["--state-dir", str(state_dir), "serve", "--sidecar-bin", str(fake_bin)],
                        popen_fn=lambda *a, **kw: spawn_calls.append(1),
                    )
            self.assertEqual((term_calls, spawn_calls), ([], []))
            self.assertEqual(config_path(state_dir).read_bytes(), enrolled_before)

            # `up --start`: first check (commit) succeeds, then inode swaps before launch -> 0 terminate & 0 spawn!
            cur_sock_id["id"] = "socket:[1]"
            save_config(state_dir, enrolled_cfg)
            with (
                mock.patch.object(cli_mod, "_cli_discover_gateway", return_value=disc),
                mock.patch.object(state_mod, "_DefaultOSInspector", return_value=mut_insp),
                mock.patch.object(
                    cli_mod,
                    "resolve_sidecar_binary",
                    side_effect=lambda **_kw: (cur_sock_id.__setitem__("id", "socket:[666]"), fake_bin)[1],
                ),
                mock.patch.object(cli_mod, "terminate_existing_sidecar", side_effect=lambda *a, **kw: term_calls.append(1)),
            ):
                with self.assertRaises(GatewayDiscoveryError):
                    run_cli(
                        ["--state-dir", str(state_dir), "up", "--auth-key-stdin", "--no-install-plugin", "--start", "--sidecar-bin", str(fake_bin)],
                        stdin=io.StringIO("hf_pre_start_swap\n"),
                        stdout=io.StringIO(),
                        http_json=lambda *a, **kw: {"ok": True, "instanceId": "inst_srv_1", "popManifestB64": "AQID", "rootPubKeyHex": "aa" * 32},
                        popen_fn=lambda *a, **kw: spawn_calls.append(1),
                    )
            self.assertEqual((term_calls, spawn_calls), ([], []))

            # Site 5a: Lifecycle `_start_sidecar_locked` — listener swaps WHILE starter waits on config lock (event-driven, 0 timers/sleeps! R2-04)
            save_config(state_dir, enrolled_cfg)
            before_lock_bytes = config_path(state_dir).read_bytes()
            cur_sock_id["id"] = "socket:[1]"
            lock_held = threading.Event()
            starter_entering_lock = threading.Event()
            orig_cfg_lock = state_mod.config_file_lock

            @contextlib.contextmanager
            def _signaling_cfg_lock(sd: Path, *a: Any, **kw: Any):
                starter_entering_lock.set()
                with orig_cfg_lock(sd, *a, **kw):
                    yield

            def _hold_lock_and_flip() -> None:
                with orig_cfg_lock(state_dir):
                    lock_held.set()
                    # Wait until starter actually attempts lock acquisition before flipping & releasing
                    starter_entering_lock.wait(timeout=3.0)
                    cur_sock_id["id"] = "socket:[555]"

            t_lock = threading.Thread(target=_hold_lock_and_flip, daemon=True)
            t_lock.start()
            self.assertTrue(lock_held.wait(timeout=3.0))
            mgr_lock = SidecarLifecycleManager(popen_fn=lambda *a, **kw: spawn_calls.append(1), watch_interval_sec=0)
            mgr_lock._os_inspector = mut_insp  # type: ignore[attr-defined]
            with (
                mock.patch.object(hermes_flux_relay, "config_file_lock", side_effect=_signaling_cfg_lock),
                mock.patch.object(mgr_lock, "_resolve_gateway_with_evidence", return_value=disc),
            ):
                with self.assertRaises(GatewayDiscoveryError) as lock_ctx:
                    mgr_lock._start_sidecar_locked({"sidecar_bin": str(fake_bin)}, dict(enrolled_cfg), state_dir)
            t_lock.join(timeout=3.0)
            self.assertTrue(starter_entering_lock.is_set())
            self.assertEqual(lock_ctx.exception.code, "DISCOVERY_REVALIDATION_FAILED")
            self.assertEqual(config_path(state_dir).read_bytes(), before_lock_bytes)
            self.assertEqual(spawn_calls, [])

            # Site 5b: Lifecycle pre-spawn boundary (`__init__.py:334-345`) AFTER config commit succeeds -> 0 terminate AND 0 spawn! (R2-04)
            save_config(state_dir, enrolled_cfg)
            cur_sock_id["id"] = "socket:[1]"
            term_calls_5b: List[Any] = []
            spawn_calls_5b: List[Any] = []
            orig_save = hermes_flux_relay.save_config

            def _save_then_flip(sd: Path, data: Dict[str, Any]) -> Path:
                p = orig_save(sd, data)
                cur_sock_id["id"] = "socket:[556]"
                return p

            mgr_spawn = SidecarLifecycleManager(popen_fn=lambda *a, **kw: spawn_calls_5b.append(1), watch_interval_sec=0)
            mgr_spawn._os_inspector = mut_insp  # type: ignore[attr-defined]
            with (
                mock.patch.object(hermes_flux_relay, "save_config", side_effect=_save_then_flip),
                mock.patch.object(hermes_flux_relay, "terminate_existing_sidecar", side_effect=lambda *a, **kw: term_calls_5b.append(1)),
                mock.patch.object(mgr_spawn, "_resolve_gateway_with_evidence", return_value=disc),
            ):
                with self.assertRaises(GatewayDiscoveryError) as spawn_ctx:
                    mgr_spawn._start_sidecar_locked({"sidecar_bin": str(fake_bin)}, dict(enrolled_cfg), state_dir)
            self.assertEqual(spawn_ctx.exception.code, "DISCOVERY_REVALIDATION_FAILED")
            self.assertIn("before sidecar spawn", str(spawn_ctx.exception))
            self.assertEqual(load_config(state_dir).get("gateway_addr"), "127.0.0.1:18712")
            self.assertEqual((term_calls_5b, spawn_calls_5b), ([], []))

            # Site 6: SidecarLifecycleManager `reload_on_config_change` & `_try_upgrade_stale_sidecar` through REAL revalidation!
            class _FakeChild:
                pid = 7777

                def __init__(self) -> None:
                    self.terminated = False
                    self.terminate_count = 0

                def poll(self) -> Optional[int]:
                    return 0 if self.terminated else None

                def terminate(self) -> None:
                    self.terminated = True
                    self.terminate_count += 1

                def wait(self, timeout: Optional[float] = None) -> int:  # noqa: ARG002
                    return 0

            children_started: List[_FakeChild] = []

            def _spawn_child(*_a: Any, **_kw: Any) -> _FakeChild:
                c = _FakeChild()
                children_started.append(c)
                return c

            mgr = SidecarLifecycleManager(popen_fn=_spawn_child, watch_interval_sec=0, stale_upgrade_interval_sec=0.0)
            mgr._os_inspector = mut_insp  # type: ignore[attr-defined]
            mgr.on_gateway_startup({"state_dir": str(state_dir), "sidecar_bin": str(fake_bin), "gateway_addr": "127.0.0.1:18707", "watch_interval_sec": 0})
            self.assertEqual(len(children_started), 1)
            child = children_started[0]
            mgr._startup_ctx.pop("gateway_addr", None)
            # Controlled mtime bump (zero sleep! R2-04)
            save_config(state_dir, dict(enrolled_cfg, instance_id="inst_srv_2"))
            cfg_p = config_path(state_dir)
            st_now = cfg_p.stat()
            os.utime(cfg_p, (st_now.st_atime + 2.0, st_now.st_mtime + 2.0))
            self.assertTrue(mgr.config_changed())
            cur_sock_id["id"] = "socket:[444]"  # Mutate real inspector snapshot!
            with mock.patch.object(mgr, "_resolve_gateway_with_evidence", return_value=disc):
                self.assertFalse(mgr.reload_on_config_change())
            self.assertEqual(len(children_started), 1)
            self.assertEqual(child.terminate_count, 0)
            self.assertFalse(child.terminated, "running child must stay alive when real revalidation fails before reload")

            # Stale sidecar upgrade also keeps running child alive when real revalidation fails
            mgr._running_stale_sidecar = True
            with (
                mock.patch("hermes_flux_relay.bootstrap.download_sidecar_with_fallback", return_value=fake_bin),
                mock.patch.object(mgr, "_resolve_gateway_with_evidence", return_value=disc),
            ):
                self.assertFalse(mgr._try_upgrade_stale_sidecar())
            self.assertEqual(len(children_started), 1)
            self.assertEqual(child.terminate_count, 0)

            # Intentional de-enrollment (clearing enrollment) MUST still stop the child cleanly!
            save_config(state_dir, {"hostname": "unbound-now"})
            st_de = cfg_p.stat()
            os.utime(cfg_p, (st_de.st_atime + 4.0, st_de.st_mtime + 4.0))
            self.assertFalse(mgr.reload_on_config_change())
            self.assertEqual(child.terminate_count, 1)
            self.assertTrue(child.terminated, "intentional de-enrollment must still stop child")
            mgr.on_gateway_shutdown()
            self.assertTrue(_real_reval(disc) is False)

            # P:273 Concurrency Control (e1): concurrent discovery calls produce consistent verified results
            disc_ev = _require_state_attr(self, "discover_gateway_with_evidence")
            conc_gpid = json.dumps(
                {
                    "pid": 500,
                    "kind": "hermes-gateway",
                    "hermes_home": "/conc/hermes",
                    "start_time": 100,
                    "pidns": "4026532534",
                }
            ).encode("utf-8")
            conc_barrier = threading.Barrier(2)
            conc_results: List[Tuple[str, str, Any]] = []
            conc_lock = threading.Lock()

            def _run_conc() -> None:
                ops_c, _ = _make_fake_posix_ops(
                    {
                        (): {"mode": stat.S_IFDIR | 0o700, "ino": 1, "logical_match": "/conc/hermes"},
                        ("gateway.pid",): {"mode": stat.S_IFREG | 0o600, "ino": 2, "data": conc_gpid},
                    },
                    root_path="/conc/hermes",
                )
                insp_c = _MockOSInspector(
                    listeners_seq=[
                        [ls_cls("ipv4", "127.0.0.1", "127.0.0.1:18712", 18712, 500, "socket:[1]")],
                        [ls_cls("ipv4", "127.0.0.1", "127.0.0.1:18712", 18712, 500, "socket:[1]")],
                    ],
                    processes={
                        500: lp_cls(
                            pid=500,
                            alive=True,
                            state="S",
                            uid=1000,
                            argv=("hermes", "serve"),
                            start_ticks=100,
                            pidns="4026532534",
                            self_pidns="4026532534",
                        )
                    },
                )
                conc_barrier.wait(timeout=3.0)
                r = disc_ev(
                    env={"HERMES_HOME": "/conc/hermes"},
                    platform_name="linux",
                    posix_ops=ops_c,
                    os_inspector=insp_c,
                    probe_status_fn=lambda a: {"auth_required": True, "gateway_running": True} if a == "127.0.0.1:18712" else None,
                )
                with conc_lock:
                    conc_results.append((r.addr, r.method, r.owner_snapshot))

            ct1 = threading.Thread(target=_run_conc)
            ct2 = threading.Thread(target=_run_conc)
            ct1.start()
            ct2.start()
            ct1.join(timeout=5.0)
            ct2.join(timeout=5.0)
            self.assertEqual(len(conc_results), 2)
            self.assertEqual(conc_results[0], conc_results[1])
            self.assertEqual(conc_results[0][:2], ("127.0.0.1:18712", "gated_local_verified"))

            # P:273 Concurrency Control (e2): on-open leaf symlink swap (O_NOFOLLOW -> ELOOP) rejected with 1:1 fd close!
            ops_swap_open, tr_swap_open = _make_fake_posix_ops(
                {
                    (): {"mode": stat.S_IFDIR | 0o700, "ino": 1, "logical_match": "/conc/hermes"},
                    ("gateway.pid",): {"mode": stat.S_IFREG | 0o600, "ino": 2, "data": conc_gpid},
                },
                root_path="/conc/hermes",
            )
            orig_open = ops_swap_open["open"]

            def _swap_on_leaf_open(path: str, flags: int, dir_fd: Optional[int] = None) -> int:
                if dir_fd is not None and str(path) == "gateway.pid":
                    # Simulate atomic symlink replacement right as O_NOFOLLOW opens the leaf
                    self.assertTrue(bool(flags & ops_swap_open["O_NOFOLLOW"]))
                    raise OSError(errno.ELOOP, "Too many levels of symbolic links", path)
                return orig_open(path, flags, dir_fd)

            ops_swap_open["open"] = _swap_on_leaf_open
            r_eloop = state_mod.read_trusted_local_file(
                "/conc/hermes", ("gateway.pid",), platform_name="linux", posix_ops=ops_swap_open
            )
            self.assertEqual(r_eloop.status, "unsafe")
            with self.assertRaises(GatewayDiscoveryError):
                disc_ev(
                    env={"HERMES_HOME": "/conc/hermes"},
                    platform_name="linux",
                    posix_ops=ops_swap_open,
                    os_inspector=_MockOSInspector(
                        listeners_seq=[[ls_cls("ipv4", "127.0.0.1", "127.0.0.1:18712", 18712, 500, "socket:[1]")]],
                        processes={500: lp_cls(pid=500, alive=True, state="S", uid=1000, argv=("hermes", "serve"), start_ticks=100, pidns="4026532534", self_pidns="4026532534")},
                    ),
                    probe_status_fn=lambda a: {"auth_required": True, "gateway_running": True} if a == "127.0.0.1:18712" else None,
                )
            self.assertEqual(sorted(tr_swap_open["opened"]), sorted(tr_swap_open["closed"]))

    # PY-1C-21: install_id & IPv6 normalization boundaries (Regression)
    def test_py_1c_21_install_id_and_ipv6_boundaries(self) -> None:
        norm = state_mod._normalize_valid_install_id
        self.assertIsNone(norm("a" * 7))
        self.assertEqual(norm("a" * 8), "a" * 8)
        self.assertEqual(norm("a" * 32), "a" * 32)
        self.assertEqual(norm("a" * 128), "a" * 128)
        self.assertIsNone(norm("a" * 129))
        self.assertEqual(norm("  abcd1234  "), "abcd1234")
        for bad in ("unknown", "default", "none", "null", "UNKNOWN", 123, True, None):
            self.assertIsNone(norm(bad))

        self.assertEqual(validate_loopback_gateway_addr("[::1]:1"), "[::1]:1")
        self.assertEqual(validate_loopback_gateway_addr("[::1]:65535"), "[::1]:65535")
        with self.assertRaises(ValueError):
            validate_loopback_gateway_addr("[::1:9119")

    # PY-1C-22: Map-only env expansion, A vs B/C ambient override, install-root ID, Order 0 DT-ID & frozen literal hash
    def test_py_1c_22_map_only_env_override_install_root_and_order0_dt_id(self) -> None:
        expand_fn = _require_state_attr(self, "_expand_hermes_home_from_env")
        bound_fn = _require_state_attr(self, "resolve_bound_hermes_home")
        id_err_cls = _require_state_attr(self, "GatewayIdentityError")

        # Frozen literal hash verification (state.py:537-539)
        fixed_pubs = state_mod.derive_public_keys("22" * 32, "11" * 32)
        self.assertEqual(
            fixed_pubs["gw_pub_key_hex"],
            "7b4e909bbe7ffe44c465a220037d608ee35897d31ef972f07f74892cb0f73f13",
        )
        self.assertEqual(
            derive_stable_instance_id("a1b2c3d4e5f60718293a4b5c6d7e8f90", fixed_pubs["gw_pub_key_hex"]),
            "inst_e86f417ac30b",
        )

        # (a) Map-only expansion: distinct ambient vs supplied HOME/USERPROFILE, ~/work, ${VAR}, %VAR%, unresolved & relative -> None
        with mock.patch.dict(os.environ, {"HOME": "/ambient/home", "USERPROFILE": "C:\\Ambient", "CUSTOM_ROOT": "/ambient/root"}, clear=False):
            self.assertEqual(
                expand_fn("~/work", {"HOME": "/supplied/home"}, platform_name="linux"),
                Path("/supplied/home/work"),
            )
            self.assertEqual(
                expand_fn("${CUSTOM_ROOT}/h", {"CUSTOM_ROOT": "/supplied/root"}, platform_name="linux"),
                Path("/supplied/root/h"),
            )
            self.assertEqual(
                expand_fn("%CUSTOM_ROOT%\\h", {"CUSTOM_ROOT": "C:\\Supplied"}, platform_name="win32"),
                Path("C:\\Supplied\\h"),
            )
            self.assertIsNone(expand_fn("${MISSING_VAR}/h", {"HOME": "/supplied"}, platform_name="linux"))
            self.assertIsNone(expand_fn("rel/home", {"HOME": "/supplied"}, platform_name="linux"))
            self.assertIsNone(bound_fn(env={"HERMES_HOME": "${MISSING_VAR}/h"}, platform_name="linux"))
            self.assertIsNone(bound_fn(env={"HERMES_HOME": "rel/home"}, platform_name="linux"))
            self.assertIsNone(bound_fn(env={}, platform_name="linux"))

        # (b) A vs B/C ambient override precedence (override beats HERMES_HOME; takes authoritative get_hermes_home())
        hc_a = types.ModuleType("hermes_constants")
        hc_a.get_hermes_home_override = lambda: "~/a-override"  # type: ignore[attr-defined]
        hc_a.get_hermes_home = lambda: Path("/expanded/a-override")  # type: ignore[attr-defined]
        with (
            mock.patch.dict(sys.modules, {"hermes_constants": hc_a}),
            mock.patch.dict(os.environ, {"HERMES_HOME": "/env/loser"}, clear=False),
        ):
            self.assertEqual(bound_fn(platform_name="linux"), Path("/expanded/a-override"))

        hc_bc = types.ModuleType("hermes_constants")
        hc_bc.get_hermes_home_override = lambda: "/literal/bc-override"  # type: ignore[attr-defined]
        hc_bc.get_hermes_home = lambda: Path("/literal/bc-override")  # type: ignore[attr-defined]
        with (
            mock.patch.dict(sys.modules, {"hermes_constants": hc_bc}),
            mock.patch.dict(os.environ, {"HERMES_HOME": "/env/loser"}, clear=False),
        ):
            self.assertEqual(bound_fn(platform_name="linux"), Path("/literal/bc-override"))

        # (c) Unbound Windows LOCALAPPDATA & literal HERMES_DATA_DIR_SUFFIX defaults vs bound default host & override (R2-01)
        win_local_base = "C:\\Users\\u\\AppData\\Local"
        expected_win_default = Path(win_local_base) / "hermes-dev"
        override_win_home = Path(win_local_base) / "hermes-custom-override"

        hc_win_def = types.ModuleType("hermes_constants")
        hc_win_def.get_hermes_home = lambda: expected_win_default  # type: ignore[attr-defined]
        with (
            mock.patch.dict(sys.modules, {"hermes_constants": hc_win_def}),
            mock.patch.dict(
                os.environ,
                {"LOCALAPPDATA": win_local_base, "HERMES_DATA_DIR_SUFFIX": "-dev"},
                clear=False,
            ),
        ):
            os.environ.pop("HERMES_HOME", None)
            self.assertIsNone(bound_fn(active_host_bound=False, platform_name="win32"))
            self.assertEqual(
                bound_fn(active_host_bound=True, platform_name="win32"),
                expected_win_default,
            )

        # Genuinely different override must bind even when active_host_bound=False
        hc_win_ovr = types.ModuleType("hermes_constants")
        hc_win_ovr.get_hermes_home = lambda: override_win_home  # type: ignore[attr-defined]
        with (
            mock.patch.dict(sys.modules, {"hermes_constants": hc_win_ovr}),
            mock.patch.dict(
                os.environ,
                {"LOCALAPPDATA": win_local_base, "HERMES_DATA_DIR_SUFFIX": "-dev"},
                clear=False,
            ),
        ):
            os.environ.pop("HERMES_HOME", None)
            self.assertEqual(
                bound_fn(active_host_bound=False, platform_name="win32"),
                override_win_home,
            )

        # Separate PureWindowsPath lexical equivalence check (independent of host Path separator)
        self.assertEqual(
            PureWindowsPath(win_local_base) / "hermes-dev",
            PureWindowsPath("C:\\Users\\u\\AppData\\Local\\hermes-dev"),
        )
        self.assertEqual(
            PureWindowsPath("C:/Users/u/AppData/Local/hermes-dev"),
            PureWindowsPath("C:\\Users\\u\\AppData\\Local\\hermes-dev"),
        )
        self.assertEqual(
            state_mod.decompose_hermes_home_layout("C:\\Users\\u\\AppData\\Local\\hermes-dev", platform_name="win32"),
            state_mod.decompose_hermes_home_layout("C:/Users/u/AppData/Local/hermes-dev", platform_name="win32"),
        )

        # (d) Distinct <install_root>/install_id vs <install_root>/profiles/work/install_id + Order 0a/0b prechecks
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            inst_root = root / "hermes-root"
            prof_home = inst_root / "profiles" / "work"
            prof_home.mkdir(parents=True)
            if os.name != "nt":
                os.chmod(inst_root, 0o700)
                os.chmod(inst_root / "profiles", 0o700)
                os.chmod(prof_home, 0o700)
            (inst_root / "install_id").write_text("a1b2c3d4e5f60718293a4b5c6d7e8f90\n", encoding="utf-8")
            (prof_home / "install_id").write_text("decoy_profile_level_999999999999\n", encoding="utf-8")
            if os.name != "nt":
                os.chmod(inst_root / "install_id", 0o600)
                os.chmod(prof_home / "install_id", 0o600)

            state_dir = root / "state"
            save_config(state_dir, {"ed25519_seed_hex": "22" * 32, "x25519_seed_hex": "11" * 32})
            ident = ensure_gateway_identity(
                state_dir,
                gateway_addr="127.0.0.1:18712",
                allow_loopback_http_probe=False,
                discovery_method="explicit",
                hermes_home=prof_home,
            )
            self.assertEqual(ident["gateway_install_id"], "a1b2c3d4e5f60718293a4b5c6d7e8f90")
            self.assertEqual(ident["instance_id"], "inst_e86f417ac30b")

            # Order 0a: Live mismatch refuses unconditionally (overriding saved ID, 0 writes!)
            before_0a = config_path(state_dir).read_bytes()
            with self.assertRaises(id_err_cls) as m_ctx:
                ensure_gateway_identity(
                    state_dir,
                    gateway_addr="127.0.0.1:18712",
                    allow_loopback_http_probe=True,
                    discovery_method="explicit",
                    hermes_home=prof_home,
                    probe_status_fn=lambda _a: {"install_id": "different_live_id_999999", "gateway_running": True},
                )
            self.assertEqual(m_ctx.exception.code, "GATEWAY_INSTALL_ID_MISMATCH")
            self.assertEqual(config_path(state_dir).read_bytes(), before_0a)

            # Order 0b: Malformed explicit live response refuses across bound, unbound, saved instance_id & explicit --instance-id (0 writes!)
            for label, s_dir, h_arg, inst_arg in (
                ("saved_id", state_dir, prof_home, None),
                ("explicit_id", state_dir, prof_home, "inst_explicit_999"),
                ("unbound", root / "fresh_unbound", None, None),
            ):
                existed = config_path(s_dir).exists()
                before = config_path(s_dir).read_bytes() if existed else None
                with self.assertRaises(id_err_cls, msg=label) as mal_ctx:
                    ensure_gateway_identity(
                        s_dir,
                        instance_id=inst_arg,
                        gateway_addr="127.0.0.1:18712",
                        allow_loopback_http_probe=True,
                        discovery_method="explicit",
                        hermes_home=h_arg,
                        probe_status_fn=lambda _a: {"install_id": "bad"},  # malformed install_id
                    )
                self.assertEqual(mal_ctx.exception.code, "GATEWAY_STATUS_MALFORMED")
                self.assertEqual(config_path(s_dir).exists(), existed)
                if existed:
                    self.assertEqual(config_path(s_dir).read_bytes(), before)

    # PY-1C-23: Pure read-only GET status + enrollment.py Order 0a/0b code= keyword & zero state_dir.parent fallback
    def test_py_1c_23_pure_readonly_status_and_enrollment_order0_code_keyword(self) -> None:
        _require_state_attr(self, "resolve_readonly_local_install_id")

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            parent = root / "unrelated_parent"
            state_dir = parent / "state"
            state_dir.mkdir(parents=True)
            (parent / "install_id").write_text("decoy_state_parent_11111111\n", encoding="utf-8")

            # (a) Pure read-only GET /status does NOT write files and NEVER falls back to state_dir.parent
            st_unbound = get_enrollment_status(state_dir, hermes_home=None)
            self.assertNotIn("installId", st_unbound)
            self.assertFalse(config_path(state_dir).exists())

            # (b) Bound profile reads trusted install_root/install_id (0 probes)
            inst_root = root / "hermes-inst"
            prof = inst_root / "profiles" / "alpha"
            prof.mkdir(parents=True)
            if os.name != "nt":
                os.chmod(inst_root, 0o700)
                os.chmod(inst_root / "profiles", 0o700)
                os.chmod(prof, 0o700)
            (inst_root / "install_id").write_text("root_install_id_23232323\n", encoding="utf-8")
            (prof / "install_id").write_text("wrong_profile_id_99999999\n", encoding="utf-8")
            if os.name != "nt":
                os.chmod(inst_root / "install_id", 0o600)

            st_bound = get_enrollment_status(state_dir, hermes_home=prof)
            self.assertEqual(st_bound.get("installId"), "root_install_id_23232323")
            self.assertFalse(config_path(state_dir).exists())

            # (c) Order 0b malformed explicit response -> EnrollmentError(code="GATEWAY_STATUS_MALFORMED"), 0 exchanges, 0 writes
            exchanges: List[Any] = []
            with self.assertRaises(EnrollmentError) as mal_err:
                enroll_with_pre_auth_key(
                    "hf_pre_23_mal",
                    state_dir=state_dir,
                    gateway_addr="127.0.0.1:18712",
                    hermes_home=prof,
                    allow_loopback_http_probe=True,
                    probe_status_fn=lambda _a: {"version": "1.0"},  # version-only malformed
                    http_json=lambda *a, **kw: exchanges.append(1),
                )
            self.assertEqual(mal_err.exception.code, "GATEWAY_STATUS_MALFORMED")
            self.assertEqual(len(exchanges), 0)
            self.assertFalse(config_path(state_dir).exists())

            # (d) Order 0a live mismatch -> EnrollmentError(code="GATEWAY_INSTALL_ID_MISMATCH"), 0 exchanges, 0 writes
            with self.assertRaises(EnrollmentError) as mis_err:
                enroll_with_pre_auth_key(
                    "hf_pre_23_mis",
                    state_dir=state_dir,
                    gateway_addr="127.0.0.1:18712",
                    hermes_home=prof,
                    allow_loopback_http_probe=True,
                    probe_status_fn=lambda _a: {"install_id": "other_live_id_88888888", "gateway_running": True},
                    http_json=lambda *a, **kw: exchanges.append(1),
                )
            self.assertEqual(mis_err.exception.code, "GATEWAY_INSTALL_ID_MISMATCH")
            self.assertEqual(len(exchanges), 0)
            self.assertFalse(config_path(state_dir).exists())

            # (e) Bound offline enrollment sends exact install_root install_id, 0 HTTP probes, adopts canonical CP ID & pins root
            seen_bodies: List[Dict[str, Any]] = []
            with mock.patch.object(state_mod, "probe_gateway_status_typed", side_effect=AssertionError("0 probes")):
                res = enroll_with_pre_auth_key(
                    "hf_pre_23_ok",
                    state_dir=state_dir,
                    hermes_home=prof,
                    allow_loopback_http_probe=False,
                    http_json=lambda _u, *, method="POST", body=None: (
                        seen_bodies.append(dict(body or {})),
                        {
                            "ok": True,
                            "instanceId": "inst_canon_23",
                            "popManifestB64": "bWFuaWZlc3Q=",
                            "rootPubKeyHex": "cc" * 32,
                        },
                    )[1],
                )
            self.assertTrue(res["ok"])
            self.assertEqual(res["instanceId"], "inst_canon_23")
            self.assertEqual(seen_bodies[0].get("install_id"), "root_install_id_23232323")
            self.assertEqual(load_config(state_dir)["root_pub_key_hex"], "cc" * 32)

            # (f) D04 strict DT-ID Orders 1, 3, 4, 6, 7 + HTTP 503 vs malformed + login/up probe/write counts
            # 1. Order 1: Preserved saved gateway_install_id MUST NOT be overwritten by a different bound-home local ID when HTTP disabled!
            sd_o1 = root / "state_order1"
            save_config(
                sd_o1,
                {
                    "instance_id": "inst_saved_o1",
                    "gateway_install_id": "saved_install_id_11111111",
                    "ed25519_seed_hex": "11" * 32,
                    "x25519_seed_hex": "22" * 32,
                    "hostname": "host-o1",
                },
            )
            ident_o1 = ensure_gateway_identity(
                sd_o1,
                allow_loopback_http_probe=False,
                hermes_home=prof,  # prof's root has root_install_id_23232323 != saved_install_id_11111111!
            )
            self.assertEqual(ident_o1["gateway_install_id"], "saved_install_id_11111111")

            # 2. Order 0b vs HTTP 503: real local HTTP 503 server MUST NOT raise GATEWAY_STATUS_MALFORMED!
            import http.server as _hs

            class _503Handler(_hs.BaseHTTPRequestHandler):
                def do_GET(self) -> None:
                    self.send_response(503)
                    self.send_header("Content-Length", "11")
                    self.end_headers()
                    self.wfile.write(b"unavailable")

                def log_message(self, *_a: Any) -> None:
                    pass

            srv_503 = _hs.HTTPServer(("127.0.0.1", 0), _503Handler)
            addr_503 = f"127.0.0.1:{srv_503.server_address[1]}"
            th_503 = threading.Thread(target=srv_503.serve_forever, daemon=True)
            th_503.start()
            try:
                sd_503 = root / "state_503"
                ident_503 = ensure_gateway_identity(
                    sd_503,
                    gateway_addr=addr_503,
                    allow_loopback_http_probe=True,
                    discovery_method="explicit",
                    hermes_home=prof,
                )
                # HTTP 503 -> unreachable -> Order 4 uses expressly bound install_root/install_id cleanly!
                self.assertEqual(ident_503["gateway_install_id"], "root_install_id_23232323")
            finally:
                srv_503.shutdown()
                srv_503.server_close()

            # 3. Order 3: gated_local_verified with FAILED probe (None -> unreachable) MUST NOT borrow local ID!
            sd_o3 = root / "state_o3_fail"
            ident_o3 = ensure_gateway_identity(
                sd_o3,
                gateway_addr="127.0.0.1:18712",
                allow_loopback_http_probe=True,
                discovery_method="gated_local_verified",
                hermes_home=prof,
                probe_status_fn=lambda _a: None,
            )
            self.assertIsNone(ident_o3.get("gateway_install_id"))

            # 4. Absent <install_root>/install_id (even with legacy gateway_state.json["install_id"]) is OMITTED in ensure_gateway_identity & `up` / `login`!
            absent_home = root / "absent_id_home"
            absent_home.mkdir()
            if os.name != "nt":
                os.chmod(absent_home, 0o700)
            (absent_home / "gateway_state.json").write_text(
                json.dumps({"install_id": "legacy_state_decoy_999999"}),
                encoding="utf-8",
            )
            if os.name != "nt":
                os.chmod(absent_home / "gateway_state.json", 0o600)
            sd_abs = root / "state_abs"
            ident_abs = ensure_gateway_identity(
                sd_abs,
                allow_loopback_http_probe=False,
                hermes_home=absent_home,
            )
            self.assertIsNone(ident_abs.get("gateway_install_id"))

            # 5. Actual `up` & `login` with typed discovery_result: 0 redundant HTTP probes & no independent default-home fallback!
            from hermes_flux_relay import cli as cli_mod

            sd_up = root / "state_up_d04"
            up_bodies: List[Dict[str, Any]] = []
            disc_gated = state_mod.GatewayDiscoveryResult(
                addr="127.0.0.1:18712",
                method="gated_local_verified",
                proof_source="gateway.pid",
                resolved_home=absent_home,
                install_id=None,
                auth_required=True,
                gateway_running=True,
                status_probe=state_mod.StatusProbeResult(
                    status="ok",
                    install_id_state="omitted",
                    auth_required=True,
                    gateway_running=True,
                ),
            )
            with (
                mock.patch.dict(os.environ, {}, clear=False),
                mock.patch.object(cli_mod, "_cli_discover_gateway", return_value=disc_gated),
                mock.patch.object(cli_mod, "revalidate_discovered_gateway", return_value=True),
                mock.patch.object(state_mod, "probe_gateway_status_typed", side_effect=AssertionError("0 redundant probes")),
            ):
                os.environ.pop("HERMES_HOME", None)
                os.environ.pop("HERMES_GATEWAY_ADDR", None)
                rc_up = run_cli(
                    ["--state-dir", str(sd_up), "up", "--auth-key-stdin", "--no-install-plugin"],
                    stdin=io.StringIO("hf_pre_d04_up\n"),
                    stdout=io.StringIO(),
                    http_json=lambda _u, *, method="POST", body=None, **_kw: (
                        up_bodies.append(dict(body or {})),
                        {"ok": True, "instanceId": "inst_d04_up", "popManifestB64": "AQID", "rootPubKeyHex": "dd" * 32},
                    )[1],
                )
            self.assertEqual(rc_up, 0)
            self.assertNotIn("install_id", up_bodies[0])

            # Actual `login` with unbound absent-ID gated discovery: 0 redundant probes & NO install_id leaked from default ~/.hermes!
            sd_lg = root / "state_login_d04"
            lg_tok_bodies: List[Dict[str, Any]] = []

            def _d04_login_http(url: str, *, method: str = "POST", body: Optional[Dict[str, Any]] = None, **_kw: Any) -> Dict[str, Any]:
                if url.endswith("/v1/oauth/authorize"):
                    redir = str((body or {}).get("redirect_uri") or "")
                    st_tok = str((body or {}).get("state") or "")

                    def _cb() -> None:
                        import urllib.request as _ur

                        with _ur.urlopen(f"{redir}?code=c_d04&state={st_tok}", timeout=3.0):
                            pass

                    threading.Thread(target=_cb, daemon=True).start()
                    return {"verifyUrl": "/pair?req=d04", "requestId": "req_d04"}
                lg_tok_bodies.append(dict(body or {}))
                return {"ok": True, "instanceId": "inst_d04_lg", "popManifestB64": "AQID", "rootPubKeyHex": "dd" * 32}

            with (
                mock.patch.dict(os.environ, {}, clear=False),
                mock.patch.object(cli_mod, "_cli_discover_gateway", return_value=disc_gated),
                mock.patch.object(cli_mod, "revalidate_discovered_gateway", return_value=True),
                mock.patch.object(state_mod, "probe_gateway_status_typed", side_effect=AssertionError("0 redundant probes")),
                mock.patch.object(cli_mod, "read_local_install_id", side_effect=AssertionError("login must not reopen default-home lookup")),
                mock.patch.object(cli_mod, "probe_gateway_install_id", side_effect=AssertionError("login must not re-probe")),
            ):
                os.environ.pop("HERMES_HOME", None)
                os.environ.pop("HERMES_GATEWAY_ADDR", None)
                rc_lg = run_cli(
                    ["--state-dir", str(sd_lg), "login", "--no-browser", "--timeout", "5"],
                    stdout=io.StringIO(),
                    http_json=_d04_login_http,
                )
            self.assertEqual(rc_lg, 0)
            self.assertNotIn("install_id", lg_tok_bodies[0])

    # VPS-F1 (P0): Stale dead isolated spawn-ledger row must NEVER poison live non-isolated daemon discovery
    def test_py_1c_vps_f1_stale_dead_isolated_ledger_never_poisons_live_non_isolated_daemon(self) -> None:
        disc_ev = _require_state_attr(self, "discover_gateway_with_evidence")
        ls_cls = _require_state_attr(self, "ListenerSocket")
        lp_cls = _require_state_attr(self, "LiveProcessInfo")

        now_ts = 1_700_000_100.0

        # 1. Exact VPS v1.0.7 & v1.1.2 scenarios:
        #    - Historical dead spawn-ledger row (`isolated: true`, dead PID 123064 / 123208) on 18707 / 18712
        #    - Live non-isolated `hermes gateway run` (`gateway_state.json` + `gateway.pid`, PID 180331 / 185043)
        #    - v1.1.2 also opens a secondary internal loopback port (43363) on the same live PID
        for ver, home_str, port, dead_pid, live_pid, extra_socks in (
            ("v1.0.7", "/mock_matrix/homes/v1.0.7", 18707, 123064, 180331, []),
            (
                "v1.1.2",
                "/mock_matrix/homes/v1.1.2",
                18712,
                123208,
                185043,
                [ls_cls("ipv4", "127.0.0.1", "127.0.0.1:43363", 43363, 185043, "socket:[43363]")],
            ),
        ):
            target_addr = f"127.0.0.1:{port}"
            ledger_bytes = json.dumps(
                [
                    {
                        "pid": dead_pid,
                        "purpose": "serve",
                        "host": "127.0.0.1",
                        "port": port,
                        "hermes_home": home_str,
                        "boot_id": "boot-vps-1",
                        "boot_start": 10.0,
                        "create_time": 1_699_900_000.0,
                        "isolated": True,
                        "registered_at": 1_699_900_001.0,
                    }
                ]
            ).encode("utf-8")
            gst_bytes = json.dumps(
                {
                    "pid": live_pid,
                    "start_time": 55500,
                    "pidns": "4026532534",
                    "updated_at": now_ts - 10.0,
                }
            ).encode("utf-8")
            gpid_bytes = json.dumps(
                {
                    "pid": live_pid,
                    "kind": "hermes-gateway",
                    "hermes_home": home_str,
                    "start_time": 55500,
                    "pidns": "4026532534",
                }
            ).encode("utf-8")
            # Also include a stale dead .webapp-isolated-owner.json to prove it never poisons or gets adopted
            stale_iso_owner = json.dumps({"pid": dead_pid + 1, "ct": 1111}).encode("utf-8")
            ops, _ = _make_fake_posix_ops(
                {
                    (): {"mode": stat.S_IFDIR | 0o700, "ino": 1, "logical_match": home_str},
                    ("spawn-ledger.json",): {"mode": stat.S_IFREG | 0o600, "ino": 2, "data": ledger_bytes},
                    ("gateway_state.json",): {"mode": stat.S_IFREG | 0o600, "ino": 3, "data": gst_bytes},
                    ("gateway.pid",): {"mode": stat.S_IFREG | 0o600, "ino": 4, "data": gpid_bytes},
                    (".webapp-isolated-owner.json",): {"mode": stat.S_IFREG | 0o600, "ino": 5, "data": stale_iso_owner},
                    ("config.yaml",): {"mode": stat.S_IFREG | 0o600, "ino": 6, "data": b"plugins:\n  isolation: in_process\n"},
                },
                root_path=home_str,
            )
            sock_list = [ls_cls("ipv4", "127.0.0.1", target_addr, port, live_pid, f"socket:[{port}]"), *extra_socks]
            insp = _MockOSInspector(
                listeners_seq=[sock_list, sock_list],
                processes={
                    dead_pid: lp_cls(pid=dead_pid, alive=False),
                    dead_pid + 1: lp_cls(pid=dead_pid + 1, alive=False),
                    live_pid: lp_cls(
                        pid=live_pid,
                        alive=True,
                        state="S",
                        argv=("hermes", "gateway", "run"),
                        uid=1000,
                        pidns="4026532534",
                        self_pidns="4026532534",
                        boot_id="boot-vps-1",
                        start_ticks=55500,
                        clk_tck=100,
                    ),
                },
                uid=1000,
            )
            probed: List[str] = []
            res = disc_ev(
                env={"HERMES_HOME": home_str},
                platform_name="linux",
                posix_ops=ops,
                os_inspector=insp,
                now=now_ts,
                proc_root=Path("/nonexistent-vps-f1-proc"),
                probe_status_fn=lambda a, ta=target_addr, p=probed: (
                    p.append(a),
                    {"auth_required": True, "gateway_running": True} if a == ta else None,
                )[1],
            )
            self.assertEqual(res.addr, target_addr, ver)
            self.assertEqual(res.method, "gated_local_verified", ver)
            self.assertNotIn("127.0.0.1:9119", probed, ver)

            # Verify REAL CLI `doctor` end-to-end (no mocked discovery!) reports ok=True and exit code 0
            # when a stale dead isolated spawn-ledger row coexists with a live non-isolated gateway daemon!
            with tempfile.TemporaryDirectory() as td_doc:
                doc_root = Path(td_doc).resolve()
                doc_home = doc_root / ver
                doc_home.mkdir()
                if os.name != "nt":
                    os.chmod(doc_home, 0o700)
                sd_doc = doc_root / "state"
                sd_doc.mkdir()
                (doc_home / "config.yaml").write_text("plugins:\n  isolation: in_process\n", encoding="utf-8")
                doc_ledger = json.loads(ledger_bytes.decode("utf-8"))
                doc_ledger[0]["hermes_home"] = str(doc_home)
                if not sys.platform.startswith("linux"):
                    doc_ledger[0]["boot_start"] = None
                    doc_ledger[0]["boot_id"] = None
                (doc_home / "spawn-ledger.json").write_text(json.dumps(doc_ledger), encoding="utf-8")
                live_st_val = 55500 if sys.platform.startswith("linux") else round(1_700_000_000.0 * 100.0)
                (doc_home / "gateway_state.json").write_text(
                    json.dumps({"pid": live_pid, "start_time": live_st_val, "pidns": "4026532534", "updated_at": time.time() - 5.0}),
                    encoding="utf-8",
                )
                (doc_home / "gateway.pid").write_text(
                    json.dumps({"pid": live_pid, "kind": "hermes-gateway", "hermes_home": str(doc_home), "start_time": live_st_val, "pidns": "4026532534"}),
                    encoding="utf-8",
                )
                if os.name != "nt":
                    for fn in ("config.yaml", "spawn-ledger.json", "gateway_state.json", "gateway.pid"):
                        os.chmod(doc_home / fn, 0o600)
                cur_sid_d = state_mod._read_win32_process_owner_sid(os.getpid()) if os.name == "nt" else None
                cur_uid_d = os.geteuid() if hasattr(os, "geteuid") else 1000
                doc_insp = _MockOSInspector(
                    listeners_seq=[sock_list, sock_list],
                    processes={
                        dead_pid: lp_cls(pid=dead_pid, alive=False),
                        live_pid: lp_cls(
                            pid=live_pid,
                            alive=True,
                            state="S",
                            argv=("hermes", "gateway", "run"),
                            uid=cur_uid_d,
                            owner_sid=cur_sid_d,
                            pidns="4026532534",
                            self_pidns="4026532534",
                            boot_id="boot-vps-1",
                            start_ticks=55500,
                            clk_tck=100,
                            create_time=1_700_000_000.0,
                        ),
                    },
                    uid=cur_uid_d,
                    owner_sid=cur_sid_d,
                )
                out_doc = io.StringIO()
                with (
                    mock.patch.dict(os.environ, {"HERMES_HOME": str(doc_home)}, clear=False),
                    mock.patch.object(state_mod, "_DefaultOSInspector", return_value=doc_insp),
                    mock.patch.object(
                        state_mod,
                        "probe_gateway_status_typed",
                        side_effect=lambda a, **_kw: state_mod.StatusProbeResult(
                            status="ok", install_id_state="omitted", auth_required=True, gateway_running=True
                        )
                        if a == target_addr
                        else state_mod.StatusProbeResult(status="unreachable", install_id_state="omitted"),
                    ),
                ):
                    os.environ.pop("HERMES_GATEWAY_ADDR", None)
                    rc_doc = run_cli(["--state-dir", str(sd_doc), "doctor", "--hermes-home", str(doc_home)], stdout=out_doc)
                self.assertEqual(rc_doc, 0, f"{ver}: {out_doc.getvalue()}")
                doc_json = json.loads(out_doc.getvalue())
                self.assertTrue(doc_json["ok"], ver)
                self.assertEqual(doc_json["checks"]["gateway_discovery"]["gatewayAddr"], target_addr, ver)

        # 2. Live birth-matched isolated spawn-ledger row MUST STILL fail closed (`DISCOVERY_ISOLATED_EXCLUDED`, 0 probes)
        #    under allow_isolated=False AND succeed under allow_isolated=True (standalone v0.22.5 preserved!)
        live_iso_home = "/mock_matrix/homes/v0.22.5"
        live_iso_pid = 176036
        iso_ledger = json.dumps(
            [
                {
                    "pid": live_iso_pid,
                    "purpose": "serve",
                    "host": "127.0.0.1",
                    "port": 18725,
                    "hermes_home": live_iso_home,
                    "boot_id": "boot-vps-1",
                    "boot_start": 20.0,
                    "create_time": 1_700_000_000.0,
                    "isolated": True,
                }
            ]
        ).encode("utf-8")
        ops_iso, _ = _make_fake_posix_ops(
            {
                (): {"mode": stat.S_IFDIR | 0o700, "ino": 1, "logical_match": live_iso_home},
                ("spawn-ledger.json",): {"mode": stat.S_IFREG | 0o600, "ino": 2, "data": iso_ledger},
                ("install_id",): {"mode": stat.S_IFREG | 0o600, "ino": 3, "data": b"inst_v0225_iso_1234\n"},
            },
            root_path=live_iso_home,
        )
        iso_socks = [ls_cls("ipv4", "127.0.0.1", "127.0.0.1:18725", 18725, live_iso_pid, "socket:[18725]")]
        iso_proc_map = {
            live_iso_pid: lp_cls(
                pid=live_iso_pid,
                alive=True,
                state="S",
                argv=("hermes", "serve", "--isolated"),
                uid=1000,
                pidns="4026532534",
                self_pidns="4026532534",
                boot_id="boot-vps-1",
                start_ticks=2000,
                clk_tck=100,
                create_time=1_700_000_000.0,
            )
        }
        probed_live_iso: List[str] = []
        with self.assertRaises(GatewayDiscoveryError) as live_iso_ctx:
            disc_ev(
                env={"HERMES_HOME": live_iso_home},
                platform_name="linux",
                posix_ops=ops_iso,
                os_inspector=_MockOSInspector(listeners_seq=[iso_socks, iso_socks], processes=iso_proc_map, uid=1000),
                proc_root=Path("/nonexistent-vps-f1-proc"),
                probe_status_fn=lambda a: (probed_live_iso.append(a), {"auth_required": True, "gateway_running": False})[1],
            )
        self.assertEqual(live_iso_ctx.exception.code, "DISCOVERY_ISOLATED_EXCLUDED")
        self.assertEqual(probed_live_iso, [])

        res_iso_opt = disc_ev(
            env={"HERMES_HOME": live_iso_home},
            allow_isolated=True,
            platform_name="linux",
            posix_ops=ops_iso,
            os_inspector=_MockOSInspector(listeners_seq=[iso_socks, iso_socks], processes=iso_proc_map, uid=1000),
            proc_root=Path("/nonexistent-vps-f1-proc"),
            probe_status_fn=lambda a: {
                "auth_required": True,
                "gateway_running": False,
                "install_id": "inst_v0225_iso_1234",
            }
            if a == "127.0.0.1:18725"
            else None,
        )
        self.assertEqual((res_iso_opt.addr, res_iso_opt.method), ("127.0.0.1:18725", "standalone_webapp_verified"))

        # 3. PID-less isolated row: fails closed alone, but yields to a live OS-verified non-isolated owner on same port!
        pidless_home = "/mock_matrix/homes/pidless"
        pidless_ledger = json.dumps(
            [{"purpose": "serve", "host": "127.0.0.1", "port": 18707, "hermes_home": pidless_home, "isolated": True}]
        ).encode("utf-8")
        ops_pl_only, _ = _make_fake_posix_ops(
            {
                (): {"mode": stat.S_IFDIR | 0o700, "ino": 1, "logical_match": pidless_home},
                ("spawn-ledger.json",): {"mode": stat.S_IFREG | 0o600, "ino": 2, "data": pidless_ledger},
            },
            root_path=pidless_home,
        )
        with self.assertRaises(GatewayDiscoveryError) as pl_ctx:
            disc_ev(
                env={"HERMES_HOME": pidless_home},
                platform_name="linux",
                posix_ops=ops_pl_only,
                os_inspector=_MockOSInspector(listeners_seq=[[], []], uid=1000),
                proc_root=Path("/nonexistent-vps-f1-proc"),
                probe_status_fn=lambda _a: {"auth_required": True, "gateway_running": True},
            )
        self.assertEqual(pl_ctx.exception.code, "DISCOVERY_ISOLATED_EXCLUDED")

        ops_pl_live, _ = _make_fake_posix_ops(
            {
                (): {"mode": stat.S_IFDIR | 0o700, "ino": 1, "logical_match": pidless_home},
                ("spawn-ledger.json",): {"mode": stat.S_IFREG | 0o600, "ino": 2, "data": pidless_ledger},
                ("gateway.pid",): {
                    "mode": stat.S_IFREG | 0o600,
                    "ino": 3,
                    "data": json.dumps({"pid": 180331, "kind": "hermes-gateway", "hermes_home": pidless_home, "start_time": 55500, "pidns": "4026532534"}).encode("utf-8"),
                },
            },
            root_path=pidless_home,
        )
        pl_socks = [ls_cls("ipv4", "127.0.0.1", "127.0.0.1:18707", 18707, 180331, "socket:[18707]")]
        res_pl_live = disc_ev(
            env={"HERMES_HOME": pidless_home},
            platform_name="linux",
            posix_ops=ops_pl_live,
            os_inspector=_MockOSInspector(
                listeners_seq=[pl_socks, pl_socks],
                processes={
                    180331: lp_cls(pid=180331, alive=True, state="S", argv=("hermes", "gateway", "run"), uid=1000, pidns="4026532534", self_pidns="4026532534", start_ticks=55500, clk_tck=100)
                },
                uid=1000,
            ),
            proc_root=Path("/nonexistent-vps-f1-proc"),
            probe_status_fn=lambda a: {"auth_required": True, "gateway_running": True} if a == "127.0.0.1:18707" else None,
        )
        self.assertEqual(res_pl_live.addr, "127.0.0.1:18707")

        # 4. R5-01 zero-probe controls: uncertain metadata (unreadable argv / unavailable pidns / OS read failure),
        #    secondary port exclusion, unrelated listener without scoped owner, competing listeners, same-PID
        #    non-isolated+isolated coexistence, and stale PID-only mismatched-birth socket non-join.
        for label, bad_live in (
            (
                "unreadable_argv",
                lp_cls(
                    pid=live_iso_pid,
                    alive=True,
                    state="S",
                    argv=None,
                    uid=1000,
                    pidns="4026532534",
                    self_pidns="4026532534",
                    boot_id="boot-vps-1",
                    start_ticks=2000,
                    clk_tck=100,
                ),
            ),
            (
                "unavailable_pidns",
                lp_cls(
                    pid=live_iso_pid,
                    alive=True,
                    state="S",
                    argv=("hermes", "serve", "--isolated"),
                    uid=1000,
                    pidns=None,
                    self_pidns="4026532534",
                    boot_id="boot-vps-1",
                    start_ticks=2000,
                    clk_tck=100,
                ),
            ),
            (
                "os_inspection_error",
                lp_cls(
                    pid=live_iso_pid,
                    alive=False,
                    inspection_error="proc_stat_failed",
                ),
            ),
        ):
            probed_unc: List[str] = []
            sec_socks = [
                ls_cls("ipv4", "127.0.0.1", "127.0.0.1:18725", 18725, live_iso_pid, "socket:[18725]"),
                ls_cls("ipv4", "127.0.0.1", "127.0.0.1:18726", 18726, live_iso_pid, "socket:[18726]"),
            ]
            with self.assertRaises(GatewayDiscoveryError, msg=label) as unc_ctx:
                disc_ev(
                    env={"HERMES_HOME": live_iso_home},
                    saved_cfg={"gateway_addr": "127.0.0.1:18726"},
                    extra_hints=["127.0.0.1:18726"],
                    platform_name="linux",
                    posix_ops=ops_iso,
                    os_inspector=_MockOSInspector(
                        listeners_seq=[sec_socks, sec_socks],
                        processes={live_iso_pid: bad_live},
                        uid=1000,
                    ),
                    proc_root=Path("/nonexistent-vps-f1-proc"),
                    probe_status_fn=lambda a, p=probed_unc: (p.append(a), {"gateway_running": True})[1],
                )
            self.assertEqual(unc_ctx.exception.code, "DISCOVERY_ISOLATED_EXCLUDED", label)
            self.assertEqual(probed_unc, [], label)

        # Stale isolated row + UNRELATED listener lacking a scoped non-isolated owner record -> 0 probes!
        probed_unrel: List[str] = []
        unrel_socks = [ls_cls("ipv4", "127.0.0.1", "127.0.0.1:18725", 18725, 77777, "socket:[77777]")]
        with self.assertRaises(GatewayDiscoveryError) as unrel_ctx:
            disc_ev(
                env={"HERMES_HOME": live_iso_home},
                platform_name="linux",
                posix_ops=ops_iso,
                os_inspector=_MockOSInspector(
                    listeners_seq=[unrel_socks, unrel_socks],
                    processes={
                        live_iso_pid: lp_cls(pid=live_iso_pid, alive=False),
                        77777: lp_cls(pid=77777, alive=True, state="S", argv=("nginx",), uid=1000, pidns="4026532534", self_pidns="4026532534", start_ticks=99999),
                    },
                    uid=1000,
                ),
                proc_root=Path("/nonexistent-vps-f1-proc"),
                probe_status_fn=lambda a: (probed_unrel.append(a), {"gateway_running": True})[1],
            )
        self.assertEqual(unrel_ctx.exception.code, "DISCOVERY_ISOLATED_EXCLUDED")
        self.assertEqual(probed_unrel, [])

        # Stale isolated row + TWO competing listeners on same port (verified non-isolated + rogue PID) -> NOT unique -> 0 probes!
        ops_comp, _ = _make_fake_posix_ops(
            {
                (): {"mode": stat.S_IFDIR | 0o700, "ino": 1, "logical_match": live_iso_home},
                ("spawn-ledger.json",): {"mode": stat.S_IFREG | 0o600, "ino": 2, "data": iso_ledger},
                ("gateway.pid",): {
                    "mode": stat.S_IFREG | 0o600,
                    "ino": 3,
                    "data": json.dumps({"pid": 180500, "kind": "hermes-gateway", "hermes_home": live_iso_home, "start_time": 66600, "pidns": "4026532534"}).encode("utf-8"),
                },
            },
            root_path=live_iso_home,
        )
        comp_socks = [
            ls_cls("ipv4", "127.0.0.1", "127.0.0.1:18725", 18725, 180500, "socket:[180500]"),
            ls_cls("ipv4", "127.0.0.1", "127.0.0.1:18725", 18725, 180501, "socket:[180501]"),
        ]
        probed_comp: List[str] = []
        with self.assertRaises(GatewayDiscoveryError) as comp_ctx:
            disc_ev(
                env={"HERMES_HOME": live_iso_home},
                platform_name="linux",
                posix_ops=ops_comp,
                os_inspector=_MockOSInspector(
                    listeners_seq=[comp_socks, comp_socks],
                    processes={
                        live_iso_pid: lp_cls(pid=live_iso_pid, alive=False),
                        180500: lp_cls(pid=180500, alive=True, state="S", argv=("hermes", "gateway", "run"), uid=1000, pidns="4026532534", self_pidns="4026532534", start_ticks=66600, clk_tck=100),
                        180501: lp_cls(pid=180501, alive=True, state="S", argv=("rogue",), uid=1000, pidns="4026532534", self_pidns="4026532534", start_ticks=66601, clk_tck=100),
                    },
                    uid=1000,
                ),
                proc_root=Path("/nonexistent-vps-f1-proc"),
                probe_status_fn=lambda a: (probed_comp.append(a), {"auth_required": True, "gateway_running": True})[1],
            )
        self.assertEqual(comp_ctx.exception.code, "DISCOVERY_ISOLATED_EXCLUDED")
        self.assertEqual(probed_comp, [])

        # Same PID carrying BOTH non-isolated gateway.pid AND live .webapp-isolated-owner.json -> blocked by default!
        ops_same_iso, _ = _make_fake_posix_ops(
            {
                (): {"mode": stat.S_IFDIR | 0o700, "ino": 1, "logical_match": live_iso_home},
                ("gateway.pid",): {
                    "mode": stat.S_IFREG | 0o600,
                    "ino": 2,
                    "data": json.dumps({"pid": 180600, "kind": "hermes-gateway", "hermes_home": live_iso_home, "start_time": 77700, "pidns": "4026532534"}).encode("utf-8"),
                },
                (".webapp-isolated-owner.json",): {
                    "mode": stat.S_IFREG | 0o600,
                    "ino": 3,
                    "data": json.dumps({"pid": 180600, "ct": 77700}).encode("utf-8"),
                },
            },
            root_path=live_iso_home,
        )
        same_iso_socks = [ls_cls("ipv4", "127.0.0.1", "127.0.0.1:18728", 18728, 180600, "socket:[180600]")]
        same_iso_procs = {
            180600: lp_cls(pid=180600, alive=True, state="S", argv=("hermes", "gateway", "run"), uid=1000, pidns="4026532534", self_pidns="4026532534", start_ticks=77700, clk_tck=100),
        }
        probed_same_iso: List[str] = []
        with self.assertRaises(GatewayDiscoveryError) as same_iso_ctx:
            disc_ev(
                env={"HERMES_HOME": live_iso_home},
                platform_name="linux",
                posix_ops=ops_same_iso,
                os_inspector=_MockOSInspector(listeners_seq=[same_iso_socks, same_iso_socks], processes=same_iso_procs, uid=1000),
                proc_root=Path("/nonexistent-vps-f1-proc"),
                probe_status_fn=lambda a: (probed_same_iso.append(a), {"auth_required": True, "gateway_running": True})[1],
            )
        self.assertEqual(same_iso_ctx.exception.code, "DISCOVERY_ISOLATED_EXCLUDED")
        self.assertEqual(probed_same_iso, [])

        # Recycled PID: old isolated ledger row has mismatched birth (conclusively_stale), while new verified
        # gateway.pid on the SAME recycled PID is verified_live non-isolated -> succeeds!
        ops_recycled, _ = _make_fake_posix_ops(
            {
                (): {"mode": stat.S_IFDIR | 0o700, "ino": 1, "logical_match": live_iso_home},
                ("spawn-ledger.json",): {"mode": stat.S_IFREG | 0o600, "ino": 2, "data": iso_ledger},
                ("gateway.pid",): {
                    "mode": stat.S_IFREG | 0o600,
                    "ino": 3,
                    "data": json.dumps({"pid": live_iso_pid, "kind": "hermes-gateway", "hermes_home": live_iso_home, "start_time": 99900, "pidns": "4026532534"}).encode("utf-8"),
                },
            },
            root_path=live_iso_home,
        )
        res_recycled = disc_ev(
            env={"HERMES_HOME": live_iso_home},
            platform_name="linux",
            posix_ops=ops_recycled,
            os_inspector=_MockOSInspector(
                listeners_seq=[iso_socks, iso_socks],
                processes={
                    live_iso_pid: lp_cls(
                        pid=live_iso_pid,
                        alive=True,
                        state="S",
                        argv=("hermes", "gateway", "run"),
                        uid=1000,
                        pidns="4026532534",
                        self_pidns="4026532534",
                        boot_id="boot-vps-1",
                        start_ticks=99900,
                        clk_tck=100,
                    )
                },
                uid=1000,
            ),
            proc_root=Path("/nonexistent-vps-f1-proc"),
            probe_status_fn=lambda a: {"auth_required": True, "gateway_running": True} if a == "127.0.0.1:18725" else None,
        )
        self.assertEqual((res_recycled.addr, res_recycled.method), ("127.0.0.1:18725", "gated_local_verified"))

        # Direct 4-state _classify_record_identity matrix (R5-01)
        classify_id = _require_state_attr(self, "_classify_record_identity")
        rec_cls = _require_state_attr(self, "_TrustedRuntimeRecord")
        fp_cls = _require_state_attr(self, "ProcessBirthFingerprint")
        sample_rec = rec_cls("spawn-ledger", 50, fp_cls("ledger_boot_seconds", 20.0, boot_id="boot-a"), "serve", pidns="ns1", isolated=True)
        win_rec = rec_cls("gateway.pid", 51, fp_cls("epoch_centiseconds", 170000000000), "gateway")
        insp_lin = _MockOSInspector(uid=1000)
        insp_win = _MockOSInspector(owner_sid="S-1-5-21-1")
        self.assertEqual(
            classify_id(sample_rec, lp_cls(pid=50, alive=True, state="S", argv=("hermes", "serve"), uid=1000, pidns="ns1", self_pidns="ns1", boot_id="boot-a", start_ticks=2000, clk_tck=100), insp_lin, "linux"),
            "verified_live",
        )
        self.assertEqual(classify_id(sample_rec, lp_cls(pid=50, alive=True), insp_lin, "linux", conflicting_pids={50}), "conflicting")
        self.assertEqual(classify_id(sample_rec, lp_cls(pid=50, alive=False, inspection_error="err"), insp_lin, "linux"), "unavailable")
        self.assertEqual(classify_id(sample_rec, lp_cls(pid=50, alive=False), insp_lin, "linux"), "conclusively_stale")
        self.assertEqual(
            classify_id(sample_rec, lp_cls(pid=50, alive=True, state="S", argv=("hermes", "serve"), uid=2000, pidns="ns1", self_pidns="ns1", boot_id="boot-a", start_ticks=2000), insp_lin, "linux"),
            "conclusively_stale",
        )
        self.assertEqual(
            classify_id(sample_rec, lp_cls(pid=50, alive=True, state="S", argv=("hermes", "serve"), uid=1000, pidns="ns2", self_pidns="ns1", boot_id="boot-a", start_ticks=2000), insp_lin, "linux"),
            "conclusively_stale",
        )
        self.assertEqual(
            classify_id(sample_rec, lp_cls(pid=50, alive=True, state="S", argv=("nginx",), uid=1000, pidns="ns1", self_pidns="ns1", boot_id="boot-a", start_ticks=2000), insp_lin, "linux"),
            "conclusively_stale",
        )
        self.assertEqual(
            classify_id(sample_rec, lp_cls(pid=50, alive=True, state="S", argv=("hermes", "serve"), uid=1000, pidns=None, self_pidns="ns1", boot_id="boot-a", start_ticks=9999), insp_lin, "linux"),
            "unavailable",
        )
        self.assertEqual(
            classify_id(sample_rec, lp_cls(pid=50, alive=True, state="S", argv=("hermes", "serve"), uid=1000, pidns=None, self_pidns="ns1", boot_id="boot-b", start_ticks=9999), insp_lin, "linux"),
            "conclusively_stale",
        )
        self.assertEqual(
            classify_id(sample_rec, lp_cls(pid=50, alive=True, state="S", argv=("hermes", "serve"), uid=None, pidns="ns1", self_pidns="ns1", boot_id="boot-a", start_ticks=2000), insp_lin, "linux"),
            "unavailable",
        )
        self.assertEqual(
            classify_id(win_rec, lp_cls(pid=51, alive=True, argv=("hermes", "gateway", "run"), owner_sid=None, create_time=1700000000.0), insp_win, "win32"),
            "unavailable",
        )
        self.assertEqual(
            classify_id(win_rec, lp_cls(pid=51, alive=True, argv=("hermes", "gateway", "run"), owner_sid="S-1-5-21-2", create_time=1700000000.0), insp_win, "win32"),
            "conclusively_stale",
        )
        self.assertEqual(
            classify_id(win_rec, lp_cls(pid=51, alive=True, argv=("hermes", "gateway", "run"), owner_sid="S-1-5-21-1", create_time=1700000000.0), insp_win, "win32"),
            "verified_live",
        )

    # VPS-F2 (P1) + R5-03 / R5-04 / R5-05: /proc/<pid>/environ raw-byte/bounded/O_NOFOLLOW filtering & scoped home 9119 hygiene
    def test_py_1c_vps_f2_proc_environ_filtering_and_scoped_home_no_9119_leak(self) -> None:
        disc_ev = _require_state_attr(self, "discover_gateway_with_evidence")
        read_proc_env = _require_state_attr(self, "_read_proc_effective_hermes_home")
        scan_proc = _require_state_attr(self, "_scan_proc_gateway_candidates_with_flags")
        is_non_def = _require_state_attr(self, "_is_non_default_scoped_home")
        max_env_bytes = _require_state_attr(self, "MAX_PROC_ENVIRON_BYTES")
        ls_cls = _require_state_attr(self, "ListenerSocket")
        lp_cls = _require_state_attr(self, "LiveProcessInfo")

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            proc_root = root / "proc"

            def _add_proc(pid: str, cmd: bytes, env_bytes: Optional[bytes] = None) -> Path:
                pdir = proc_root / pid
                pdir.mkdir(parents=True, exist_ok=True)
                (pdir / "cmdline").write_bytes(cmd)
                if env_bytes is not None:
                    (pdir / "environ").write_bytes(env_bytes)
                return pdir

            # 1. Production /prod_home/.hermes daemon on 18789 (HOME=/prod_home, no HERMES_HOME)
            _add_proc("637", b"hermes\x00serve\x00--port\x0018789\x00", b"HOME=/prod_home\x00PATH=/usr/bin\x00")
            # 2. Unreadable /proc/638/environ (simulated PermissionError) on 18790
            p638 = _add_proc("638", b"hermes\x00serve\x00--port\x0018790\x00", b"HOME=/prod_home\x00")
            # 3. Unattributable /proc/639/environ (no HOME/HERMES_HOME + empty/malformed entries) on 18791
            _add_proc("639", b"hermes\x00serve\x00--port\x0018791\x00", b"PATH=/usr/bin\x00=empty\x00noeq\x00\x00")
            # 4. Invalid relative HERMES_HOME in /proc/640/environ on 18792
            _add_proc("640", b"hermes\x00serve\x00--port\x0018792\x00", b"HERMES_HOME=rel/path\x00")
            # 5. Matching scoped v1.0.7 process on 18707 (using ~ expansion + unrelated opaque non-UTF-8 var, R5-04!)
            _add_proc(
                "641",
                b"hermes\x00serve\x00--port\x0018707\x00",
                b"OPAQUE=\xff\xfe\x80\x00BAD\xffKEY=\xff\x00HOME=/mock_matrix\x00HERMES_HOME=~/homes/v1.0.7\x00",
            )
            # 6. Process with HERMES_DATA_DIR_SUFFIX=-dev on default home
            p642 = _add_proc("642", b"hermes\x00serve\x00--port\x0018793\x00", b"HOME=/home/u\x00HERMES_DATA_DIR_SUFFIX=-dev\x00")
            # 7. Missing environ on 18794 (R5-05: MUST fail closed under supplied proc_root BOTH with and without OS join!)
            _add_proc("643", b"hermes\x00serve\x00--port\x0018794\x00", None)
            # 8. R5-04 non-UTF-8 path distinct from /mock_matrix/homes/v1.0.7 MUST NOT merge into /mock_matrix/homes/v1.0.7!
            p644 = _add_proc(
                "644",
                b"hermes\x00serve\x00--port\x0018795\x00",
                b"HERMES_HOME=/mock_matrix/homes/v1.0.7\xff\x00",
            )
            # 9. R5-04 non-UTF-8 key HERMES_HOME\xff must NOT match b"HERMES_HOME", plus non-UTF-8 HOME & suffix
            p645 = _add_proc(
                "645",
                b"hermes\x00serve\x00--port\x0018796\x00",
                b"HERMES_HOME\xff=/mock_matrix/homes/v1.0.7\x00HOME=/other\x00",
            )
            p646 = _add_proc("646", b"hermes\x00serve\x00--port\x0018797\x00", b"HERMES_HOME=\x00HOME=/work\xff\x00")
            p647 = _add_proc("647", b"hermes\x00serve\x00--port\x0018798\x00", b"HOME=/home/u\x00HERMES_DATA_DIR_SUFFIX=-dev\xff\x00")
            p648 = _add_proc("648", b"hermes\x00serve\x00--port\x0018799\x00", b"HERMES_HOME=/work=dir\x00")

            # Direct _read_proc_effective_hermes_home unit checks (R5-04)
            self.assertEqual(read_proc_env(p642, platform_name="linux"), ("/home/u/.hermes-dev", "ok"))
            self.assertEqual(read_proc_env(proc_root / "639", platform_name="linux"), (None, "unattributable"))
            self.assertEqual(read_proc_env(proc_root / "640", platform_name="linux"), (None, "unattributable"))
            self.assertEqual(read_proc_env(proc_root / "missing_pid", platform_name="linux"), (None, "missing"))
            self.assertEqual(read_proc_env(p644, platform_name="linux"), (None, "unattributable"))
            self.assertEqual(read_proc_env(p645, platform_name="linux"), ("/other/.hermes", "ok"))
            self.assertEqual(read_proc_env(p646, platform_name="linux"), (None, "unattributable"))
            self.assertEqual(read_proc_env(p647, platform_name="linux"), (None, "unattributable"))
            self.assertEqual(read_proc_env(p648, platform_name="linux"), ("/work=dir", "ok"))

            # R5-05 cap boundary check (exact MAX_PROC_ENVIRON_BYTES accepted, +1 byte rejected fail-closed!)
            prefix_hh = b"HERMES_HOME=/cap_ok\x00PAD="
            exact_cap = prefix_hh + (b"a" * (max_env_bytes - len(prefix_hh)))
            over_cap = exact_cap + b"b"
            self.assertEqual(len(exact_cap), max_env_bytes)
            self.assertEqual(len(over_cap), max_env_bytes + 1)
            p_cap_ok = _add_proc("650", b"hermes\x00serve\x00--port\x0018800\x00", exact_cap)
            p_cap_over = _add_proc("651", b"hermes\x00serve\x00--port\x0018801\x00", over_cap)
            self.assertEqual(read_proc_env(p_cap_ok, platform_name="linux"), ("/cap_ok", "ok"))
            self.assertEqual(read_proc_env(p_cap_over, platform_name="linux"), (None, "unreadable"))

            # R5-05 simulated PermissionError on both POSIX O_NOFOLLOW (os.open) and Windows fallback (os.lstat)
            orig_lstat = os.lstat
            orig_open = os.open
            orig_close = os.close
            p638_fds: Set[int] = set()
            lstat_seen: List[Path] = []

            def _mock_lstat_638_link(path: Any, *a: Any, **kw: Any) -> Any:
                p_obj = Path(path)
                lstat_seen.append(p_obj)
                if p_obj == p638 / "environ":
                    raise PermissionError(errno.EACCES, "Permission denied", str(p_obj))
                return orig_lstat(path, *a, **kw)

            def _mock_open_638(path: Any, flags: int, *a: Any, **kw: Any) -> int:
                dfd = kw.get("dir_fd")
                if dfd is not None and dfd in p638_fds and str(path) == "environ":
                    raise PermissionError(errno.EACCES, "Permission denied", str(p638 / "environ"))
                fd = orig_open(path, flags, *a, **kw)
                if dfd is None and Path(str(path)) == p638:
                    p638_fds.add(fd)
                return fd

            def _mock_close_638(fd: int) -> None:
                p638_fds.discard(fd)
                orig_close(fd)

            scoped_home = "/mock_matrix/homes/v1.0.7"
            ops_scoped, _ = _make_fake_posix_ops(
                {
                    (): {"mode": stat.S_IFDIR | 0o700, "ino": 1, "logical_match": scoped_home},
                    ("install_id",): {"mode": stat.S_IFREG | 0o600, "ino": 2, "data": b"inst_v107_scoped_1234\n"},
                },
                root_path=scoped_home,
            )

            with (
                mock.patch("os.lstat", side_effect=_mock_lstat_638_link),
                mock.patch("os.open", side_effect=_mock_open_638),
                mock.patch("os.close", side_effect=_mock_close_638),
            ):
                self.assertEqual(read_proc_env(p638, platform_name="linux"), (None, "unreadable"))
                if os.name == "nt":
                    self.assertIn(p638 / "environ", lstat_seen)

                # Scoped discovery for /mock_matrix/homes/v1.0.7 (WITHOUT OS join) MUST probe ONLY 127.0.0.1:18707
                # (0 probes to 18789/18790/18791/18792/18794[missing environ]/18795[non-UTF-8]/18796/18801[overflow]/9119!)
                probed_scoped: List[str] = []
                res_s = disc_ev(
                    env={"HERMES_HOME": scoped_home, "HOME": "/prod_home"},
                    platform_name="linux",
                    posix_ops=ops_scoped,
                    proc_root=proc_root,
                    os_inspector=_MockOSInspector(listeners_seq=[[], []], uid=1000),
                    probe_status_fn=lambda a: (
                        probed_scoped.append(a),
                        {"install_id": "inst_v107_scoped_1234", "gateway_running": True} if a == "127.0.0.1:18707" else None,
                    )[1],
                )
                self.assertEqual(res_s.addr, "127.0.0.1:18707")
                self.assertEqual(probed_scoped, ["127.0.0.1:18707"])
                for forbidden in (
                    "127.0.0.1:18789",
                    "127.0.0.1:18790",
                    "127.0.0.1:18791",
                    "127.0.0.1:18792",
                    "127.0.0.1:18794",
                    "127.0.0.1:18795",
                    "127.0.0.1:18796",
                    "127.0.0.1:18801",
                    "127.0.0.1:9119",
                ):
                    self.assertNotIn(forbidden, probed_scoped)

                # Even when scoped v1.0.7 has NO matching /proc or live daemon (stopped), 0 probes to 18789, 18794, 18795, or 9119!
                probed_stopped: List[str] = []
                with self.assertRaises(GatewayDiscoveryError):
                    disc_ev(
                        env={"HERMES_HOME": "/mock_matrix/homes/v1.0.7-stopped", "HOME": "/prod_home"},
                        platform_name="linux",
                        posix_ops=ops_scoped,
                        proc_root=proc_root,
                        os_inspector=_MockOSInspector(listeners_seq=[[], []], uid=1000),
                        probe_status_fn=lambda a: (probed_stopped.append(a), None)[1],
                    )
                self.assertEqual(probed_stopped, [])

                # Missing-environ entry (18794) suppressed BOTH without and with an OS join (R5-05)
                cands_no_join, _ = scan_proc(
                    proc_root=proc_root,
                    target_home=Path(scoped_home),
                    platform_name="linux",
                )
                self.assertEqual(cands_no_join, ["127.0.0.1:18707"])
                self.assertNotIn("127.0.0.1:18794", cands_no_join)
                self.assertNotIn("127.0.0.1:18795", cands_no_join)

                # Default home filters out other HERMES_HOME (18707) and missing environ (18794) while keeping /prod_home/.hermes (18789)
                cands_def, _ = scan_proc(
                    proc_root=proc_root,
                    target_home=Path("/prod_home/.hermes"),
                    platform_name="linux",
                )
                self.assertEqual(cands_def, ["127.0.0.1:18789"])

                cands_empty_target, _ = scan_proc(
                    proc_root=proc_root,
                    target_home=Path(""),
                    platform_name="linux",
                )
                self.assertEqual(cands_empty_target, [])

            # Missing environ ALSO suppressed when a verified OS join exists (R5-05 parity with join)
            ops_joined_s, _ = _make_fake_posix_ops(
                {
                    (): {"mode": stat.S_IFDIR | 0o700, "ino": 1, "logical_match": scoped_home},
                    ("gateway.pid",): {
                        "mode": stat.S_IFREG | 0o600,
                        "ino": 2,
                        "data": json.dumps({"pid": 9101, "kind": "hermes-gateway", "hermes_home": scoped_home, "start_time": 4200, "pidns": "4026532534"}).encode("utf-8"),
                    },
                },
                root_path=scoped_home,
            )
            join_socks = [ls_cls("ipv4", "127.0.0.1", "127.0.0.1:18707", 18707, 9101, "socket:[9101]")]
            probed_joined_s: List[str] = []
            res_joined_s = disc_ev(
                env={"HERMES_HOME": scoped_home, "HOME": "/prod_home"},
                platform_name="linux",
                posix_ops=ops_joined_s,
                proc_root=proc_root,
                os_inspector=_MockOSInspector(
                    listeners_seq=[join_socks, join_socks],
                    processes={
                        9101: lp_cls(pid=9101, alive=True, state="S", argv=("hermes", "gateway", "run"), uid=1000, pidns="4026532534", self_pidns="4026532534", start_ticks=4200)
                    },
                    uid=1000,
                ),
                probe_status_fn=lambda a: (
                    probed_joined_s.append(a),
                    {"auth_required": True, "gateway_running": True} if a == "127.0.0.1:18707" else None,
                )[1],
            )
            self.assertEqual(res_joined_s.addr, "127.0.0.1:18707")
            self.assertEqual(probed_joined_s, ["127.0.0.1:18707"])

            # R5-05 fallback lstat symlink & reparse-point rejection controls (simulated on Windows/fallback)
            if os.name == "nt":
                with mock.patch(
                    "os.lstat",
                    side_effect=lambda p, *a, **kw: types.SimpleNamespace(st_mode=stat.S_IFLNK | 0o777, st_file_attributes=0)
                    if Path(p) == p642 / "environ"
                    else orig_lstat(p, *a, **kw),
                ):
                    self.assertEqual(read_proc_env(p642, platform_name="linux"), (None, "unreadable"))
                with mock.patch(
                    "os.lstat",
                    side_effect=lambda p, *a, **kw: types.SimpleNamespace(st_mode=stat.S_IFDIR | 0o700, st_file_attributes=0x0400)
                    if Path(p) == p642
                    else orig_lstat(p, *a, **kw),
                ):
                    self.assertEqual(read_proc_env(p642, platform_name="linux"), (None, "unreadable"))

            # R5-05 POSIX handle-pinned proc_ops (O_DIRECTORY | O_NOFOLLOW + dir_fd + cap/cap+1 + balanced fds!)
            def _make_fake_proc_ops(
                *,
                dir_mode: int = stat.S_IFDIR | 0o555,
                file_mode: int = stat.S_IFREG | 0o400,
                data: bytes = b"HERMES_HOME=/posix_ok\x00",
                dir_err: Optional[OSError] = None,
                file_err: Optional[OSError] = None,
                read_err: Optional[OSError] = None,
            ) -> Tuple[Dict[str, Any], Dict[str, Any]]:
                tr: Dict[str, Any] = {"opened": [], "closed": [], "open_calls": []}
                pos = {"off": 0}

                def _open(path: str, flags: int, dir_fd: Optional[int] = None) -> int:
                    tr["open_calls"].append((path, flags, dir_fd))
                    if dir_fd is None:
                        if dir_err is not None:
                            raise dir_err
                        tr["opened"].append(10)
                        return 10
                    if file_err is not None:
                        raise file_err
                    tr["opened"].append(11)
                    return 11

                def _fstat(fd: int) -> Any:
                    return types.SimpleNamespace(st_mode=dir_mode if fd == 10 else file_mode)

                def _read(fd: int, n: int) -> bytes:
                    if read_err is not None:
                        raise read_err
                    chunk = data[pos["off"] : pos["off"] + min(n, 7)]
                    pos["off"] += len(chunk)
                    return chunk

                def _close(fd: int) -> None:
                    tr["closed"].append(fd)

                return {"open": _open, "fstat": _fstat, "read": _read, "close": _close}, tr

            # Exact cap (22 bytes) accepted with dir_fd and balanced fds
            ok_ops, ok_tr = _make_fake_proc_ops(data=b"HERMES_HOME=/posix_ok\x00")
            self.assertEqual(read_proc_env(Path("/proc/99"), platform_name="linux", max_bytes=22, proc_ops=ok_ops), ("/posix_ok", "ok"))
            self.assertEqual(sorted(ok_tr["opened"]), sorted(ok_tr["closed"]))
            self.assertEqual(ok_tr["open_calls"][1][0], "environ")
            self.assertEqual(ok_tr["open_calls"][1][2], 10)
            # Overflow cap+1 (23 bytes with max_bytes=22) rejected fail-closed with balanced fds
            ov_ops, ov_tr = _make_fake_proc_ops(data=b"HERMES_HOME=/posix_ok\x00X")
            self.assertEqual(read_proc_env(Path("/proc/99"), platform_name="linux", max_bytes=22, proc_ops=ov_ops), (None, "unreadable"))
            self.assertEqual(sorted(ov_tr["opened"]), sorted(ov_tr["closed"]))
            # ELOOP (O_NOFOLLOW symlink), EACCES, ENOENT, non-dir, non-reg, read OSError -> all balanced fds!
            for label_p, kw_p, exp_st in (
                ("dir_enoent", {"dir_err": FileNotFoundError(errno.ENOENT, "missing")}, "missing"),
                ("dir_eloop", {"dir_err": OSError(errno.ELOOP, "symlink")}, "unreadable"),
                ("dir_notdir", {"dir_mode": stat.S_IFREG | 0o400}, "unreadable"),
                ("file_enoent", {"file_err": FileNotFoundError(errno.ENOENT, "missing")}, "missing"),
                ("file_eloop", {"file_err": OSError(errno.ELOOP, "symlink")}, "unreadable"),
                ("file_eacces", {"file_err": PermissionError(errno.EACCES, "denied")}, "unreadable"),
                ("file_notreg", {"file_mode": stat.S_IFIFO | 0o400}, "unreadable"),
                ("read_eio", {"read_err": OSError(errno.EIO, "io")}, "unreadable"),
            ):
                f_ops, f_tr = _make_fake_proc_ops(**kw_p)
                self.assertEqual(read_proc_env(Path("/proc/99"), platform_name="linux", proc_ops=f_ops), (None, exp_st), label_p)
                self.assertEqual(sorted(f_tr["opened"]), sorted(f_tr["closed"]), label_p)

            # R5-03: Independent supplied HOME map (caller Path.home() != supplied HOME!), explicit CLI --hermes-home
            # without HERMES_HOME env var, active profile override, and independently configured 9119 preserved.
            with mock.patch("pathlib.Path.home", return_value=Path("/home/test")):
                self.assertEqual(
                    state_mod._platform_default_hermes_home({"HOME": "/target"}, platform_name="linux"),
                    Path("/target") / ".hermes",
                )
                self.assertEqual(
                    state_mod._platform_default_hermes_home({"HOME": "/target", "HERMES_DATA_DIR_SUFFIX": "-dev"}, platform_name="darwin"),
                    Path("/target") / ".hermes-dev",
                )
                self.assertFalse(is_non_def(Path("/target/.hermes"), {"HOME": "/target"}, "linux"))
                self.assertTrue(is_non_def(Path("/target/other"), {"HOME": "/target"}, "linux"))
                self.assertFalse(is_non_def(Path("/target/.hermes-dev"), {"HOME": "/target", "HERMES_DATA_DIR_SUFFIX": "-dev"}, "darwin"))
                self.assertFalse(is_non_def(Path("C:\\Users\\alice\\AppData\\Local\\hermes"), {"USERPROFILE": "C:\\Users\\alice"}, "win32"))
                self.assertTrue(is_non_def(Path("C:\\Other\\hermes"), {"LOCALAPPDATA": "C:\\Users\\u\\AppData\\Local"}, "win32"))
                self.assertFalse(is_non_def(Path("C:\\Users\\u\\AppData\\Local\\hermes"), {"LOCALAPPDATA": "C:\\Users\\u\\AppData\\Local"}, "win32"))

                # Genuine default home under supplied HOME=/target -> 9119 fallback still works!
                ops_def, _ = _make_fake_posix_ops(
                    {(): {"mode": stat.S_IFDIR | 0o700, "ino": 1, "logical_match": "/target/.hermes"}},
                    root_path="/target/.hermes",
                )
                probed_def: List[str] = []
                res_def = disc_ev(
                    hermes_home=Path("/target/.hermes"),
                    env={"HOME": "/target"},
                    platform_name="linux",
                    posix_ops=ops_def,
                    proc_root=root / "noproc",
                    os_inspector=_MockOSInspector(listeners_seq=[[], []], uid=1000),
                    probe_status_fn=lambda a: (
                        probed_def.append(a),
                        {"gateway_running": True} if a == "127.0.0.1:9119" else None,
                    )[1],
                )
                self.assertEqual(res_def.addr, "127.0.0.1:9119")
                self.assertEqual(probed_def, ["127.0.0.1:9119"])

                # Non-default explicit hermes_home=/target/other (HERMES_HOME unset) -> 0 probes to 9119 in BOTH entry points!
                ops_other, _ = _make_fake_posix_ops(
                    {(): {"mode": stat.S_IFDIR | 0o700, "ino": 1, "logical_match": "/target/other"}},
                    root_path="/target/other",
                )
                self.assertEqual(
                    collect_gateway_candidates(
                        hermes_home=Path("/target/other"),
                        env={"HOME": "/target"},
                        platform_name="linux",
                        posix_ops=ops_other,
                        proc_root=root / "noproc",
                    ),
                    [],
                )
                probed_other: List[str] = []
                with self.assertRaises(GatewayDiscoveryError):
                    disc_ev(
                        hermes_home=Path("/target/other"),
                        env={"HOME": "/target"},
                        platform_name="linux",
                        posix_ops=ops_other,
                        proc_root=root / "noproc",
                        os_inspector=_MockOSInspector(listeners_seq=[[], []], uid=1000),
                        probe_status_fn=lambda a: (probed_other.append(a), {"gateway_running": True})[1],
                    )
                self.assertEqual(probed_other, [])

                # Independently configured 9119 (saved_cfg) on non-default home IS preserved!
                res_cfg9119 = disc_ev(
                    hermes_home=Path("/target/other"),
                    saved_cfg={"gateway_addr": "127.0.0.1:9119"},
                    env={"HOME": "/target"},
                    platform_name="linux",
                    posix_ops=ops_other,
                    proc_root=root / "noproc",
                    os_inspector=_MockOSInspector(listeners_seq=[[], []], uid=1000),
                    probe_status_fn=lambda a: {"gateway_running": True} if a == "127.0.0.1:9119" else None,
                )
                self.assertEqual(res_cfg9119.addr, "127.0.0.1:9119")

            # R5-03 active profile override via hermes_constants (hermes_home=None, HERMES_HOME unset) -> suppresses 9119!
            hc_prof = types.ModuleType("hermes_constants")
            hc_prof.get_hermes_home_override = lambda: "/target/profiles/work"  # type: ignore[attr-defined]
            hc_prof.get_hermes_home = lambda: Path("/target/profiles/work")  # type: ignore[attr-defined]
            ops_prof, _ = _make_fake_posix_ops(
                {(): {"mode": stat.S_IFDIR | 0o700, "ino": 1, "logical_match": "/target/profiles/work"}},
                root_path="/target/profiles/work",
            )
            with (
                mock.patch.dict(sys.modules, {"hermes_constants": hc_prof}),
                mock.patch.dict(os.environ, {}, clear=False),
            ):
                os.environ.pop("HERMES_HOME", None)
                os.environ.pop("HERMES_GATEWAY_ADDR", None)
                self.assertEqual(
                    collect_gateway_candidates(
                        platform_name="linux",
                        posix_ops=ops_prof,
                        proc_root=root / "noproc",
                    ),
                    [],
                )
                probed_prof: List[str] = []
                with self.assertRaises(GatewayDiscoveryError):
                    disc_ev(
                        platform_name="linux",
                        posix_ops=ops_prof,
                        proc_root=root / "noproc",
                        os_inspector=_MockOSInspector(listeners_seq=[[], []], uid=1000),
                        probe_status_fn=lambda a: (probed_prof.append(a), {"gateway_running": True})[1],
                    )
                self.assertEqual(probed_prof, [])

            # R5-03 argument-only CLI `doctor --hermes-home <empty-profile>` with HERMES_HOME UNSET -> 0 probes to 9119, exit 1!
            empty_prof = root / "empty-profile"
            empty_prof.mkdir()
            if os.name != "nt":
                os.chmod(empty_prof, 0o700)
            sd_arg = root / "state-arg-only"
            sd_arg.mkdir()
            out_arg = io.StringIO()
            probed_cli_arg: List[str] = []
            with (
                mock.patch.dict(os.environ, {}, clear=False),
                mock.patch.object(state_mod, "_DefaultOSInspector", return_value=_MockOSInspector(listeners_seq=[[], []])),
                mock.patch.object(
                    state_mod,
                    "probe_gateway_status_typed",
                    side_effect=lambda a, **_kw: (
                        probed_cli_arg.append(a),
                        state_mod.StatusProbeResult(status="ok", install_id_state="omitted", gateway_running=True),
                    )[1],
                ),
            ):
                os.environ.pop("HERMES_HOME", None)
                os.environ.pop("HERMES_GATEWAY_ADDR", None)
                rc_arg = run_cli(["--state-dir", str(sd_arg), "doctor", "--hermes-home", str(empty_prof)], stdout=out_arg)
            self.assertEqual(rc_arg, 1, out_arg.getvalue())
            self.assertEqual(probed_cli_arg, [])
            arg_json = json.loads(out_arg.getvalue())
            self.assertFalse(arg_json["ok"])
            self.assertFalse(arg_json["checks"]["gateway_discovery"]["ok"])

    def test_py_1c_cross_os_ffi_and_inspector_branches(self) -> None:
        """Cross-platform unit coverage of OS parsers, DefaultOSInspector & mocked WinDLL/CDLL FFI."""
        import ctypes as _ct

        inspector_cls = _require_state_attr(self, "_DefaultOSInspector")
        parse_tcp = _require_state_attr(self, "_parse_proc_net_tcp_text")
        parse_stat = _require_state_attr(self, "_parse_linux_proc_stat")
        parse_lsof = _require_state_attr(self, "_parse_lsof_listen_output")
        parse_win = _require_state_attr(self, "_parse_windows_tcp_table_buffer")
        collect_linux = _require_state_attr(self, "_collect_linux_tcp_listeners")
        collect_mac = _require_state_attr(self, "_collect_macos_tcp_listeners")
        collect_win = _require_state_attr(self, "_collect_windows_tcp_listeners")
        make_win_ops = _require_state_attr(self, "_make_default_win32_trust_ops")
        win_sid_fn = _require_state_attr(self, "_read_win32_process_owner_sid")
        win_ct_fn = _require_state_attr(self, "_read_win32_process_create_time")
        darwin_ct_fn = _require_state_attr(self, "_read_darwin_process_create_time")

        # 1. Parser edge cases (proc/net/tcp, stat, lsof, Windows TCP buffers)
        bad_tcp = (
            "sl local_address rem_address st tx rx tr tm retrnsmt uid timeout inode\n"
            "short line\n"
            "0: 0100007F:4918 00000000:0000 01 0:0 0:0 0 1000 0 111\n"
            "1: NO_COLON 00000000:0000 0A 0:0 0:0 0 1000 0 112\n"
            "2: 0100007F:ZZZZ 00000000:0000 0A 0:0 0:0 0 1000 0 113\n"
            "3: 0100007F:0000 00000000:0000 0A 0:0 0:0 0 1000 0 114\n"
            "4: 0200007F:4918 00000000:0000 0A 0:0 0:0 0 1000 0 115\n"
            "5: ZZZZ007F:4918 00000000:0000 0A 0:0 0:0 0 1000 0 116\n"
            "6: 00000000:4918 00000000:0000 0A 0:0 0:0 0 1000 0 notnum\n"
            "7: 0100007F:4918 00000000:0000 0A 0:0 0:0 0 1000 0 999\n"
        )
        self.assertEqual(len(parse_tcp(bad_tcp, is_ipv6=False, byteorder="big")), 0)
        self.assertEqual(len(parse_tcp(bad_tcp, is_ipv6=False, byteorder="little")), 1)
        bad_tcp6 = (
            "sl local_address rem_address st tx rx tr tm retrnsmt uid timeout inode\n"
            "0: 00000000000000000000000000000002:4918 0:0 0A 0:0 0:0 0 1000 0 500\n"
            "1: SHORT:4918 0:0 0A 0:0 0:0 0 1000 0 501\n"
            "2: 00000000000000000000000001000000:4918 0:0 0A 0:0 0:0 0 1000 0 502\n"
        )
        self.assertEqual(len(parse_tcp(bad_tcp6, is_ipv6=True, byteorder="little")), 1)
        self.assertEqual(len(parse_tcp(bad_tcp6, is_ipv6=True, byteorder="big")), 0)

        self.assertIsNone(parse_stat("123 (a) S 1 2"))
        self.assertIsNone(parse_stat("123 (a) S " + " ".join(["0"] * 18) + " notint"))
        self.assertIsNone(parse_stat("123 (a) S " + " ".join(["0"] * 18) + " 0"))

        lsof_edges = (
            "\n"
            "pbad\n"
            "p500\n"
            "f3\n"
            "tUNIX\n"
            "n/tmp/sock\n"
            "f4\n"
            "tIPv4\n"
            "n127.0.0.1:18712->127.0.0.1:50000\n"
            "f5\n"
            "tIPv4\n"
            "nnocolon\n"
            "f6\n"
            "tIPv4\n"
            "n127.0.0.1:badport\n"
            "f7\n"
            "tIPv4\n"
            "n127.0.0.1:0\n"
            "f8\n"
            "tIPv6\n"
            "n*:18715\n"
            "f9\n"
            "tIPv6\n"
            "n[fe80::1]:18716\n"
            "f10\n"
            "tIPv4\n"
            "n127.0.0.1:18717\n"
        )
        lsof_parsed = parse_lsof(lsof_edges)
        self.assertEqual([(r.family, r.bind_addr, r.port) for r in lsof_parsed], [("ipv6", "::", 18715), ("ipv4", "127.0.0.1", 18717)])

        self.assertEqual(parse_win(b"12", is_ipv6=False), [])
        self.assertEqual(parse_win(struct.pack("<I", 5) + b"\x00" * 10, is_ipv6=False), [])
        # Non-listen state + zero port + IPv4 wildcard + IPv6 wildcard + bad IPv6
        pnet = socket.htons(18720)
        buf4_mix = (
            struct.pack("<I", 3)
            + struct.pack("<IIIIII", 5, 0, pnet, 0, 0, 100)  # not LISTEN
            + struct.pack("<IIIIII", 2, 0, 0, 0, 0, 101)  # port 0
            + struct.pack("<IIIIII", 2, 0, pnet, 0, 0, 102)  # 0.0.0.0 LISTEN
        )
        self.assertEqual([r.pid for r in parse_win(buf4_mix, is_ipv6=False)], [102])
        buf6_mix = (
            struct.pack("<I", 3)
            + (b"\x00" * 16) + struct.pack("<II", 0, pnet) + (b"\x00" * 24) + struct.pack("<II", 2, 201)
            + (b"\xfe\x80" + b"\x00" * 14) + struct.pack("<II", 0, pnet) + (b"\x00" * 24) + struct.pack("<II", 2, 202)
            + (b"\x00" * 16) + struct.pack("<II", 0, pnet) + (b"\x00" * 24) + struct.pack("<II", 5, 203)
        )
        self.assertEqual([r.pid for r in parse_win(buf6_mix, is_ipv6=True)], [201])
        self.assertEqual(parse_win(struct.pack("<I", 2) + b"\x00" * 10, is_ipv6=True), [])

        # _collect_linux_tcp_listeners edge cases + _collect_macos_tcp_listeners success & rc!=0
        self.assertIsNone(collect_linux(proc_root=Path("/definitely/nonexistent/proc_1c")))
        with tempfile.TemporaryDirectory() as td:
            pr = Path(td) / "proc"
            pr.mkdir()
            self.assertIsNone(collect_linux(proc_root=pr))  # missing /proc/net/tcp
            (pr / "net").mkdir()
            (pr / "net" / "tcp").write_text("sl local rem st\n", encoding="utf-8")
            self.assertEqual(collect_linux(proc_root=pr), [])  # empty listeners
            (pr / "net" / "tcp").write_text(
                "sl local_address rem_address st tx rx tr tm retrnsmt uid timeout inode\n"
                "0: 0100007F:4918 00000000:0000 0A 0:0 0:0 0 1000 0 10001\n",
                encoding="utf-8",
            )
            with mock.patch("os.readlink", side_effect=OSError("no self ns")):
                self.assertIsNone(collect_linux(proc_root=pr))

        self.assertIsNone(collect_mac(run_fn=lambda *a, **kw: types.SimpleNamespace(returncode=1, stdout="")))
        self.assertEqual(
            len(collect_mac(run_fn=lambda *a, **kw: types.SimpleNamespace(returncode=0, stdout="p99\nf3\ntIPv4\nn127.0.0.1:18712\n")) or []),
            1,
        )

        # 2. _DefaultOSInspector across linux (fake proc_root), darwin (mocked), and unknown OS
        with tempfile.TemporaryDirectory() as td:
            pr = Path(td) / "proc"
            (pr / "net").mkdir(parents=True)
            (pr / "net" / "tcp").write_text("sl local rem st\n", encoding="utf-8")
            (pr / "sys" / "kernel" / "random").mkdir(parents=True)
            (pr / "sys" / "kernel" / "random" / "boot_id").write_text("boot-linux-1\n", encoding="utf-8")
            (pr / "stat").write_text("cpu 0 0 0 0\nbtime 1700000000\n", encoding="utf-8")
            (pr / "4242").mkdir(parents=True)
            (pr / "4242" / "stat").write_text(
                "4242 (hermes) S " + " ".join(["0"] * 18) + " 12345 0 0\n",
                encoding="utf-8",
            )
            (pr / "4242" / "cmdline").write_bytes(b"hermes\x00gateway\x00run\x00")
            lin_insp = inspector_cls(proc_root=pr, platform_name="linux")
            self.assertEqual(lin_insp.collect_listeners(), [])
            with mock.patch("os.readlink", return_value="pid:[4026532534]"):
                li = lin_insp.inspect_process(4242)
                self.assertTrue(li.alive)
                self.assertEqual((li.boot_id, li.start_ticks, li.pidns), ("boot-linux-1", 12345, "4026532534"))
            # Dead/invalid PIDs & OS read-failure inspection_error preservation (R5-01)
            self.assertFalse(lin_insp.inspect_process(-1).alive)
            dead_li = lin_insp.inspect_process(99999)
            self.assertFalse(dead_li.alive)
            self.assertIsNone(dead_li.inspection_error)
            with mock.patch("os.stat", side_effect=PermissionError(errno.EACCES, "denied")):
                err_li = lin_insp.inspect_process(4242)
                self.assertEqual(err_li.inspection_error, "proc_stat_failed")
            with mock.patch.object(Path, "read_text", side_effect=PermissionError(errno.EACCES, "denied")):
                err_st = lin_insp.inspect_process(4242)
                self.assertEqual(err_st.inspection_error, "proc_stat_unreadable")
            with mock.patch.object(Path, "read_bytes", side_effect=PermissionError(errno.EACCES, "denied")):
                with mock.patch("os.readlink", return_value="pid:[4026532534]"):
                    unr_cmd = lin_insp.inspect_process(4242)
                    self.assertTrue(unr_cmd.alive)
                    self.assertIsNone(unr_cmd.argv)
            with mock.patch("os.readlink", side_effect=PermissionError(errno.EACCES, "denied")):
                unr_ns = lin_insp.inspect_process(4242)
                self.assertTrue(unr_ns.alive)
                self.assertIsNone(unr_ns.pidns)
            (pr / "4243").mkdir()
            (pr / "4243" / "stat").write_text("bad stat line", encoding="utf-8")
            self.assertEqual(lin_insp.inspect_process(4243).inspection_error, "proc_stat_unparseable")

        dar_insp = inspector_cls(platform_name="darwin")
        with (
            mock.patch.object(state_mod, "_query_darwin_pid_liveness", return_value=("alive", None)),
            mock.patch.object(state_mod, "_read_pid_cmdline", return_value=["hermes", "serve"]),
            mock.patch.object(state_mod, "_run_darwin_ps", return_value="501"),
            mock.patch.object(state_mod, "_read_darwin_process_create_time", return_value=1700000000.5),
            mock.patch.object(state_mod, "_collect_macos_tcp_listeners", return_value=[]),
        ):
            self.assertEqual(dar_insp.collect_listeners(), [])
            di = dar_insp.inspect_process(777)
            self.assertTrue(di.alive)
            self.assertEqual((di.uid, di.create_time), (501, 1700000000.5))
        with mock.patch.object(state_mod, "_query_darwin_pid_liveness", return_value=("dead", None)):
            di_dead = dar_insp.inspect_process(777)
            self.assertFalse(di_dead.alive)
            self.assertIsNone(di_dead.inspection_error)
        with mock.patch.object(state_mod, "_query_darwin_pid_liveness", return_value=("error", "darwin_ps_exec_failed")):
            di_err = dar_insp.inspect_process(777)
            self.assertFalse(di_err.alive)
            self.assertEqual(di_err.inspection_error, "darwin_ps_exec_failed")

        win_insp = inspector_cls(platform_name="win32")
        with (
            mock.patch.object(state_mod, "_query_win32_pid_liveness", return_value=("alive", None)),
            mock.patch.object(state_mod, "_read_pid_cmdline", return_value=["hermes", "gateway", "run"]),
            mock.patch.object(state_mod, "_read_win32_process_owner_sid", return_value="S-1-5-21-7"),
            mock.patch.object(state_mod, "_read_win32_process_create_time", return_value=1700000000.25),
        ):
            wi = win_insp.inspect_process(888)
            self.assertTrue(wi.alive)
            self.assertEqual((wi.owner_sid, wi.create_time), ("S-1-5-21-7", 1700000000.25))
        with mock.patch.object(state_mod, "_query_win32_pid_liveness", return_value=("dead", None)):
            wi_dead = win_insp.inspect_process(888)
            self.assertFalse(wi_dead.alive)
            self.assertIsNone(wi_dead.inspection_error)
        with mock.patch.object(state_mod, "_query_win32_pid_liveness", return_value=("error", "win32_open_process_access_denied")):
            wi_err = win_insp.inspect_process(888)
            self.assertFalse(wi_err.alive)
            self.assertEqual(wi_err.inspection_error, "win32_open_process_access_denied")

        unk_insp = inspector_cls(platform_name="plan9")
        self.assertIsNone(unk_insp.collect_listeners())
        self.assertFalse(unk_insp.inspect_process(123).alive)

        # 3. Cross-platform mocked WinDLL & CDLL tests (executes on Ubuntu Linux CI too!)
        sid_buf = _ct.create_unicode_buffer("S-1-5-21-9999")
        sid_addr = _ct.addressof(sid_buf)
        token_sid_holder = _ct.c_void_p(sid_addr)
        ace_buf = bytearray(16)
        ace_buf[0] = 0  # ACCESS_ALLOWED_ACE_TYPE
        struct.pack_into("<I", ace_buf, 4, 0x001F01FF)
        ace_raw = (_ct.c_char * 16).from_buffer(ace_buf)
        ace_addr = _ct.addressof(ace_raw)

        class _FakeFn:
            def __init__(self, fn: Callable[..., Any]) -> None:
                self._fn = fn
                self.argtypes: Any = None
                self.restype: Any = None

            def __call__(self, *args: Any) -> Any:
                return self._fn(*args)

        sec_mode = {"rc": 0, "null_dacl": False, "bad_acl_info": False, "bad_ace": False}
        read_fail = {"v": False}
        create_mode = {"fail": False, "last_err": 0}
        table_calls = {"n": 0}

        def _mk_fake_windll(name: str, use_last_error: bool = False) -> Any:  # noqa: ARG001
            ns = types.SimpleNamespace()
            if name == "kernel32":
                def _create_file_w(*_a: Any) -> int:
                    if create_mode["fail"]:
                        create_mode["last_err"] = 5  # ERROR_ACCESS_DENIED
                        return int(state_mod._WIN_INVALID_HANDLE_VALUE)
                    create_mode["last_err"] = 0
                    return 42

                ns.CreateFileW = _FakeFn(_create_file_w)
                ns.GetFileInformationByHandle = _FakeFn(
                    lambda _h, ref: (
                        setattr(ref._obj, "dwFileAttributes", 0x10),
                        setattr(ref._obj, "dwVolumeSerialNumber", 1),
                        setattr(ref._obj, "nFileIndexHigh", 2),
                        setattr(ref._obj, "nFileIndexLow", 3),
                        setattr(ref._obj, "nFileSizeHigh", 0),
                        setattr(ref._obj, "nFileSizeLow", 4),
                        1,
                    )[-1]
                )
                ns.ReadFile = _FakeFn(
                    lambda _h, buf, _n, out_n, _ov: 0
                    if read_fail["v"]
                    else (_ct.memmove(buf, b"test", 4), setattr(out_n._obj, "value", 4), 1)[-1]
                )
                ns.CloseHandle = _FakeFn(lambda _h: 1)
                ns.LocalFree = _FakeFn(lambda _p: 0)
                ns.GetCurrentProcess = _FakeFn(lambda: 11)
                ns.OpenProcess = _FakeFn(lambda _acc, _inh, pid: 0 if pid == 99999 else 22)
                ns.GetProcessTimes = _FakeFn(
                    lambda _h, ct, _et, _kt, _ut: (
                        ct.__setitem__(0, 0xD53E8000),
                        ct.__setitem__(1, 0x01D985C1),
                        1,
                    )[-1]
                )
            elif name == "advapi32":
                ns.OpenProcessToken = _FakeFn(lambda _p, _acc, out: (setattr(out._obj, "value", 33), 1)[-1])

                def _get_tok(_th: Any, _cls: int, buf: Any, _sz: int, needed: Any) -> int:
                    if buf is None:
                        needed._obj.value = _ct.sizeof(_ct.c_void_p) + 8
                        return 0
                    _ct.memmove(buf, _ct.byref(token_sid_holder), _ct.sizeof(_ct.c_void_p))
                    return 1

                ns.GetTokenInformation = _FakeFn(_get_tok)
                ns.ConvertSidToStringSidW = _FakeFn(
                    lambda s_ptr, out: (setattr(out._obj, "value", sid_addr if s_ptr else 0), 1 if s_ptr else 0)[-1]
                )

                def _get_sec(_h: Any, _t: int, _inf: int, own: Any, _g: Any, dacl: Any, _s: Any, sd: Any) -> int:
                    if sec_mode["rc"] != 0:
                        return sec_mode["rc"]
                    own._obj.value = sid_addr
                    dacl._obj.value = 0 if sec_mode["null_dacl"] else 777
                    sd._obj.value = 888
                    return 0

                ns.GetSecurityInfo = _FakeFn(_get_sec)
                ns.GetAclInformation = _FakeFn(
                    lambda _d, info, _sz, _cls: 0 if sec_mode["bad_acl_info"] else (info._obj.__setitem__(0, 1), 1)[-1]
                )
                ns.GetAce = _FakeFn(
                    lambda _d, _i, out: 0 if sec_mode["bad_ace"] else (setattr(out._obj, "value", ace_addr), 1)[-1]
                )
            elif name == "iphlpapi":
                def _get_tbl(buf: Any, sz: Any, _ord: int, af: int, _cls: int, _res: int) -> int:
                    table_calls["n"] += 1
                    payload = buf4_mix if af == 2 else buf6_mix
                    if buf is None or sz._obj.value < len(payload):
                        sz._obj.value = len(payload)
                        return 122
                    _ct.memmove(buf, payload, len(payload))
                    sz._obj.value = len(payload)
                    return 0

                ns.GetExtendedTcpTable = _FakeFn(_get_tbl)
            return ns

        with (
            mock.patch.object(state_mod.ctypes, "WinDLL", _mk_fake_windll, create=True),
            mock.patch.object(state_mod.ctypes, "get_last_error", lambda: create_mode["last_err"], create=True),
        ):
            ops = make_win_ops()
            self.assertEqual(ops["current_user_sid"](), "S-1-5-21-9999")
            h_v, h_err = ops["create_file"]("C:\\dummy", True, False)
            self.assertEqual((h_v, h_err), (42, 0))
            create_mode["fail"] = True
            h_fail, h_fail_err = ops["create_file"]("C:\\dummy", True, False)
            self.assertEqual((h_fail, h_fail_err), (int(state_mod._WIN_INVALID_HANDLE_VALUE), 5))
            create_mode["fail"] = False
            self.assertEqual(ops["get_file_info"](h_v)["identity"], (1, 2, 3))
            self.assertEqual(ops["read_handle"](h_v, 16), b"test")
            read_fail["v"] = True
            with self.assertRaises(OSError):
                ops["read_handle"](h_v, 16)
            read_fail["v"] = False
            self.assertEqual(ops["get_security_info"](h_v)[0], 0)
            sec_mode["null_dacl"] = True
            self.assertIsNone(ops["get_security_info"](h_v)[2])
            sec_mode["null_dacl"] = False
            sec_mode["bad_acl_info"] = True
            self.assertEqual(ops["get_security_info"](h_v)[0], 1)
            sec_mode["bad_acl_info"] = False
            sec_mode["bad_ace"] = True
            self.assertEqual(ops["get_security_info"](h_v)[0], 1)
            sec_mode["bad_ace"] = False
            sec_mode["rc"] = 5
            self.assertEqual(ops["get_security_info"](h_v)[0], 5)
            sec_mode["rc"] = 0
            self.assertTrue(ops["close_handle"](h_v))
            ops["local_free"](888)
            self.assertEqual(win_sid_fn(1234), "S-1-5-21-9999")
            self.assertIsNone(win_sid_fn(99999))
            self.assertIsNotNone(win_ct_fn(1234))
            self.assertIsNone(win_ct_fn(99999))
            self.assertEqual(len(collect_win() or []), 2)

        # Unavailable WinDLL returns empty/None cleanly
        with mock.patch.object(state_mod.ctypes, "WinDLL", None, create=True):
            self.assertEqual(make_win_ops(), {})
            self.assertIsNone(win_sid_fn(1234))
            self.assertIsNone(win_ct_fn(1234))
            self.assertIsNone(collect_win())

        # Mocked Darwin CDLL sysctl path (executes on Windows & Linux CI!)
        def _mk_fake_cdll(_path: str) -> Any:
            def _sysctl(_mib: Any, _n: int, buf: Any, sz: Any, _np: Any, _nl: int) -> int:
                raw = struct.pack("<qq", 1700000000, 500000)
                _ct.memmove(buf, raw, 16)
                sz._obj.value = 16
                return 0

            return types.SimpleNamespace(sysctl=_FakeFn(_sysctl))

        with mock.patch.object(state_mod.ctypes, "CDLL", _mk_fake_cdll):
            self.assertAlmostEqual(darwin_ct_fn(1234) or 0.0, 1700000000.5)
        with mock.patch.object(state_mod.ctypes, "CDLL", side_effect=OSError("no dylib")):
            self.assertIsNone(darwin_ct_fn(1234))

        # CI-3a regression: global subprocess.Popen monkeypatch (e.g. HotProc(cmd, env=None) in test_plugin_l3_lifecycle.py)
        # MUST NOT crash macOS OS inspection helpers (`_run_system_command`, `_collect_macos_tcp_listeners`, `_run_darwin_ps`)!
        run_sys_cmd = _require_state_attr(self, "_run_system_command")

        class _StrictHotProc:
            def __init__(self, cmd: Any, env: Any = None) -> None:  # noqa: ARG002
                raise AssertionError("_StrictHotProc must not be invoked by _run_system_command")

        with mock.patch.object(subprocess, "Popen", side_effect=_StrictHotProc):
            # 1. Successful real command completes without touching monkeypatched subprocess.Popen
            cp = run_sys_cmd([sys.executable, "-c", "print('hotproc_immune')"], timeout=5.0)
            self.assertEqual(cp.returncode, 0)
            self.assertEqual(cp.stdout.strip(), "hotproc_immune")
            # 2. Timeout path kills child and re-raises TimeoutExpired cleanly
            with self.assertRaises(subprocess.TimeoutExpired):
                run_sys_cmd([sys.executable, "-c", "import time; time.sleep(5)"], timeout=0.05)
            # 3. Direct _collect_macos_tcp_listeners & _run_darwin_ps never raise TypeError under HotProc
            res_lsof = collect_mac()
            self.assertTrue(res_lsof is None or isinstance(res_lsof, list))
            res_ps = state_mod._run_darwin_ps(os.getpid(), "uid")
            self.assertTrue(res_ps is None or isinstance(res_ps, str))
        # Normal unpatched subprocess.run path also executes cleanly
        cp_norm = run_sys_cmd([sys.executable, "-c", "print('normal_ok')"], timeout=5.0)
        self.assertEqual((cp_norm.returncode, cp_norm.stdout.strip()), (0, "normal_ok"))

    def test_py_1c_trusted_reader_revalidation_and_lifecycle_edge_branches(self) -> None:
        """Exhaustive error-branch coverage for trusted readers, revalidation, CLI & lifecycle hooks."""
        read_posix = _require_state_attr(self, "_read_trusted_local_bytes_posix")
        read_win = _require_state_attr(self, "_read_trusted_local_bytes_windows")
        decomp_fn = _require_state_attr(self, "decompose_hermes_home_layout")
        reval_fn = _require_state_attr(self, "revalidate_discovered_gateway")
        verify_birth = _require_state_attr(self, "verify_process_birth")
        is_hermes = _require_state_attr(self, "_pid_is_hermes_process")
        webapp_hint = _require_state_attr(self, "_extract_webapp_config_hint")
        probe_typed = _require_state_attr(self, "probe_gateway_status_typed")
        disc_cls = _require_state_attr(self, "GatewayDiscoveryResult")
        snap_cls = _require_state_attr(self, "ListenerOwnerSnapshot")
        ls_cls = _require_state_attr(self, "ListenerSocket")
        lp_cls = _require_state_attr(self, "LiveProcessInfo")
        fp_cls = _require_state_attr(self, "ProcessBirthFingerprint")

        from hermes_flux_relay import cli as cli_mod

        # 1. decompose_hermes_home_layout edge cases
        self.assertEqual(decomp_fn("", platform_name="linux")[1], "empty_path")
        self.assertEqual(decomp_fn("/a\x00b", platform_name="linux")[1], "null_byte_in_path")
        self.assertEqual(decomp_fn("/../etc", platform_name="linux")[1], "ambiguous_pardir_traversal")
        self.assertEqual(
            decomp_fn("/a/b/../c", platform_name="linux", lstat_fn=lambda _p: (_ for _ in ()).throw(OSError("no")))[1],
            "ambiguous_pardir_traversal",
        )

        # 2. POSIX trusted reader error branches
        self.assertEqual(read_posix(Path("/r"), ("..",)).status, "unsafe")
        p_miss, _ = _make_fake_posix_ops({})
        self.assertEqual(read_posix(Path("/r"), ("a.json",), posix_ops=p_miss).status, "missing")
        p_rerr, _ = _make_fake_posix_ops({(): {"mode": stat.S_IFDIR | 0o700, "raise_errno": errno.EACCES}})
        self.assertEqual(read_posix(Path("/r"), ("a.json",), posix_ops=p_rerr).status, "unsafe")
        p_notdir, _ = _make_fake_posix_ops({(): {"mode": stat.S_IFREG | 0o600}})
        self.assertEqual(read_posix(Path("/r"), ("a.json",), posix_ops=p_notdir).status, "unsafe")
        p_rmode, _ = _make_fake_posix_ops({(): {"mode": stat.S_IFDIR | 0o777}})
        self.assertEqual(read_posix(Path("/r"), ("a.json",), posix_ops=p_rmode).status, "unsafe")
        p_ruid, _ = _make_fake_posix_ops({(): {"mode": stat.S_IFDIR | 0o700, "uid": 2000}})
        self.assertEqual(read_posix(Path("/r"), ("a.json",), posix_ops=p_ruid).status, "unsafe")
        p_dmiss, _ = _make_fake_posix_ops({(): {"mode": stat.S_IFDIR | 0o700}})
        self.assertEqual(read_posix(Path("/r"), ("sub", "a.json"), posix_ops=p_dmiss).status, "missing")
        p_dnotdir, _ = _make_fake_posix_ops({(): {"mode": stat.S_IFDIR | 0o700}, ("sub",): {"mode": stat.S_IFREG | 0o600}})
        self.assertEqual(read_posix(Path("/r"), ("sub", "a.json"), posix_ops=p_dnotdir).status, "unsafe")
        p_dmode, _ = _make_fake_posix_ops({(): {"mode": stat.S_IFDIR | 0o700}, ("sub",): {"mode": stat.S_IFDIR | 0o775}})
        self.assertEqual(read_posix(Path("/r"), ("sub", "a.json"), posix_ops=p_dmode).status, "unsafe")
        p_duid, _ = _make_fake_posix_ops({(): {"mode": stat.S_IFDIR | 0o700}, ("sub",): {"mode": stat.S_IFDIR | 0o700, "uid": 2000}})
        self.assertEqual(read_posix(Path("/r"), ("sub", "a.json"), posix_ops=p_duid).status, "unsafe")
        p_lerr, _ = _make_fake_posix_ops(
            {(): {"mode": stat.S_IFDIR | 0o700}, ("a.json",): {"mode": stat.S_IFREG | 0o600, "raise_errno": errno.EACCES}}
        )
        self.assertEqual(read_posix(Path("/r"), ("a.json",), posix_ops=p_lerr).status, "unsafe")
        p_luid, _ = _make_fake_posix_ops(
            {(): {"mode": stat.S_IFDIR | 0o700}, ("a.json",): {"mode": stat.S_IFREG | 0o600, "uid": 2000}}
        )
        self.assertEqual(read_posix(Path("/r"), ("a.json",), posix_ops=p_luid).status, "unsafe")

        # 3. Windows trusted reader error branches
        self.assertEqual(read_win(Path("C:\\r"), ("..",), win_ops={}).status, "unsafe")
        self.assertEqual(read_win(Path("C:\\r"), ("a.json",), win_ops={}).status, "unsafe")
        w_miss, _ = _make_fake_win_ops({})
        self.assertEqual(read_win(Path("C:\\r"), ("a.json",), win_ops=w_miss).status, "missing")
        w_rnotdir, _ = _make_fake_win_ops({"C:\\r": {"is_dir": False, "identity": (1, 0, 1)}})
        self.assertEqual(read_win(Path("C:\\r"), ("a.json",), win_ops=w_rnotdir).status, "unsafe")
        w_dmiss, _ = _make_fake_win_ops({"C:\\r": {"is_dir": True, "identity": (1, 0, 1)}})
        self.assertEqual(read_win(Path("C:\\r"), ("sub", "a.json"), win_ops=w_dmiss).status, "missing")
        w_dnotdir, _ = _make_fake_win_ops(
            {"C:\\r": {"is_dir": True, "identity": (1, 0, 1)}, "C:\\r\\sub": {"is_dir": False, "identity": (1, 0, 2)}}
        )
        self.assertEqual(read_win(Path("C:\\r"), ("sub", "a.json"), win_ops=w_dnotdir).status, "unsafe")
        w_lmiss, _ = _make_fake_win_ops({"C:\\r": {"is_dir": True, "identity": (1, 0, 1)}})
        self.assertEqual(read_win(Path("C:\\r"), ("a.json",), win_ops=w_lmiss).status, "missing")
        w_ldir, _ = _make_fake_win_ops(
            {"C:\\r": {"is_dir": True, "identity": (1, 0, 1)}, "C:\\r\\a.json": {"is_dir": True, "identity": (1, 0, 2)}}
        )
        self.assertEqual(read_win(Path("C:\\r"), ("a.json",), win_ops=w_ldir).status, "unsafe")
        w_null_dacl, _ = _make_fake_win_ops(
            {"C:\\r": {"is_dir": True, "identity": (1, 0, 1), "dacl": None}}
        )
        self.assertEqual(read_win(Path("C:\\r"), ("a.json",), win_ops=w_null_dacl).status, "unsafe")
        w_bad_own, _ = _make_fake_win_ops(
            {"C:\\r": {"is_dir": True, "identity": (1, 0, 1), "owner_sid": "S-1-5-21-9999"}}
        )
        self.assertEqual(read_win(Path("C:\\r"), ("a.json",), win_ops=w_bad_own).status, "unsafe")
        w_rfail, _ = _make_fake_win_ops(
            {"C:\\r": {"is_dir": True, "identity": (1, 0, 1)}, "C:\\r\\a.json": {"is_dir": False, "identity": (1, 0, 2), "fail_read": True}}
        )
        self.assertEqual(read_win(Path("C:\\r"), ("a.json",), win_ops=w_rfail).status, "unsafe")

        # 4. verify_process_birth, _pid_is_hermes_process, _extract_webapp_config_hint, collect_gateway_candidates
        self.assertFalse(verify_birth(fp_cls("linux_ticks", 0), lp_cls(pid=1, alive=True, start_ticks=1)))
        self.assertFalse(verify_birth(fp_cls("linux_ticks", 100), lp_cls(pid=1, alive=True, start_ticks=None)))
        self.assertFalse(verify_birth(fp_cls("epoch_centiseconds", 100), lp_cls(pid=1, alive=True, create_time=None)))
        self.assertFalse(verify_birth(fp_cls("ledger_boot_seconds", 1.0, boot_id="b1"), lp_cls(pid=1, alive=True, boot_id="b1", start_ticks=None)))
        self.assertFalse(verify_birth(fp_cls("ledger_epoch_seconds", 1.0), lp_cls(pid=1, alive=True, create_time=None)))
        self.assertFalse(verify_birth(fp_cls("unknown_kind", 1.0), lp_cls(pid=1, alive=True)))  # type: ignore[arg-type]

        self.assertFalse(is_hermes([]))
        self.assertFalse(is_hermes(["   "]))
        self.assertFalse(is_hermes(["python", "-m", "http.server"]))
        self.assertTrue(is_hermes(["python", "-m", "hermes_cli.main"]))

        p_web_dis, _ = _make_fake_posix_ops(
            {(): {"mode": stat.S_IFDIR | 0o700}, ("config.yaml",): {"mode": stat.S_IFREG | 0o600, "data": b"webapp:\n  enabled: false\n  port: 18712\n"}}
        )
        self.assertIsNone(webapp_hint(Path("/r"), platform_name="linux", posix_ops=p_web_dis))
        p_web_pub, _ = _make_fake_posix_ops(
            {(): {"mode": stat.S_IFDIR | 0o700}, ("config.yaml",): {"mode": stat.S_IFREG | 0o600, "data": b"webapp:\n  enabled: true\n  public_url: http://127.0.0.1:18799\n"}}
        )
        self.assertEqual(webapp_hint(Path("/r"), platform_name="linux", posix_ops=p_web_pub), "127.0.0.1:18799")

        # collect_gateway_candidates Phase A (verified_live joined ONLY, stale birth NOT joined!) + saved_cfg + env port (R5-01)
        with tempfile.TemporaryDirectory() as td:
            h = Path(td) / "hermes"
            h.mkdir()
            (h / "gateway.pid").write_text(json.dumps({"pid": 888, "start_time": 12345}), encoding="utf-8")
            (h / "gateway_state.json").write_text(
                json.dumps({"pid": 889, "start_time": 99999, "updated_at": time.time() - 5.0}),
                encoding="utf-8",
            )
            if os.name != "nt":
                os.chmod(h, 0o700)
                os.chmod(h / "gateway.pid", 0o600)
                os.chmod(h / "gateway_state.json", 0o600)
            cands_pa = collect_gateway_candidates(
                hermes_home=h,
                saved_cfg={"gateway_addr": "127.0.0.1:18740"},
                env={"HERMES_DASHBOARD_PORT": "18741"},
                proc_root=Path(td) / "noproc",
                os_inspector=_MockOSInspector(
                    listeners_seq=[
                        [
                            ls_cls("ipv4", "127.0.0.1", "127.0.0.1:18739", 18739, 888, None),
                            ls_cls("ipv4", "127.0.0.1", "127.0.0.1:18738", 18738, 889, None),
                        ]
                    ],
                    processes={
                        888: lp_cls(
                            pid=888,
                            alive=True,
                            state="S",
                            argv=("hermes", "gateway", "run"),
                            uid=1000,
                            owner_sid="S-1-5-21-1000",
                            pidns="1",
                            self_pidns="1",
                            start_ticks=12345,
                            create_time=123.45,
                        ),
                        889: lp_cls(
                            pid=889,
                            alive=True,
                            state="S",
                            argv=("hermes", "gateway", "run"),
                            uid=1000,
                            owner_sid="S-1-5-21-1000",
                            pidns="1",
                            self_pidns="1",
                            start_ticks=11111,
                            create_time=111.11,
                        ),
                    },
                ),
            )
            self.assertIn("127.0.0.1:18739", cands_pa)
            self.assertNotIn("127.0.0.1:18738", cands_pa)
            self.assertIn("127.0.0.1:18740", cands_pa)
            self.assertIn("127.0.0.1:18741", cands_pa)

        # 5. revalidate_discovered_gateway Windows no-socket-id status continuity bracket
        win_snap = snap_cls("ipv4", "127.0.0.1", "127.0.0.1:18712", 18712, frozenset({600}), frozenset(), ((600, None, 1700000000.0),))
        win_disc = disc_cls(
            addr="127.0.0.1:18712",
            method="gated_local_verified",
            proof_source="gateway.pid",
            install_id="expected_inst_id_1",
            owner_snapshot=win_snap,
            verified_pid=600,
            verified_birth=fp_cls("epoch_centiseconds", 170000000000),
        )
        ok_insp = lambda: _MockOSInspector(
            listeners_seq=[
                [ls_cls("ipv4", "127.0.0.1", "127.0.0.1:18712", 18712, 600, None)],
                [ls_cls("ipv4", "127.0.0.1", "127.0.0.1:18712", 18712, 600, None)],
            ],
            processes={600: lp_cls(pid=600, alive=True, create_time=1700000000.0)},
        )
        self.assertTrue(
            reval_fn(win_disc, os_inspector=ok_insp(), probe_status_fn=lambda _a: {"auth_required": True, "gateway_running": True})
        )
        self.assertFalse(reval_fn(win_disc, os_inspector=ok_insp(), probe_status_fn=lambda _a: None))
        self.assertFalse(
            reval_fn(win_disc, os_inspector=ok_insp(), probe_status_fn=lambda _a: {"auth_required": False, "gateway_running": True})
        )
        self.assertFalse(
            reval_fn(
                win_disc,
                os_inspector=ok_insp(),
                probe_status_fn=lambda _a: {"auth_required": True, "install_id": "other_id_999999", "gateway_running": True},
            )
        )
        drift_insp = _MockOSInspector(
            listeners_seq=[
                [ls_cls("ipv4", "127.0.0.1", "127.0.0.1:18712", 18712, 600, None)],
                [ls_cls("ipv4", "127.0.0.1", "127.0.0.1:18712", 18712, 601, None)],
            ],
            processes={600: lp_cls(pid=600, alive=True, create_time=1700000000.0), 601: lp_cls(pid=601, alive=True, create_time=1700000001.0)},
        )
        self.assertFalse(
            reval_fn(win_disc, os_inspector=drift_insp, probe_status_fn=lambda _a: {"auth_required": True, "gateway_running": True})
        )
        self.assertEqual(probe_typed("127.0.0.1:18712", probe_status_fn=lambda _a: (_ for _ in ()).throw(OSError("boom"))).status, "unreachable")

        # 6. _read_pid_from_file & lifecycle/CLI revalidation failure branches
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "bare.pid").write_text("4321\n", encoding="utf-8")
            (root / "jint.pid").write_text("   ", encoding="utf-8")
            (root / "bad.pid").write_text("{bad", encoding="utf-8")
            self.assertEqual(_read_pid_from_file(root / "bare.pid"), 4321)
            self.assertIsNone(_read_pid_from_file(root / "jint.pid"))
            self.assertIsNone(_read_pid_from_file(root / "bad.pid"))

            state_dir = root / "state"
            fake_bin = root / "sidecar"
            fake_bin.write_bytes(b"bin")
            cfg_en = {
                "instance_id": "inst_edge_1",
                "control_plane_url": "https://broker.hermesflux.com",
                "pop_manifest_b64": "AQID",
                "root_pub_key_hex": "aa" * 32,
                "ed25519_seed_hex": "11" * 32,
                "x25519_seed_hex": "22" * 32,
                "gateway_addr": "127.0.0.1:18707",
            }
            save_config(state_dir, cfg_en)
            mgr = SidecarLifecycleManager(popen_fn=lambda *a, **kw: None, watch_interval_sec=0)
            # Revalidation fail before config commit inside _start_sidecar_locked
            with (
                mock.patch.object(mgr, "_resolve_gateway_with_evidence", return_value=win_disc),
                mock.patch.object(hermes_flux_relay, "revalidate_discovered_gateway", return_value=False),
            ):
                with self.assertRaises(GatewayDiscoveryError):
                    mgr._start_sidecar_locked({"sidecar_bin": str(fake_bin)}, dict(cfg_en), state_dir)
            # Revalidation fail before spawn inside _start_sidecar_locked (same gateway_addr)
            with (
                mock.patch.object(mgr, "_resolve_gateway_with_evidence", return_value=win_disc),
                mock.patch.object(hermes_flux_relay, "revalidate_discovered_gateway", return_value=False),
            ):
                with self.assertRaises(GatewayDiscoveryError):
                    mgr._start_sidecar_locked({"sidecar_bin": str(fake_bin)}, dict(cfg_en, gateway_addr="127.0.0.1:18712"), state_dir)
            # reload_on_config_change precheck raises -> returns False cleanly
            mgr._startup_ctx = {"state_dir": str(state_dir), "sidecar_bin": str(fake_bin)}
            with mock.patch.object(mgr, "_resolve_gateway_with_evidence", side_effect=RuntimeError("transient")):
                self.assertFalse(mgr.reload_on_config_change())
            # up --start revalidation fail before launch
            with (
                mock.patch.object(cli_mod, "_cli_discover_gateway", return_value=win_disc),
                mock.patch.object(cli_mod, "revalidate_discovered_gateway", side_effect=[True, False]),
            ):
                with self.assertRaises(GatewayDiscoveryError):
                    run_cli(
                        ["--state-dir", str(state_dir), "up", "--auth-key-stdin", "--no-install-plugin", "--start", "--sidecar-bin", str(fake_bin)],
                        stdin=io.StringIO("hf_pre_up_start_fail\n"),
                        stdout=io.StringIO(),
                        http_json=lambda *a, **kw: {"ok": True, "instanceId": "inst_edge_1", "popManifestB64": "AQID", "rootPubKeyHex": "aa" * 32},
                    )

            # _try_upgrade_stale_sidecar revalidation failure returns False cleanly
            mgr_upg = SidecarLifecycleManager(popen_fn=lambda *a, **kw: None, watch_interval_sec=0, stale_upgrade_interval_sec=0.0)
            mgr_upg._running_stale_sidecar = True
            mgr_upg._startup_ctx = {"state_dir": str(state_dir), "sidecar_bin": str(fake_bin)}
            with (
                mock.patch("hermes_flux_relay.bootstrap.download_sidecar_with_fallback", return_value=fake_bin),
                mock.patch.object(mgr_upg, "_resolve_gateway_with_evidence", return_value=win_disc),
                mock.patch.object(hermes_flux_relay, "revalidate_discovered_gateway", return_value=False),
            ):
                self.assertFalse(mgr_upg._try_upgrade_stale_sidecar())

        # 7. Remaining env expansion, bound home, POSIX/Win32 trusted reader, scoped records & isolation stdlib branches
        expand_fn = state_mod._expand_hermes_home_from_env
        bound_fn = state_mod.resolve_bound_hermes_home
        self.assertIsNone(expand_fn("   ", {}, platform_name="linux"))
        self.assertIsNone(expand_fn("%NO_SUCH_VAR%\\h", {}, platform_name="win32"))
        self.assertIsNone(expand_fn("~/work", {}, platform_name="linux"))
        self.assertIsNone(bound_fn(explicit_home="   ", env={}, platform_name="linux"))
        hc_ov_only = types.ModuleType("hermes_constants")
        hc_ov_only.get_hermes_home_override = lambda: "/override-only"  # type: ignore[attr-defined]
        hc_ov_only.get_hermes_home = lambda: None  # type: ignore[attr-defined]
        with mock.patch.dict(sys.modules, {"hermes_constants": hc_ov_only}):
            self.assertEqual(bound_fn(platform_name="linux"), Path("/override-only"))
        with (
            mock.patch.dict(sys.modules, {"hermes_constants": None}),  # type: ignore[dict-item]
            mock.patch.dict(os.environ, {}, clear=False),
        ):
            os.environ.pop("HERMES_HOME", None)
            self.assertIsNotNone(bound_fn(active_host_bound=True, platform_name="linux"))

        with self.assertRaises(ValueError):
            validate_loopback_gateway_addr("127.0.0.1:abc")

        from pathlib import PurePosixPath

        self.assertEqual(decomp_fn("/a/./b", platform_name="linux")[0].logical_target_dir, PurePosixPath("/a/b"))  # type: ignore[union-attr]
        self.assertEqual(decomp_fn("profiles/only", platform_name="linux")[1], "unsupported_profile_layout")

        # POSIX: dir EACCES, logical_dir_unverifiable, streaming oversize
        p_derr, _ = _make_fake_posix_ops(
            {(): {"mode": stat.S_IFDIR | 0o700}, ("sub",): {"mode": stat.S_IFDIR | 0o700, "raise_errno": errno.EACCES}}
        )
        self.assertEqual(read_posix(Path("/r"), ("sub", "a.json"), posix_ops=p_derr).status, "unsafe")
        p_lstat, _ = _make_fake_posix_ops({(): {"mode": stat.S_IFDIR | 0o700}, ("a.json",): {"mode": stat.S_IFREG | 0o600, "data": b"ok"}})
        p_lstat["stat"] = lambda _p: (_ for _ in ()).throw(OSError("no stat"))
        self.assertEqual(read_posix(Path("/r"), ("a.json",), expected_logical_dir=Path("/r"), posix_ops=p_lstat).status, "unsafe")
        p_stream, _ = _make_fake_posix_ops({(): {"mode": stat.S_IFDIR | 0o700}, ("a.json",): {"mode": stat.S_IFREG | 0o600, "data": b"123456"}})
        p_stream["fstat"] = lambda fd: types.SimpleNamespace(
            st_mode=stat.S_IFDIR | 0o700 if fd == 101 else stat.S_IFREG | 0o600, st_uid=1000, st_dev=1, st_ino=1, st_size=2
        )
        self.assertEqual(read_posix(Path("/r"), ("a.json",), max_bytes=4, posix_ops=p_stream).reason, "oversized")

        # Windows: owner_sid_indeterminate, non-ENOENT open fails, info fails, leaf untrusted write ACE
        w_nosid, _ = _make_fake_win_ops({"C:\\r": {"is_dir": True, "identity": (1, 0, 1)}})
        w_nosid["current_user_sid"] = lambda: None
        self.assertEqual(read_win(Path("C:\\r"), ("a.json",), win_ops=w_nosid).reason, "owner_sid_indeterminate")
        w_racc, _ = _make_fake_win_ops({"C:\\r": {"is_dir": True, "identity": (1, 0, 1), "fail_open_err": 5}})
        self.assertEqual(read_win(Path("C:\\r"), ("a.json",), win_ops=w_racc).status, "unsafe")
        w_dacc, _ = _make_fake_win_ops(
            {"C:\\r": {"is_dir": True, "identity": (1, 0, 1)}, "C:\\r\\sub": {"is_dir": True, "identity": (1, 0, 2), "fail_open_err": 5}}
        )
        self.assertEqual(read_win(Path("C:\\r"), ("sub", "a.json"), win_ops=w_dacc).status, "unsafe")
        w_dinf, _ = _make_fake_win_ops(
            {"C:\\r": {"is_dir": True, "identity": (1, 0, 1)}, "C:\\r\\sub": {"is_dir": True, "identity": (1, 0, 2), "fail_info": True}}
        )
        self.assertEqual(read_win(Path("C:\\r"), ("sub", "a.json"), win_ops=w_dinf).status, "unsafe")
        w_lacc, _ = _make_fake_win_ops(
            {"C:\\r": {"is_dir": True, "identity": (1, 0, 1)}, "C:\\r\\a.json": {"is_dir": False, "identity": (1, 0, 2), "fail_open_err": 5}}
        )
        self.assertEqual(read_win(Path("C:\\r"), ("a.json",), win_ops=w_lacc).status, "unsafe")
        w_linf, _ = _make_fake_win_ops(
            {"C:\\r": {"is_dir": True, "identity": (1, 0, 1)}, "C:\\r\\a.json": {"is_dir": False, "identity": (1, 0, 2), "fail_info": True}}
        )
        self.assertEqual(read_win(Path("C:\\r"), ("a.json",), win_ops=w_linf).status, "unsafe")
        w_lwace, _ = _make_fake_win_ops(
            {
                "C:\\r": {"is_dir": True, "identity": (1, 0, 1)},
                "C:\\r\\a.json": {
                    "is_dir": False,
                    "identity": (1, 0, 2),
                    "dacl": [(0, "S-1-5-32-545", 0x0002)],
                    "data": b"x",
                },
            }
        )
        self.assertEqual(read_win(Path("C:\\r"), ("a.json",), win_ops=w_lwace).reason, "leaf_untrusted_write_ace")

        # Scoped runtime records: invalid home, unsafe/malformed JSON, platforms hints & default->named multiplexer scan
        recs_bad, _, _, reasons_bad = state_mod._collect_scoped_runtime_records(Path("/a\x00b"), platform_name="linux")
        self.assertEqual(recs_bad, [])
        self.assertTrue(reasons_bad)
        with tempfile.TemporaryDirectory() as td:
            root_h = Path(td) / "hermes"
            p_sub = root_h / "profiles" / "mux"
            p_sub.mkdir(parents=True)
            (root_h / "gateway.pid").write_text("{corrupt", encoding="utf-8")
            (p_sub / "gateway_state.json").write_text(
                json.dumps(
                    {
                        "served_profiles": ["default"],
                        "platforms": {"webapp": {"listener_base": "http://127.0.0.1:18755"}},
                        "pid": 7777,
                        "start_time": 12345,
                        "updated_at": 1700000000.0,
                    }
                ),
                encoding="utf-8",
            )
            if os.name != "nt":
                os.chmod(root_h, 0o700)
                os.chmod(root_h / "profiles", 0o700)
                os.chmod(p_sub, 0o700)
                os.chmod(root_h / "gateway.pid", 0o600)
                os.chmod(p_sub / "gateway_state.json", 0o600)
            recs_m, hints_m, _, uns_m = state_mod._collect_scoped_runtime_records(root_h, now=1700000010.0)
            self.assertTrue(any(addr == "127.0.0.1:18755" for addr, _ in hints_m))
            self.assertTrue(any(r.pid == 7777 for r in recs_m))
            self.assertTrue(any("malformed_json" in u for u in uns_m))

        # Isolation stdlib edge lines (leading flow syntax, doc end before second doc, PyYAML import fallback)
        from hermes_flux_relay import isolation as iso_mod

        self.assertEqual(iso_mod._parse_plugins_isolation_stdlib("[1, 2]\n")[0], "indeterminate")
        self.assertEqual(iso_mod._parse_plugins_isolation_stdlib("a: 1\n...\n---\nb: 2\n")[0], "indeterminate")
        with mock.patch.dict(sys.modules, {"yaml": None}):  # type: ignore[dict-item]
            with tempfile.TemporaryDirectory() as td:
                h_iso = Path(td)
                (h_iso / "config.yaml").write_text("plugins:\n  isolation: host\n", encoding="utf-8")
                if os.name != "nt":
                    os.chmod(h_iso, 0o700)
                    os.chmod(h_iso / "config.yaml", 0o600)
                res_fb = iso_mod.inspect_plugins_isolation(hermes_home=h_iso, env={}, force_stdlib=False)
                self.assertEqual((res_fb["configuredMode"], res_fb["parserUsed"]), ("host", "stdlib"))

        # 8. Extra stdlib-only branches for Linux stdlib CI margin (resolve_bound_hermes_home, ledger birth, home match, register)
        hc_nocall = types.ModuleType("hermes_constants")
        hc_nocall.get_hermes_home = None  # type: ignore[attr-defined]
        with mock.patch.dict(sys.modules, {"hermes_constants": hc_nocall}), mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("HERMES_HOME", None)
            self.assertIsNone(bound_fn(active_host_bound=False, platform_name="linux"))
        hc_blank = types.ModuleType("hermes_constants")
        hc_blank.get_hermes_home = lambda: "   "  # type: ignore[attr-defined]
        with mock.patch.dict(sys.modules, {"hermes_constants": hc_blank}), mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("HERMES_HOME", None)
            self.assertIsNone(bound_fn(active_host_bound=False, platform_name="linux"))
        hc_env_eq = types.ModuleType("hermes_constants")
        hc_env_eq.get_hermes_home = lambda: "/env/same"  # type: ignore[attr-defined]
        with mock.patch.dict(sys.modules, {"hermes_constants": hc_env_eq}), mock.patch.dict(os.environ, {"HERMES_HOME": "/env/same"}, clear=False):
            self.assertEqual(bound_fn(platform_name="linux"), Path("/env/same"))
        with mock.patch.object(state_mod, "_safe_user_home", return_value=None):
            self.assertEqual(state_mod._platform_default_hermes_home({}, platform_name="linux"), Path(".") / ".hermes")
            self.assertEqual(state_mod._platform_default_hermes_home({}, platform_name="win32"), Path(".") / "hermes")

        self.assertEqual(state_mod._parse_ledger_birth({"boot_start": 10.0, "boot_id": "   "}), (None, True))
        self.assertEqual(state_mod._parse_ledger_birth({"boot_start": -1.0, "boot_id": "b1"}), (None, True))
        self.assertEqual(state_mod._parse_ledger_birth({"create_time": None}), (None, False))
        self.assertFalse(state_mod._home_matches_canonical(None, Path("/h")))
        self.assertFalse(state_mod._home_matches_canonical("   ", Path("/h")))
        self.assertIsNone(state_mod._normalize_loopback_candidate("127.0.0.1", True))
        self.assertIsNone(state_mod._normalize_loopback_candidate("10.0.0.1", 9119))
        self.assertEqual(state_mod._normalize_loopback_candidate("::", 9119), "[::1]:9119")

        # Register on minimal registry lacking register_cli_command & on_unload
        class _MinReg:
            def register_platform(self, **_kw: Any) -> None:
                return None

        with (
            mock.patch.dict(os.environ, {}, clear=False),
            mock.patch.object(hermes_flux_relay, "_is_running_inside_live_gateway_process", return_value=False),
        ):
            os.environ.pop("HERMES_PLUGIN_HOST_PROCESS", None)
            self.assertIsNotNone(hermes_flux_relay.register(_MinReg()))

    # R6-01 (P0): Missing listener table must NOT leak same-PID gateway_state URLs or automatic hints
    def test_py_1c_r6_01_missing_listener_table_isolated_hints_and_opt_in(self) -> None:
        disc_ev = _require_state_attr(self, "discover_gateway_with_evidence")
        ls_cls = _require_state_attr(self, "ListenerSocket")
        lp_cls = _require_state_attr(self, "LiveProcessInfo")

        now_ts = 1_700_000_000.0
        iso_home = "/mock_r6_01/hermes"
        iso_pid = 222
        live_iso = lp_cls(
            pid=iso_pid,
            alive=True,
            state="S",
            argv=("hermes", "gateway", "run"),
            uid=1000,
            pidns="1",
            self_pidns="1",
            start_ticks=200,
            clk_tck=100,
        )
        gst_same_pid = json.dumps(
            {
                "pid": iso_pid,
                "start_time": 200,
                "pidns": "1",
                "updated_at": now_ts - 5.0,
                "listener_base": "http://127.0.0.1:18712",
                "platforms": {"webapp": {"listener_base": "http://127.0.0.1:18713"}},
            }
        ).encode("utf-8")
        marker_bytes = json.dumps({"pid": iso_pid, "ct": 200}).encode("utf-8")
        cfg_yaml = b"webapp:\n  enabled: true\n  host: 127.0.0.1\n  port: 18715\n"

        # 1. Paired WITH listener table vs WITHOUT listener table (listeners_s1=None)
        ops_full, _ = _make_fake_posix_ops(
            {
                (): {"mode": stat.S_IFDIR | 0o700, "ino": 1, "logical_match": iso_home},
                (".webapp-isolated-owner.json",): {"mode": stat.S_IFREG | 0o600, "ino": 2, "data": marker_bytes},
                ("gateway_state.json",): {"mode": stat.S_IFREG | 0o600, "ino": 3, "data": gst_same_pid},
                ("config.yaml",): {"mode": stat.S_IFREG | 0o600, "ino": 4, "data": cfg_yaml},
            },
            root_path=iso_home,
        )
        vis_socks = [ls_cls("ipv4", "127.0.0.1", "127.0.0.1:18712", 18712, iso_pid, "socket:[222]")]

        # WITH listener table: same-PID gateway_state URLs (18712 & platform 18713) are excluded!
        cands_with = collect_gateway_candidates(
            env={"HERMES_HOME": iso_home},
            platform_name="linux",
            posix_ops=ops_full,
            os_inspector=_MockOSInspector(listeners_seq=[vis_socks], processes={iso_pid: live_iso}, uid=1000),
            proc_root=Path("/nonexistent-r6-01"),
        )
        self.assertNotIn("127.0.0.1:18712", cands_with)
        self.assertNotIn("127.0.0.1:18713", cands_with)

        # WITH listener table, marker + same-PID gateway_state only -> 0 probes & DISCOVERY_ISOLATED_EXCLUDED
        ops_pair, _ = _make_fake_posix_ops(
            {
                (): {"mode": stat.S_IFDIR | 0o700, "ino": 1, "logical_match": iso_home},
                (".webapp-isolated-owner.json",): {"mode": stat.S_IFREG | 0o600, "ino": 2, "data": marker_bytes},
                ("gateway_state.json",): {"mode": stat.S_IFREG | 0o600, "ino": 3, "data": gst_same_pid},
            },
            root_path=iso_home,
        )
        for status_kind, status_body in (
            ("gated", {"auth_required": True, "gateway_running": True}),
            ("ungated_legacy", {"gateway_running": True}),
        ):
            probed_vis: List[str] = []
            with self.assertRaises(GatewayDiscoveryError, msg=f"with-table {status_kind}") as ctx_v:
                disc_ev(
                    env={"HERMES_HOME": iso_home},
                    now=now_ts,
                    platform_name="linux",
                    posix_ops=ops_pair,
                    os_inspector=_MockOSInspector(listeners_seq=[vis_socks, vis_socks], processes={iso_pid: live_iso}, uid=1000),
                    proc_root=Path("/nonexistent-r6-01"),
                    probe_status_fn=lambda a, p=probed_vis, b=status_body: (p.append(a), b)[1],
                )
            self.assertEqual(ctx_v.exception.code, "DISCOVERY_ISOLATED_EXCLUDED", status_kind)
            self.assertEqual(probed_vis, [], status_kind)

        # WITHOUT listener table (listeners_s1=None): ALL automatic hints (same-PID URL, platform URL,
        # saved-only secondary port, config.yaml, env port) MUST be withheld with 0 probes!
        self.assertEqual(
            collect_gateway_candidates(
                env={"HERMES_HOME": iso_home, "HERMES_DASHBOARD_PORT": "18716"},
                saved_cfg={"gateway_addr": "127.0.0.1:18714"},
                platform_name="linux",
                posix_ops=ops_full,
                os_inspector=_MockOSInspector(listeners_seq=[None], processes={iso_pid: live_iso}, uid=1000),
                proc_root=Path("/nonexistent-r6-01"),
            ),
            [],
        )
        for status_kind, status_body in (
            ("gated", {"auth_required": True, "gateway_running": True}),
            ("ungated_legacy", {"gateway_running": True}),
        ):
            probed_none: List[str] = []
            with self.assertRaises(GatewayDiscoveryError, msg=f"no-table-full {status_kind}") as ctx_n:
                disc_ev(
                    env={"HERMES_HOME": iso_home, "HERMES_DASHBOARD_PORT": "18716"},
                    saved_cfg={"gateway_addr": "127.0.0.1:18714"},
                    now=now_ts,
                    platform_name="linux",
                    posix_ops=ops_full,
                    os_inspector=_MockOSInspector(listeners_seq=[None, None], processes={iso_pid: live_iso}, uid=1000),
                    proc_root=Path("/nonexistent-r6-01"),
                    probe_status_fn=lambda a, p=probed_none, b=status_body: (p.append(a), b)[1],
                )
            self.assertEqual(ctx_n.exception.code, "DISCOVERY_ISOLATED_EXCLUDED", status_kind)
            self.assertEqual(probed_none, [], status_kind)

        # Saved-only secondary port + marker-only with listeners_s1=None -> 0 probes & DISCOVERY_ISOLATED_EXCLUDED
        ops_marker_only, _ = _make_fake_posix_ops(
            {
                (): {"mode": stat.S_IFDIR | 0o700, "ino": 1, "logical_match": iso_home},
                (".webapp-isolated-owner.json",): {"mode": stat.S_IFREG | 0o600, "ino": 2, "data": marker_bytes},
            },
            root_path=iso_home,
        )
        for saved_val in ({"gateway_addr": "127.0.0.1:18714"}, None):
            probed_so: List[str] = []
            with self.assertRaises(GatewayDiscoveryError) as ctx_so:
                disc_ev(
                    env={"HERMES_HOME": iso_home},
                    saved_cfg=saved_val,
                    platform_name="linux",
                    posix_ops=ops_marker_only,
                    os_inspector=_MockOSInspector(listeners_seq=[None, None], processes={iso_pid: live_iso}, uid=1000),
                    proc_root=Path("/nonexistent-r6-01"),
                    probe_status_fn=lambda a, p=probed_so: (p.append(a), {"gateway_running": True})[1],
                )
            self.assertEqual(ctx_so.exception.code, "DISCOVERY_ISOLATED_EXCLUDED")
            self.assertEqual(probed_so, [])

        # 2. Explicit allow_isolated=True opt-in preserved WITH and WITHOUT listener table
        res_opt_vis = disc_ev(
            env={"HERMES_HOME": iso_home},
            allow_isolated=True,
            now=now_ts,
            platform_name="linux",
            posix_ops=ops_pair,
            os_inspector=_MockOSInspector(listeners_seq=[vis_socks, vis_socks], processes={iso_pid: live_iso}, uid=1000),
            proc_root=Path("/nonexistent-r6-01"),
            probe_status_fn=lambda a: {"auth_required": True, "gateway_running": True} if a == "127.0.0.1:18712" else None,
        )
        self.assertEqual((res_opt_vis.addr, res_opt_vis.method), ("127.0.0.1:18712", "gated_local_verified"))

        cands_opt_none = collect_gateway_candidates(
            env={"HERMES_HOME": iso_home},
            saved_cfg={"gateway_addr": "127.0.0.1:18714"},
            allow_isolated=True,
            platform_name="linux",
            posix_ops=ops_pair,
            os_inspector=_MockOSInspector(listeners_seq=[None], processes={iso_pid: live_iso}, uid=1000),
            proc_root=Path("/nonexistent-r6-01"),
        )
        self.assertIn("127.0.0.1:18712", cands_opt_none)
        self.assertIn("127.0.0.1:18714", cands_opt_none)

        # 3. Verified non-isolated replacement WITH listener table still succeeds cleanly (0 probes to isolated PID)
        ops_repl, _ = _make_fake_posix_ops(
            {
                (): {"mode": stat.S_IFDIR | 0o700, "ino": 1, "logical_match": iso_home},
                (".webapp-isolated-owner.json",): {"mode": stat.S_IFREG | 0o600, "ino": 2, "data": marker_bytes},
                ("gateway_state.json",): {"mode": stat.S_IFREG | 0o600, "ino": 3, "data": gst_same_pid},
                ("gateway.pid",): {
                    "mode": stat.S_IFREG | 0o600,
                    "ino": 4,
                    "data": json.dumps({"pid": 111, "kind": "hermes-gateway", "hermes_home": iso_home, "start_time": 100, "pidns": "1"}).encode("utf-8"),
                },
            },
            root_path=iso_home,
        )
        repl_socks = [
            ls_cls("ipv4", "127.0.0.1", "127.0.0.1:18707", 18707, 111, "socket:[111]"),
            ls_cls("ipv4", "127.0.0.1", "127.0.0.1:18712", 18712, iso_pid, "socket:[222]"),
        ]
        probed_repl: List[str] = []
        res_repl = disc_ev(
            env={"HERMES_HOME": iso_home},
            now=now_ts,
            platform_name="linux",
            posix_ops=ops_repl,
            os_inspector=_MockOSInspector(
                listeners_seq=[repl_socks, repl_socks],
                processes={
                    111: lp_cls(pid=111, alive=True, state="S", argv=("hermes", "gateway", "run"), uid=1000, pidns="1", self_pidns="1", start_ticks=100),
                    iso_pid: live_iso,
                },
                uid=1000,
            ),
            proc_root=Path("/nonexistent-r6-01"),
            probe_status_fn=lambda a: (
                probed_repl.append(a),
                {"auth_required": True, "gateway_running": True} if a in ("127.0.0.1:18707", "127.0.0.1:18712") else None,
            )[1],
        )
        self.assertEqual((res_repl.addr, res_repl.method), ("127.0.0.1:18707", "gated_local_verified"))
        self.assertEqual(probed_repl, ["127.0.0.1:18707"])

    # R6-02 (P0): Windows & Darwin process-query failures preserve inspection_error (unavailable) & balanced CloseHandle
    def test_py_1c_r6_02_win32_and_darwin_process_query_errors_and_handle_cleanup(self) -> None:
        import ctypes as _ct

        q_win = _require_state_attr(self, "_query_win32_pid_liveness")
        q_dar = _require_state_attr(self, "_query_darwin_pid_liveness")
        classify_id = _require_state_attr(self, "_classify_record_identity")
        disc_ev = _require_state_attr(self, "discover_gateway_with_evidence")
        insp_cls = _require_state_attr(self, "_DefaultOSInspector")
        ls_cls = _require_state_attr(self, "ListenerSocket")
        rec_cls = _require_state_attr(self, "_TrustedRuntimeRecord")
        fp_cls = _require_state_attr(self, "ProcessBirthFingerprint")

        # 1. _query_win32_pid_liveness unit matrix with balanced CloseHandle tracking
        self.assertEqual(q_win(0), ("dead", None))
        self.assertEqual(q_win(True), ("dead", None))  # type: ignore[arg-type]

        def _make_fake_k32(
            *,
            handle_val: int,
            last_err: int = 0,
            exit_ok: int = 1,
            exit_val: int = 259,
            raise_in_exit: bool = False,
        ) -> Tuple[Any, Dict[str, List[int]], Callable[[], int]]:
            tr: Dict[str, List[int]] = {"opened": [], "closed": []}

            def _open_proc(_access: int, _inherit: bool, _pid: int) -> int:
                if handle_val:
                    tr["opened"].append(handle_val)
                return handle_val

            def _get_exit(_h: int, out_ptr: Any) -> int:
                if raise_in_exit:
                    raise RuntimeError("boom")
                if exit_ok:
                    _ct.cast(out_ptr, _ct.POINTER(_ct.c_ulong)).contents.value = exit_val
                return exit_ok

            def _close_h(h: int) -> int:
                tr["closed"].append(h)
                return 1

            k32 = types.SimpleNamespace(
                OpenProcess=_open_proc,
                GetExitCodeProcess=_get_exit,
                CloseHandle=_close_h,
            )
            return k32, tr, (lambda: last_err)

        # (a) Confirmed exit via ERROR_INVALID_PARAMETER (87) -> dead, 0 handles
        k_inv, tr_inv, err_inv = _make_fake_k32(handle_val=0, last_err=87)
        self.assertEqual(q_win(502, kernel32=k_inv, get_last_error_fn=err_inv), ("dead", None))
        self.assertEqual(tr_inv["opened"], tr_inv["closed"])

        # (b) ERROR_ACCESS_DENIED (5) -> error (unavailable!), 0 handles
        k_acc, tr_acc, err_acc = _make_fake_k32(handle_val=0, last_err=5)
        self.assertEqual(q_win(502, kernel32=k_acc, get_last_error_fn=err_acc), ("error", "win32_open_process_access_denied"))
        self.assertEqual(tr_acc["opened"], tr_acc["closed"])

        # (c) Null handle with unexpected error (e.g. 6 / 0) -> error (unavailable!)
        k_oth, tr_oth, err_oth = _make_fake_k32(handle_val=0, last_err=6)
        self.assertEqual(q_win(502, kernel32=k_oth, get_last_error_fn=err_oth), ("error", "win32_open_process_failed_6"))
        self.assertEqual(tr_oth["opened"], tr_oth["closed"])

        # (d) Failed GetExitCodeProcess (0) -> error (unavailable!) & CloseHandle called once
        k_gfail, tr_gfail, err_gfail = _make_fake_k32(handle_val=77, exit_ok=0)
        self.assertEqual(q_win(502, kernel32=k_gfail, get_last_error_fn=err_gfail), ("error", "win32_get_exit_code_failed"))
        self.assertEqual(tr_gfail["opened"], [77])
        self.assertEqual(tr_gfail["closed"], [77])

        # (e) Actual process exit (exit_code != STILL_ACTIVE 259) -> dead & CloseHandle balanced
        k_exited, tr_exited, err_exited = _make_fake_k32(handle_val=78, exit_ok=1, exit_val=0)
        self.assertEqual(q_win(502, kernel32=k_exited, get_last_error_fn=err_exited), ("dead", None))
        self.assertEqual(tr_exited["opened"], [78])
        self.assertEqual(tr_exited["closed"], [78])

        # (f) Alive process (STILL_ACTIVE 259) -> alive & CloseHandle balanced
        k_alive, tr_alive, err_alive = _make_fake_k32(handle_val=79, exit_ok=1, exit_val=259)
        self.assertEqual(q_win(502, kernel32=k_alive, get_last_error_fn=err_alive), ("alive", None))
        self.assertEqual(tr_alive["opened"], [79])
        self.assertEqual(tr_alive["closed"], [79])

        # (g) Exception during GetExitCodeProcess -> error & CloseHandle STILL balanced
        k_exc, tr_exc, err_exc = _make_fake_k32(handle_val=80, raise_in_exit=True)
        self.assertEqual(q_win(502, kernel32=k_exc, get_last_error_fn=err_exc), ("error", "win32_liveness_query_exception"))
        self.assertEqual(tr_exc["opened"], [80])
        self.assertEqual(tr_exc["closed"], [80])

        # (h) Missing WinDLL / get_last_error -> error
        with mock.patch.object(_ct, "WinDLL", None, create=True):
            self.assertEqual(q_win(502), ("error", "win32_api_unavailable"))
        with mock.patch.object(_ct, "get_last_error", None, create=True):
            self.assertEqual(q_win(502, kernel32=k_alive), ("error", "win32_last_error_unavailable"))

        # 2. End-to-end Windows discovery with real _DefaultOSInspector(platform_name="win32"):
        #    denied OpenProcess & failed GetExitCodeProcess keep marker PID blocked (0 probes!),
        #    while confirmed exit yields to verified live non-isolated replacement!
        win_home = "C:\\mock_r6_02\\hermes"
        marker_ct = round(1_700_000_000.0 * 100.0)
        repl_ct = round(1_700_000_050.0 * 100.0)
        win_ops_marker, _ = _make_fake_win_ops(
            {
                win_home: {"is_dir": True, "identity": (1, 0, 1)},
                f"{win_home}\\.webapp-isolated-owner.json": {
                    "is_dir": False,
                    "identity": (1, 0, 2),
                    "data": json.dumps({"pid": 502, "ct": marker_ct}).encode("utf-8"),
                },
            }
        )
        win_marker_rec = rec_cls("webapp-isolated-owner", 502, fp_cls("epoch_centiseconds", marker_ct), "gateway", isolated=True)
        win_socks = [ls_cls("ipv4", "127.0.0.1", "127.0.0.1:18712", 18712, 502, None)]
        for err_label, k_case, err_case, tr_case in (
            ("denied", k_acc, err_acc, tr_acc),
            ("exit_code_fail", k_gfail, err_gfail, tr_gfail),
        ):
            tr_case["opened"].clear()
            tr_case["closed"].clear()
            win_insp = insp_cls(platform_name="win32")
            probed_w: List[str] = []
            with (
                mock.patch.object(_ct, "WinDLL", return_value=k_case, create=True),
                mock.patch.object(_ct, "get_last_error", side_effect=err_case, create=True),
                mock.patch.object(_ct, "set_last_error", lambda _v: None, create=True),
                mock.patch.object(state_mod, "_collect_windows_tcp_listeners", return_value=win_socks),
                mock.patch.object(state_mod, "_read_win32_process_owner_sid", return_value="S-1-5-21-1000"),
            ):
                live_err = win_insp.inspect_process(502)
                self.assertEqual(classify_id(win_marker_rec, live_err, win_insp, "win32"), "unavailable", err_label)
                with self.assertRaises(GatewayDiscoveryError, msg=err_label) as ctx_w:
                    disc_ev(
                        env={"HERMES_HOME": win_home},
                        saved_cfg={"gateway_addr": "127.0.0.1:18712"},
                        platform_name="win32",
                        win_ops=win_ops_marker,
                        os_inspector=win_insp,
                        proc_root=Path("/nonexistent-r6-02"),
                        probe_status_fn=lambda a, p=probed_w: (p.append(a), {"gateway_running": True})[1],
                    )
            self.assertEqual(ctx_w.exception.code, "DISCOVERY_ISOLATED_EXCLUDED", err_label)
            self.assertEqual(probed_w, [], err_label)
            self.assertEqual(tr_case["opened"], tr_case["closed"], err_label)

        # Confirmed Windows exit (502 -> ERROR_INVALID_PARAMETER) + verified live replacement (603 -> STILL_ACTIVE)
        win_ops_repl, _ = _make_fake_win_ops(
            {
                win_home: {"is_dir": True, "identity": (1, 0, 1)},
                f"{win_home}\\.webapp-isolated-owner.json": {
                    "is_dir": False,
                    "identity": (1, 0, 2),
                    "data": json.dumps({"pid": 502, "ct": marker_ct}).encode("utf-8"),
                },
                f"{win_home}\\gateway.pid": {
                    "is_dir": False,
                    "identity": (1, 0, 3),
                    "data": json.dumps({"pid": 603, "kind": "hermes-gateway", "hermes_home": win_home, "start_time": repl_ct}).encode("utf-8"),
                },
            }
        )
        tr_mix: Dict[str, List[int]] = {"opened": [], "closed": []}
        last_err_box = {"code": 0}

        def _mix_open(_acc: int, _inh: bool, pid_arg: int) -> int:
            if pid_arg == 502:
                last_err_box["code"] = 87
                return 0
            tr_mix["opened"].append(91)
            return 91

        def _mix_exit(_h: int, out_ptr: Any) -> int:
            _ct.cast(out_ptr, _ct.POINTER(_ct.c_ulong)).contents.value = 259
            return 1

        k_mix = types.SimpleNamespace(
            OpenProcess=_mix_open,
            GetExitCodeProcess=_mix_exit,
            CloseHandle=lambda h: (tr_mix["closed"].append(h), 1)[1],
        )
        repl_win_socks = [ls_cls("ipv4", "127.0.0.1", "127.0.0.1:18712", 18712, 603, None)]
        win_insp_r = insp_cls(platform_name="win32")
        with (
            mock.patch.object(_ct, "WinDLL", return_value=k_mix, create=True),
            mock.patch.object(_ct, "get_last_error", side_effect=lambda: last_err_box["code"], create=True),
            mock.patch.object(_ct, "set_last_error", lambda _v: None, create=True),
            mock.patch.object(state_mod, "_collect_windows_tcp_listeners", return_value=repl_win_socks),
            mock.patch.object(state_mod, "_read_pid_cmdline", return_value=["hermes", "gateway", "run"]),
            mock.patch.object(state_mod, "_read_win32_process_owner_sid", return_value="S-1-5-21-1000"),
            mock.patch.object(state_mod, "_read_win32_process_create_time", return_value=1_700_000_050.0),
        ):
            self.assertEqual(classify_id(win_marker_rec, win_insp_r.inspect_process(502), win_insp_r, "win32"), "conclusively_stale")
            res_win_repl = disc_ev(
                env={"HERMES_HOME": win_home},
                platform_name="win32",
                win_ops=win_ops_repl,
                os_inspector=win_insp_r,
                proc_root=Path("/nonexistent-r6-02"),
                probe_status_fn=lambda a: {"auth_required": True, "gateway_running": True} if a == "127.0.0.1:18712" else None,
            )
        self.assertEqual((res_win_repl.addr, res_win_repl.method), ("127.0.0.1:18712", "gated_local_verified"))
        self.assertEqual(tr_mix["opened"], tr_mix["closed"])

        # 3. Darwin _query_darwin_pid_liveness unit matrix + discovery error vs confirmed exit control
        self.assertEqual(q_dar(0), ("dead", None))
        self.assertEqual(q_dar(777, kill_fn=lambda _p, _s: None), ("alive", None))
        self.assertEqual(q_dar(777, kill_fn=lambda _p, _s: (_ for _ in ()).throw(ProcessLookupError())), ("dead", None))
        self.assertEqual(q_dar(777, kill_fn=lambda _p, _s: (_ for _ in ()).throw(PermissionError())), ("alive", None))
        self.assertEqual(q_dar(777, kill_fn=lambda _p, _s: (_ for _ in ()).throw(OSError(errno.EIO, "io"))), ("error", "darwin_kill_probe_failed"))

        self.assertEqual(q_dar(777, run_fn=lambda *a, **kw: subprocess.CompletedProcess(a[0], 0, "777\n", "")), ("alive", None))
        self.assertEqual(q_dar(777, run_fn=lambda *a, **kw: subprocess.CompletedProcess(a[0], 0, "   ", "")), ("error", "darwin_ps_empty_success"))
        self.assertEqual(q_dar(777, run_fn=lambda *a, **kw: subprocess.CompletedProcess(a[0], 1, "", "")), ("dead", None))
        self.assertEqual(q_dar(777, run_fn=lambda *a, **kw: subprocess.CompletedProcess(a[0], 1, "", "ps: denied")), ("error", "darwin_ps_failed_1"))
        self.assertEqual(q_dar(777, run_fn=lambda *a, **kw: subprocess.CompletedProcess(a[0], 2, "", "")), ("error", "darwin_ps_failed_2"))
        self.assertEqual(q_dar(777, run_fn=lambda *a, **kw: (_ for _ in ()).throw(PermissionError("denied"))), ("error", "darwin_ps_exec_failed"))
        self.assertEqual(q_dar(777, run_fn=lambda *a, **kw: (_ for _ in ()).throw(subprocess.TimeoutExpired("ps", 2.0))), ("error", "darwin_ps_exec_failed"))

        dar_home = "/mock_r6_02/darwin_hermes"
        ops_dar, _ = _make_fake_posix_ops(
            {
                (): {"mode": stat.S_IFDIR | 0o700, "ino": 1, "logical_match": dar_home},
                (".webapp-isolated-owner.json",): {"mode": stat.S_IFREG | 0o600, "ino": 2, "data": json.dumps({"pid": 702, "ct": marker_ct}).encode("utf-8")},
            },
            root_path=dar_home,
        )
        dar_socks = [ls_cls("ipv4", "127.0.0.1", "127.0.0.1:18712", 18712, 702, None)]
        probed_dar: List[str] = []
        with (
            mock.patch.object(state_mod, "_query_darwin_pid_liveness", return_value=("error", "darwin_ps_exec_failed")),
            mock.patch.object(state_mod, "_collect_macos_tcp_listeners", return_value=dar_socks),
        ):
            with self.assertRaises(GatewayDiscoveryError) as ctx_dar:
                disc_ev(
                    env={"HERMES_HOME": dar_home},
                    saved_cfg={"gateway_addr": "127.0.0.1:18712"},
                    platform_name="darwin",
                    posix_ops=ops_dar,
                    os_inspector=insp_cls(platform_name="darwin"),
                    proc_root=Path("/nonexistent-r6-02"),
                    probe_status_fn=lambda a: (probed_dar.append(a), {"gateway_running": True})[1],
                )
        self.assertEqual(ctx_dar.exception.code, "DISCOVERY_ISOLATED_EXCLUDED")
        self.assertEqual(probed_dar, [])

    # R6-03 (P1): Incomplete supplied env mapping NEVER borrows caller's Path.home() & validates LOCALAPPDATA absolute
    def test_py_1c_r6_03_incomplete_env_mapping_never_borrows_caller_home(self) -> None:
        disc_ev = _require_state_attr(self, "discover_gateway_with_evidence")
        try_def = _require_state_attr(self, "_try_platform_default_hermes_home")
        is_non_def = _require_state_attr(self, "_is_non_default_scoped_home")

        def _forbid_home(*_a: Any, **_kw: Any) -> Any:
            raise AssertionError("caller Path.home() / _safe_user_home() must not be consulted for explicit env map")

        with (
            mock.patch.object(state_mod, "_safe_user_home", side_effect=_forbid_home),
            mock.patch("pathlib.Path.home", side_effect=_forbid_home),
        ):
            # 1. POSIX: missing HOME and relative HOME return None default, suppress 9119 with 0 probes & 0 home lookups
            posix_usual = Path("/home/test/.hermes")
            ops_posix, _ = _make_fake_posix_ops(
                {(): {"mode": stat.S_IFDIR | 0o700, "ino": 1, "logical_match": "/home/test/.hermes"}},
                root_path="/home/test/.hermes",
            )
            for bad_posix_env in ({}, {"HOME": "relative/home"}):
                self.assertIsNone(try_def(bad_posix_env, platform_name="linux"))
                self.assertTrue(is_non_def(posix_usual, bad_posix_env, "linux"))
                self.assertEqual(
                    collect_gateway_candidates(
                        hermes_home=posix_usual,
                        env=bad_posix_env,
                        platform_name="linux",
                        posix_ops=ops_posix,
                        proc_root=Path("/nonexistent-r6-03"),
                    ),
                    [],
                )
                probed_p: List[str] = []
                with self.assertRaises(GatewayDiscoveryError):
                    disc_ev(
                        hermes_home=posix_usual,
                        env=bad_posix_env,
                        platform_name="linux",
                        posix_ops=ops_posix,
                        os_inspector=_MockOSInspector(listeners_seq=[[], []], uid=1000),
                        proc_root=Path("/nonexistent-r6-03"),
                        probe_status_fn=lambda a, p=probed_p: (p.append(a), {"gateway_running": True})[1],
                    )
                self.assertEqual(probed_p, [])

            # Also when hermes_home=None and env={} (no HERMES_HOME, no HOME) -> 0 home lookups, 0 probes!
            self.assertEqual(
                collect_gateway_candidates(
                    env={},
                    platform_name="linux",
                    posix_ops=ops_posix,
                    proc_root=Path("/nonexistent-r6-03"),
                ),
                [],
            )

            # Valid POSIX supplied map -> 0 caller-home lookups, genuine default 9119 fallback works!
            self.assertEqual(
                collect_gateway_candidates(
                    hermes_home=posix_usual,
                    env={"HOME": "/home/test"},
                    platform_name="linux",
                    posix_ops=ops_posix,
                    proc_root=Path("/nonexistent-r6-03"),
                ),
                ["127.0.0.1:9119"],
            )
            res_p_ok = disc_ev(
                hermes_home=posix_usual,
                env={"HOME": "/home/test"},
                platform_name="linux",
                posix_ops=ops_posix,
                os_inspector=_MockOSInspector(listeners_seq=[[], []], uid=1000),
                proc_root=Path("/nonexistent-r6-03"),
                probe_status_fn=lambda a: {"gateway_running": True} if a == "127.0.0.1:9119" else None,
            )
            self.assertEqual(res_p_ok.addr, "127.0.0.1:9119")

            # 2. Windows: missing/relative LOCALAPPDATA & relative USERPROFILE return None default, suppress 9119 (0 home lookups!)
            win_usual_str = "C:\\Users\\test\\AppData\\Local\\hermes"
            win_usual = Path(win_usual_str)
            win_ops_u, _ = _make_fake_win_ops({win_usual_str: {"is_dir": True, "identity": (1, 0, 1)}})
            for bad_win_env in (
                {},
                {"LOCALAPPDATA": "relative\\AppData"},
                {"USERPROFILE": "relative\\user"},
                {"LOCALAPPDATA": "relative\\AppData", "USERPROFILE": "relative\\user"},
            ):
                self.assertIsNone(try_def(bad_win_env, platform_name="win32"))
                self.assertTrue(is_non_def(win_usual, bad_win_env, "win32"))
                self.assertEqual(
                    collect_gateway_candidates(
                        hermes_home=win_usual,
                        env=bad_win_env,
                        platform_name="win32",
                        win_ops=win_ops_u,
                        proc_root=Path("/nonexistent-r6-03"),
                    ),
                    [],
                )
                probed_w: List[str] = []
                with self.assertRaises(GatewayDiscoveryError):
                    disc_ev(
                        hermes_home=win_usual,
                        env=bad_win_env,
                        platform_name="win32",
                        win_ops=win_ops_u,
                        os_inspector=_MockOSInspector(listeners_seq=[[], []]),
                        proc_root=Path("/nonexistent-r6-03"),
                        probe_status_fn=lambda a, p=probed_w: (p.append(a), {"gateway_running": True})[1],
                    )
                self.assertEqual(probed_w, [])

            # Relative LOCALAPPDATA falls through cleanly to valid absolute USERPROFILE (0 caller-home lookups!)
            self.assertEqual(
                try_def({"LOCALAPPDATA": "rel\\AppData", "USERPROFILE": "C:\\Users\\test"}, platform_name="win32"),
                Path("C:\\Users\\test") / "AppData" / "Local" / "hermes",
            )
            self.assertEqual(
                collect_gateway_candidates(
                    hermes_home=win_usual,
                    env={"LOCALAPPDATA": "C:\\Users\\test\\AppData\\Local"},
                    platform_name="win32",
                    win_ops=win_ops_u,
                    proc_root=Path("/nonexistent-r6-03"),
                ),
                ["127.0.0.1:9119"],
            )

            # Independently configured 9119 preserved under incomplete env={} (0 caller-home lookups!)
            res_cfg_9119 = disc_ev(
                hermes_home=win_usual,
                saved_cfg={"gateway_addr": "127.0.0.1:9119"},
                env={},
                platform_name="win32",
                win_ops=win_ops_u,
                os_inspector=_MockOSInspector(listeners_seq=[[], []]),
                proc_root=Path("/nonexistent-r6-03"),
                probe_status_fn=lambda a: {"gateway_running": True} if a == "127.0.0.1:9119" else None,
            )
            self.assertEqual(res_cfg_9119.addr, "127.0.0.1:9119")

        # 3. Genuine ambient resolution (env=None) still falls back to Path.home() / Path(".") cleanly
        with (
            mock.patch.dict(os.environ, {}, clear=True),
            mock.patch("pathlib.Path.home", return_value=Path("/ambient/user")),
        ):
            self.assertEqual(try_def(None, platform_name="linux"), Path("/ambient/user") / ".hermes")
            self.assertFalse(is_non_def(Path("/ambient/user/.hermes"), None, "linux"))
            self.assertEqual(
                state_mod._platform_default_hermes_home(
                    None,
                    user_home=lambda: (_ for _ in ()).throw(RuntimeError("no home")),
                    platform_name="win32",
                ),
                Path(".") / "hermes",
            )

    # R7-01 (P1): Unknown mapped home must NEVER fabricate relative Path('hermes')/Path('.hermes') reading CWD files
    def test_py_1c_r7_01_unknown_mapped_home_never_reads_cwd_hermes_files(self) -> None:
        disc_ev = _require_state_attr(self, "discover_gateway_with_evidence")
        read_id = _require_state_attr(self, "read_local_install_id")
        ro_id = _require_state_attr(self, "resolve_readonly_local_install_id")
        is_non_def = _require_state_attr(self, "_is_non_default_scoped_home")

        def _forbid_home(*_a: Any, **_kw: Any) -> Any:
            raise AssertionError("caller Path.home() / _safe_user_home() must not be consulted")

        with tempfile.TemporaryDirectory() as td:
            cwd_root = Path(td).resolve()
            # Create BOTH Windows ('hermes') and POSIX ('.hermes') sentinel folders in CWD
            for sub in ("hermes", ".hermes"):
                hdir = cwd_root / sub
                hdir.mkdir()
                (hdir / "config.yaml").write_text(
                    "webapp:\n  enabled: true\n  host: 127.0.0.1\n  port: 18321\n",
                    encoding="utf-8",
                )
                (hdir / "install_id").write_text("cwd_sentinel_id_998877\n", encoding="utf-8")
                if os.name != "nt":
                    os.chmod(hdir, 0o700)
                    os.chmod(hdir / "config.yaml", 0o600)
                    os.chmod(hdir / "install_id", 0o600)

            selected_cwd_home = cwd_root / ("hermes" if os.name == "nt" else ".hermes")
            prev_cwd = os.getcwd()
            os.chdir(cwd_root)
            try:
                with (
                    mock.patch.object(state_mod, "_safe_user_home", side_effect=_forbid_home),
                    mock.patch("pathlib.Path.home", side_effect=_forbid_home),
                ):
                    self.assertTrue(is_non_def(None, {}, sys.platform))
                    self.assertEqual(
                        state_mod.resolve_hermes_home_dir(None, env={}),
                        Path(".") / ("hermes" if sys.platform == "win32" else ".hermes"),
                    )

                    # Incomplete explicit maps MUST NOT read CWD hermes/config.yaml (18321) or hermes/install_id!
                    for bad_env in ({}, {"LOCALAPPDATA": "relative\\AppData"}, {"HOME": "relative/home"}):
                        self.assertIsNone(read_id(env=bad_env))
                        self.assertIsNone(ro_id(env=bad_env))
                        self.assertEqual(
                            collect_gateway_candidates(env=bad_env, proc_root=cwd_root / "noproc"),
                            [],
                        )
                        probed_bad: List[str] = []
                        with self.assertRaises(GatewayDiscoveryError):
                            disc_ev(
                                env=bad_env,
                                os_inspector=_MockOSInspector(listeners_seq=[[], []]),
                                proc_root=cwd_root / "noproc",
                                probe_status_fn=lambda a, p=probed_bad: (p.append(a), {"gateway_running": True})[1],
                            )
                        self.assertEqual(probed_bad, [])

                    # Independent explicit/saved hints still work without reading CWD install_id (incl. reread skipped!)
                    self.assertEqual(
                        read_id(saved_cfg={"gateway_install_id": "saved_only_id_1234"}, env={}),
                        "saved_only_id_1234",
                    )
                    probed_indep: List[str] = []
                    res_indep = disc_ev(
                        env={},
                        extra_hints=["127.0.0.1:18444"],
                        os_inspector=_MockOSInspector(listeners_seq=[[], []]),
                        proc_root=cwd_root / "noproc",
                        probe_status_fn=lambda a: (
                            probed_indep.append(a),
                            {"gateway_running": True} if a == "127.0.0.1:18444" else None,
                        )[1],
                    )
                    self.assertEqual(probed_indep, ["127.0.0.1:18444"])
                    self.assertEqual(res_indep.addr, "127.0.0.1:18444")
                    self.assertIsNone(res_indep.resolved_home)
                    self.assertIsNone(res_indep.install_id)

                    # Positive control: explicitly selecting that same CWD directory restores BOTH port & ID sentinels!
                    self.assertEqual(read_id(hermes_home=selected_cwd_home, env={}), "cwd_sentinel_id_998877")
                    self.assertEqual(
                        collect_gateway_candidates(
                            hermes_home=selected_cwd_home,
                            env={},
                            proc_root=cwd_root / "noproc",
                        ),
                        ["127.0.0.1:18321"],
                    )
                    res_sel = disc_ev(
                        hermes_home=selected_cwd_home,
                        env={},
                        os_inspector=_MockOSInspector(listeners_seq=[[], []]),
                        proc_root=cwd_root / "noproc",
                        probe_status_fn=lambda a: {
                            "install_id": "cwd_sentinel_id_998877",
                            "gateway_running": True,
                        }
                        if a == "127.0.0.1:18321"
                        else None,
                    )
                    self.assertEqual(res_sel.addr, "127.0.0.1:18321")
                    self.assertEqual(res_sel.install_id, "cwd_sentinel_id_998877")
                    self.assertEqual(res_sel.method, "install_id_match")
            finally:
                os.chdir(prev_cwd)

    # R7-02 (P1): Drive-less Windows roots (\AppData\Local, /user) & drive-relative (C:rel) rejected; valid USERPROFILE & UNC preserved
    def test_py_1c_r7_02_windows_driveless_and_drive_relative_paths_rejected(self) -> None:
        disc_ev = _require_state_attr(self, "discover_gateway_with_evidence")
        try_def = _require_state_attr(self, "_try_platform_default_hermes_home")
        is_abs = _require_state_attr(self, "_is_abs_for_platform")

        def _forbid_home(*_a: Any, **_kw: Any) -> Any:
            raise AssertionError("caller Path.home() / _safe_user_home() must not be consulted")

        for bad_path in (r"\AppData\Local", "/AppData/Local", "/user", r"\user", r"C:rel", "C:rel/sub", r"relative\dir"):
            self.assertFalse(is_abs(bad_path, "win32"), bad_path)
        for good_path in (r"C:\Users\alice\AppData\Local", "C:/Users/alice/AppData/Local", r"\\server\share\Local", r"\\server\share"):
            self.assertTrue(is_abs(good_path, "win32"), good_path)

        win_alice_str = r"C:\Users\alice\AppData\Local\hermes"
        win_alice = Path(win_alice_str)
        win_unc_str = r"\\server\share\Local\hermes"
        win_unc = Path(win_unc_str)
        win_ops_alice, _ = _make_fake_win_ops({win_alice_str: {"is_dir": True, "identity": (1, 0, 1)}})
        win_ops_unc, _ = _make_fake_win_ops({win_unc_str: {"is_dir": True, "identity": (1, 0, 1)}})

        with (
            mock.patch.object(state_mod, "_safe_user_home", side_effect=_forbid_home),
            mock.patch("pathlib.Path.home", side_effect=_forbid_home),
        ):
            # 1. Drive-less (\... and /...) and drive-relative (C:rel) env maps suppress 9119 across BOTH entry points!
            for bad_env in (
                {"LOCALAPPDATA": r"\AppData\Local"},
                {"LOCALAPPDATA": "/AppData/Local"},
                {"USERPROFILE": "/user"},
                {"USERPROFILE": r"\user"},
                {"LOCALAPPDATA": r"C:rel"},
                {"USERPROFILE": r"C:rel"},
            ):
                self.assertIsNone(try_def(bad_env, platform_name="win32"), repr(bad_env))
                self.assertEqual(
                    collect_gateway_candidates(
                        env=bad_env,
                        platform_name="win32",
                        win_ops=win_ops_alice,
                        proc_root=Path("/nonexistent-r7-02"),
                    ),
                    [],
                    repr(bad_env),
                )
                probed_dl: List[str] = []
                with self.assertRaises(GatewayDiscoveryError, msg=repr(bad_env)):
                    disc_ev(
                        env=bad_env,
                        platform_name="win32",
                        win_ops=win_ops_alice,
                        os_inspector=_MockOSInspector(listeners_seq=[[], []]),
                        proc_root=Path("/nonexistent-r7-02"),
                        probe_status_fn=lambda a, p=probed_dl: (p.append(a), {"gateway_running": True})[1],
                    )
                self.assertEqual(probed_dl, [], repr(bad_env))

            # 2. Drive-less or drive-relative LOCALAPPDATA continues cleanly to valid fully qualified USERPROFILE!
            for bad_la in (r"\AppData\Local", "/AppData/Local", r"C:rel"):
                env_fb = {"LOCALAPPDATA": bad_la, "USERPROFILE": r"C:\Users\alice"}
                self.assertEqual(try_def(env_fb, platform_name="win32"), Path(r"C:\Users\alice") / "AppData" / "Local" / "hermes")
                self.assertEqual(
                    collect_gateway_candidates(
                        hermes_home=win_alice,
                        env=env_fb,
                        platform_name="win32",
                        win_ops=win_ops_alice,
                        proc_root=Path("/nonexistent-r7-02"),
                    ),
                    ["127.0.0.1:9119"],
                )
                res_fb = disc_ev(
                    hermes_home=win_alice,
                    env=env_fb,
                    platform_name="win32",
                    win_ops=win_ops_alice,
                    os_inspector=_MockOSInspector(listeners_seq=[[], []]),
                    proc_root=Path("/nonexistent-r7-02"),
                    probe_status_fn=lambda a: {"gateway_running": True} if a == "127.0.0.1:9119" else None,
                )
                self.assertEqual(res_fb.addr, "127.0.0.1:9119")

            # 3. Fully qualified UNC LOCALAPPDATA & independently configured 9119 preserved!
            #    (Mock lexical path resolution / lstat to avoid real Windows SMB network probes on \\server\share)
            env_unc = {"LOCALAPPDATA": r"\\server\share\Local"}
            self.assertEqual(try_def(env_unc, platform_name="win32"), Path(r"\\server\share\Local") / "hermes")
            with (
                mock.patch.object(Path, "resolve", lambda self_p, strict=False: self_p),
                mock.patch.object(Path, "is_symlink", return_value=False),
                mock.patch.object(Path, "is_dir", return_value=False),
            ):
                self.assertEqual(
                    collect_gateway_candidates(
                        hermes_home=win_unc,
                        env=env_unc,
                        platform_name="win32",
                        win_ops=win_ops_unc,
                        proc_root=Path("/nonexistent-r7-02"),
                        lstat_fn=lambda _p: types.SimpleNamespace(st_mode=stat.S_IFDIR | 0o700),
                    ),
                    ["127.0.0.1:9119"],
                )
            res_cfg = disc_ev(
                saved_cfg={"gateway_addr": "127.0.0.1:9119"},
                env={"LOCALAPPDATA": r"\AppData\Local"},
                platform_name="win32",
                win_ops=win_ops_alice,
                os_inspector=_MockOSInspector(listeners_seq=[[], []]),
                proc_root=Path("/nonexistent-r7-02"),
                probe_status_fn=lambda a: {"gateway_running": True} if a == "127.0.0.1:9119" else None,
            )
            self.assertEqual(res_cfg.addr, "127.0.0.1:9119")


if __name__ == "__main__":
    unittest.main()
