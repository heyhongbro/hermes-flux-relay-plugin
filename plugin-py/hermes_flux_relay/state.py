"""Persistent gateway identity, control-plane config, and Sidecar env builder."""

from __future__ import annotations

import ctypes
import errno
import hashlib
import ipaddress
import json
import logging
import math
import ntpath
import os
import posixpath
import re
import secrets
import signal
import socket
import stat
import struct
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path, PurePath, PurePosixPath, PureWindowsPath
from typing import (
    AbstractSet,
    Any,
    Callable,
    Dict,
    Iterable,
    Iterator,
    List,
    Literal,
    Mapping,
    Optional,
    Sequence,
    Set,
    Tuple,
)

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

PLUGIN_VERSION = "0.1.18"
LEGACY_CONTROL_PLANE_URL = "https://cloud.hermesflux.com"
DEFAULT_CONTROL_PLANE_URL = "https://broker.hermesflux.com"
_REAL_SUBPROCESS_POPEN = subprocess.Popen
_REAL_SUBPROCESS_RUN = subprocess.run


def _run_system_command(
    argv: Sequence[str],
    *,
    timeout: float,
    run_fn: Optional[Callable[..., Any]] = None,
) -> Any:
    """Run an OS inspection command safely even when tests monkeypatch subprocess.Popen globally."""
    if run_fn is not None:
        return run_fn(list(argv), capture_output=True, text=True, timeout=timeout)
    if subprocess.run is not _REAL_SUBPROCESS_RUN or subprocess.Popen is _REAL_SUBPROCESS_POPEN:
        return subprocess.run(list(argv), capture_output=True, text=True, timeout=timeout)
    proc = _REAL_SUBPROCESS_POPEN(
        list(argv),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        stdout, stderr = proc.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.communicate()
        raise
    return subprocess.CompletedProcess(list(argv), proc.returncode, stdout, stderr)


def migrate_legacy_control_plane_url(url: str) -> str:
    clean = str(url or "").strip().rstrip("/")
    if clean.lower() == LEGACY_CONTROL_PLANE_URL:
        return DEFAULT_CONTROL_PLANE_URL
    return clean
DEFAULT_GATEWAY_ADDR = "127.0.0.1:9119"
MAX_DISCOVERY_CANDIDATES = 32
MAX_TRUSTED_FILE_BYTES = 1_048_576
GATEWAY_STATE_TTL_SECS = 120.0
_UNSPECIFIED: Any = object()
_INVALID_INSTALL_IDS = frozenset({"unknown", "default", "none", "null"})
_logger = logging.getLogger(__name__)


class GatewayDiscoveryError(RuntimeError):
    """Raised when no verified local Hermes Gateway instance could be discovered."""

    def __init__(self, message: str, *, code: str = "GATEWAY_DISCOVERY_FAILED") -> None:
        super().__init__(message)
        self.code = code


class GatewayIdentityError(ValueError):
    """Structured ValueError raised on live install_id mismatch or malformed explicit status."""

    def __init__(self, message: str, *, code: str, status_code: int = 409) -> None:
        super().__init__(message)
        self.code = code
        self.status_code = status_code


class NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Refuses all HTTP 3xx redirects so credentials/bodies are never forwarded elsewhere."""

    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> Any:  # noqa: ARG002
        if fp is not None and hasattr(fp, "close"):
            try:
                fp.close()
            except Exception:  # noqa: BLE001
                pass
        raise urllib.error.HTTPError(
            req.full_url,
            code,
            f"HTTP redirect ({code}) refused",
            headers,
            None,
        )

    def http_error_302(self, req: Any, fp: Any, code: int, msg: str, headers: Any) -> Any:
        if fp is not None and hasattr(fp, "close"):
            try:
                fp.close()
            except Exception:  # noqa: BLE001
                pass
        raise urllib.error.HTTPError(
            req.full_url,
            code,
            f"HTTP redirect ({code}) refused",
            headers,
            None,
        )

    http_error_301 = http_error_303 = http_error_307 = http_error_308 = http_error_302


MAX_CONTROL_PLANE_JSON_BYTES = 2 * 1024 * 1024
MAX_GATEWAY_STATUS_JSON_BYTES = 256 * 1024
MAX_PROC_ENVIRON_BYTES = 1024 * 1024  # 1 MiB bounded read cap for /proc/<pid> files (R5-05)


def read_bounded(resp: Any, max_bytes: int) -> bytes:
    """Read at most *max_bytes* from an HTTP response stream, raising ValueError if exceeded."""
    data = resp.read(max_bytes + 1)
    if len(data) > max_bytes:
        raise ValueError(f"HTTP response body exceeded limit of {max_bytes} bytes")
    return data


def is_loopback_hostname(hostname: Optional[str]) -> bool:
    raw = str(hostname or "").strip()
    if not raw:
        return False
    if raw.startswith("[") or raw.endswith("]"):
        if not (raw.startswith("[") and raw.endswith("]")):
            return False
        inner = raw[1:-1]
        try:
            ip = ipaddress.ip_address(inner)
            return ip.version == 6 and ip.is_loopback
        except ValueError:
            return False
    if raw.lower() == "localhost":
        return True
    try:
        return ipaddress.ip_address(raw).is_loopback
    except ValueError:
        return False


def urlopen_no_redirect(
    req: urllib.request.Request,
    *,
    timeout: float = 15,
    bypass_proxies: bool = False,
) -> Any:
    """Open an HTTP(S) request without following any HTTP redirects.

    Non-loopback targets must use HTTPS so bearer tokens and enrollment keys
    are never transmitted in plaintext. Loopback requests always bypass proxies.
    """
    parsed = urllib.parse.urlparse(req.full_url)
    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https"):
        raise ValueError(f"Unsupported URL scheme: {parsed.scheme!r}")
    if not parsed.hostname:
        raise ValueError("URL must include a non-empty hostname")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("URL must not contain embedded credentials")
    is_loopback = is_loopback_hostname(parsed.hostname)
    if scheme == "http" and not is_loopback:
        raise ValueError(f"Non-loopback HTTP URL rejected (use https://): {parsed.hostname!r}")
    handlers: list[Any] = [NoRedirectHandler()]
    if bypass_proxies or is_loopback:
        handlers.insert(0, urllib.request.ProxyHandler({}))
    opener = urllib.request.build_opener(*handlers)
    return opener.open(req, timeout=timeout)


# ---------------------------------------------------------------------------
# Stage 1C: Typed data structures for trusted IO, birth/socket proof & DT-ID
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class TrustedReadResult:
    status: Literal["ok", "missing", "unsafe", "malformed"]
    data: Optional[bytes] = None
    reason: Optional[str] = None


@dataclass(frozen=True)
class DecomposedHermesHome:
    anchor_root: PurePath
    profile_rel_parts: Tuple[str, ...]
    profile_name: str
    canonical_home: PurePath
    logical_target_dir: PurePath


@dataclass(frozen=True)
class ProcessBirthFingerprint:
    kind: Literal["linux_ticks", "epoch_centiseconds", "ledger_boot_seconds", "ledger_epoch_seconds"]
    value: float | int
    boot_id: Optional[str] = None


@dataclass(frozen=True)
class LiveProcessInfo:
    pid: int
    alive: bool
    state: Optional[str] = None
    argv: Optional[Tuple[str, ...]] = None
    uid: Optional[int] = None
    owner_sid: Optional[str] = None
    pidns: Optional[str] = None
    self_pidns: Optional[str] = None
    boot_id: Optional[str] = None
    start_ticks: Optional[int] = None
    clk_tck: int = 100
    create_time: Optional[float] = None
    inspection_error: Optional[str] = None


@dataclass(frozen=True)
class ListenerSocket:
    family: Literal["ipv4", "ipv6"]
    bind_addr: str
    canonical_addr: str
    port: int
    pid: int
    socket_identity: Optional[str] = None


@dataclass(frozen=True)
class ListenerOwnerSnapshot:
    family: Literal["ipv4", "ipv6"]
    bind_addr: str
    canonical_addr: str
    port: int
    owner_pids: frozenset[int]
    socket_identities: frozenset[str]
    incarnations: Tuple[Tuple[int, Optional[int], Optional[float]], ...]


@dataclass(frozen=True)
class StatusProbeResult:
    status: Literal["ok", "unreachable", "malformed", "disabled"]
    install_id_state: Literal["valid", "omitted", "malformed"]
    install_id: Optional[str] = None
    auth_required: Optional[bool] = None
    gateway_running: Optional[bool] = None
    payload: Optional[Dict[str, Any]] = None


@dataclass(frozen=True)
class GatewayDiscoveryResult:
    addr: str
    method: Literal[
        "explicit",
        "env",
        "install_id_match",
        "standalone_webapp_verified",
        "gated_local_verified",
        "ungated_legacy",
    ]
    proof_source: Optional[str] = None
    resolved_home: Optional[Path] = None
    install_id: Optional[str] = None
    auth_required: Optional[bool] = None
    gateway_running: Optional[bool] = None
    owner_snapshot: Optional[ListenerOwnerSnapshot] = None
    verified_pid: Optional[int] = None
    verified_birth: Optional[ProcessBirthFingerprint] = None
    status_probe: Optional[StatusProbeResult] = None


_ENV_PCT_RE = re.compile(r"%([A-Za-z_][A-Za-z0-9_]*)%")
_ENV_DOLLAR_RE = re.compile(r"\$(?:\{([A-Za-z_][A-Za-z0-9_]*)\}|([A-Za-z_][A-Za-z0-9_]*))")
_PIDNS_LINK_RE = re.compile(r"^pid:\[(\d+)\]$")

# Windows ACL & handle constants (pure constants usable cross-platform)
_WIN_INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value
_WIN_FILE_ATTRIBUTE_DIRECTORY = 0x0010
_WIN_FILE_ATTRIBUTE_REPARSE_POINT = 0x0400
_WIN_FILE_DELETE_CHILD = 0x0040
_WIN_DIR_UNSAFE_MASK = (
    0x0002  # FILE_ADD_FILE / FILE_WRITE_DATA
    | 0x0004  # FILE_ADD_SUBDIRECTORY / FILE_APPEND_DATA
    | _WIN_FILE_DELETE_CHILD
    | 0x00010000  # DELETE
    | 0x00040000  # WRITE_DAC
    | 0x00080000  # WRITE_OWNER
    | 0x10000000  # GENERIC_ALL
    | 0x40000000  # GENERIC_WRITE
)
_WIN_FILE_UNSAFE_MASK = (
    0x0002  # FILE_WRITE_DATA
    | 0x0004  # FILE_APPEND_DATA
    | 0x0100  # FILE_WRITE_ATTRIBUTES
    | 0x00010000  # DELETE
    | 0x00040000  # WRITE_DAC
    | 0x00080000  # WRITE_OWNER
    | 0x10000000  # GENERIC_ALL
    | 0x40000000  # GENERIC_WRITE
)
# Exact 3 permitted principal categories: current user + SYSTEM (S-1-5-18) + Administrators (S-1-5-32-544) (D08)
_WIN_TRUSTED_SYSTEM_SIDS = frozenset({"S-1-5-18", "S-1-5-32-544"})
_WIN_INHERIT_ONLY_ACE = 0x08
_WIN_OWNER_RIGHTS_SID = "S-1-3-4"


def _is_abs_for_platform(path_text: str, platform_name: str) -> bool:
    if platform_name == "win32":
        return PureWindowsPath(path_text).is_absolute()
    return posixpath.isabs(path_text)


def _expand_hermes_home_from_env(
    raw: str,
    env_map: Mapping[str, str],
    *,
    platform_name: Optional[str] = None,
) -> Optional[Path]:
    """Map-only HERMES_HOME expansion mirroring upstream C hermes_constants.py:166-197.

    Never reads ambient os.environ or Path.home(). Returns None on undefined variables,
    missing HOME/USERPROFILE for '~', or relative results.
    """
    plat = sys.platform if platform_name is None else platform_name
    text = str(raw or "").strip()
    if not text:
        return None
    names = {str(k).upper(): str(v) for k, v in env_map.items() if v is not None}
    unresolved = False

    def _sub_pct(match: re.Match[str]) -> str:
        nonlocal unresolved
        key = match.group(1).upper()
        if key not in names:
            unresolved = True
            return match.group(0)
        return names[key]

    def _sub_dollar(match: re.Match[str]) -> str:
        nonlocal unresolved
        key = (match.group(1) or match.group(2) or "").upper()
        if key not in names:
            unresolved = True
            return match.group(0)
        return names[key]

    expanded = _ENV_PCT_RE.sub(_sub_pct, text)
    expanded = _ENV_DOLLAR_RE.sub(_sub_dollar, expanded)
    if unresolved:
        return None

    if expanded == "~" or expanded.startswith("~/") or expanded.startswith("~\\"):
        home_key = "USERPROFILE" if plat == "win32" else "HOME"
        home_val = names.get(home_key, "").strip()
        if not home_val:
            return None
        tail = expanded[1:]
        expanded = home_val + tail

    if not _is_abs_for_platform(expanded, plat):
        return None
    return Path(expanded)


def _safe_user_home(user_home: Optional[Callable[[], Path]] = None) -> Optional[Path]:
    home_fn = Path.home if user_home is None else user_home
    try:
        return home_fn()
    except RuntimeError:
        return None


def _try_platform_default_hermes_home(
    environ: Optional[Mapping[str, str]] = None,
    user_home: Optional[Callable[[], Path]] = None,
    *,
    platform_name: Optional[str] = None,
) -> Optional[Path]:
    """Derive platform default Hermes root; returns None when an explicit mapping lacks an absolute home (R6-03).

    Ambient calls (``environ is None``) read ``os.environ`` and may fall back to ``user_home`` / ``Path.home()``.
    Explicitly supplied mappings (``environ is not None``) NEVER consult ``os.environ`` or ``Path.home()``.
    """
    plat = sys.platform if platform_name is None else platform_name
    is_ambient = environ is None
    env_map = os.environ if is_ambient else environ
    suffix = str(env_map.get("HERMES_DATA_DIR_SUFFIX") or "")
    if plat == "win32":
        local_appdata = _lookup_env_case_insensitive(env_map, "LOCALAPPDATA")
        if local_appdata and _is_abs_for_platform(local_appdata, plat):
            return Path(local_appdata) / f"hermes{suffix}"
        userprofile = _lookup_env_case_insensitive(env_map, "USERPROFILE")
        if userprofile and _is_abs_for_platform(userprofile, plat):
            return Path(userprofile) / "AppData" / "Local" / f"hermes{suffix}"
        if not is_ambient:
            return None
        uh = _safe_user_home(user_home)
        base = (uh / "AppData" / "Local") if uh is not None else Path(".")
        return base / f"hermes{suffix}"
    env_home = str(env_map.get("HOME") or "").strip()
    if env_home and _is_abs_for_platform(env_home, plat):
        return Path(env_home) / f".hermes{suffix}"
    if not is_ambient:
        return None
    uh = _safe_user_home(user_home)
    return (uh if uh is not None else Path(".")) / f".hermes{suffix}"


def _platform_default_hermes_home(
    environ: Optional[Mapping[str, str]] = None,
    user_home: Optional[Callable[[], Path]] = None,
    *,
    platform_name: Optional[str] = None,
) -> Path:
    """Platform default Hermes root with literal HERMES_DATA_DIR_SUFFIX (no expansion on suffix)."""
    plat = sys.platform if platform_name is None else platform_name
    resolved = _try_platform_default_hermes_home(environ, user_home, platform_name=plat)
    if resolved is not None:
        return resolved
    env_map = os.environ if environ is None else environ
    suffix = str(env_map.get("HERMES_DATA_DIR_SUFFIX") or "")
    return Path(".") / (f"hermes{suffix}" if plat == "win32" else f".hermes{suffix}")


def _norm_path_key(p: Path) -> str:
    try:
        return str(p.resolve(strict=False))
    except OSError:
        return str(p)


def _call_hermes_get_hermes_home() -> Optional[Path]:
    """Call Hermes's dynamic ``get_hermes_home()`` on every lookup when running inside Hermes."""
    try:
        from hermes_constants import get_hermes_home  # type: ignore[import-not-found]
    except ImportError:
        return None
    if not callable(get_hermes_home):
        return None
    val = get_hermes_home()
    if val is None or not str(val).strip():
        return None
    return Path(str(val).strip())


def resolve_bound_hermes_home(
    *,
    explicit_home: Any = _UNSPECIFIED,
    env: Optional[Mapping[str, str]] = None,
    active_host_bound: bool = False,
    platform_name: Optional[str] = None,
) -> Optional[Path]:
    """Resolve expressly bound Hermes home, or None when unbound (R5-02, R6-04)."""
    plat = sys.platform if platform_name is None else platform_name
    if explicit_home is None:
        return None
    if explicit_home is not _UNSPECIFIED:
        if isinstance(explicit_home, PurePath):
            if explicit_home.is_absolute():
                return explicit_home  # type: ignore[return-value]
            if plat != "win32" and isinstance(explicit_home, PureWindowsPath) and not explicit_home.drive:
                raw = explicit_home.as_posix().strip()
            else:
                raw = str(explicit_home).strip()
        else:
            raw = str(explicit_home).strip()
        if not raw:
            return None
        if env is not None:
            return _expand_hermes_home_from_env(raw, env, platform_name=plat)
        return Path(os.path.expandvars(raw)).expanduser()

    if env is not None:
        raw_env = str(env.get("HERMES_HOME") or "").strip()
        if not raw_env:
            return None
        return _expand_hermes_home_from_env(raw_env, env, platform_name=plat)

    # Ambient path (env is None): active task override beats HERMES_HOME env (R5-02, R6-04)
    live_home: Optional[Path] = None
    hc = sys.modules.get("hermes_constants")
    if hc is None:
        try:
            import hermes_constants as hc  # type: ignore[import-not-found]
        except ImportError:
            hc = None

    if hc is not None:
        override_fn = getattr(hc, "get_hermes_home_override", None)
        get_fn = getattr(hc, "get_hermes_home", None)
        if callable(get_fn):
            val = get_fn()
            if val is not None and str(val).strip():
                live_home = Path(str(val).strip())
        if callable(override_fn) and override_fn():
            # Take authoritative get_hermes_home() directly (preserves A expansion & B/C literal)
            if live_home is not None:
                return live_home
            return Path(str(override_fn()).strip())
        if live_home is not None:
            default_plat = _platform_default_hermes_home(None, Path.home, platform_name=plat)
            suffix = str(os.environ.get("HERMES_DATA_DIR_SUFFIX") or "")
            uh = _safe_user_home()
            default_dot = (uh / f".hermes{suffix}") if uh is not None else None
            env_home_raw = str(os.environ.get("HERMES_HOME") or "").strip()
            env_home_path = Path(env_home_raw).expanduser() if env_home_raw else None
            live_norm = _norm_path_key(live_home)
            default_keys = {_norm_path_key(default_plat)}
            if default_dot is not None:
                default_keys.add(_norm_path_key(default_dot))
            if env_home_path is not None:
                default_keys.add(_norm_path_key(env_home_path))
            if live_norm not in default_keys:
                return live_home

    ambient_env_raw = str(os.environ.get("HERMES_HOME") or "").strip()
    if ambient_env_raw:
        ambient_map = dict(os.environ)
        uh = _safe_user_home()
        if uh is not None:
            ambient_map.setdefault("HOME", str(uh))
            ambient_map.setdefault("USERPROFILE", str(uh))
        return _expand_hermes_home_from_env(ambient_env_raw, ambient_map, platform_name=plat)

    if active_host_bound:
        if live_home is not None:
            return live_home
        return _platform_default_hermes_home(None, Path.home, platform_name=plat)

    return None


def _has_active_hermes_profile_scope(resolved_home: Path) -> bool:
    """True when Hermes is serving a scoped/non-default profile home."""
    if resolved_home.parent.name == "profiles":
        return True
    try:
        import hermes_constants  # type: ignore[import-not-found]
    except ImportError:
        return False
    override_fn = getattr(hermes_constants, "get_hermes_home_override", None)
    if callable(override_fn) and override_fn():
        return True
    env_home = os.environ.get("HERMES_HOME", "").strip()
    baseline = Path(env_home).expanduser() if env_home else _platform_default_hermes_home()
    return _norm_path_key(resolved_home) != _norm_path_key(baseline)


def _try_resolve_hermes_home_dir(
    explicit: Optional[str | Path] = None,
    *,
    env: Optional[Mapping[str, str]] = None,
    platform_name: Optional[str] = None,
) -> Optional[Path]:
    """Resolve Hermes home directory, returning None when an explicit env map cannot establish a home (R7-01)."""
    plat = sys.platform if platform_name is None else platform_name
    bound = resolve_bound_hermes_home(
        explicit_home=explicit if explicit is not None else _UNSPECIFIED,
        env=env,
        active_host_bound=False,
        platform_name=plat,
    )
    if bound is not None:
        return bound
    if env is None:
        live_home = _call_hermes_get_hermes_home()
        if live_home is not None:
            return live_home
        return _platform_default_hermes_home(None, Path.home, platform_name=plat)
    return _try_platform_default_hermes_home(env, None, platform_name=plat)


def resolve_hermes_home_dir(
    explicit: Optional[str | Path] = None,
    *,
    env: Optional[Mapping[str, str]] = None,
    platform_name: Optional[str] = None,
) -> Path:
    plat = sys.platform if platform_name is None else platform_name
    resolved = _try_resolve_hermes_home_dir(explicit, env=env, platform_name=plat)
    if resolved is not None:
        return resolved
    return _platform_default_hermes_home(env, None, platform_name=plat)


def default_gateway_addr() -> str:
    override = os.environ.get("HERMES_GATEWAY_ADDR", "").strip()
    if override:
        return override
    return DEFAULT_GATEWAY_ADDR


def validate_loopback_gateway_addr(addr: str) -> str:
    """Accept ONLY canonical 127.0.0.1:<1..65535> or [::1]:<1..65535> (AGENTS.md + B2)."""
    raw = str(addr or "").strip()
    if not raw:
        raise ValueError("Gateway address cannot be empty")
    if raw.startswith("["):
        end = raw.find("]:")
        if end == -1:
            raise ValueError(f"Invalid IPv6 gateway address (expected [::1]:port): {addr}")
        host = raw[1:end]
        port_str = raw[end + 2 :]
    else:
        if raw.count(":") != 1:
            raise ValueError(f"Invalid gateway address (expected host:port): {addr}")
        host, port_str = raw.rsplit(":", 1)

    try:
        ip = ipaddress.ip_address(host)
    except ValueError as exc:
        raise ValueError(f"Gateway host must be canonical loopback (127.0.0.1 or ::1): {addr}") from exc
    if ip not in (ipaddress.IPv4Address("127.0.0.1"), ipaddress.IPv6Address("::1")):
        raise ValueError(f"Non-canonical or non-loopback gateway target rejected: {addr}")

    if not port_str.isascii() or not port_str.isdigit():
        raise ValueError(f"Invalid gateway port: {addr}")
    port = int(port_str)
    if not (1 <= port <= 65535):
        raise ValueError(f"Gateway port out of range (1..65535): {addr}")
    return f"[::1]:{port}" if ip.version == 6 else f"127.0.0.1:{port}"


def _split_canonical_host_port(addr: str) -> Tuple[Literal["ipv4", "ipv6"], str, int]:
    validated = validate_loopback_gateway_addr(addr)
    if validated.startswith("[::1]:"):
        return "ipv6", "::1", int(validated[6:])
    return "ipv4", "127.0.0.1", int(validated.rsplit(":", 1)[1])


def default_state_dir() -> Path:
    override = os.environ.get("HERMES_RELAY_STATE_DIR", "").strip()
    if override:
        return Path(override)
    hermes_dir = resolve_hermes_home_dir()
    hermes_relay_dir = hermes_dir / "relay"

    # Inside a multiplexed Hermes gateway serving multiple profiles, never fall back
    # to the global legacy ~/.hermes-flux-relay directory or another profile's identity.
    if _has_active_hermes_profile_scope(hermes_dir):
        return hermes_relay_dir

    legacy_dir = Path.home() / ".hermes-flux-relay"
    hermes_home_env = os.environ.get("HERMES_HOME", "").strip()

    # Prevent split-brain between systemd ($HERMES_HOME/relay) and interactive SSH CLI
    if hermes_home_env:
        if config_path(hermes_relay_dir).exists() or not config_path(legacy_dir).exists():
            return hermes_relay_dir
        return legacy_dir
    if config_path(hermes_relay_dir).exists():
        return hermes_relay_dir
    if config_path(legacy_dir).exists():
        return legacy_dir
    if hermes_dir.is_dir():
        return hermes_relay_dir
    return legacy_dir


# ---------------------------------------------------------------------------
# Stage 1C: Raw-component layout decomposition & handle-pinned trusted reader
# ---------------------------------------------------------------------------


def decompose_hermes_home_layout(
    target_home: Path | PurePath | str,
    *,
    platform_name: Optional[str] = None,
    lstat_fn: Optional[Callable[[Any], Any]] = None,
) -> Tuple[Optional[DecomposedHermesHome], Optional[str]]:
    """Inspect raw path components BEFORE lexical collapse using target-flavor PurePath (D02, R5-05)."""
    plat = sys.platform if platform_name is None else platform_name
    raw_str = (
        target_home.as_posix()
        if (plat != "win32" and isinstance(target_home, PureWindowsPath) and not target_home.drive)
        else str(target_home)
    )
    if not raw_str.strip():
        return None, "empty_path"
    if "\x00" in raw_str:
        return None, "null_byte_in_path"

    native_match = (plat == "win32") == (sys.platform == "win32")

    if plat == "win32":
        norm_str = ntpath.normpath(raw_str)
        pure_norm: PurePath = Path(norm_str) if native_match else PureWindowsPath(norm_str)
        pure_cls: Any = Path if native_match else PureWindowsPath
    else:
        # POSIX: walk raw components left-to-right BEFORE collapsing any '..' (R5-05)
        stat_l = os.lstat if lstat_fn is None else lstat_fn
        raw_pure: PurePath = Path(raw_str) if native_match else PurePosixPath(raw_str)
        pure_cls = Path if native_match else PurePosixPath
        stack: List[str] = []
        for part in raw_pure.parts:
            if part == ".":
                continue
            if part == "..":
                if not stack or (len(stack) == 1 and stack[0] in ("/", "\\")):
                    return None, "ambiguous_pardir_traversal"
                prefix_path = pure_cls(*stack)
                try:
                    st = stat_l(prefix_path)
                except OSError:
                    return None, "ambiguous_pardir_traversal"
                if stat.S_ISLNK(st.st_mode):
                    return None, "ambiguous_pardir_traversal"
                stack.pop()
                continue
            stack.append(part)
        if not stack:
            return None, "empty_path"
        pure_norm = pure_cls(*stack)

    parts = pure_norm.parts
    profile_rel_parts: Tuple[str, ...] = ()
    profile_name = "default"
    anchor_root: PurePath = pure_norm

    if "profiles" in parts:
        idx = len(parts) - 1 - list(reversed(parts)).index("profiles")
        remaining = parts[idx + 1 :]
        if len(remaining) != 1 or remaining[0] in ("", ".", ".."):
            return None, "unsupported_profile_layout"
        if idx == 0:
            return None, "unsupported_profile_layout"
        anchor_root = pure_cls(*parts[:idx])
        profile_name = remaining[0]
        profile_rel_parts = ("profiles", profile_name)

    canonical: PurePath = pure_norm
    if native_match and isinstance(pure_norm, Path):
        try:
            canonical = pure_norm.resolve(strict=False)
        except OSError:
            canonical = pure_norm

    return (
        DecomposedHermesHome(
            anchor_root=anchor_root,
            profile_rel_parts=profile_rel_parts,
            profile_name=profile_name,
            canonical_home=canonical,
            logical_target_dir=pure_norm,
        ),
        None,
    )


def _read_trusted_local_bytes_posix(
    anchor_root: Path,
    rel_parts: Tuple[str, ...],
    *,
    max_bytes: int = MAX_TRUSTED_FILE_BYTES,
    expected_uid: Optional[int] = None,
    expected_logical_dir: Optional[Path] = None,
    posix_ops: Optional[Mapping[str, Any]] = None,
) -> TrustedReadResult:
    """POSIX handle-pinned directory-chain & leaf reader (fully injectable for cross-OS testing)."""
    ops = posix_ops or {}
    open_fn = ops.get("open", os.open)
    fstat_fn = ops.get("fstat", os.fstat)
    stat_fn = ops.get("stat", os.stat)
    read_fn = ops.get("read", os.read)
    close_fn = ops.get("close", os.close)
    geteuid_fn = ops.get("geteuid", getattr(os, "geteuid", lambda: 0))
    resolve_fn = ops.get("resolve", lambda p: Path(p).resolve(strict=False))

    o_rdonly = getattr(os, "O_RDONLY", 0)
    o_directory = int(ops.get("O_DIRECTORY", getattr(os, "O_DIRECTORY", 0)))
    o_nofollow = int(ops.get("O_NOFOLLOW", getattr(os, "O_NOFOLLOW", 0)))
    o_nonblock = int(ops.get("O_NONBLOCK", getattr(os, "O_NONBLOCK", 0)))

    if not rel_parts or any(p in ("", ".", "..") or "/" in p or "\\" in p or "\x00" in p for p in rel_parts):
        return TrustedReadResult("unsafe", reason="invalid_relative_parts")

    target_uid = int(expected_uid) if expected_uid is not None else int(geteuid_fn())
    opened_fds: List[int] = []
    try:
        # Resolve ONLY the expressly permitted operator-managed root alias once
        resolved_root = resolve_fn(anchor_root)
        try:
            root_fd = open_fn(str(resolved_root), o_rdonly | o_directory)
        except FileNotFoundError:
            return TrustedReadResult("missing", reason="root_missing")
        except OSError as exc:
            return TrustedReadResult("unsafe", reason=f"root_open_failed:{exc.errno}")
        opened_fds.append(root_fd)

        root_st = fstat_fn(root_fd)
        if not stat.S_ISDIR(root_st.st_mode):
            return TrustedReadResult("unsafe", reason="root_not_dir")
        if (root_st.st_mode & 0o022) != 0:
            return TrustedReadResult("unsafe", reason="root_unsafe_mode")
        if int(root_st.st_uid) != target_uid:
            return TrustedReadResult("unsafe", reason="root_foreign_owner")

        cur_fd = root_fd
        cur_st = root_st
        for seg in rel_parts[:-1]:
            try:
                next_fd = open_fn(seg, o_rdonly | o_directory | o_nofollow, dir_fd=cur_fd)
            except FileNotFoundError:
                return TrustedReadResult("missing", reason=f"dir_missing:{seg}")
            except OSError as exc:
                if exc.errno == errno.ELOOP:
                    return TrustedReadResult("unsafe", reason=f"dir_symlink:{seg}")
                return TrustedReadResult("unsafe", reason=f"dir_open_failed:{seg}")
            opened_fds.append(next_fd)
            seg_st = fstat_fn(next_fd)
            if not stat.S_ISDIR(seg_st.st_mode):
                return TrustedReadResult("unsafe", reason=f"dir_not_dir:{seg}")
            if (seg_st.st_mode & 0o022) != 0:
                return TrustedReadResult("unsafe", reason=f"dir_unsafe_mode:{seg}")
            if int(seg_st.st_uid) != target_uid:
                return TrustedReadResult("unsafe", reason=f"dir_foreign_owner:{seg}")
            cur_fd = next_fd
            cur_st = seg_st

        if expected_logical_dir is not None:
            try:
                logical_st = stat_fn(expected_logical_dir)
            except OSError:
                return TrustedReadResult("unsafe", reason="logical_dir_unverifiable")
            if (logical_st.st_dev, logical_st.st_ino) != (cur_st.st_dev, cur_st.st_ino):
                return TrustedReadResult("unsafe", reason="logical_dir_identity_mismatch")

        leaf = rel_parts[-1]
        try:
            leaf_fd = open_fn(leaf, o_rdonly | o_nofollow | o_nonblock, dir_fd=cur_fd)
        except FileNotFoundError:
            return TrustedReadResult("missing", reason=f"leaf_missing:{leaf}")
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                return TrustedReadResult("unsafe", reason=f"leaf_symlink:{leaf}")
            return TrustedReadResult("unsafe", reason=f"leaf_open_failed:{leaf}")
        opened_fds.append(leaf_fd)

        leaf_st = fstat_fn(leaf_fd)
        if not stat.S_ISREG(leaf_st.st_mode):
            return TrustedReadResult("unsafe", reason="leaf_not_regular")
        if (leaf_st.st_mode & 0o022) != 0:
            return TrustedReadResult("unsafe", reason="leaf_unsafe_mode")
        if int(leaf_st.st_uid) != target_uid:
            return TrustedReadResult("unsafe", reason="leaf_foreign_owner")
        if int(leaf_st.st_size) > max_bytes:
            return TrustedReadResult("unsafe", reason="oversized")

        chunks: List[bytes] = []
        total = 0
        while True:
            chunk = read_fn(leaf_fd, min(65536, max_bytes + 1 - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
            if total > max_bytes:
                return TrustedReadResult("unsafe", reason="oversized")
        return TrustedReadResult("ok", data=b"".join(chunks))
    finally:
        for fd in reversed(opened_fds):
            try:
                close_fn(fd)
            except OSError:
                pass


def _make_default_win32_trust_ops() -> Dict[str, Any]:
    """Native Win32 handle/ACL primitives for Windows hosts (compact ctypes wrapper)."""
    win_dll = getattr(ctypes, "WinDLL", None)
    if win_dll is None:
        return {}
    k32 = win_dll("kernel32", use_last_error=True)
    adv = win_dll("advapi32", use_last_error=True)

    class _ByHandleFileInfo(ctypes.Structure):
        _fields_ = [
            ("dwFileAttributes", ctypes.c_uint32),
            ("ftCreationTimeLow", ctypes.c_uint32),
            ("ftCreationTimeHigh", ctypes.c_uint32),
            ("ftLastAccessTimeLow", ctypes.c_uint32),
            ("ftLastAccessTimeHigh", ctypes.c_uint32),
            ("ftLastWriteTimeLow", ctypes.c_uint32),
            ("ftLastWriteTimeHigh", ctypes.c_uint32),
            ("dwVolumeSerialNumber", ctypes.c_uint32),
            ("nFileSizeHigh", ctypes.c_uint32),
            ("nFileSizeLow", ctypes.c_uint32),
            ("nNumberOfLinks", ctypes.c_uint32),
            ("nFileIndexHigh", ctypes.c_uint32),
            ("nFileIndexLow", ctypes.c_uint32),
        ]

    k32.CreateFileW.argtypes = [
        ctypes.c_wchar_p,
        ctypes.c_uint32,
        ctypes.c_uint32,
        ctypes.c_void_p,
        ctypes.c_uint32,
        ctypes.c_uint32,
        ctypes.c_void_p,
    ]
    k32.CreateFileW.restype = ctypes.c_void_p
    k32.GetFileInformationByHandle.argtypes = [ctypes.c_void_p, ctypes.POINTER(_ByHandleFileInfo)]
    k32.GetFileInformationByHandle.restype = ctypes.c_int
    k32.ReadFile.argtypes = [
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.c_uint32,
        ctypes.POINTER(ctypes.c_uint32),
        ctypes.c_void_p,
    ]
    k32.ReadFile.restype = ctypes.c_int
    k32.CloseHandle.argtypes = [ctypes.c_void_p]
    k32.CloseHandle.restype = ctypes.c_int
    k32.LocalFree.argtypes = [ctypes.c_void_p]
    k32.LocalFree.restype = ctypes.c_void_p
    adv.GetSecurityInfo.argtypes = [
        ctypes.c_void_p,
        ctypes.c_uint32,
        ctypes.c_uint32,
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.c_void_p,
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.c_void_p,
        ctypes.POINTER(ctypes.c_void_p),
    ]
    adv.GetSecurityInfo.restype = ctypes.c_uint32
    adv.ConvertSidToStringSidW.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p)]
    adv.ConvertSidToStringSidW.restype = ctypes.c_int
    adv.GetAclInformation.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_uint32, ctypes.c_uint32]
    adv.GetAclInformation.restype = ctypes.c_int
    adv.GetAce.argtypes = [ctypes.c_void_p, ctypes.c_uint32, ctypes.POINTER(ctypes.c_void_p)]
    adv.GetAce.restype = ctypes.c_int

    def _sid_to_str(sid_ptr: int) -> Optional[str]:
        if not sid_ptr:
            return None
        str_ptr = ctypes.c_void_p(0)
        if not adv.ConvertSidToStringSidW(sid_ptr, ctypes.byref(str_ptr)) or not str_ptr.value:
            return None
        try:
            return ctypes.wstring_at(str_ptr.value)
        finally:
            k32.LocalFree(str_ptr.value)

    def _current_user_sid() -> Optional[str]:
        return _read_win32_process_owner_sid(os.getpid())

    def _create_file(path: str, is_dir: bool, open_reparse: bool) -> Tuple[int, int]:
        # FILE_SHARE_READ | FILE_SHARE_WRITE (deliberately omitting FILE_SHARE_DELETE)
        flags = (0x02000000 if is_dir else 0) | (0x00200000 if open_reparse else 0)
        access = 0x00020000 | (0x0001 if not is_dir else 0)  # READ_CONTROL | FILE_READ_DATA
        h = k32.CreateFileW(path, access, 0x00000001 | 0x00000002, None, 3, flags, None)
        err = ctypes.get_last_error()
        return (int(h) if h is not None else int(_WIN_INVALID_HANDLE_VALUE), int(err))

    def _get_file_info(h: int) -> Optional[Dict[str, Any]]:
        info = _ByHandleFileInfo()
        if not k32.GetFileInformationByHandle(ctypes.c_void_p(h), ctypes.byref(info)):
            return None
        return {
            "attributes": int(info.dwFileAttributes),
            "identity": (int(info.dwVolumeSerialNumber), int(info.nFileIndexHigh), int(info.nFileIndexLow)),
            "size": (int(info.nFileSizeHigh) << 32) | int(info.nFileSizeLow),
        }

    def _get_security_info(h: int) -> Tuple[int, Optional[str], Optional[List[Tuple[int, str, int, int]]], int]:
        owner_ptr = ctypes.c_void_p(0)
        dacl_ptr = ctypes.c_void_p(0)
        sd_ptr = ctypes.c_void_p(0)
        rc = int(
            adv.GetSecurityInfo(
                ctypes.c_void_p(h),
                1,  # SE_FILE_OBJECT
                0x00000001 | 0x00000004,  # OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION
                ctypes.byref(owner_ptr),
                None,
                ctypes.byref(dacl_ptr),
                None,
                ctypes.byref(sd_ptr),
            )
        )
        if rc != 0:
            # Acquisition failed: caller must NOT LocalFree (D08)
            return (rc, None, None, 0)
        sd_val = int(sd_ptr.value or 0)
        try:
            owner_sid = _sid_to_str(int(owner_ptr.value or 0))
            if not dacl_ptr.value:
                return (0, owner_sid, None, sd_val)
            acl_size_info = (ctypes.c_uint32 * 3)()
            if not adv.GetAclInformation(dacl_ptr.value, ctypes.byref(acl_size_info), 12, 2):
                return (1, owner_sid, None, sd_val)
            entries: List[Tuple[int, str, int, int]] = []
            for idx in range(int(acl_size_info[0])):
                ace_ptr = ctypes.c_void_p(0)
                if not adv.GetAce(dacl_ptr.value, idx, ctypes.byref(ace_ptr)) or not ace_ptr.value:
                    return (1, owner_sid, None, sd_val)
                ace_type = ctypes.c_uint8.from_address(ace_ptr.value).value
                ace_flags = ctypes.c_uint8.from_address(ace_ptr.value + 1).value
                mask = ctypes.c_uint32.from_address(ace_ptr.value + 4).value
                ace_sid = _sid_to_str(ace_ptr.value + 8) or ""
                entries.append((int(ace_type), ace_sid, int(mask), int(ace_flags)))
            return (0, owner_sid, entries, sd_val)
        except Exception:  # noqa: BLE001
            # Secondary parse/conversion exception: preserve sd_val so caller still frees descriptor (D08)
            return (1, None, None, sd_val)

    def _read_handle(h: int, max_read: int) -> bytes:
        buf = ctypes.create_string_buffer(max_read)
        read_n = ctypes.c_uint32(0)
        if not k32.ReadFile(ctypes.c_void_p(h), buf, max_read, ctypes.byref(read_n), None):
            raise OSError("ReadFile failed")
        return buf.raw[: int(read_n.value)]

    return {
        "create_file": _create_file,
        "get_file_info": _get_file_info,
        "get_security_info": _get_security_info,
        "read_handle": _read_handle,
        "close_handle": lambda h: bool(k32.CloseHandle(ctypes.c_void_p(h))),
        "local_free": lambda ptr: k32.LocalFree(ctypes.c_void_p(ptr)),
        "current_user_sid": _current_user_sid,
        "resolve_root": lambda p: Path(p).resolve(strict=False),
    }


def _verify_win_handle_security(
    handle: int,
    *,
    is_dir: bool,
    permitted_sids: Set[str],
    get_security_info_fn: Callable[[int], Tuple[int, Optional[str], Optional[Sequence[Tuple[Any, ...]]], int]],
    local_free_fn: Callable[[int], Any],
) -> Optional[str]:
    """Verify Windows handle owner & DACL (exact 3 principal categories + unconditional LocalFree, D08)."""
    rc, owner_sid, dacl_entries, sd_ptr = get_security_info_fn(handle)
    try:
        if rc != 0:
            return f"security_info_failed:{rc}"
        if not owner_sid or owner_sid not in permitted_sids:
            return "untrusted_owner_sid"
        if dacl_entries is None:
            return "null_dacl"
        unsafe_mask = _WIN_DIR_UNSAFE_MASK if is_dir else _WIN_FILE_UNSAFE_MASK
        for ace in dacl_entries:
            ace_type = int(ace[0])
            ace_sid = str(ace[1])
            mask = int(ace[2])
            ace_flags = int(ace[3]) if len(ace) >= 4 else 0
            # Inherit-only ACEs (INHERIT_ONLY_ACE=0x08) do not grant effective access on this object itself
            if (ace_flags & _WIN_INHERIT_ONLY_ACE) != 0:
                continue
            # OWNER RIGHTS (S-1-3-4) applies strictly to the already-verified effective owner_sid
            if ace_sid == _WIN_OWNER_RIGHTS_SID:
                continue
            # ACCESS_ALLOWED_ACE_TYPE == 0
            if ace_type == 0 and ace_sid not in permitted_sids and (mask & unsafe_mask) != 0:
                if is_dir and (mask & _WIN_FILE_DELETE_CHILD) != 0:
                    return "untrusted_file_delete_child_ace"
                return "untrusted_write_ace"
        return None
    finally:
        # Unconditionally free any non-null descriptor acquired by GetSecurityInfo (even on secondary error)
        if sd_ptr != 0:
            local_free_fn(sd_ptr)


def _read_trusted_local_bytes_windows(
    anchor_root: Path,
    rel_parts: Tuple[str, ...],
    *,
    max_bytes: int = MAX_TRUSTED_FILE_BYTES,
    win_ops: Optional[Mapping[str, Any]] = None,
) -> TrustedReadResult:
    """Windows ROOT-first pinned-ancestor handle walk with exact CloseHandle & LocalFree tracking."""
    if not rel_parts or any(p in ("", ".", "..") or "/" in p or "\\" in p or "\x00" in p for p in rel_parts):
        return TrustedReadResult("unsafe", reason="invalid_relative_parts")

    ops = dict(_make_default_win32_trust_ops()) if win_ops is None else dict(win_ops)
    if not ops:
        return TrustedReadResult("unsafe", reason="win32_ops_unavailable")

    create_file_fn = ops["create_file"]
    get_file_info_fn = ops["get_file_info"]
    get_security_info_fn = ops["get_security_info"]
    read_handle_fn = ops["read_handle"]
    close_handle_fn = ops["close_handle"]
    local_free_fn = ops["local_free"]
    current_sid_fn = ops["current_user_sid"]
    resolve_root_fn = ops.get("resolve_root", lambda p: Path(p).resolve(strict=False))

    user_sid = current_sid_fn()
    if not user_sid:
        return TrustedReadResult("unsafe", reason="owner_sid_indeterminate")
    permitted_sids = set(_WIN_TRUSTED_SYSTEM_SIDS) | {str(user_sid)}

    pinned_handles: List[int] = []
    invalid_h = int(_WIN_INVALID_HANDLE_VALUE)

    def _is_valid_h(h: int) -> bool:
        return bool(h) and int(h) != invalid_h

    try:
        # Step 1: Verify ROOT handle itself (identity, owner SID, DACL incl. FILE_DELETE_CHILD) FIRST!
        resolved_root_str = str(resolve_root_fn(anchor_root))
        h_root, err = create_file_fn(resolved_root_str, True, False)
        if not _is_valid_h(h_root):
            if err in (2, 3):  # ERROR_FILE_NOT_FOUND, ERROR_PATH_NOT_FOUND
                return TrustedReadResult("missing", reason="root_missing")
            return TrustedReadResult("unsafe", reason=f"root_open_failed:{err}")
        pinned_handles.append(h_root)

        root_info = get_file_info_fn(h_root)
        if not root_info or not (int(root_info["attributes"]) & _WIN_FILE_ATTRIBUTE_DIRECTORY):
            return TrustedReadResult("unsafe", reason="root_not_dir")
        root_sec_err = _verify_win_handle_security(
            h_root,
            is_dir=True,
            permitted_sids=permitted_sids,
            get_security_info_fn=get_security_info_fn,
            local_free_fn=local_free_fn,
        )
        if root_sec_err is not None:
            return TrustedReadResult("unsafe", reason=f"root_{root_sec_err}")

        pinned_parent_id = tuple(root_info["identity"])
        cur_path_str = resolved_root_str

        # Step 2: Walk intermediate directories with FILE_FLAG_OPEN_REPARSE_POINT & parent-identity check
        for seg in rel_parts[:-1]:
            parent_path_str = cur_path_str
            cur_path_str = ntpath.join(cur_path_str, seg)
            h_dir, err = create_file_fn(cur_path_str, True, True)
            if not _is_valid_h(h_dir):
                if err in (2, 3):
                    return TrustedReadResult("missing", reason=f"dir_missing:{seg}")
                return TrustedReadResult("unsafe", reason=f"dir_open_failed:{seg}:{err}")
            pinned_handles.append(h_dir)

            dir_info = get_file_info_fn(h_dir)
            if not dir_info:
                return TrustedReadResult("unsafe", reason=f"dir_info_failed:{seg}")
            attrs = int(dir_info["attributes"])
            if attrs & _WIN_FILE_ATTRIBUTE_REPARSE_POINT:
                return TrustedReadResult("unsafe", reason=f"dir_reparse_point:{seg}")
            if not (attrs & _WIN_FILE_ATTRIBUTE_DIRECTORY):
                return TrustedReadResult("unsafe", reason=f"dir_not_dir:{seg}")

            # Verify actual parent handle identity matches pinned parent (blocks swap attacks)
            h_pchk, perr = create_file_fn(parent_path_str, True, True)
            if not _is_valid_h(h_pchk):
                return TrustedReadResult("unsafe", reason=f"parent_recheck_failed:{perr}")
            try:
                p_info = get_file_info_fn(h_pchk)
            finally:
                close_handle_fn(h_pchk)
            if not p_info or tuple(p_info["identity"]) != pinned_parent_id:
                return TrustedReadResult("unsafe", reason=f"parent_identity_changed:{seg}")

            dir_sec_err = _verify_win_handle_security(
                h_dir,
                is_dir=True,
                permitted_sids=permitted_sids,
                get_security_info_fn=get_security_info_fn,
                local_free_fn=local_free_fn,
            )
            if dir_sec_err is not None:
                return TrustedReadResult("unsafe", reason=f"dir_{dir_sec_err}:{seg}")
            pinned_parent_id = tuple(dir_info["identity"])

        # Step 3: Open regular leaf with FILE_FLAG_OPEN_REPARSE_POINT & verify parent identity + ACL
        leaf = rel_parts[-1]
        parent_path_str = cur_path_str
        leaf_path_str = ntpath.join(cur_path_str, leaf)
        h_leaf, err = create_file_fn(leaf_path_str, False, True)
        if not _is_valid_h(h_leaf):
            if err in (2, 3):
                return TrustedReadResult("missing", reason=f"leaf_missing:{leaf}")
            return TrustedReadResult("unsafe", reason=f"leaf_open_failed:{leaf}:{err}")
        pinned_handles.append(h_leaf)

        leaf_info = get_file_info_fn(h_leaf)
        if not leaf_info:
            return TrustedReadResult("unsafe", reason="leaf_info_failed")
        leaf_attrs = int(leaf_info["attributes"])
        if leaf_attrs & _WIN_FILE_ATTRIBUTE_REPARSE_POINT:
            return TrustedReadResult("unsafe", reason="leaf_reparse_point")
        if leaf_attrs & _WIN_FILE_ATTRIBUTE_DIRECTORY:
            return TrustedReadResult("unsafe", reason="leaf_not_regular")

        h_pchk, perr = create_file_fn(parent_path_str, True, True)
        if not _is_valid_h(h_pchk):
            return TrustedReadResult("unsafe", reason=f"parent_recheck_failed:{perr}")
        try:
            p_info = get_file_info_fn(h_pchk)
        finally:
            close_handle_fn(h_pchk)
        if not p_info or tuple(p_info["identity"]) != pinned_parent_id:
            return TrustedReadResult("unsafe", reason="parent_identity_changed:leaf")

        leaf_sec_err = _verify_win_handle_security(
            h_leaf,
            is_dir=False,
            permitted_sids=permitted_sids,
            get_security_info_fn=get_security_info_fn,
            local_free_fn=local_free_fn,
        )
        if leaf_sec_err is not None:
            return TrustedReadResult("unsafe", reason=f"leaf_{leaf_sec_err}")

        if int(leaf_info.get("size", 0)) > max_bytes:
            return TrustedReadResult("unsafe", reason="oversized")
        try:
            data = read_handle_fn(h_leaf, max_bytes + 1)
        except OSError:
            return TrustedReadResult("unsafe", reason="leaf_read_failed")
        if len(data) > max_bytes:
            return TrustedReadResult("unsafe", reason="oversized")
        return TrustedReadResult("ok", data=data)
    finally:
        for h in reversed(pinned_handles):
            close_handle_fn(h)


def read_trusted_local_file(
    target_home: Path | str,
    rel_parts: Tuple[str, ...],
    *,
    at_install_root: bool = False,
    max_bytes: int = MAX_TRUSTED_FILE_BYTES,
    expected_uid: Optional[int] = None,
    platform_name: Optional[str] = None,
    posix_ops: Optional[Mapping[str, Any]] = None,
    win_ops: Optional[Mapping[str, Any]] = None,
    lstat_fn: Optional[Callable[[Path], Any]] = None,
) -> TrustedReadResult:
    """Shared trusted handle-verified reader for Hermes runtime/config/identity files."""
    plat = sys.platform if platform_name is None else platform_name
    decomp, err = decompose_hermes_home_layout(target_home, platform_name=plat, lstat_fn=lstat_fn)
    if err is not None or decomp is None:
        return TrustedReadResult("unsafe", reason=err or "invalid_home_layout")

    walk_parts = rel_parts if at_install_root else (decomp.profile_rel_parts + rel_parts)
    if plat == "win32":
        return _read_trusted_local_bytes_windows(
            decomp.anchor_root,
            walk_parts,
            max_bytes=max_bytes,
            win_ops=win_ops,
        )
    logical_dir = decomp.anchor_root if at_install_root else decomp.logical_target_dir
    if len(rel_parts) > 1:
        logical_dir = logical_dir.joinpath(*rel_parts[:-1])
    return _read_trusted_local_bytes_posix(
        decomp.anchor_root,
        walk_parts,
        max_bytes=max_bytes,
        expected_uid=expected_uid,
        expected_logical_dir=logical_dir,
        posix_ops=posix_ops,
    )


# ---------------------------------------------------------------------------
# Stage 1C: Pure OS parsers (Linux / Windows / macOS), typed births & TTL
# ---------------------------------------------------------------------------


def _parse_linux_pidns_link(raw_link: str) -> Optional[str]:
    """Parse '/proc/<pid>/ns/pid' symlink target 'pid:[4026532534]' -> '4026532534'."""
    m = _PIDNS_LINK_RE.fullmatch(str(raw_link or "").strip())
    return m.group(1) if m else None


def _parse_linux_proc_stat(stat_text: str) -> Optional[Tuple[str, int]]:
    """Parse '/proc/<pid>/stat' handling parens/spaces in comm -> (state_char, start_ticks)."""
    text = str(stat_text or "").strip()
    close_idx = text.rfind(")")
    if close_idx == -1:
        return None
    fields = text[close_idx + 1 :].split()
    # Field 3 is state (fields[0]); field 22 is starttime (fields[19])
    if len(fields) < 20:
        return None
    state_ch = fields[0]
    try:
        start_ticks = int(fields[19])
    except ValueError:
        return None
    if start_ticks <= 0:
        return None
    return state_ch, start_ticks


def _parse_proc_net_tcp_text(
    text: str,
    *,
    is_ipv6: bool,
    byteorder: str = sys.byteorder,
) -> List[Tuple[Literal["ipv4", "ipv6"], str, int, str]]:
    """Parse Linux /proc/net/tcp{,6} returning LISTEN entries on 127.0.0.1/0.0.0.0/::1/:: only."""
    results: List[Tuple[Literal["ipv4", "ipv6"], str, int, str]] = []
    for raw_line in text.splitlines()[1:]:
        parts = raw_line.split()
        if len(parts) < 10:
            continue
        state_hex = parts[3].upper()
        if state_hex != "0A":  # TCP_LISTEN
            continue
        local_field = parts[1]
        if ":" not in local_field:
            continue
        addr_hex, port_hex = local_field.split(":", 1)
        try:
            port = int(port_hex, 16)
        except ValueError:
            continue
        if not (1 <= port <= 65535):
            continue
        inode = parts[9]
        if not inode.isdigit() or inode == "0":
            continue
        try:
            if not is_ipv6:
                if len(addr_hex) != 8:
                    continue
                val = int(addr_hex, 16)
                ip_bytes = val.to_bytes(4, byteorder=byteorder)  # type: ignore[arg-type]
                ip_str = str(ipaddress.IPv4Address(ip_bytes))
                if ip_str not in ("127.0.0.1", "0.0.0.0"):
                    continue
                results.append(("ipv4", ip_str, port, f"socket:[{inode}]"))
            else:
                if len(addr_hex) != 32:
                    continue
                words = [
                    int(addr_hex[i : i + 8], 16).to_bytes(4, byteorder=byteorder)  # type: ignore[arg-type]
                    for i in range(0, 32, 8)
                ]
                ip_str = str(ipaddress.IPv6Address(b"".join(words)))
                if ip_str not in ("::1", "::"):
                    continue
                results.append(("ipv6", ip_str, port, f"socket:[{inode}]"))
        except ValueError:
            continue
    return results


def _parse_lsof_listen_output(text: str) -> List[ListenerSocket]:
    """Parse macOS `lsof -nP -iTCP -sTCP:LISTEN -Fptnf` strictly preserving IPv4 vs IPv6 family."""
    listeners: List[ListenerSocket] = []
    cur_pid: Optional[int] = None
    cur_fd: Optional[str] = None
    cur_family: Optional[Literal["ipv4", "ipv6"]] = None

    for raw_line in text.splitlines():
        if not raw_line:
            continue
        tag, val = raw_line[0], raw_line[1:].strip()
        if tag == "p":
            cur_pid = int(val) if val.isdigit() and int(val) > 0 else None
            cur_fd = None
            cur_family = None
        elif tag == "f":
            cur_fd = val or None
            cur_family = None
        elif tag == "t":
            if val == "IPv4":
                cur_family = "ipv4"
            elif val == "IPv6":
                cur_family = "ipv6"
            else:
                cur_family = None
        elif tag == "n" and cur_pid is not None and cur_family is not None:
            endpoint = val.split(" ", 1)[0]
            if ":" not in endpoint:
                continue
            host_part, port_str = endpoint.rsplit(":", 1)
            if not port_str.isdigit():
                continue
            port = int(port_str)
            if not (1 <= port <= 65535):
                continue
            host_clean = host_part.strip("[]").lower()
            if cur_family == "ipv4":
                if host_clean == "*":
                    bind_addr = "0.0.0.0"
                elif host_clean in ("127.0.0.1", "0.0.0.0"):
                    bind_addr = host_clean
                else:
                    continue
                canonical = f"127.0.0.1:{port}"
            else:
                if host_clean == "*":
                    bind_addr = "::"
                elif host_clean in ("::1", "::"):
                    bind_addr = host_clean
                else:
                    continue
                canonical = f"[::1]:{port}"
            sock_id = f"{cur_pid}:{cur_fd or endpoint}"
            listeners.append(
                ListenerSocket(
                    family=cur_family,
                    bind_addr=bind_addr,
                    canonical_addr=canonical,
                    port=port,
                    pid=cur_pid,
                    socket_identity=sock_id,
                )
            )
    return listeners


def _parse_windows_tcp_table_buffer(buf: bytes, *, is_ipv6: bool) -> List[ListenerSocket]:
    """Parse MIB_TCPTABLE_OWNER_PID / MIB_TCP6TABLE_OWNER_PID raw buffer (exact struct sizes)."""
    if len(buf) < 4:
        return []
    count = struct.unpack_from("<I", buf, 0)[0]
    row_size = 56 if is_ipv6 else 24
    if 4 + count * row_size > len(buf):
        return []
    out: List[ListenerSocket] = []
    offset = 4
    for _ in range(count):
        if not is_ipv6:
            state, local_addr_raw, local_port_raw, _rem_addr, _rem_port, pid = struct.unpack_from(
                "<IIIIII", buf, offset
            )
            offset += row_size
            if state != 2 or pid <= 0:  # MIB_TCP_STATE_LISTEN == 2
                continue
            ip_str = str(ipaddress.IPv4Address(local_addr_raw.to_bytes(4, "little")))
            if ip_str not in ("127.0.0.1", "0.0.0.0"):
                continue
            port = socket.ntohs(local_port_raw & 0xFFFF)
            if not (1 <= port <= 65535):
                continue
            out.append(
                ListenerSocket(
                    family="ipv4",
                    bind_addr=ip_str,
                    canonical_addr=f"127.0.0.1:{port}",
                    port=port,
                    pid=int(pid),
                    socket_identity=None,
                )
            )
        else:
            local_bytes = buf[offset : offset + 16]
            _local_scope, local_port_raw = struct.unpack_from("<II", buf, offset + 16)
            state, pid = struct.unpack_from("<II", buf, offset + 48)
            offset += row_size
            if state != 2 or pid <= 0:
                continue
            ip_str = str(ipaddress.IPv6Address(local_bytes))
            if ip_str not in ("::1", "::"):
                continue
            port = socket.ntohs(local_port_raw & 0xFFFF)
            if not (1 <= port <= 65535):
                continue
            out.append(
                ListenerSocket(
                    family="ipv6",
                    bind_addr=ip_str,
                    canonical_addr=f"[::1]:{port}",
                    port=port,
                    pid=int(pid),
                    socket_identity=None,
                )
            )
    return out


def _collect_windows_tcp_listeners(
    *,
    get_table_fn: Optional[Callable[[int, int], Tuple[int, bytes, int]]] = None,
) -> Optional[List[ListenerSocket]]:
    """Collect Windows TCP listeners with up to 3 total attempts per family on buffer growth."""
    if get_table_fn is None:
        win_dll = getattr(ctypes, "WinDLL", None)
        if win_dll is None:
            return None
        try:
            iphlpapi = win_dll("iphlpapi", use_last_error=True)
            iphlpapi.GetExtendedTcpTable.argtypes = [
                ctypes.c_void_p,
                ctypes.POINTER(ctypes.c_uint32),
                ctypes.c_int,
                ctypes.c_uint32,
                ctypes.c_uint32,
                ctypes.c_uint32,
            ]
            iphlpapi.GetExtendedTcpTable.restype = ctypes.c_uint32
        except Exception:  # noqa: BLE001
            return None

        def _native_get_table(af: int, size_hint: int) -> Tuple[int, bytes, int]:
            sz = ctypes.c_uint32(size_hint)
            buf = ctypes.create_string_buffer(size_hint) if size_hint > 0 else None
            rc = int(iphlpapi.GetExtendedTcpTable(buf, ctypes.byref(sz), 0, af, 5, 0))
            return rc, (buf.raw[: int(sz.value)] if buf is not None and rc == 0 else b""), int(sz.value)

        get_table_fn = _native_get_table

    combined: List[ListenerSocket] = []
    for af, is_ipv6 in ((2, False), (23, True)):  # AF_INET=2, AF_INET6=23
        size_hint = 16384
        success = False
        for _attempt in range(3):  # Unified max 3 total attempts (R3-04)
            rc, data, needed = get_table_fn(af, size_hint)
            if rc == 0:
                combined.extend(_parse_windows_tcp_table_buffer(data, is_ipv6=is_ipv6))
                success = True
                break
            if rc == 122 and needed > size_hint and needed <= 16 * 1024 * 1024:
                size_hint = needed + 4096
                continue
            return None
        if not success:
            return None
    return combined


def _collect_linux_tcp_listeners(
    *,
    proc_root: Path = Path("/proc"),
    self_pidns: Optional[str] = None,
) -> Optional[List[ListenerSocket]]:
    """Collect Linux LISTEN sockets joined to same-pidns live PIDs via /proc/<pid>/fd."""
    if not proc_root.is_dir():
        return None
    try:
        tcp4_raw = (proc_root / "net" / "tcp").read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return None
    try:
        tcp6_raw = (proc_root / "net" / "tcp6").read_text(encoding="utf-8", errors="ignore")
    except OSError:
        tcp6_raw = ""

    raw_entries = _parse_proc_net_tcp_text(tcp4_raw, is_ipv6=False) + _parse_proc_net_tcp_text(
        tcp6_raw, is_ipv6=True
    )
    if not raw_entries:
        return []
    by_inode: Dict[str, List[Tuple[Literal["ipv4", "ipv6"], str, int]]] = {}
    for fam, bind_addr, port, sock_id in raw_entries:
        by_inode.setdefault(sock_id, []).append((fam, bind_addr, port))

    if self_pidns is None:
        try:
            self_pidns = _parse_linux_pidns_link(os.readlink(proc_root / "self" / "ns" / "pid"))
        except OSError:
            return None
    if not self_pidns:
        return None

    listeners: List[ListenerSocket] = []
    try:
        entries = list(proc_root.iterdir())
    except OSError:
        return None
    for entry in entries:
        if not entry.name.isdigit():
            continue
        pid = int(entry.name)
        try:
            target_ns = _parse_linux_pidns_link(os.readlink(entry / "ns" / "pid"))
        except OSError:
            continue
        if target_ns != self_pidns:
            continue
        fd_dir = entry / "fd"
        try:
            fds = list(fd_dir.iterdir())
        except OSError:
            continue
        seen_inodes: Set[str] = set()
        for fd_item in fds:
            try:
                link_target = os.readlink(fd_item)
            except OSError:
                continue
            if link_target in by_inode and link_target not in seen_inodes:
                seen_inodes.add(link_target)
                for fam, bind_addr, port in by_inode[link_target]:
                    canonical = f"[::1]:{port}" if fam == "ipv6" else f"127.0.0.1:{port}"
                    listeners.append(
                        ListenerSocket(
                            family=fam,
                            bind_addr=bind_addr,
                            canonical_addr=canonical,
                            port=port,
                            pid=pid,
                            socket_identity=link_target,
                        )
                    )
    return listeners


def _collect_macos_tcp_listeners(
    *,
    run_fn: Optional[Callable[..., Any]] = None,
) -> Optional[List[ListenerSocket]]:
    try:
        res = _run_system_command(
            ["lsof", "-nP", "-iTCP", "-sTCP:LISTEN", "-Fptnf"],
            timeout=2.0,
            run_fn=run_fn,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if getattr(res, "returncode", 1) != 0:
        return None
    return _parse_lsof_listen_output(str(getattr(res, "stdout", "") or ""))


def _read_win32_process_owner_sid(pid: int) -> Optional[str]:
    win_dll = getattr(ctypes, "WinDLL", None)
    if win_dll is None:
        return None
    try:
        k32 = win_dll("kernel32", use_last_error=True)
        adv = win_dll("advapi32", use_last_error=True)
        k32.OpenProcess.argtypes = [ctypes.c_uint32, ctypes.c_int, ctypes.c_uint32]
        k32.OpenProcess.restype = ctypes.c_void_p
        k32.CloseHandle.argtypes = [ctypes.c_void_p]
        k32.CloseHandle.restype = ctypes.c_int
        k32.LocalFree.argtypes = [ctypes.c_void_p]
        k32.LocalFree.restype = ctypes.c_void_p
        adv.OpenProcessToken.argtypes = [ctypes.c_void_p, ctypes.c_uint32, ctypes.POINTER(ctypes.c_void_p)]
        adv.OpenProcessToken.restype = ctypes.c_int
        adv.GetTokenInformation.argtypes = [
            ctypes.c_void_p,
            ctypes.c_uint32,
            ctypes.c_void_p,
            ctypes.c_uint32,
            ctypes.POINTER(ctypes.c_uint32),
        ]
        adv.GetTokenInformation.restype = ctypes.c_int
        adv.ConvertSidToStringSidW.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p)]
        adv.ConvertSidToStringSidW.restype = ctypes.c_int
    except Exception:  # noqa: BLE001
        return None

    ph = k32.OpenProcess(0x1000, 0, int(pid))
    if not ph:
        return None
    th = ctypes.c_void_p(0)
    try:
        if not adv.OpenProcessToken(ph, 0x0008, ctypes.byref(th)) or not th.value:
            return None
        try:
            needed = ctypes.c_uint32(0)
            adv.GetTokenInformation(th.value, 1, None, 0, ctypes.byref(needed))
            if not (8 <= needed.value <= 65536):
                return None
            buf = ctypes.create_string_buffer(needed.value)
            if not adv.GetTokenInformation(th.value, 1, buf, needed.value, ctypes.byref(needed)):
                return None
            sid_ptr = ctypes.c_void_p.from_buffer_copy(buf).value
            if not sid_ptr:
                return None
            str_ptr = ctypes.c_void_p(0)
            if not adv.ConvertSidToStringSidW(sid_ptr, ctypes.byref(str_ptr)) or not str_ptr.value:
                return None
            try:
                return ctypes.wstring_at(str_ptr.value)
            finally:
                k32.LocalFree(str_ptr.value)
        finally:
            k32.CloseHandle(th.value)
    finally:
        k32.CloseHandle(ph)


def _filetime_to_unix_seconds(low: int, high: int) -> Optional[float]:
    ticks_100ns = (int(high) << 32) | int(low)
    if ticks_100ns <= 116444736000000000:
        return None
    return (ticks_100ns - 116444736000000000) / 10_000_000.0


def _read_win32_process_create_time(pid: int) -> Optional[float]:
    win_dll = getattr(ctypes, "WinDLL", None)
    if win_dll is None:
        return None
    try:
        k32 = win_dll("kernel32", use_last_error=True)
        k32.OpenProcess.argtypes = [ctypes.c_uint32, ctypes.c_int, ctypes.c_uint32]
        k32.OpenProcess.restype = ctypes.c_void_p
        k32.CloseHandle.argtypes = [ctypes.c_void_p]
        k32.CloseHandle.restype = ctypes.c_int
        k32.GetProcessTimes.argtypes = [
            ctypes.c_void_p,
            ctypes.c_void_p,
            ctypes.c_void_p,
            ctypes.c_void_p,
            ctypes.c_void_p,
        ]
        k32.GetProcessTimes.restype = ctypes.c_int
    except Exception:  # noqa: BLE001
        return None
    ph = k32.OpenProcess(0x1000, 0, int(pid))
    if not ph:
        return None
    try:
        ct = (ctypes.c_uint32 * 2)()
        et = (ctypes.c_uint32 * 2)()
        kt = (ctypes.c_uint32 * 2)()
        ut = (ctypes.c_uint32 * 2)()
        if not k32.GetProcessTimes(ph, ct, et, kt, ut):
            return None
        return _filetime_to_unix_seconds(ct[0], ct[1])
    finally:
        k32.CloseHandle(ph)


def _parse_darwin_kinfo_proc_create_time(raw: bytes) -> Optional[float]:
    """Extract p_starttime (tv_sec, tv_usec) from macOS kinfo_proc struct."""
    if len(raw) < 16:
        return None
    tv_sec, tv_usec = struct.unpack_from("<qq", raw, 0)
    if tv_sec <= 0 or not (0 <= tv_usec < 1_000_000):
        return None
    return float(tv_sec) + (float(tv_usec) / 1_000_000.0)


def _read_darwin_process_create_time(pid: int) -> Optional[float]:
    try:
        libsystem = ctypes.CDLL("/usr/lib/libSystem.B.dylib")
        sysctl_fn = libsystem.sysctl
        sysctl_fn.argtypes = [
            ctypes.POINTER(ctypes.c_int),
            ctypes.c_uint,
            ctypes.c_void_p,
            ctypes.POINTER(ctypes.c_size_t),
            ctypes.c_void_p,
            ctypes.c_size_t,
        ]
        sysctl_fn.restype = ctypes.c_int
    except Exception:  # noqa: BLE001
        return None
    mib = (ctypes.c_int * 4)(1, 14, 1, int(pid))  # CTL_KERN=1, KERN_PROC=14, KERN_PROC_PID=1
    size = ctypes.c_size_t(648)
    buf = ctypes.create_string_buffer(648)
    if int(sysctl_fn(mib, 4, buf, ctypes.byref(size), None, 0)) != 0 or size.value < 16:
        return None
    return _parse_darwin_kinfo_proc_create_time(buf.raw[:16])


def _is_valid_pid_value(raw_pid: Any) -> Optional[int]:
    if not isinstance(raw_pid, int) or isinstance(raw_pid, bool):
        return None
    if raw_pid <= 0 or raw_pid >= (1 << 31):
        return None
    return raw_pid


def _pid_is_hermes_process(argv: Optional[Sequence[str]]) -> bool:
    """True only when argv belongs to a genuine Hermes gateway/serve/dashboard process."""
    if not argv:
        return False
    tokens = [str(a).strip() for a in argv if str(a).strip()]
    if not tokens:
        return False
    joined_lower = " ".join(tokens).lower()
    if "hermes-flux-relay-sidecar" in joined_lower or "http.server" in joined_lower:
        return False
    exe_base = _exec_basename(tokens[0])
    if exe_base in ("hermes", "hermes.exe"):
        return True
    if any(tok in ("unittest", "pytest") or tok.endswith("unittest") for tok in tokens[1:4]):
        return False
    for tok in tokens:
        base = _exec_basename(tok)
        low = tok.replace("\\", "/").lower()
        if base in ("hermes", "hermes.exe"):
            return True
        if low in ("hermes_cli", "hermes_cli.main", "gateway.run", "gateway.run_api", "hermes_cli.web_server"):
            return True
        if low.endswith(("/hermes_cli/main.py", "/hermes_cli/web_server.py", "/gateway/run.py", "/gateway/run_api.py")):
            return True
    return False


def is_gateway_state_fresh(updated_at_raw: Any, *, now: Optional[float] = None) -> bool:
    """Unified relay TTL policy: 0.0 <= age <= 120.0 (future timestamps rejected as relay policy)."""
    now_ts = time.time() if now is None else float(now)
    ts: Optional[float] = None
    if isinstance(updated_at_raw, (int, float)) and not isinstance(updated_at_raw, bool):
        if math.isfinite(float(updated_at_raw)):
            ts = float(updated_at_raw)
    elif isinstance(updated_at_raw, str) and updated_at_raw.strip():
        raw_s = updated_at_raw.strip()
        if raw_s.endswith("Z"):
            raw_s = raw_s[:-1] + "+00:00"
        try:
            dt = datetime.fromisoformat(raw_s)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            ts = dt.timestamp()
        except ValueError:
            ts = None
    if ts is None or not math.isfinite(ts):
        return False
    age = now_ts - ts
    return 0.0 <= age <= GATEWAY_STATE_TTL_SECS


def _is_finite_positive_number(val: Any) -> bool:
    return (
        isinstance(val, (int, float))
        and not isinstance(val, bool)
        and math.isfinite(float(val))
        and float(val) > 0.0
    )


def _classify_birth_match(
    rec_birth: ProcessBirthFingerprint,
    live: LiveProcessInfo,
) -> Literal["matched", "mismatched", "unavailable"]:
    """Distinguish verified birth match, conclusive mismatch, and unavailable OS metadata (R5-01)."""
    if not _is_finite_positive_number(rec_birth.value):
        return "unavailable"
    # Reject known foreign boot BEFORE any epoch fallback (C hermes_cli/process_identity.py:161-172)
    if rec_birth.boot_id is not None:
        if not live.boot_id:
            return "unavailable"
        if str(rec_birth.boot_id).strip() != str(live.boot_id).strip():
            return "mismatched"

    if rec_birth.kind == "linux_ticks":
        if not isinstance(rec_birth.value, int) or isinstance(rec_birth.value, bool):
            return "unavailable"
        if live.start_ticks is None:
            return "unavailable"
        return "matched" if int(live.start_ticks) == int(rec_birth.value) else "mismatched"

    if rec_birth.kind == "epoch_centiseconds":
        if not isinstance(rec_birth.value, int) or isinstance(rec_birth.value, bool):
            return "unavailable"
        if live.create_time is None or not _is_finite_positive_number(live.create_time):
            return "unavailable"
        return "matched" if round(float(live.create_time) * 100.0) == int(rec_birth.value) else "mismatched"

    if rec_birth.kind == "ledger_boot_seconds":
        if not rec_birth.boot_id or not live.boot_id:
            return "unavailable"
        if rec_birth.boot_id != live.boot_id:
            return "mismatched"
        if live.start_ticks is None or live.clk_tck <= 0:
            return "unavailable"
        live_boot_secs = float(live.start_ticks) / float(live.clk_tck)
        return "matched" if live_boot_secs == float(rec_birth.value) else "mismatched"

    if rec_birth.kind == "ledger_epoch_seconds":
        if live.create_time is None or not _is_finite_positive_number(live.create_time):
            return "unavailable"
        return "matched" if abs(float(live.create_time) - float(rec_birth.value)) < 2.0 else "mismatched"

    return "unavailable"


def verify_process_birth(rec_birth: ProcessBirthFingerprint, live: LiveProcessInfo) -> bool:
    """Verify typed process birth with foreign-boot precedence & exact unit semantics (R2-01, R3-06)."""
    if not live.alive or live.state == "Z" or live.inspection_error is not None:
        return False
    return _classify_birth_match(rec_birth, live) == "matched"


class _DefaultOSInspector:
    """Default cross-platform OS process & listener inspector (injectable in tests)."""

    def __init__(self, *, proc_root: Optional[Path] = None, platform_name: Optional[str] = None) -> None:
        self.proc_root = proc_root if proc_root is not None else Path("/proc")
        self.platform_name = sys.platform if platform_name is None else platform_name

    def current_uid(self) -> Optional[int]:
        geteuid = getattr(os, "geteuid", None)
        return int(geteuid()) if callable(geteuid) else None

    def current_owner_sid(self) -> Optional[str]:
        if self.platform_name == "win32":
            return _read_win32_process_owner_sid(os.getpid())
        return None

    def collect_listeners(self) -> Optional[List[ListenerSocket]]:
        if self.platform_name.startswith("linux"):
            return _collect_linux_tcp_listeners(proc_root=self.proc_root)
        if self.platform_name == "win32":
            return _collect_windows_tcp_listeners()
        if self.platform_name == "darwin":
            return _collect_macos_tcp_listeners()
        return None

    def inspect_process(self, pid: int) -> LiveProcessInfo:
        valid_pid = _is_valid_pid_value(pid)
        if valid_pid is None:
            return LiveProcessInfo(pid=-1, alive=False)
        if self.platform_name.startswith("linux"):
            pdir = self.proc_root / str(valid_pid)
            try:
                st_dir = os.stat(pdir)
            except (FileNotFoundError, ProcessLookupError):
                return LiveProcessInfo(pid=valid_pid, alive=False)
            except OSError:
                return LiveProcessInfo(pid=valid_pid, alive=False, inspection_error="proc_stat_failed")
            try:
                stat_txt = (pdir / "stat").read_text(encoding="utf-8", errors="ignore")
            except (FileNotFoundError, ProcessLookupError):
                return LiveProcessInfo(pid=valid_pid, alive=False)
            except OSError:
                return LiveProcessInfo(pid=valid_pid, alive=True, uid=int(st_dir.st_uid), inspection_error="proc_stat_unreadable")
            parsed = _parse_linux_proc_stat(stat_txt)
            if parsed is None:
                return LiveProcessInfo(pid=valid_pid, alive=True, uid=int(st_dir.st_uid), inspection_error="proc_stat_unparseable")
            state_ch, start_ticks = parsed
            argv: Optional[Tuple[str, ...]]
            try:
                raw_cmd = (pdir / "cmdline").read_bytes()
                argv = tuple(a.decode("utf-8", errors="ignore") for a in raw_cmd.split(b"\x00") if a)
            except (FileNotFoundError, ProcessLookupError):
                return LiveProcessInfo(pid=valid_pid, alive=False)
            except OSError:
                argv = None
            try:
                pidns = _parse_linux_pidns_link(os.readlink(pdir / "ns" / "pid"))
            except OSError:
                pidns = None
            try:
                self_pidns = _parse_linux_pidns_link(os.readlink(self.proc_root / "self" / "ns" / "pid"))
            except OSError:
                self_pidns = None
            boot_id: Optional[str] = None
            boot_id_path = self.proc_root / "sys" / "kernel" / "random" / "boot_id"
            try:
                if boot_id_path.is_file():
                    boot_id = boot_id_path.read_text(encoding="utf-8").strip() or None
            except OSError:
                boot_id = None
            clk_tck = int(os.sysconf("SC_CLK_TCK")) if hasattr(os, "sysconf") else 100
            btime: Optional[float] = None
            try:
                for line in (self.proc_root / "stat").read_text(encoding="utf-8", errors="ignore").splitlines():
                    if line.startswith("btime "):
                        btime = float(line.split()[1])
                        break
            except (OSError, ValueError):
                btime = None
            create_time = (btime + (start_ticks / float(clk_tck))) if btime is not None else None
            return LiveProcessInfo(
                pid=valid_pid,
                alive=(state_ch != "Z"),
                state=state_ch,
                argv=argv,
                uid=int(st_dir.st_uid),
                pidns=pidns,
                self_pidns=self_pidns,
                boot_id=boot_id,
                start_ticks=start_ticks,
                clk_tck=clk_tck,
                create_time=create_time,
            )

        if self.platform_name == "win32":
            liveness, lerr = _query_win32_pid_liveness(valid_pid)
            if liveness == "dead":
                return LiveProcessInfo(pid=valid_pid, alive=False)
            if liveness == "error":
                return LiveProcessInfo(pid=valid_pid, alive=False, inspection_error=lerr or "win32_liveness_failed")
            argv_list = _read_pid_cmdline(valid_pid)
            return LiveProcessInfo(
                pid=valid_pid,
                alive=True,
                argv=tuple(argv_list) if argv_list else None,
                owner_sid=_read_win32_process_owner_sid(valid_pid),
                create_time=_read_win32_process_create_time(valid_pid),
            )

        if self.platform_name == "darwin":
            liveness, lerr = _query_darwin_pid_liveness(valid_pid)
            if liveness == "dead":
                return LiveProcessInfo(pid=valid_pid, alive=False)
            if liveness == "error":
                return LiveProcessInfo(pid=valid_pid, alive=False, inspection_error=lerr or "darwin_liveness_failed")
            argv_list = _read_pid_cmdline(valid_pid)
            uid_val: Optional[int] = None
            uid_str = _run_darwin_ps(valid_pid, "uid")
            if uid_str and uid_str.isdigit():
                uid_val = int(uid_str)
            return LiveProcessInfo(
                pid=valid_pid,
                alive=True,
                argv=tuple(argv_list) if argv_list else None,
                uid=uid_val,
                create_time=_read_darwin_process_create_time(valid_pid),
            )

        return LiveProcessInfo(pid=valid_pid, alive=False, inspection_error="unsupported_platform")


# ---------------------------------------------------------------------------
# Stage 1C: Local install_id & runtime record collection / discovery pipeline
# ---------------------------------------------------------------------------


def _normalize_valid_install_id(raw_id: Any) -> Optional[str]:
    if not isinstance(raw_id, str):
        return None
    norm = raw_id.strip()
    if len(norm) < 8 or len(norm) > 128 or norm.lower() in _INVALID_INSTALL_IDS:
        return None
    return norm


def _read_install_id_from_home(
    home: Path,
    *,
    platform_name: Optional[str] = None,
    posix_ops: Optional[Mapping[str, Any]] = None,
    win_ops: Optional[Mapping[str, Any]] = None,
    lstat_fn: Optional[Callable[[Path], Any]] = None,
) -> Optional[str]:
    """Read strictly <install_root>/install_id (never falls back to legacy gateway_state.json, D04)."""
    res = read_trusted_local_file(
        home,
        ("install_id",),
        at_install_root=True,
        platform_name=platform_name,
        posix_ops=posix_ops,
        win_ops=win_ops,
        lstat_fn=lstat_fn,
    )
    if res.status != "ok" or res.data is None:
        return None
    return _normalize_valid_install_id(res.data.decode("utf-8", errors="ignore"))


def _read_legacy_gateway_state_install_id(
    home: Path,
    *,
    platform_name: Optional[str] = None,
    posix_ops: Optional[Mapping[str, Any]] = None,
    win_ops: Optional[Mapping[str, Any]] = None,
    lstat_fn: Optional[Callable[[Path], Any]] = None,
) -> Optional[str]:
    """Discovery-only fallback for legacy gateway_state.json carrying install_id."""
    gst_res = read_trusted_local_file(
        home,
        ("gateway_state.json",),
        platform_name=platform_name,
        posix_ops=posix_ops,
        win_ops=win_ops,
        lstat_fn=lstat_fn,
    )
    if gst_res.status == "ok" and gst_res.data is not None:
        try:
            payload = json.loads(gst_res.data.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            payload = None
        if isinstance(payload, dict):
            return _normalize_valid_install_id(payload.get("install_id"))
    return None


def resolve_readonly_local_install_id(
    cfg: Optional[Mapping[str, Any]] = None,
    *,
    hermes_home: Any = _UNSPECIFIED,
    env: Optional[Mapping[str, str]] = None,
    active_host_bound: bool = False,
    platform_name: Optional[str] = None,
    posix_ops: Optional[Mapping[str, Any]] = None,
    win_ops: Optional[Mapping[str, Any]] = None,
) -> Optional[str]:
    """Pure read-only install-root install_id lookup (NEVER writes config or generates keys)."""
    if cfg:
        saved = _normalize_valid_install_id(cfg.get("gateway_install_id"))
        if saved:
            return saved
    bound_home = resolve_bound_hermes_home(
        explicit_home=hermes_home,
        env=env,
        active_host_bound=active_host_bound,
        platform_name=platform_name,
    )
    if bound_home is None:
        return None
    return _read_install_id_from_home(
        bound_home,
        platform_name=platform_name,
        posix_ops=posix_ops,
        win_ops=win_ops,
    )


def read_local_install_id(
    *,
    hermes_home: Optional[str | Path] = None,
    saved_cfg: Optional[Mapping[str, Any]] = None,
    env: Optional[Mapping[str, str]] = None,
    platform_name: Optional[str] = None,
    posix_ops: Optional[Mapping[str, Any]] = None,
    win_ops: Optional[Mapping[str, Any]] = None,
) -> Optional[str]:
    home = _try_resolve_hermes_home_dir(hermes_home, env=env, platform_name=platform_name)
    if home is not None:
        found = _read_install_id_from_home(
            home,
            platform_name=platform_name,
            posix_ops=posix_ops,
            win_ops=win_ops,
        )
        if found:
            return found
    if saved_cfg:
        return _normalize_valid_install_id(saved_cfg.get("gateway_install_id"))
    return None


def _normalize_loopback_candidate(host: Any, port: Any) -> Optional[str]:
    if isinstance(port, bool):
        return None
    try:
        port_num = int(port)
    except (TypeError, ValueError):
        return None
    if not (1 <= port_num <= 65535):
        return None
    raw_host = str(host or "").strip().strip("[]").lower()
    if raw_host in ("", "0.0.0.0", "localhost", "127.0.0.1"):
        mapped = "127.0.0.1"
    elif raw_host in ("::", "::1"):
        mapped = "::1"
    else:
        return None
    formatted = f"[{mapped}]:{port_num}" if mapped == "::1" else f"{mapped}:{port_num}"
    try:
        return validate_loopback_gateway_addr(formatted)
    except ValueError:
        return None


def _parse_url_loopback_candidate(raw_url: Any) -> Optional[str]:
    if not isinstance(raw_url, str) or "://" not in raw_url:
        return None
    try:
        parsed = urllib.parse.urlparse(raw_url.strip())
        if parsed.scheme not in ("http", "https") or not parsed.hostname or not parsed.port:
            return None
        return _normalize_loopback_candidate(parsed.hostname, parsed.port)
    except Exception:  # noqa: BLE001
        return None


def _read_proc_file_bounded_nofollow(
    entry: Path,
    filename: str,
    *,
    max_bytes: int = MAX_PROC_ENVIRON_BYTES,
    proc_ops: Optional[Mapping[str, Any]] = None,
) -> Tuple[Optional[bytes], str]:
    """Read /proc/<pid>/<file> via handle-pinned O_NOFOLLOW + dir_fd (or lstat check) with strict cap+1 bound (R5-05)."""
    use_dirfd = proc_ops is not None or (
        os.name != "nt" and hasattr(os, "O_NOFOLLOW") and hasattr(os, "O_DIRECTORY")
    )
    if use_dirfd:
        open_fn = proc_ops["open"] if proc_ops is not None else os.open
        fstat_fn = proc_ops["fstat"] if proc_ops is not None else os.fstat
        read_fn = proc_ops["read"] if proc_ops is not None else os.read
        close_fn = proc_ops["close"] if proc_ops is not None else os.close
        dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
        file_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
        dir_fd: Optional[int] = None
        file_fd: Optional[int] = None
        try:
            try:
                dir_fd = open_fn(str(entry), dir_flags)
            except FileNotFoundError:
                return None, "missing"
            except OSError:
                return None, "unreadable"

            st_dir = fstat_fn(dir_fd)
            if not stat.S_ISDIR(st_dir.st_mode):
                return None, "unreadable"

            try:
                file_fd = open_fn(filename, file_flags, dir_fd=dir_fd)
            except FileNotFoundError:
                return None, "missing"
            except OSError:
                return None, "unreadable"

            st_file = fstat_fn(file_fd)
            if not stat.S_ISREG(st_file.st_mode):
                return None, "unreadable"

            chunks: List[bytes] = []
            total = 0
            limit = max_bytes + 1
            while total < limit:
                want = min(65536, limit - total)
                chunk = read_fn(file_fd, want)
                if not chunk:
                    break
                chunks.append(chunk)
                total += len(chunk)
            if total > max_bytes:
                return None, "unreadable"
            return b"".join(chunks), "ok"
        except OSError:
            return None, "unreadable"
        finally:
            if file_fd is not None:
                try:
                    close_fn(file_fd)
                except OSError:
                    pass
            if dir_fd is not None:
                try:
                    close_fn(dir_fd)
                except OSError:
                    pass

    # Fallback path on platforms lacking O_NOFOLLOW/O_DIRECTORY (e.g. Windows synthetic proc_root)
    try:
        st_dir = os.lstat(entry)
    except FileNotFoundError:
        return None, "missing"
    except OSError:
        return None, "unreadable"
    if (
        stat.S_ISLNK(st_dir.st_mode)
        or not stat.S_ISDIR(st_dir.st_mode)
        or bool(getattr(st_dir, "st_file_attributes", 0) & _WIN_FILE_ATTRIBUTE_REPARSE_POINT)
    ):
        return None, "unreadable"

    target_path = entry / filename
    try:
        st_file = os.lstat(target_path)
    except FileNotFoundError:
        return None, "missing"
    except OSError:
        return None, "unreadable"
    if (
        stat.S_ISLNK(st_file.st_mode)
        or not stat.S_ISREG(st_file.st_mode)
        or bool(getattr(st_file, "st_file_attributes", 0) & _WIN_FILE_ATTRIBUTE_REPARSE_POINT)
    ):
        return None, "unreadable"

    try:
        with open(target_path, "rb") as fh:
            raw = fh.read(max_bytes + 1)
    except FileNotFoundError:
        return None, "missing"
    except OSError:
        return None, "unreadable"
    if len(raw) > max_bytes:
        return None, "unreadable"
    return raw, "ok"


def _decode_strict_utf8_env_value(raw_val: bytes) -> Optional[str]:
    """Decode an environ value strictly as UTF-8 without dropping invalid bytes (R5-04)."""
    try:
        return raw_val.decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        return None


def _read_proc_effective_hermes_home(
    entry: Path,
    *,
    platform_name: str = "linux",
    max_bytes: int = MAX_PROC_ENVIRON_BYTES,
    proc_ops: Optional[Mapping[str, Any]] = None,
) -> Tuple[Optional[str], str]:
    """Read /proc/<pid>/environ safely and derive the process's effective HERMES_HOME (R5-04, R5-05).

    Returns ``(effective_home_or_none, status)`` where status is one of:
    - ``"ok"``: derived from explicit ``HERMES_HOME`` or ``<HOME>/.hermes``
    - ``"missing"``: ``environ`` file does not exist
    - ``"unreadable"``: ``PermissionError``, symlink, overflow (> max_bytes), or other ``OSError``
    - ``"unattributable"``: ``environ`` readable but attribution data is missing, relative, or non-UTF-8
    """
    raw_env, read_status = _read_proc_file_bounded_nofollow(
        entry,
        "environ",
        max_bytes=max_bytes,
        proc_ops=proc_ops,
    )
    if read_status != "ok" or raw_env is None:
        return None, read_status

    raw_vars: Dict[bytes, bytes] = {}
    for item in raw_env.split(b"\0"):
        if not item or b"=" not in item:
            continue
        k_b, v_b = item.split(b"=", 1)
        if k_b:
            raw_vars[k_b] = v_b

    raw_hh_b = raw_vars.get(b"HERMES_HOME")
    if raw_hh_b is not None:
        raw_hh_dec = _decode_strict_utf8_env_value(raw_hh_b)
        if raw_hh_dec is None:
            return None, "unattributable"
        raw_hh = raw_hh_dec.strip()
        if raw_hh:
            strict_env: Dict[str, str] = {}
            for k_b, v_b in raw_vars.items():
                k_s = _decode_strict_utf8_env_value(k_b)
                v_s = _decode_strict_utf8_env_value(v_b)
                if k_s is not None and v_s is not None:
                    strict_env[k_s] = v_s
            expanded = _expand_hermes_home_from_env(raw_hh, strict_env, platform_name=platform_name)
            if expanded is not None:
                return (
                    expanded.as_posix()
                    if (platform_name != "win32" and isinstance(expanded, PureWindowsPath) and not expanded.drive)
                    else str(expanded)
                ), "ok"
            return None, "unattributable"

    raw_home_b = raw_vars.get(b"HOME")
    if raw_home_b is not None:
        raw_home_dec = _decode_strict_utf8_env_value(raw_home_b)
        if raw_home_dec is None:
            return None, "unattributable"
        raw_home = raw_home_dec.strip()
        if raw_home and _is_abs_for_platform(raw_home, platform_name):
            raw_suffix_b = raw_vars.get(b"HERMES_DATA_DIR_SUFFIX")
            suffix = ""
            if raw_suffix_b is not None:
                suffix_dec = _decode_strict_utf8_env_value(raw_suffix_b)
                if suffix_dec is None:
                    return None, "unattributable"
                suffix = suffix_dec
            return posixpath.join(raw_home, f".hermes{suffix}"), "ok"
    return None, "unattributable"


def _scan_proc_gateway_candidates_with_flags(
    proc_root: Optional[Path] = None,
    *,
    target_home: Optional[Path] = None,
    platform_name: Optional[str] = None,
    proc_ops: Optional[Mapping[str, Any]] = None,
    max_environ_bytes: int = MAX_PROC_ENVIRON_BYTES,
) -> Tuple[List[str], Set[str]]:
    """Scan /proc/<pid>/cmdline for serve/dashboard candidates filtered fail-closed by /proc/<pid>/environ (VPS-F2, R5-04, R5-05)."""
    root = proc_root if proc_root is not None else Path("/proc")
    if not root.is_dir():
        return [], set()
    plat = sys.platform if platform_name is None else platform_name
    canonical_target: Optional[PurePath] = None
    if target_home is not None:
        decomp_t, err_t = decompose_hermes_home_layout(target_home, platform_name=plat)
        if err_t is None and decomp_t is not None:
            canonical_target = decomp_t.canonical_home
        else:
            canonical_target = target_home

    found: List[str] = []
    isolated_addrs: Set[str] = set()
    try:
        entries = list(root.iterdir())
    except OSError:
        return [], set()
    for entry in entries:
        if not entry.name.isdigit():
            continue
        raw, cmd_st = _read_proc_file_bounded_nofollow(
            entry,
            "cmdline",
            max_bytes=max_environ_bytes,
            proc_ops=proc_ops,
        )
        if cmd_st != "ok" or not raw:
            continue
        argv = [arg.decode("utf-8", errors="ignore") for arg in raw.split(b"\0") if arg]
        if not argv:
            continue
        joined = " ".join(argv)
        if "hermes" not in joined.lower():
            continue
        if not any(sub in argv for sub in ("serve", "dashboard")):
            continue
        if canonical_target is not None:
            proc_home, env_status = _read_proc_effective_hermes_home(
                entry,
                platform_name=plat,
                max_bytes=max_environ_bytes,
                proc_ops=proc_ops,
            )
            if env_status != "ok" or proc_home is None:
                continue
            if not _home_matches_canonical(proc_home, canonical_target, platform_name=plat):
                continue
        host: Any = "127.0.0.1"
        port: Any = None
        is_isolated = "--isolated" in argv
        i = 0
        while i < len(argv):
            tok = argv[i]
            if tok == "--port" and i + 1 < len(argv):
                port = argv[i + 1]
                i += 2
                continue
            if tok.startswith("--port="):
                port = tok.split("=", 1)[1]
            elif tok == "--host" and i + 1 < len(argv):
                host = argv[i + 1]
                i += 2
                continue
            elif tok.startswith("--host="):
                host = tok.split("=", 1)[1]
            i += 1
        cand = _normalize_loopback_candidate(host, port)
        if cand:
            if is_isolated:
                isolated_addrs.add(cand)
            if cand not in found:
                found.append(cand)
    return found, isolated_addrs


def _scan_proc_gateway_candidates(proc_root: Optional[Path] = None) -> List[str]:
    found, _ = _scan_proc_gateway_candidates_with_flags(proc_root=proc_root)
    return found


@dataclass(frozen=True)
class _TrustedRuntimeRecord:
    source: Literal["spawn-ledger", "gateway.pid", "gateway_state", "webapp-isolated-owner"]
    pid: int
    birth: ProcessBirthFingerprint
    purpose: str
    pidns: Optional[str] = None
    hint_addr: Optional[str] = None
    extra_hint_addrs: Tuple[str, ...] = ()
    isolated: bool = False


def _extract_webapp_config_hint(
    target_home: Path,
    *,
    platform_name: Optional[str] = None,
    posix_ops: Optional[Mapping[str, Any]] = None,
    win_ops: Optional[Mapping[str, Any]] = None,
) -> Optional[str]:
    """Read trusted config.yaml webapp.{enabled,host,port,public_url} as a hint ONLY (never proof)."""
    res = read_trusted_local_file(
        target_home,
        ("config.yaml",),
        platform_name=platform_name,
        posix_ops=posix_ops,
        win_ops=win_ops,
    )
    if res.status != "ok" or res.data is None:
        return None
    text = res.data.decode("utf-8", errors="ignore")
    # Minimal safe block scan for `webapp:` section (no PyYAML required)
    in_webapp = False
    child_indent: Optional[int] = None
    enabled: Optional[bool] = None
    host: Any = "127.0.0.1"
    port: Any = None
    public_url: Optional[str] = None
    for raw_line in text.splitlines():
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        indent = len(raw_line) - len(raw_line.lstrip(" "))
        if indent == 0:
            in_webapp = stripped.startswith("webapp:") and stripped.split(":", 1)[1].strip() in ("", "#")
            child_indent = None
            continue
        if in_webapp:
            if child_indent is None:
                child_indent = indent
            if indent != child_indent or ":" not in stripped:
                continue
            k, v_raw = stripped.split(":", 1)
            k = k.strip()
            v = v_raw.split("#", 1)[0].strip().strip('"').strip("'")
            if k == "enabled":
                enabled = v.lower() == "true"
            elif k == "host" and v:
                host = v
            elif k == "port" and v:
                port = v
            elif k == "public_url" and v:
                public_url = v
    if enabled is False:
        return None
    cand = _normalize_loopback_candidate(host, port)
    if cand:
        return cand
    if public_url:
        return _parse_url_loopback_candidate(public_url)
    return None


def _parse_ledger_birth(row: Mapping[str, Any]) -> Tuple[Optional[ProcessBirthFingerprint], bool]:
    """Parse spawn-ledger row birth fields.

    Returns (birth_or_none, rejected_bad_boot_claim):
    - Missing OR both-None boot_start & boot_id => no boot claim -> epoch path (R3-06).
    - Partial or malformed boot claim => rejected fail-closed even if create_time populated (R2-01).
    """
    raw_bs = row.get("boot_start")
    raw_bid = row.get("boot_id")
    has_bs = raw_bs is not None
    has_bid = raw_bid is not None

    if has_bs or has_bid:
        if not (has_bs and has_bid):
            return None, True
        if not isinstance(raw_bid, str) or not raw_bid.strip():
            return None, True
        if not _is_finite_positive_number(raw_bs):
            return None, True
        return (
            ProcessBirthFingerprint(
                kind="ledger_boot_seconds",
                value=float(raw_bs),
                boot_id=raw_bid.strip(),
            ),
            False,
        )

    raw_ct = row.get("create_time")
    if not _is_finite_positive_number(raw_ct):
        return None, False
    return (
        ProcessBirthFingerprint(
            kind="ledger_epoch_seconds",
            value=float(raw_ct),
            boot_id=None,
        ),
        False,
    )


def _home_matches_canonical(raw_home: Any, canonical_home: PurePath, *, platform_name: Optional[str] = None) -> bool:
    if not isinstance(raw_home, str) or not raw_home.strip():
        return False
    plat = sys.platform if platform_name is None else platform_name
    native_match = (plat == "win32") == (sys.platform == "win32")
    raw_s = raw_home.strip()
    if not native_match:
        if plat == "win32":
            return ntpath.normcase(ntpath.normpath(raw_s)) == ntpath.normcase(ntpath.normpath(str(canonical_home)))
        c_s = canonical_home.as_posix() if (isinstance(canonical_home, PureWindowsPath) and not canonical_home.drive) else str(canonical_home)
        return posixpath.normpath(raw_s) == posixpath.normpath(c_s)
    try:
        cand = Path(raw_s).expanduser().resolve(strict=False)
        return cand == canonical_home
    except OSError:
        return False


def _collect_scoped_runtime_records(
    target_home: Path,
    *,
    now: Optional[float] = None,
    platform_name: Optional[str] = None,
    posix_ops: Optional[Mapping[str, Any]] = None,
    win_ops: Optional[Mapping[str, Any]] = None,
    lstat_fn: Optional[Callable[[Path], Any]] = None,
    hint_pids_out: Optional[Dict[int, Set[str]]] = None,
) -> Tuple[List[_TrustedRuntimeRecord], List[Tuple[str, str]], Set[str], List[str]]:
    """Read & validate all 4 scoped runtime sources via shared handle-pinned reader.

    Returns (strong_records, hint_addrs_with_source, isolated_addrs, unsafe_reasons).
    """
    plat = sys.platform if platform_name is None else platform_name
    decomp, err = decompose_hermes_home_layout(target_home, platform_name=plat, lstat_fn=lstat_fn)
    if err is not None or decomp is None:
        return [], [], set(), [err or "invalid_home_layout"]

    records: List[_TrustedRuntimeRecord] = []
    hints: List[Tuple[str, str]] = []
    isolated_addrs: Set[str] = set()
    unsafe_reasons: List[str] = []
    is_linux = plat.startswith("linux")
    start_kind: Literal["linux_ticks", "epoch_centiseconds"] = (
        "linux_ticks" if is_linux else "epoch_centiseconds"
    )

    def _read_json(
        home_p: Path,
        rel: Tuple[str, ...],
        *,
        at_root: bool = False,
    ) -> Tuple[Optional[Any], str, Optional[str]]:
        res = read_trusted_local_file(
            home_p,
            rel,
            at_install_root=at_root,
            platform_name=plat,
            posix_ops=posix_ops,
            win_ops=win_ops,
            lstat_fn=lstat_fn,
        )
        if res.status == "missing":
            return None, "missing", None
        if res.status != "ok" or res.data is None:
            unsafe_reasons.append(f"{'/'.join(rel)}:{res.reason or res.status}")
            return None, "unsafe", res.reason
        try:
            return json.loads(res.data.decode("utf-8")), "ok", None
        except (UnicodeDecodeError, ValueError):
            unsafe_reasons.append(f"{'/'.join(rel)}:malformed_json")
            return None, "malformed", "malformed_json"

    # Source 1: <install_root>/spawn-ledger.json
    ledger_raw, ledger_st, _ = _read_json(target_home, ("spawn-ledger.json",), at_root=True)
    if ledger_st == "ok" and isinstance(ledger_raw, list):
        scoped_rows = [
            r
            for r in ledger_raw
            if isinstance(r, dict)
            and r.get("purpose") in ("serve", "dashboard", "gateway")
            and _home_matches_canonical(r.get("hermes_home"), decomp.canonical_home, platform_name=plat)
        ]
        scoped_rows.sort(key=lambda r: float(r.get("registered_at") or 0.0) if _is_finite_positive_number(r.get("registered_at")) else 0.0, reverse=True)
        for row in scoped_rows:
            is_iso = row.get("isolated") is True
            hint_addr = _normalize_loopback_candidate(row.get("host") or "127.0.0.1", row.get("port"))
            pid = _is_valid_pid_value(row.get("pid"))
            birth, bad_boot = _parse_ledger_birth(row)
            has_strong_identity = pid is not None and birth is not None and not bad_boot
            if hint_addr:
                # Only pre-mark PID-less/birth-less isolated rows here; PID-backed rows are
                # liveness-checked against the OS inspector in _build_discovery_candidates (VPS-F1).
                if is_iso and not has_strong_identity:
                    isolated_addrs.add(hint_addr)
                if pid is not None and hint_pids_out is not None:
                    hint_pids_out.setdefault(pid, set()).add(hint_addr)
                hints.append((hint_addr, "spawn-ledger"))
            if has_strong_identity:
                assert pid is not None and birth is not None
                records.append(
                    _TrustedRuntimeRecord(
                        source="spawn-ledger",
                        pid=pid,
                        birth=birth,
                        purpose=str(row.get("purpose")),
                        pidns=None,
                        hint_addr=hint_addr,
                        isolated=is_iso,
                    )
                )

    # Helper to ingest gateway.pid and gateway_state.json for a given home (target or multiplexer launch home)
    def _ingest_gateway_files(
        home_p: PurePath,
        *,
        expected_canonical: PurePath,
        require_served_profile: Optional[str] = None,
    ) -> None:
        # Source 3 (evaluated FIRST for cross-profile multiplexer attribution, D03):
        gst_raw, gst_st, _ = _read_json(home_p, ("gateway_state.json",))
        roster_pid: Optional[int] = None
        roster_st: Optional[int] = None
        roster_pidns: Optional[str] = None
        roster_verified = False

        if gst_st == "ok" and isinstance(gst_raw, dict):
            pid_val = _is_valid_pid_value(gst_raw.get("pid"))
            st_val = gst_raw.get("start_time")
            raw_pidns = gst_raw.get("pidns")
            pidns_val = str(raw_pidns).strip() if isinstance(raw_pidns, str) and raw_pidns.strip() else None
            fresh = is_gateway_state_fresh(gst_raw.get("updated_at"), now=now)

            if require_served_profile is not None:
                served = gst_raw.get("served_profiles")
                if (
                    not fresh
                    or not isinstance(served, list)
                    or require_served_profile not in served
                    or pid_val is None
                    or not isinstance(st_val, int)
                    or isinstance(st_val, bool)
                    or st_val <= 0
                ):
                    # Missing/stale/nonmember/uncorrelated roster -> admit ZERO cross-home proof or hints (D03)
                    return
                roster_verified = True
                roster_pid = pid_val
                roster_st = int(st_val)
                roster_pidns = pidns_val

            url_hint = _parse_url_loopback_candidate(gst_raw.get("listener_base"))
            if url_hint:
                if pid_val is not None and hint_pids_out is not None:
                    hint_pids_out.setdefault(pid_val, set()).add(url_hint)
                hints.append((url_hint, "gateway_state"))
            platform_urls: List[str] = []
            platforms = gst_raw.get("platforms")
            if isinstance(platforms, dict):
                for pinfo in platforms.values():
                    if isinstance(pinfo, dict):
                        p_url = _parse_url_loopback_candidate(pinfo.get("listener_base"))
                        if p_url:
                            if pid_val is not None and hint_pids_out is not None:
                                hint_pids_out.setdefault(pid_val, set()).add(p_url)
                            platform_urls.append(p_url)
                            hints.append((p_url, "gateway_state"))
            if (
                fresh
                and pid_val is not None
                and isinstance(st_val, int)
                and not isinstance(st_val, bool)
                and st_val > 0
            ):
                records.append(
                    _TrustedRuntimeRecord(
                        source="gateway_state",
                        pid=pid_val,
                        birth=ProcessBirthFingerprint(kind=start_kind, value=int(st_val)),
                        purpose="gateway",
                        pidns=pidns_val,
                        hint_addr=url_hint,
                        extra_hint_addrs=tuple(platform_urls),
                    )
                )
        elif require_served_profile is not None:
            # No trusted gateway_state.json roster in other home -> refuse cross-home gateway.pid proof (D03)
            return

        # Source 2: gateway.pid
        # Own-home PID proof is independent; cross-home PID proof requires exact incarnation correlation
        # with the validated fresh roster above (D03).
        gpid_raw, gpid_st, _ = _read_json(home_p, ("gateway.pid",))
        if gpid_st == "ok" and isinstance(gpid_raw, dict):
            kind_val = str(gpid_raw.get("kind") or "").strip()
            pid_val = _is_valid_pid_value(gpid_raw.get("pid"))
            st_val = gpid_raw.get("start_time")
            raw_home = gpid_raw.get("hermes_home")
            home_ok = (raw_home is None) or _home_matches_canonical(
                raw_home,
                expected_canonical,
                platform_name=plat,
            )
            raw_pidns = gpid_raw.get("pidns")
            pidns_val = str(raw_pidns).strip() if isinstance(raw_pidns, str) and raw_pidns.strip() else None
            if (
                home_ok
                and (not kind_val or kind_val == "hermes-gateway")
                and pid_val is not None
                and isinstance(st_val, int)
                and not isinstance(st_val, bool)
                and st_val > 0
            ):
                if require_served_profile is not None:
                    if (
                        not roster_verified
                        or pid_val != roster_pid
                        or int(st_val) != roster_st
                        or (roster_pidns is not None and pidns_val is not None and pidns_val != roster_pidns)
                    ):
                        return
                records.append(
                    _TrustedRuntimeRecord(
                        source="gateway.pid",
                        pid=pid_val,
                        birth=ProcessBirthFingerprint(kind=start_kind, value=int(st_val)),
                        purpose="gateway",
                        pidns=pidns_val,
                    )
                )

    _ingest_gateway_files(target_home, expected_canonical=decomp.canonical_home)

    # Source 4: .webapp-isolated-owner.json ({"pid", "ct"}, NO port; always isolated=True, R5-02)
    iso_raw, iso_st, _ = _read_json(target_home, (".webapp-isolated-owner.json",))
    if iso_st == "ok" and isinstance(iso_raw, dict):
        pid_val = _is_valid_pid_value(iso_raw.get("pid"))
        ct_val = iso_raw.get("ct")
        if pid_val is not None and isinstance(ct_val, int) and not isinstance(ct_val, bool) and ct_val > 0:
            records.append(
                _TrustedRuntimeRecord(
                    source="webapp-isolated-owner",
                    pid=pid_val,
                    birth=ProcessBirthFingerprint(kind=start_kind, value=int(ct_val)),
                    purpose="gateway",
                    isolated=True,
                )
            )

    # Multiplexer launch home roster lookup (same anchor_root, lazily bounded to 16 profiles, D03)
    def _scan_bounded_profile_launchers(target_profile: str, *, skip_name: Optional[str] = None) -> None:
        if not isinstance(decomp.anchor_root, Path):
            return
        profiles_dir = decomp.anchor_root / "profiles"
        try:
            if profiles_dir.is_symlink() or not profiles_dir.is_dir():
                return
        except OSError:
            return
        examined = 0
        try:
            with os.scandir(profiles_dir) as it:
                for entry in it:
                    if examined >= 16:
                        break
                    examined += 1
                    if skip_name and entry.name == skip_name:
                        continue
                    try:
                        if not entry.is_dir(follow_symlinks=False):
                            continue
                    except OSError:
                        continue
                    p_entry = Path(entry.path)
                    _ingest_gateway_files(
                        p_entry,
                        expected_canonical=p_entry.resolve(strict=False),
                        require_served_profile=target_profile,
                    )
        except OSError:
            pass

    if decomp.profile_rel_parts:
        anchor_canon = decomp.anchor_root.resolve(strict=False) if isinstance(decomp.anchor_root, Path) else decomp.anchor_root
        _ingest_gateway_files(
            decomp.anchor_root,
            expected_canonical=anchor_canon,
            require_served_profile=decomp.profile_name,
        )
        _scan_bounded_profile_launchers(decomp.profile_name, skip_name=decomp.profile_name)
    else:
        _scan_bounded_profile_launchers("default")

    # Trusted enabled webapp config hint (hint ONLY, never proof)
    webapp_hint = _extract_webapp_config_hint(
        target_home,
        platform_name=plat,
        posix_ops=posix_ops,
        win_ops=win_ops,
    )
    if webapp_hint:
        hints.append((webapp_hint, "webapp_config"))

    return records, hints, isolated_addrs, unsafe_reasons


def _classify_owner_match(
    live: LiveProcessInfo,
    inspector: Any,
    platform_name: str,
) -> Literal["matched", "mismatched", "unavailable"]:
    if platform_name == "win32":
        cur_sid = inspector.current_owner_sid()
        if not cur_sid or not live.owner_sid:
            return "unavailable"
        return "matched" if cur_sid == live.owner_sid else "mismatched"
    cur_uid = inspector.current_uid()
    if cur_uid is None or live.uid is None:
        return "unavailable"
    return "matched" if int(live.uid) == int(cur_uid) else "mismatched"


def _classify_record_identity(
    rec: _TrustedRuntimeRecord,
    live: LiveProcessInfo,
    inspector: Any,
    platform_name: str,
    *,
    conflicting_pids: AbstractSet[int] = frozenset(),
) -> Literal["verified_live", "conclusively_stale", "conflicting", "unavailable"]:
    """4-state process identity classifier separating positive proof from negative evidence (R5-01)."""
    if rec.pid in conflicting_pids:
        return "conflicting"
    if live.inspection_error is not None:
        return "unavailable"
    if not live.alive or live.state == "Z":
        return "conclusively_stale"

    if platform_name.startswith("linux"):
        if not live.self_pidns or not live.pidns:
            pidns_state: Literal["matched", "mismatched", "unavailable"] = "unavailable"
        elif live.self_pidns != live.pidns or (rec.pidns is not None and rec.pidns != live.pidns):
            pidns_state = "mismatched"
        else:
            pidns_state = "matched"
    else:
        pidns_state = "matched"

    owner_state = _classify_owner_match(live, inspector, platform_name)
    birth_state = _classify_birth_match(rec.birth, live)
    if not live.argv:
        argv_state: Literal["matched", "mismatched", "unavailable"] = "unavailable"
    elif _pid_is_hermes_process(live.argv):
        argv_state = "matched"
    else:
        argv_state = "mismatched"

    if pidns_state == "matched" and owner_state == "matched" and birth_state == "matched" and argv_state == "matched":
        return "verified_live"
    if pidns_state == "mismatched" or owner_state == "mismatched":
        return "conclusively_stale"
    if birth_state == "mismatched":
        foreign_boot = bool(
            rec.birth.boot_id is not None
            and live.boot_id
            and str(rec.birth.boot_id).strip() != str(live.boot_id).strip()
        )
        if pidns_state == "unavailable" and not foreign_boot:
            return "unavailable"
        return "conclusively_stale"
    if argv_state == "mismatched" and pidns_state == "matched" and owner_state == "matched":
        return "conclusively_stale"
    return "unavailable"


def _record_matches_live_process(
    rec: _TrustedRuntimeRecord,
    live: LiveProcessInfo,
    inspector: Any,
    platform_name: str,
) -> bool:
    return _classify_record_identity(rec, live, inspector, platform_name) == "verified_live"


def _detect_same_pid_birth_conflicts(records: Sequence[_TrustedRuntimeRecord]) -> Set[int]:
    """Scope birth conflicts strictly to (same PID, comparable source units)."""
    seen: Dict[Tuple[int, str], Tuple[float | int, Optional[str]]] = {}
    conflicting: Set[int] = set()
    for rec in records:
        key = (rec.pid, rec.birth.kind)
        val = (rec.birth.value, rec.birth.boot_id)
        if key in seen and seen[key] != val:
            conflicting.add(rec.pid)
        else:
            seen[key] = val
    return conflicting


def _build_owner_snapshot_for_addr(
    canonical_addr: str,
    listeners: Optional[Sequence[ListenerSocket]],
    inspector: Any,
) -> Optional[ListenerOwnerSnapshot]:
    """Build consistent OS owner snapshot for a canonical loopback address."""
    if listeners is None:
        return None
    family, _host, port = _split_canonical_host_port(canonical_addr)
    matching = [sock for sock in listeners if sock.family == family and sock.port == port]
    if not matching:
        return None
    owner_pids = frozenset(sock.pid for sock in matching)
    bind_addrs = {sock.bind_addr for sock in matching}
    # Competing owners or mixed specific+wildcard bind with multiple PIDs
    bind_addr = next(iter(bind_addrs)) if len(bind_addrs) == 1 else ",".join(sorted(bind_addrs))
    sock_ids = frozenset(sock.socket_identity for sock in matching if sock.socket_identity)
    incarnations: List[Tuple[int, Optional[int], Optional[float]]] = []
    for pid in sorted(owner_pids):
        live = inspector.inspect_process(pid)
        incarnations.append((pid, live.start_ticks, live.create_time))
    return ListenerOwnerSnapshot(
        family=family,
        bind_addr=bind_addr,
        canonical_addr=canonical_addr,
        port=port,
        owner_pids=owner_pids,
        socket_identities=sock_ids,
        incarnations=tuple(incarnations),
    )


def _validate_status_payload(payload: Any) -> StatusProbeResult:
    """Validate /api/status JSON schema & types BEFORE DT-1/DT-ID ranking."""
    if not isinstance(payload, dict):
        return StatusProbeResult(status="malformed", install_id_state="malformed")
    raw_auth = payload.get("auth_required")
    if "auth_required" in payload and not isinstance(raw_auth, bool):
        return StatusProbeResult(status="malformed", install_id_state="malformed")
    raw_running = payload.get("gateway_running")
    if "gateway_running" in payload and not isinstance(raw_running, bool):
        return StatusProbeResult(status="malformed", install_id_state="malformed")

    if "install_id" in payload and payload["install_id"] is not None:
        norm_id = _normalize_valid_install_id(payload["install_id"])
        if norm_id is None:
            return StatusProbeResult(status="malformed", install_id_state="malformed")
        id_state: Literal["valid", "omitted", "malformed"] = "valid"
        install_id: Optional[str] = norm_id
    else:
        id_state = "omitted"
        install_id = None

    # Reject missing-marker {} and version-only {"version":"1.0"} without any Hermes marker
    has_marker = (
        id_state == "valid"
        or raw_auth is True
        or isinstance(raw_running, bool)
    )
    if not has_marker:
        return StatusProbeResult(status="malformed", install_id_state="malformed")

    return StatusProbeResult(
        status="ok",
        install_id_state=id_state,
        install_id=install_id,
        auth_required=raw_auth if isinstance(raw_auth, bool) else None,
        gateway_running=raw_running if isinstance(raw_running, bool) else None,
        payload=payload,
    )


def probe_gateway_status(gateway_addr: str, *, timeout: float = 1.0) -> Optional[Dict[str, Any]]:
    validated = validate_loopback_gateway_addr(gateway_addr)
    req = urllib.request.Request(
        f"http://{validated}/api/status",
        headers={"Accept": "application/json", "User-Agent": f"hermes-flux-relay-cli/{PLUGIN_VERSION}"},
        method="GET",
    )
    try:
        with urlopen_no_redirect(req, timeout=timeout, bypass_proxies=True) as resp:  # noqa: S310
            if getattr(resp, "status", 200) != 200:
                return None
            payload = json.loads(read_bounded(resp, MAX_GATEWAY_STATUS_JSON_BYTES).decode("utf-8"))
            return payload if isinstance(payload, dict) else None
    except Exception:  # noqa: BLE001
        return None


_REAL_PROBE_GATEWAY_STATUS = probe_gateway_status


def probe_gateway_status_typed(
    gateway_addr: str,
    *,
    timeout: float = 1.0,
    probe_status_fn: Optional[Callable[[str], Optional[Dict[str, Any]]]] = None,
) -> StatusProbeResult:
    """Typed /api/status probe distinguishing ok, unreachable, and malformed responses."""
    validated = validate_loopback_gateway_addr(gateway_addr)
    effective_probe = probe_status_fn
    if effective_probe is None and probe_gateway_status is not _REAL_PROBE_GATEWAY_STATUS:
        effective_probe = probe_gateway_status
    if effective_probe is not None:
        try:
            raw = effective_probe(validated)
        except Exception:  # noqa: BLE001
            return StatusProbeResult(status="unreachable", install_id_state="omitted")
        if raw is None:
            return StatusProbeResult(status="unreachable", install_id_state="omitted")
        return _validate_status_payload(raw)

    req = urllib.request.Request(
        f"http://{validated}/api/status",
        headers={"Accept": "application/json", "User-Agent": f"hermes-flux-relay-cli/{PLUGIN_VERSION}"},
        method="GET",
    )
    try:
        with urlopen_no_redirect(req, timeout=timeout, bypass_proxies=True) as resp:  # noqa: S310
            if getattr(resp, "status", 200) != 200:
                return StatusProbeResult(status="unreachable", install_id_state="omitted")
            raw_bytes = read_bounded(resp, MAX_GATEWAY_STATUS_JSON_BYTES)
    except ValueError:
        # HTTP 200 body exceeded bounded JSON size limit -> malformed 200 response
        return StatusProbeResult(status="malformed", install_id_state="malformed")
    except Exception:  # noqa: BLE001
        # HTTP 5xx/4xx/3xx (HTTPError) or transport error -> unreachable, NEVER malformed (D04)
        return StatusProbeResult(status="unreachable", install_id_state="omitted")

    try:
        parsed = json.loads(raw_bytes.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        return StatusProbeResult(status="malformed", install_id_state="malformed")
    return _validate_status_payload(parsed)


def probe_gateway_install_id(gateway_addr: str) -> Optional[str]:
    res = probe_gateway_status_typed(gateway_addr)
    return res.install_id if res.status == "ok" and res.install_id_state == "valid" else None


def _is_non_default_scoped_home(
    home: Optional[Path],
    env: Optional[Mapping[str, str]],
    plat: str,
) -> bool:
    """True when ``home`` is unknown or does not match the provable platform default Hermes root (R5-03, R6-03, R7-01)."""
    if home is None:
        return True
    default_home = _try_platform_default_hermes_home(env, platform_name=plat)
    if default_home is None:
        return True
    native_match = (plat == "win32") == (sys.platform == "win32")
    if not native_match:
        if plat == "win32":
            return ntpath.normcase(ntpath.normpath(str(home))) != ntpath.normcase(ntpath.normpath(str(default_home)))
        h_s = home.as_posix() if (isinstance(home, PureWindowsPath) and not home.drive) else str(home)
        d_s = default_home.as_posix() if (isinstance(default_home, PureWindowsPath) and not default_home.drive) else str(default_home)
        return posixpath.normpath(h_s) != posixpath.normpath(d_s)
    return _norm_path_key(home) != _norm_path_key(default_home)


def _build_discovery_candidates(
    *,
    home: Optional[Path],
    inspector: Any,
    env: Optional[Mapping[str, str]],
    plat: str,
    saved_cfg: Optional[Mapping[str, Any]] = None,
    proc_root: Optional[Path] = None,
    allow_isolated: bool = False,
    now: Optional[float] = None,
    posix_ops: Optional[Mapping[str, Any]] = None,
    win_ops: Optional[Mapping[str, Any]] = None,
    lstat_fn: Optional[Callable[[Path], Any]] = None,
    extra_hints: Optional[Sequence[str]] = None,
    include_default_hint: bool = True,
    collect_listeners_when_empty: bool = True,
) -> Tuple[List[str], List[str], List[_TrustedRuntimeRecord], Optional[List[ListenerSocket]], Set[int]]:
    """Single shared candidate pipeline used by BOTH collect_gateway_candidates and discover_gateway_with_evidence (D05, R5-01..R7-02)."""
    env_map = os.environ if env is None else env
    pid_hint_addrs: Dict[int, Set[str]] = {}
    if home is not None:
        records, scoped_hints, pidless_isolated_addrs, _unsafe_reasons = _collect_scoped_runtime_records(
            home,
            now=now,
            platform_name=plat,
            posix_ops=posix_ops,
            win_ops=win_ops,
            lstat_fn=lstat_fn,
            hint_pids_out=pid_hint_addrs,
        )
    else:
        records, scoped_hints, pidless_isolated_addrs = [], [], set()
    conflicting_pids = _detect_same_pid_birth_conflicts(records)
    valid_records = [r for r in records if r.pid not in conflicting_pids]

    listeners_s1: Optional[List[ListenerSocket]] = None
    if collect_listeners_when_empty or records:
        listeners_s1 = inspector.collect_listeners()

    # Classify EVERY record (including conflicting ones) with the 4-state identity classifier (R5-01)
    live_by_pid: Dict[int, LiveProcessInfo] = {}
    valid_records_by_pid: Dict[int, List[_TrustedRuntimeRecord]] = {}
    for r in records:
        if r.pid not in live_by_pid:
            live_by_pid[r.pid] = inspector.inspect_process(r.pid)
        if r.pid not in conflicting_pids:
            valid_records_by_pid.setdefault(r.pid, []).append(r)

    rec_state: Dict[int, Literal["verified_live", "conclusively_stale", "conflicting", "unavailable"]] = {
        id(r): _classify_record_identity(
            r,
            live_by_pid[r.pid],
            inspector,
            plat,
            conflicting_pids=conflicting_pids,
        )
        for r in records
    }

    # Negative isolation evidence preserved separately from positive proof (R5-01, R5-02):
    # Any PID with a verified_live, unavailable, or conflicting isolated record is blocked.
    isolated_blocked_pids: Set[int] = {
        r.pid
        for r in records
        if r.isolated and rec_state[id(r)] in ("verified_live", "unavailable", "conflicting")
    }

    # Positive OS socket join ONLY for verified_live incarnations (R5-01)
    os_joined_addrs: List[str] = []
    unique_live_non_isolated_addrs: Set[str] = set()
    if listeners_s1 is not None:
        pids_by_addr: Dict[str, Set[int]] = {}
        for sock in listeners_s1:
            pids_by_addr.setdefault(sock.canonical_addr, set()).add(sock.pid)
            if any(rec_state[id(r)] == "verified_live" for r in valid_records_by_pid.get(sock.pid, ())):
                if sock.canonical_addr not in os_joined_addrs:
                    os_joined_addrs.append(sock.canonical_addr)
        # Release a historical isolated address ONLY when a SINGLE unique verified_live non-isolated
        # owner for the selected home holds that listening socket (R5-01).
        for addr, addr_pids in pids_by_addr.items():
            if len(addr_pids) != 1:
                continue
            sole_pid = next(iter(addr_pids))
            if sole_pid in isolated_blocked_pids:
                continue
            if any(
                (not r.isolated) and rec_state[id(r)] == "verified_live"
                for r in valid_records_by_pid.get(sole_pid, ())
            ):
                unique_live_non_isolated_addrs.add(addr)

    home_is_non_default = _is_non_default_scoped_home(home, env, plat)

    if home is not None:
        proc_cands, proc_isolated = _scan_proc_gateway_candidates_with_flags(
            proc_root=proc_root,
            target_home=home,
            platform_name=plat,
        )
    else:
        proc_cands, proc_isolated = [], set()

    # Assemble strict negative isolated_addrs (R5-01, R5-02, R6-01):
    # - verified_live / unavailable / conflicting isolated records ALWAYS exclude hint_addr,
    #   ALL hints associated with that blocked PID (e.g. same-PID gateway_state URLs), AND all
    #   listening sockets on that PID across every hint source (0 probes).
    # - conclusively_stale isolated rows & PID-less isolated hints release an address ONLY when a
    #   unique verified_live non-isolated owner for the selected home holds that listening socket.
    isolated_addrs: Set[str] = set(proc_isolated)
    for addr in pidless_isolated_addrs:
        if addr not in unique_live_non_isolated_addrs:
            isolated_addrs.add(addr)
    for blocked_pid in isolated_blocked_pids:
        for addr in pid_hint_addrs.get(blocked_pid, ()):
            isolated_addrs.add(addr)
    for r in records:
        if r.pid in isolated_blocked_pids:
            if r.hint_addr:
                isolated_addrs.add(r.hint_addr)
            for extra_a in r.extra_hint_addrs:
                isolated_addrs.add(extra_a)
        if not r.isolated:
            continue
        st = rec_state[id(r)]
        if st in ("verified_live", "unavailable", "conflicting"):
            if r.hint_addr:
                isolated_addrs.add(r.hint_addr)
            if listeners_s1 is not None:
                for sock in listeners_s1:
                    if sock.pid == r.pid:
                        isolated_addrs.add(sock.canonical_addr)
        elif r.hint_addr and r.hint_addr not in unique_live_non_isolated_addrs:
            isolated_addrs.add(r.hint_addr)

    combined: List[str] = []

    def _add_cand(addr: Optional[str]) -> None:
        if addr and addr not in combined:
            combined.append(addr)

    for addr in os_joined_addrs:
        _add_cand(addr)
    for addr, _src in scoped_hints:
        _add_cand(addr)
    if saved_cfg and saved_cfg.get("gateway_addr"):
        try:
            _add_cand(validate_loopback_gateway_addr(str(saved_cfg["gateway_addr"])))
        except ValueError:
            pass
    for env_key in ("HERMES_DASHBOARD_PORT", "HERMES_SERVE_PORT"):
        raw_port = str(env_map.get(env_key) or "").strip()
        if raw_port:
            _add_cand(_normalize_loopback_candidate("127.0.0.1", raw_port))
    for proc_cand in proc_cands:
        _add_cand(proc_cand)
    if extra_hints:
        for h in extra_hints:
            try:
                _add_cand(validate_loopback_gateway_addr(h))
            except ValueError:
                pass

    # VPS-F2 & R5-03 & R6-03: Suppress ONLY the synthetic DEFAULT_GATEWAY_ADDR (127.0.0.1:9119) fallback
    # when the resolved home scope is non-default (or unknown from an incomplete explicit env map)
    # OR a verified OS join exists.
    suppress_default_9119 = bool(os_joined_addrs) or home_is_non_default
    if include_default_hint and not suppress_default_9119:
        _add_cand(DEFAULT_GATEWAY_ADDR)

    # R6-01: When isolation is active (isolated_blocked_pids non-empty) AND the OS listener table
    # is unavailable (listeners_s1 is None), withhold all automatic hints whose independence from
    # the blocked isolated PID cannot be established before constructing eligible (0 probes).
    if not allow_isolated and isolated_blocked_pids and listeners_s1 is None:
        for cand in combined:
            isolated_addrs.add(cand)

    excluded_in_combined = [c for c in combined if (not allow_isolated and c in isolated_addrs)]
    eligible = [c for c in combined if (allow_isolated or c not in isolated_addrs)]
    return eligible, excluded_in_combined, valid_records, listeners_s1, isolated_blocked_pids


def collect_gateway_candidates(
    *,
    hermes_home: Optional[str | Path] = None,
    saved_cfg: Optional[Mapping[str, Any]] = None,
    env: Optional[Mapping[str, str]] = None,
    proc_root: Optional[Path] = None,
    allow_isolated: bool = False,
    os_inspector: Optional[Any] = None,
    platform_name: Optional[str] = None,
    posix_ops: Optional[Mapping[str, Any]] = None,
    win_ops: Optional[Mapping[str, Any]] = None,
    lstat_fn: Optional[Callable[[Path], Any]] = None,
) -> List[str]:
    """Build combined deduplicated candidate endpoint list via shared production pipeline (D05)."""
    plat = sys.platform if platform_name is None else platform_name
    home = _try_resolve_hermes_home_dir(hermes_home, env=env, platform_name=plat)
    inspector = os_inspector or _DefaultOSInspector(proc_root=proc_root, platform_name=plat)
    eligible, _, _, _, _ = _build_discovery_candidates(
        home=home,
        inspector=inspector,
        env=env,
        plat=plat,
        saved_cfg=saved_cfg,
        proc_root=proc_root,
        allow_isolated=allow_isolated,
        posix_ops=posix_ops,
        win_ops=win_ops,
        lstat_fn=lstat_fn,
        collect_listeners_when_empty=False,
    )
    return eligible


def discover_gateway_with_evidence(
    *,
    explicit_addr: Optional[str] = None,
    hermes_home: Optional[str | Path] = None,
    saved_cfg: Optional[Mapping[str, Any]] = None,
    env: Optional[Mapping[str, str]] = None,
    probe_status_fn: Optional[Callable[[str], Optional[Dict[str, Any]]]] = None,
    proc_root: Optional[Path] = None,
    allow_isolated: bool = False,
    os_inspector: Optional[Any] = None,
    now: Optional[float] = None,
    platform_name: Optional[str] = None,
    posix_ops: Optional[Mapping[str, Any]] = None,
    win_ops: Optional[Mapping[str, Any]] = None,
    lstat_fn: Optional[Callable[[Path], Any]] = None,
    extra_hints: Optional[Sequence[str]] = None,
    include_default_hint: bool = True,
) -> GatewayDiscoveryResult:
    """Full Stage 1C discovery returning GatewayDiscoveryResult with owner snapshot evidence."""
    env_map = os.environ if env is None else env
    plat = sys.platform if platform_name is None else platform_name

    # Priority 0: Explicit address (reject non-None blank string!) or HERMES_GATEWAY_ADDR
    if explicit_addr is not None:
        return GatewayDiscoveryResult(
            addr=validate_loopback_gateway_addr(str(explicit_addr)),
            method="explicit",
        )
    env_addr = str(env_map.get("HERMES_GATEWAY_ADDR") or "").strip()
    if env_addr:
        return GatewayDiscoveryResult(
            addr=validate_loopback_gateway_addr(env_addr),
            method="env",
        )

    home = _try_resolve_hermes_home_dir(hermes_home, env=env, platform_name=plat)
    inspector = os_inspector or _DefaultOSInspector(proc_root=proc_root, platform_name=plat)

    eligible, excluded_in_combined, valid_records, listeners_s1, isolated_blocked_pids = _build_discovery_candidates(
        home=home,
        inspector=inspector,
        env=env,
        plat=plat,
        saved_cfg=saved_cfg,
        proc_root=proc_root,
        allow_isolated=allow_isolated,
        now=now,
        posix_ops=posix_ops,
        win_ops=win_ops,
        lstat_fn=lstat_fn,
        extra_hints=extra_hints,
        include_default_hint=include_default_hint,
        collect_listeners_when_empty=True,
    )

    if not eligible and (excluded_in_combined or (not allow_isolated and isolated_blocked_pids)):
        excluded_desc = ", ".join(excluded_in_combined) if excluded_in_combined else "isolated owner active"
        raise GatewayDiscoveryError(
            "Isolated Hermes endpoint(s) excluded from ordinary discovery "
            f"({excluded_desc}). Pass explicit allow_isolated=True or set "
            "HERMES_GATEWAY_ADDR=127.0.0.1:<port>.",
            code="DISCOVERY_ISOLATED_EXCLUDED",
        )

    # Zero-probe cap overflow check (R3-01, R4-07): >32 unique eligible endpoints -> FAIL CLOSED with 0 probes!
    if len(eligible) > MAX_DISCOVERY_CANDIDATES:
        raise GatewayDiscoveryError(
            f"Too many unique eligible local gateway candidates ({len(eligible)} > {MAX_DISCOVERY_CANDIDATES}); "
            "refusing ambiguous auto-discovery. Set HERMES_GATEWAY_ADDR=127.0.0.1:<port>.",
            code="DISCOVERY_CANDIDATE_OVERFLOW",
        )

    # Phase C: Pre-probe OS snapshots S1, probe /api/status, bounded <=1 install_id reread, post-probe S2
    s1_snapshots: Dict[str, Optional[ListenerOwnerSnapshot]] = {
        addr: _build_owner_snapshot_for_addr(addr, listeners_s1, inspector)
        for addr in eligible
    }

    if home is not None:
        expected_id = (
            read_local_install_id(
                hermes_home=home,
                saved_cfg=saved_cfg,
                env=env,
                platform_name=plat,
                posix_ops=posix_ops,
                win_ops=win_ops,
            )
            or _read_legacy_gateway_state_install_id(
                home,
                platform_name=plat,
                posix_ops=posix_ops,
                win_ops=win_ops,
                lstat_fn=lstat_fn,
            )
        )
    else:
        expected_id = _normalize_valid_install_id(saved_cfg.get("gateway_install_id")) if saved_cfg else None
    did_reread_install_id = False

    probed_ok: List[Tuple[str, StatusProbeResult]] = []
    for cand in eligible:
        res = probe_gateway_status_typed(cand, probe_status_fn=probe_status_fn)
        if res.status != "ok":
            continue
        if expected_id is None and not did_reread_install_id and home is not None:
            did_reread_install_id = True
            expected_id = _read_install_id_from_home(
                home,
                platform_name=plat,
                posix_ops=posix_ops,
                win_ops=win_ops,
                lstat_fn=lstat_fn,
            )
        probed_ok.append((cand, res))

    # Helper to verify full local ownership proof (S1 == S2 + single verified PID + typed birth)
    listeners_s2_cache: Dict[str, Optional[List[ListenerSocket]]] = {}

    def _verify_local_proof(
        cand: str,
        *,
        require_standalone: bool,
    ) -> Optional[Tuple[_TrustedRuntimeRecord, ListenerOwnerSnapshot]]:
        if "s2" not in listeners_s2_cache:
            listeners_s2_cache["s2"] = inspector.collect_listeners()
        s1 = s1_snapshots.get(cand)
        s2 = _build_owner_snapshot_for_addr(cand, listeners_s2_cache["s2"], inspector)
        if s1 is None or s2 is None:
            return None
        if s1 != s2:
            return None
        if len(s2.owner_pids) != 1:
            return None
        owner_pid = next(iter(s2.owner_pids))
        if not allow_isolated and owner_pid in isolated_blocked_pids:
            return None
        live = inspector.inspect_process(owner_pid)
        # Filter candidate records matching this PID (and standalone purpose when required)
        pid_recs = [
            r
            for r in valid_records
            if r.pid == owner_pid
            and (allow_isolated or not r.isolated)
            and (not require_standalone or r.purpose in ("serve", "dashboard"))
        ]
        for rec in pid_recs:
            if _record_matches_live_process(rec, live, inspector, plat):
                return rec, s2
        return None

    # Classify all valid status responses per DT-1 (R5-01, R6-05)
    bucket1_adoptable: List[GatewayDiscoveryResult] = []
    bucket1_stopped: List[str] = []
    bucket2_live: List[Tuple[str, StatusProbeResult]] = []
    bucket2_stopped: List[str] = []
    bucket3_legacy: List[Tuple[str, StatusProbeResult]] = []

    for cand, res in probed_ok:
        cand_id = res.install_id if res.install_id_state == "valid" else None
        if expected_id is not None and cand_id is not None:
            if cand_id != expected_id:
                continue  # Hard reject mismatch
            if res.gateway_running is False:
                # Bucket 1b: adopt ONLY with scoped standalone serve/dashboard provenance + S1==S2
                proof = _verify_local_proof(cand, require_standalone=True)
                if proof is not None:
                    rec, snap = proof
                    bucket1_adoptable.append(
                        GatewayDiscoveryResult(
                            addr=cand,
                            method="standalone_webapp_verified",
                            proof_source=rec.source,
                            resolved_home=home,
                            install_id=cand_id,
                            auth_required=res.auth_required,
                            gateway_running=False,
                            owner_snapshot=snap,
                            verified_pid=rec.pid,
                            verified_birth=rec.birth,
                            status_probe=res,
                        )
                    )
                else:
                    bucket1_stopped.append(cand)
            else:
                bucket1_adoptable.append(
                    GatewayDiscoveryResult(
                        addr=cand,
                        method="install_id_match",
                        resolved_home=home,
                        install_id=cand_id,
                        auth_required=res.auth_required,
                        gateway_running=res.gateway_running,
                        status_probe=res,
                    )
                )
            continue

        if res.auth_required is True and (cand_id is None or expected_id is None):
            if res.gateway_running is False:
                bucket2_stopped.append(cand)
            else:
                bucket2_live.append((cand, res))
            continue

        if res.auth_required is not True and expected_id is None:
            if res.gateway_running is True or (cand_id is not None and res.gateway_running is not False):
                bucket3_legacy.append((cand, res))

    # DT-1 Resolution
    total_bucket1 = len(bucket1_adoptable) + len(bucket1_stopped)
    if total_bucket1 >= 2:
        addrs = ", ".join([r.addr for r in bucket1_adoptable] + bucket1_stopped)
        raise GatewayDiscoveryError(
            f"Multiple Hermes Gateways match install_id ({addrs}); set HERMES_GATEWAY_ADDR=127.0.0.1:<port>.",
            code="DISCOVERY_DUPLICATE_MATCH",
        )
    if len(bucket1_adoptable) == 1:
        return bucket1_adoptable[0]
    if len(bucket1_stopped) == 1:
        raise GatewayDiscoveryError(
            f"Matching Hermes Gateway at {bucket1_stopped[0]} reported gateway_running=false without "
            "verified standalone serve/dashboard provenance (matching_id_stopped). "
            "Start the gateway or set HERMES_GATEWAY_ADDR=127.0.0.1:<port>.",
            code="matching_id_stopped",
        )

    # Bucket 2: verify ALL live gated candidates
    verified_gated: List[GatewayDiscoveryResult] = []
    for cand, res in bucket2_live:
        proof = _verify_local_proof(cand, require_standalone=False)
        if proof is not None:
            rec, snap = proof
            verified_gated.append(
                GatewayDiscoveryResult(
                    addr=cand,
                    method="gated_local_verified",
                    proof_source=rec.source,
                    resolved_home=home,
                    install_id=expected_id,
                    auth_required=True,
                    gateway_running=res.gateway_running,
                    owner_snapshot=snap,
                    verified_pid=rec.pid,
                    verified_birth=rec.birth,
                    status_probe=res,
                )
            )

    if len(verified_gated) == 1:
        return verified_gated[0]
    if len(verified_gated) >= 2:
        addrs = ", ".join(r.addr for r in verified_gated)
        raise GatewayDiscoveryError(
            f"Multiple verified gated Hermes Gateways found ({addrs}); set HERMES_GATEWAY_ADDR=127.0.0.1:<port>.",
            code="DISCOVERY_AMBIGUOUS_GATED",
        )
    if bucket2_live or bucket2_stopped:
        gated_addrs = ", ".join([c for c, _ in bucket2_live] + bucket2_stopped)
        raise GatewayDiscoveryError(
            f"Detected gated Hermes Gateway candidate(s) ({gated_addrs}) that could not be uniquely verified "
            "(or reported gateway_running=false); refusing legacy fallback. Set HERMES_GATEWAY_ADDR=127.0.0.1:<port>.",
            code="DISCOVERY_UNVERIFIED_GATED",
        )

    # Bucket 3: ungated legacy fallback
    if len(bucket3_legacy) == 1:
        cand, res = bucket3_legacy[0]
        return GatewayDiscoveryResult(
            addr=cand,
            method="ungated_legacy",
            resolved_home=home,
            install_id=res.install_id,
            auth_required=res.auth_required,
            gateway_running=res.gateway_running,
            status_probe=res,
        )
    if len(bucket3_legacy) >= 2:
        addrs = ", ".join(c for c, _ in bucket3_legacy)
        raise GatewayDiscoveryError(
            f"Multiple ungated Hermes Gateways found ({addrs}); set HERMES_GATEWAY_ADDR=127.0.0.1:<port>.",
            code="DISCOVERY_AMBIGUOUS_UNGATED",
        )

    tried = ", ".join(eligible) if eligible else "none"
    raise GatewayDiscoveryError(
        f"No verified local Hermes Gateway found (tried: {tried}). "
        "Ensure Hermes backend (`hermes serve` / `hermes dashboard`) is running or set HERMES_GATEWAY_ADDR=127.0.0.1:<port>."
    )


def revalidate_discovered_gateway(
    result: GatewayDiscoveryResult,
    *,
    os_inspector: Optional[Any] = None,
    probe_status_fn: Optional[Callable[[str], Optional[Dict[str, Any]]]] = None,
    platform_name: Optional[str] = None,
) -> bool:
    """Revalidate OS listener ownership & incarnation immediately before commit/replace/spawn (R2-02, R3-04)."""
    if result.method in ("explicit", "env"):
        return True
    if result.owner_snapshot is None or result.verified_pid is None or result.verified_birth is None:
        return True
    plat = sys.platform if platform_name is None else platform_name
    inspector = os_inspector or _DefaultOSInspector(platform_name=plat)
    listeners = inspector.collect_listeners()
    snap_now = _build_owner_snapshot_for_addr(result.addr, listeners, inspector)
    if snap_now is None or snap_now != result.owner_snapshot:
        return False
    if snap_now.owner_pids != frozenset({result.verified_pid}):
        return False
    live = inspector.inspect_process(result.verified_pid)
    if not verify_process_birth(result.verified_birth, live):
        return False
    # On OSes lacking per-socket identity (Windows), confirm /api/status continuity inside the bracket
    if not snap_now.socket_identities:
        status_res = probe_gateway_status_typed(result.addr, probe_status_fn=probe_status_fn)
        if status_res.status != "ok":
            return False
        if result.method == "gated_local_verified" and status_res.auth_required is not True:
            return False
        if result.install_id and status_res.install_id_state == "valid" and status_res.install_id != result.install_id:
            return False
        snap_after = _build_owner_snapshot_for_addr(result.addr, inspector.collect_listeners(), inspector)
        if snap_after != result.owner_snapshot:
            return False
    return True


def discover_gateway_addr(
    *,
    explicit_addr: Optional[str] = None,
    hermes_home: Optional[str | Path] = None,
    saved_cfg: Optional[Mapping[str, Any]] = None,
    env: Optional[Mapping[str, str]] = None,
    probe_status_fn: Optional[Callable[[str], Optional[Dict[str, Any]]]] = None,
    proc_root: Optional[Path] = None,
    allow_isolated: bool = False,
    os_inspector: Optional[Any] = None,
    now: Optional[float] = None,
    platform_name: Optional[str] = None,
    posix_ops: Optional[Mapping[str, Any]] = None,
    win_ops: Optional[Mapping[str, Any]] = None,
    lstat_fn: Optional[Callable[[Path], Any]] = None,
) -> str:
    return discover_gateway_with_evidence(
        explicit_addr=explicit_addr,
        hermes_home=hermes_home,
        saved_cfg=saved_cfg,
        env=env,
        probe_status_fn=probe_status_fn,
        proc_root=proc_root,
        allow_isolated=allow_isolated,
        os_inspector=os_inspector,
        now=now,
        platform_name=platform_name,
        posix_ops=posix_ops,
        win_ops=win_ops,
        lstat_fn=lstat_fn,
    ).addr


def derive_stable_instance_id(install_id: str, gw_pub_key_hex: str) -> str:
    digest = hashlib.sha256(f"hermes-flux-relay:v1:{install_id}:{gw_pub_key_hex.lower()}".encode("utf-8")).hexdigest()
    return f"inst_{digest[:12]}"


_CONFIG_THREAD_LOCKS_GUARD = threading.Lock()
_CONFIG_THREAD_LOCKS: Dict[str, threading.Lock] = {}


def _thread_lock_for(path_key: str) -> threading.Lock:
    with _CONFIG_THREAD_LOCKS_GUARD:
        lock = _CONFIG_THREAD_LOCKS.get(path_key)
        if lock is None:
            lock = threading.Lock()
            _CONFIG_THREAD_LOCKS[path_key] = lock
        return lock


@contextmanager
def _named_file_lock(state_dir: Path, filename: str) -> Iterator[None]:
    """Serialize operations across threads and processes using a named lock file."""
    state_dir.mkdir(parents=True, exist_ok=True)
    if os.name != "nt":
        try:
            os.chmod(state_dir, 0o700)
        except OSError:
            pass
    lock_path = state_dir / filename
    tlock = _thread_lock_for(str(lock_path.resolve()))
    with tlock:
        with open(lock_path, "a+b") as fh:
            if os.name == "nt":
                import msvcrt

                fh.seek(0)
                if fh.read(1) == b"":
                    fh.write(b"0")
                    fh.flush()
                fh.seek(0)
                msvcrt.locking(fh.fileno(), msvcrt.LK_LOCK, 1)
                try:
                    yield
                finally:
                    fh.seek(0)
                    try:
                        msvcrt.locking(fh.fileno(), msvcrt.LK_UNLCK, 1)
                    except OSError:
                        pass
            else:
                import fcntl

                fcntl.flock(fh.fileno(), fcntl.LOCK_EX)
                try:
                    yield
                finally:
                    try:
                        fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
                    except OSError:
                        pass


@contextmanager
def config_file_lock(state_dir: Path) -> Iterator[None]:
    """Serialize config.json read-modify-write across threads and processes."""
    with _named_file_lock(state_dir, "config.json.lock"):
        yield


@contextmanager
def enroll_file_lock(state_dir: Path) -> Iterator[None]:
    """Serialize full enrollment HTTP exchanges without holding config.json.lock."""
    with _named_file_lock(state_dir, "enroll.lock"):
        yield


def read_anti_rollback_root_vk_hex(state_dir: Path) -> Optional[str]:
    """Read pinned root verifying key hex from sidecar's ``anti_rollback.json`` if present."""
    ar_path = state_dir / "anti_rollback.json"
    if not ar_path.is_file():
        return None
    try:
        raw = json.loads(ar_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(raw, dict):
        return None
    val = str(raw.get("pinned_root_vk_hex") or "").strip().lower()
    if len(val) == 64 and all(ch in "0123456789abcdef" for ch in val):
        return val
    return None


def config_path(state_dir: Path) -> Path:
    return state_dir / "config.json"


def load_config(state_dir: Path) -> Dict[str, Any]:
    path = config_path(state_dir)
    if not path.exists():
        return {}
    raw = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        return {}
    if raw.get("control_plane_url"):
        raw["control_plane_url"] = migrate_legacy_control_plane_url(str(raw["control_plane_url"]))
    return raw


def save_config(state_dir: Path, data: Dict[str, Any]) -> Path:
    state_dir.mkdir(parents=True, exist_ok=True)
    if os.name != "nt":
        try:
            os.chmod(state_dir, 0o700)
        except OSError:
            pass
    target = config_path(state_dir)
    tmp = state_dir / f"config.json.{os.getpid()}.{secrets.token_hex(6)}.tmp"
    try:
        tmp.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
        if os.name != "nt":
            try:
                os.chmod(tmp, 0o600)
            except OSError:
                pass
        tmp.replace(target)
    finally:
        if tmp.exists():
            try:
                tmp.unlink(missing_ok=True)
            except OSError:
                pass
    return target


def derive_public_keys(ed25519_seed_hex: str, x25519_seed_hex: str) -> Dict[str, str]:
    ed_priv = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(ed25519_seed_hex))
    x_priv = X25519PrivateKey.from_private_bytes(bytes.fromhex(x25519_seed_hex))
    ed_pub = ed_priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    x_pub = x_priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    return {
        "gw_identity_pub_key_hex": ed_pub.hex(),
        "gw_pub_key_hex": x_pub.hex(),
    }


def ensure_gateway_identity(
    state_dir: Path,
    *,
    instance_id: Optional[str] = None,
    hostname: Optional[str] = None,
    gateway_addr: Optional[str] = None,
    probe_fn: Optional[Callable[[str], Optional[str]]] = None,
    probe_status_fn: Optional[Callable[[str], Optional[Dict[str, Any]]]] = None,
    allow_loopback_http_probe: bool = True,
    discovery_method: Optional[str] = None,
    discovery_result: Optional[GatewayDiscoveryResult] = None,
    hermes_home: Any = _UNSPECIFIED,
    env: Optional[Mapping[str, str]] = None,
    active_host_bound: bool = False,
    platform_name: Optional[str] = None,
) -> Dict[str, Any]:
    """Ordered DT-ID (Order 0a/0b top prechecks BEFORE key gen/write, then strict Orders 1..7, D04)."""
    cfg = load_config(state_dir)
    eff_method = discovery_method if discovery_method is not None else (
        discovery_result.method if discovery_result is not None else None
    )
    eff_addr = gateway_addr if gateway_addr is not None else (
        discovery_result.addr if discovery_result is not None else None
    )
    bound_home = resolve_bound_hermes_home(
        explicit_home=hermes_home,
        env=env,
        active_host_bound=active_host_bound,
        platform_name=platform_name,
    )
    # Verified gated discovery proves local home ownership even when caller relied on default home
    verified_home = (
        bound_home
        if bound_home is not None
        else (
            discovery_result.resolved_home
            if discovery_result is not None and eff_method == "gated_local_verified"
            else None
        )
    )
    trusted_local_id = (
        _read_install_id_from_home(verified_home, platform_name=platform_name)
        if verified_home is not None
        else None
    )
    prior_saved_id = _normalize_valid_install_id(cfg.get("gateway_install_id"))

    # Perform live probe when enabled and a gateway_addr is provided (reuse verified discovery probe if present)
    probe_res: StatusProbeResult
    if not allow_loopback_http_probe or not eff_addr:
        probe_res = StatusProbeResult(status="disabled", install_id_state="omitted")
    elif probe_status_fn is not None:
        probe_res = probe_gateway_status_typed(eff_addr, probe_status_fn=probe_status_fn)
    elif probe_fn is not None:
        raw_id = probe_fn(eff_addr)
        if raw_id is None:
            probe_res = StatusProbeResult(status="unreachable", install_id_state="omitted")
        else:
            norm_id = _normalize_valid_install_id(raw_id)
            if norm_id is None:
                probe_res = StatusProbeResult(status="malformed", install_id_state="malformed")
            else:
                probe_res = StatusProbeResult(status="ok", install_id_state="valid", install_id=norm_id)
    elif discovery_result is not None and discovery_result.status_probe is not None:
        probe_res = discovery_result.status_probe
    else:
        probe_res = probe_gateway_status_typed(eff_addr)

    # Order 0a (Pre-check): Live valid install_id mismatch overrides ALL success rows (0 writes!)
    if probe_res.status == "ok" and probe_res.install_id_state == "valid" and probe_res.install_id:
        if trusted_local_id and probe_res.install_id != trusted_local_id:
            raise GatewayIdentityError(
                f"Gateway install_id mismatch (live={probe_res.install_id}, local={trusted_local_id})",
                code="GATEWAY_INSTALL_ID_MISMATCH",
                status_code=409,
            )
        if prior_saved_id and probe_res.install_id != prior_saved_id:
            raise GatewayIdentityError(
                f"Gateway install_id mismatch (live={probe_res.install_id}, saved={prior_saved_id})",
                code="GATEWAY_INSTALL_ID_MISMATCH",
                status_code=409,
            )

    # Order 0b (Pre-check): Malformed explicit live HTTP 200 response overrides ALL success rows (0 writes!)
    is_explicit_target = eff_method in ("explicit", "env") or (
        eff_method is None and bool(eff_addr)
    )
    if (
        allow_loopback_http_probe
        and is_explicit_target
        and (probe_res.status == "malformed" or probe_res.install_id_state == "malformed")
    ):
        raise GatewayIdentityError(
            "Malformed gateway /api/status response",
            code="GATEWAY_STATUS_MALFORMED",
            status_code=502,
        )

    # Passed Order 0 prechecks -> safe to generate/persist identity material
    changed = False
    if not cfg.get("ed25519_seed_hex"):
        cfg["ed25519_seed_hex"] = secrets.token_bytes(32).hex()
        changed = True
    if not cfg.get("x25519_seed_hex"):
        cfg["x25519_seed_hex"] = secrets.token_bytes(32).hex()
        changed = True

    pubs = derive_public_keys(cfg["ed25519_seed_hex"], cfg["x25519_seed_hex"])
    if cfg.get("gw_identity_pub_key_hex") != pubs["gw_identity_pub_key_hex"]:
        cfg["gw_identity_pub_key_hex"] = pubs["gw_identity_pub_key_hex"]
        changed = True
    if cfg.get("gw_pub_key_hex") != pubs["gw_pub_key_hex"]:
        cfg["gw_pub_key_hex"] = pubs["gw_pub_key_hex"]
        changed = True

    # Determine effective install_id per strict Orders 1..7 (D04)
    resolved_install_id: Optional[str] = None
    if prior_saved_id:
        # Order 1: Preserve existing saved gateway_install_id binding (already checked against live in Order 0a)
        resolved_install_id = prior_saved_id
    elif probe_res.status == "ok" and probe_res.install_id_state == "valid" and probe_res.install_id:
        # Order 2: Verified /api/status match
        resolved_install_id = probe_res.install_id
    elif (
        eff_method == "gated_local_verified"
        and probe_res.status == "ok"
        and probe_res.install_id_state == "omitted"
    ):
        # Order 3: Verified gated HTTP 200 omission (<=1 bounded reread of install_root/install_id)
        if trusted_local_id is None and verified_home is not None:
            trusted_local_id = _read_install_id_from_home(verified_home, platform_name=platform_name)
        resolved_install_id = trusted_local_id
    elif is_explicit_target and bound_home is not None and (
        probe_res.status in ("disabled", "unreachable")
        or (probe_res.status == "ok" and probe_res.install_id_state == "omitted")
    ):
        # Order 4: Explicit target + expressly bound home (offline / disabled / HTTP fail / gated)
        resolved_install_id = trusted_local_id
    elif not allow_loopback_http_probe and bound_home is not None:
        # Order 5: Bound offline enrollment (even with no address, 0 probes)
        resolved_install_id = trusted_local_id
    else:
        # Order 6 (unbound state) & Order 7 (non-explicit probe failure) -> omit install_id
        resolved_install_id = None

    if resolved_install_id and cfg.get("gateway_install_id") != resolved_install_id:
        cfg["gateway_install_id"] = resolved_install_id
        changed = True

    if instance_id:
        if cfg.get("instance_id") != instance_id:
            cfg["instance_id"] = instance_id
            changed = True
    elif not cfg.get("instance_id"):
        if resolved_install_id:
            cfg["instance_id"] = derive_stable_instance_id(resolved_install_id, pubs["gw_pub_key_hex"])
        else:
            cfg["instance_id"] = f"inst_{secrets.token_hex(6)}"
        changed = True

    if hostname:
        if cfg.get("hostname") != hostname:
            cfg["hostname"] = hostname
            changed = True
    elif not cfg.get("hostname"):
        cfg["hostname"] = socket.gethostname() or "hermes-gateway"
        changed = True

    if changed:
        save_config(state_dir, cfg)
    return cfg


def build_sidecar_env(
    cfg: Dict[str, Any],
    *,
    gateway_addr: Optional[str] = None,
    state_dir: Optional[Path] = None,
    insecure_ws_test: bool = False,
    env: Optional[Mapping[str, str]] = None,
) -> Dict[str, str]:
    required = [
        "instance_id",
        "control_plane_url",
        "pop_manifest_b64",
        "root_pub_key_hex",
        "ed25519_seed_hex",
        "x25519_seed_hex",
    ]
    missing = [k for k in required if not cfg.get(k)]
    if missing:
        raise ValueError(
            f"Relay gateway not enrolled yet (missing {', '.join(missing)}). Run `hermes-flux-relay login` or `hermes-flux-relay up` first."
        )

    env_map = os.environ if env is None else env
    resolved_gateway_addr = validate_loopback_gateway_addr(
        str(
            gateway_addr
            or str(env_map.get("HERMES_GATEWAY_ADDR") or "").strip()
            or cfg.get("gateway_addr")
            or DEFAULT_GATEWAY_ADDR
        )
    )

    out_env: Dict[str, str] = {
        "HERMES_RELAY_INSTANCE_ID": str(cfg["instance_id"]),
        "HERMES_RELAY_CONTROL_PLANE_URL": migrate_legacy_control_plane_url(str(cfg["control_plane_url"])),
        "HERMES_RELAY_POP_MANIFEST_B64": str(cfg["pop_manifest_b64"]),
        "HERMES_RELAY_ROOT_VK_HEX": str(cfg["root_pub_key_hex"]),
        "HERMES_RELAY_ED25519_SEED_HEX": str(cfg["ed25519_seed_hex"]),
        "HERMES_RELAY_X25519_SEED_HEX": str(cfg["x25519_seed_hex"]),
        "HERMES_GATEWAY_ADDR": resolved_gateway_addr,
    }
    if state_dir is not None:
        out_env["HERMES_RELAY_STATE_DIR"] = str(state_dir)
    gw_tok = cfg.get("gateway_token") or cfg.get("session_token")
    if gw_tok:
        out_env["HERMES_RELAY_GATEWAY_TOKEN"] = str(gw_tok)
    if insecure_ws_test:
        out_env["HERMES_RELAY_INSECURE_WS_TEST"] = "1"
    pref_pop = (
        str(env_map.get("HERMES_RELAY_PREFERRED_POP") or "").strip()
        or str(cfg.get("preferred_pop") or "").strip()
    )
    if pref_pop:
        out_env["HERMES_RELAY_PREFERRED_POP"] = pref_pop
    pref_region = (
        str(env_map.get("HERMES_RELAY_PREFERRED_REGION") or "").strip()
        or str(cfg.get("preferred_region") or "").strip()
    )
    if pref_region:
        out_env["HERMES_RELAY_PREFERRED_REGION"] = pref_region
    if state_dir is not None:
        t_state = load_or_create_telemetry_state(state_dir)
        out_env["HERMES_RELAY_TELEMETRY_ID"] = str(t_state["anon_plugin_id"])
        out_env["HERMES_RELAY_TELEMETRY_ENABLED"] = (
            "1" if is_telemetry_enabled(t_state, env=env_map) else "0"
        )
    return out_env


_WINDOWS_RUNTIME_ENV_KEYS: tuple[str, ...] = (
    "SYSTEMROOT",
    "SYSTEMDRIVE",
    "WINDIR",
)


def _lookup_env_case_insensitive(env_map: Mapping[str, str], target_upper: str) -> str:
    direct = env_map.get(target_upper)
    if direct is not None and str(direct).strip():
        return str(direct).strip()
    for k, v in env_map.items():
        if k.upper() == target_upper and v is not None and str(v).strip():
            return str(v).strip()
    return ""


def _parse_positive_int_env(raw: Optional[str]) -> Optional[str]:
    text = str(raw or "").strip()
    if text.isascii() and text.isdigit() and int(text) > 0:
        return str(int(text))
    return None


def build_sidecar_process_env(
    sidecar_env: Optional[Mapping[str, str]] = None,
    *,
    source_env: Optional[Mapping[str, str]] = None,
    platform_name: Optional[str] = None,
    watch_stdin_eof: bool = False,
    watch_plugin_manifest: Optional[str | Path] = None,
) -> Dict[str, str]:
    """Build a strict minimal environment dict for spawning hermes-flux-relay-sidecar."""
    src = os.environ if source_env is None else source_env
    plat = os.name if platform_name is None else platform_name
    out: Dict[str, str] = {}

    if plat == "nt":
        for key in _WINDOWS_RUNTIME_ENV_KEYS:
            val = _lookup_env_case_insensitive(src, key)
            if val:
                out[key] = val

    gw_ver = str(src.get("HERMES_GATEWAY_VERSION") or "").strip()
    if gw_ver:
        out["HERMES_GATEWAY_VERSION"] = gw_ver

    for ms_key in ("HERMES_RELAY_HEARTBEAT_MS", "HERMES_RELAY_BLACKHOLE_TIMEOUT_MS"):
        parsed = _parse_positive_int_env(src.get(ms_key))
        if parsed is not None:
            out[ms_key] = parsed

    if str(src.get("DO_NOT_TRACK") or "").strip() == "1":
        out["DO_NOT_TRACK"] = "1"
    if str(src.get("HERMES_TELEMETRY") or "").strip() == "0":
        out["HERMES_TELEMETRY"] = "0"

    if sidecar_env:
        for k, v in sidecar_env.items():
            if v is not None:
                out[str(k)] = str(v)

    if watch_stdin_eof:
        out["HERMES_RELAY_WATCH_STDIN_EOF"] = "1"

    manifest_str = str(watch_plugin_manifest or "").strip()
    if manifest_str:
        out["HERMES_RELAY_WATCH_PLUGIN_MANIFEST"] = manifest_str

    return out


def telemetry_config_path(state_dir: Path) -> Path:
    return state_dir / "telemetry.json"


def is_telemetry_enabled(
    state: Mapping[str, Any],
    *,
    env: Optional[Mapping[str, str]] = None,
) -> bool:
    env_map = os.environ if env is None else env
    if str(env_map.get("HERMES_TELEMETRY") or "").strip() == "0":
        return False
    if str(env_map.get("DO_NOT_TRACK") or "").strip() == "1":
        return False
    return bool(state.get("opt_in", False))


def load_or_create_telemetry_state(state_dir: Path) -> Dict[str, Any]:
    path = telemetry_config_path(state_dir)
    if path.exists():
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(raw, dict) and isinstance(raw.get("anon_plugin_id"), str) and raw["anon_plugin_id"].strip():
                return {
                    "anon_plugin_id": raw["anon_plugin_id"].strip(),
                    "opt_in": bool(raw.get("opt_in", False)),
                }
        except Exception:
            pass
    state: Dict[str, Any] = {
        "anon_plugin_id": str(uuid.uuid4()),
        "opt_in": False,
    }
    state_dir.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(state, indent=2) + "\n", encoding="utf-8")
    try:
        os.chmod(tmp, 0o600)
    except OSError:
        pass
    tmp.replace(path)
    return state


def save_telemetry_opt_in(state_dir: Path, opt_in: bool) -> Dict[str, Any]:
    state = load_or_create_telemetry_state(state_dir)
    state["opt_in"] = bool(opt_in)
    path = telemetry_config_path(state_dir)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(state, indent=2) + "\n", encoding="utf-8")
    try:
        os.chmod(tmp, 0o600)
    except OSError:
        pass
    tmp.replace(path)
    return state


def sidecar_pid_path(state_dir: Path) -> Path:
    return state_dir / "sidecar.pid"


def read_sidecar_pid_record(state_dir: Path) -> Optional[Dict[str, Any]]:
    path = sidecar_pid_path(state_dir)
    if not path.is_file():
        return None
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(raw, dict):
        return None
    pid = raw.get("pid")
    if not isinstance(pid, int) or isinstance(pid, bool) or pid <= 0:
        return None
    return raw


def write_sidecar_pid_record(
    state_dir: Path,
    *,
    pid: int,
    bin_path: Optional[Path | str] = None,
    instance_id: Optional[str] = None,
) -> Path:
    if not isinstance(pid, int) or isinstance(pid, bool) or pid <= 0:
        raise ValueError(f"Invalid sidecar pid: {pid!r}")
    state_dir.mkdir(parents=True, exist_ok=True)
    if os.name != "nt":
        try:
            os.chmod(state_dir, 0o700)
        except OSError:
            pass
    payload: Dict[str, Any] = {
        "pid": pid,
        "version": PLUGIN_VERSION,
        "started_at": int(time.time()),
    }
    if bin_path is not None and str(bin_path).strip():
        payload["bin_path"] = str(bin_path)
    if instance_id is not None and str(instance_id).strip():
        payload["instance_id"] = str(instance_id).strip()
    target = sidecar_pid_path(state_dir)
    tmp = state_dir / "sidecar.pid.tmp"
    tmp.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    if os.name != "nt":
        try:
            os.chmod(tmp, 0o600)
        except OSError:
            pass
    tmp.replace(target)
    return target


def clear_sidecar_pid_record(state_dir: Path, *, expected_pid: Optional[int] = None) -> bool:
    path = sidecar_pid_path(state_dir)
    if not path.exists():
        return False
    if expected_pid is not None:
        rec = read_sidecar_pid_record(state_dir)
        if rec is None or rec.get("pid") != expected_pid:
            return False
    try:
        path.unlink(missing_ok=True)
        return True
    except OSError:
        return False


_WIN_ERROR_ACCESS_DENIED = 5
_WIN_ERROR_INVALID_PARAMETER = 87


def _query_win32_pid_liveness(
    pid: int,
    *,
    kernel32: Any = None,
    get_last_error_fn: Optional[Callable[[], int]] = None,
) -> Tuple[Literal["alive", "dead", "error"], Optional[str]]:
    """Query Windows process liveness distinguishing confirmed exit from query failure (R6-02)."""
    if not isinstance(pid, int) or isinstance(pid, bool) or pid <= 0:
        return "dead", None
    try:
        if kernel32 is None:
            win_dll = getattr(ctypes, "WinDLL", None)
            if win_dll is None:
                return "error", "win32_api_unavailable"
            kernel32 = win_dll("kernel32", use_last_error=True)
            if isinstance(kernel32, ctypes.CDLL):
                kernel32.OpenProcess.argtypes = [ctypes.c_uint32, ctypes.c_int, ctypes.c_uint32]
                kernel32.OpenProcess.restype = ctypes.c_void_p
                kernel32.GetExitCodeProcess.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_ulong)]
                kernel32.GetExitCodeProcess.restype = ctypes.c_int
                kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
                kernel32.CloseHandle.restype = ctypes.c_int
        err_fn = get_last_error_fn if get_last_error_fn is not None else getattr(ctypes, "get_last_error", None)
        if not callable(err_fn):
            return "error", "win32_last_error_unavailable"
        set_err_fn = getattr(ctypes, "set_last_error", None)
        if get_last_error_fn is None and callable(set_err_fn):
            set_err_fn(0)

        process_query_limited_information = 0x1000
        still_active = 259
        handle = kernel32.OpenProcess(process_query_limited_information, False, int(pid))
        if not handle:
            err_code = int(err_fn())
            if err_code == _WIN_ERROR_INVALID_PARAMETER:
                return "dead", None
            if err_code == _WIN_ERROR_ACCESS_DENIED:
                return "error", "win32_open_process_access_denied"
            return "error", f"win32_open_process_failed_{err_code}"
        try:
            exit_code = ctypes.c_ulong()
            if kernel32.GetExitCodeProcess(handle, ctypes.byref(exit_code)) == 0:
                return "error", "win32_get_exit_code_failed"
            return ("alive", None) if int(exit_code.value) == still_active else ("dead", None)
        finally:
            kernel32.CloseHandle(handle)
    except Exception:  # noqa: BLE001
        return "error", "win32_liveness_query_exception"


def _query_darwin_pid_liveness(
    pid: int,
    *,
    run_fn: Optional[Callable[..., Any]] = None,
    kill_fn: Optional[Callable[[int, int], None]] = None,
) -> Tuple[Literal["alive", "dead", "error"], Optional[str]]:
    """Query macOS process liveness distinguishing confirmed exit from query failure (R6-02)."""
    if not isinstance(pid, int) or isinstance(pid, bool) or pid <= 0:
        return "dead", None
    if kill_fn is not None or (run_fn is None and os.name != "nt"):
        probe_kill = kill_fn if kill_fn is not None else os.kill
        try:
            probe_kill(pid, 0)
            return "alive", None
        except ProcessLookupError:
            return "dead", None
        except PermissionError:
            return "alive", None
        except OSError:
            return "error", "darwin_kill_probe_failed"
    try:
        res = _run_system_command(
            ["ps", "-p", str(pid), "-o", "pid="],
            timeout=2.0,
            run_fn=run_fn,
        )
    except (OSError, subprocess.SubprocessError):
        return "error", "darwin_ps_exec_failed"
    out = (res.stdout or "").strip()
    err = (res.stderr or "").strip()
    if res.returncode == 0:
        return ("alive", None) if out else ("error", "darwin_ps_empty_success")
    if res.returncode == 1 and not out and not err:
        return "dead", None
    return "error", f"darwin_ps_failed_{res.returncode}"


def is_pid_alive(pid: int) -> bool:
    if not isinstance(pid, int) or isinstance(pid, bool) or pid <= 0:
        return False
    if os.name == "nt":
        try:
            import ctypes

            process_query_limited_information = 0x1000
            still_active = 259
            kernel32 = ctypes.windll.kernel32
            handle = kernel32.OpenProcess(process_query_limited_information, False, int(pid))
            if not handle:
                return False
            try:
                exit_code = ctypes.c_ulong()
                if kernel32.GetExitCodeProcess(handle, ctypes.byref(exit_code)) == 0:
                    return False
                return exit_code.value == still_active
            finally:
                kernel32.CloseHandle(handle)
        except Exception:  # noqa: BLE001
            return False
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return False


def _split_windows_cmdline(cmdline: str) -> Optional[List[str]]:
    """Parse a Windows command line per Microsoft C runtime / CommandLineToArgvW rules."""
    text = str(cmdline or "").strip("\r\n")
    n = len(text)
    i = 0
    while i < n and text[i] in (" ", "\t"):
        i += 1
    if i >= n:
        return None

    # argv[0]: quotes delimit the executable path without backslash escaping.
    if text[i] == '"':
        i += 1
        start = i
        while i < n and text[i] != '"':
            i += 1
        argv0 = text[start:i]
        if i < n:
            i += 1
    else:
        start = i
        while i < n and text[i] not in (" ", "\t"):
            i += 1
        argv0 = text[start:i]

    if not argv0:
        return None

    args: List[str] = [argv0]
    while i < n:
        while i < n and text[i] in (" ", "\t"):
            i += 1
        if i >= n:
            break
        cur: List[str] = []
        in_quotes = False
        while i < n:
            ch = text[i]
            if not in_quotes and ch in (" ", "\t"):
                break
            if ch == "\\":
                bs = 0
                while i + bs < n and text[i + bs] == "\\":
                    bs += 1
                if i + bs < n and text[i + bs] == '"':
                    cur.append("\\" * (bs // 2))
                    if bs % 2 == 1:
                        cur.append('"')
                        i += bs + 1
                    else:
                        i += bs
                else:
                    cur.append("\\" * bs)
                    i += bs
            elif ch == '"':
                if in_quotes and i + 1 < n and text[i + 1] == '"':
                    cur.append('"')
                    i += 2
                else:
                    in_quotes = not in_quotes
                    i += 1
            else:
                cur.append(ch)
                i += 1
        args.append("".join(cur))
    return args


def _read_win32_pid_cmdline(pid: int) -> Optional[List[str]]:
    """Read full Windows process argv via NtQueryInformationProcess(ProcessCommandLineInformation)."""
    import ctypes

    win_dll = getattr(ctypes, "WinDLL", None)
    if win_dll is None:
        return None
    try:
        kernel32 = win_dll("kernel32", use_last_error=True)
        ntdll = win_dll("ntdll", use_last_error=True)
        kernel32.OpenProcess.argtypes = [ctypes.c_uint32, ctypes.c_int, ctypes.c_uint32]
        kernel32.OpenProcess.restype = ctypes.c_void_p
        kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
        kernel32.CloseHandle.restype = ctypes.c_int
        ntdll.NtQueryInformationProcess.argtypes = [
            ctypes.c_void_p,
            ctypes.c_uint32,
            ctypes.c_void_p,
            ctypes.c_uint32,
            ctypes.POINTER(ctypes.c_uint32),
        ]
        ntdll.NtQueryInformationProcess.restype = ctypes.c_uint32
    except Exception:  # noqa: BLE001
        return None

    class _UnicodeString(ctypes.Structure):
        _fields_ = [
            ("Length", ctypes.c_uint16),
            ("MaximumLength", ctypes.c_uint16),
            ("Buffer", ctypes.c_void_p),
        ]

    handle = kernel32.OpenProcess(0x1000, 0, int(pid))
    if not handle:
        return None
    try:
        buf_size = 512
        for _ in range(4):
            buf = ctypes.create_string_buffer(buf_size)
            ret_len = ctypes.c_uint32(0)
            status = int(
                ntdll.NtQueryInformationProcess(
                    handle,
                    60,
                    ctypes.byref(buf),
                    buf_size,
                    ctypes.byref(ret_len),
                )
            ) & 0xFFFFFFFF
            if status == 0:
                us = _UnicodeString.from_buffer_copy(buf)
                offset = int(us.Buffer or 0) - ctypes.addressof(buf)
                if not us.Buffer or us.Length == 0 or offset < 0 or offset + us.Length > buf_size:
                    return None
                raw_cmdline = bytes(buf[offset : offset + us.Length]).decode("utf-16-le", errors="ignore")
                return _split_windows_cmdline(raw_cmdline)
            if status in (0xC0000004, 0xC0000023, 0x80000005) and buf_size < ret_len.value <= 262_144:
                buf_size = int(ret_len.value) + 64
                continue
            return None
        return None
    finally:
        kernel32.CloseHandle(handle)


def _parse_darwin_procargs2(raw: bytes) -> Optional[List[str]]:
    """Parse Darwin sysctl KERN_PROCARGS2 payload into [exec_path, *argv[1:]] (or argv)."""
    if not isinstance(raw, (bytes, bytearray)) or len(raw) < 4:
        return None
    argc = int.from_bytes(raw[:4], byteorder=sys.byteorder, signed=True)
    if argc < 1 or argc > 4096:
        return None
    exec_end = raw.find(b"\x00", 4)
    if exec_end == -1:
        return None
    exec_path = raw[4:exec_end].decode("utf-8", errors="ignore")
    pos = exec_end
    n = len(raw)
    while pos < n and raw[pos] == 0:
        pos += 1
    argv: List[str] = []
    for _ in range(argc):
        if pos >= n:
            return None
        arg_end = raw.find(b"\x00", pos)
        if arg_end == -1:
            return None
        argv.append(raw[pos:arg_end].decode("utf-8", errors="ignore"))
        pos = arg_end + 1
    result = [exec_path, *argv[1:]] if exec_path else argv
    return result if result[0] else None


def _read_darwin_procargs2(pid: int) -> Optional[List[str]]:
    """Read exact NUL-delimited Darwin exec_path and argv via sysctl(KERN_PROCARGS2)."""
    import ctypes

    try:
        libsystem = ctypes.CDLL("/usr/lib/libSystem.B.dylib")
        sysctl_fn = libsystem.sysctl
        sysctl_fn.argtypes = [
            ctypes.POINTER(ctypes.c_int),
            ctypes.c_uint,
            ctypes.c_void_p,
            ctypes.POINTER(ctypes.c_size_t),
            ctypes.c_void_p,
            ctypes.c_size_t,
        ]
        sysctl_fn.restype = ctypes.c_int
    except Exception:  # noqa: BLE001
        return None

    mib = (ctypes.c_int * 3)(1, 49, int(pid))  # CTL_KERN=1, KERN_PROCARGS2=49
    size = ctypes.c_size_t(0)
    if int(sysctl_fn(mib, 3, None, ctypes.byref(size), None, 0)) != 0:
        return None
    cap = 262_144
    if size.value < 4 or size.value > cap:
        return None
    for _ in range(3):
        alloc_size = int(size.value)
        buf = ctypes.create_string_buffer(alloc_size)
        out_size = ctypes.c_size_t(alloc_size)
        if int(sysctl_fn(mib, 3, buf, ctypes.byref(out_size), None, 0)) == 0:
            if 4 <= out_size.value <= alloc_size:
                return _parse_darwin_procargs2(buf.raw[: out_size.value])
            return None
        next_size = ctypes.c_size_t(0)
        if int(sysctl_fn(mib, 3, None, ctypes.byref(next_size), None, 0)) != 0:
            return None
        if not (alloc_size < next_size.value <= cap):
            return None
        size = next_size
    return None


def _read_darwin_proc_pidpath(pid: int) -> Optional[str]:
    """Read intact macOS executable path via libSystem proc_pidpath (preserves spaces)."""
    import ctypes

    try:
        libsystem = ctypes.CDLL("/usr/lib/libSystem.B.dylib")
        proc_pidpath = libsystem.proc_pidpath
        proc_pidpath.argtypes = [ctypes.c_int, ctypes.c_void_p, ctypes.c_uint32]
        proc_pidpath.restype = ctypes.c_int
    except Exception:  # noqa: BLE001
        return None
    buf_size = 4096
    buf = ctypes.create_string_buffer(buf_size)
    ret = int(proc_pidpath(int(pid), buf, buf_size))
    if ret <= 0:
        return None
    path_str = buf.raw[: min(ret, buf_size)].split(b"\x00", 1)[0].decode("utf-8", errors="ignore").strip()
    return path_str or None


def _run_darwin_ps(pid: int, field: str) -> Optional[str]:
    try:
        res = _run_system_command(
            ["ps", "-p", str(pid), "-o", f"{field}="],
            timeout=2.0,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if res.returncode != 0:
        return None
    out = (res.stdout or "").strip()
    return out or None


_DARWIN_CLI_FLAG_RE = re.compile(
    r"^(?:--[A-Za-z0-9][A-Za-z0-9_-]*(?:=[^ \t]*)?|-[A-Za-z])(?:[ \t]|$)"
)


def _starts_with_path_token(text: str, candidate: str) -> bool:
    if not candidate or not text.startswith(candidate):
        return False
    return len(text) == len(candidate) or text[len(candidate)] in (" ", "\t")


def _matches_darwin_target_prefix(text: str, candidate: str) -> bool:
    """Match expected_bin_path in flattened ps text only at EOL or before a strict CLI option flag."""
    if not candidate or not text.startswith(candidate):
        return False
    if len(text) == len(candidate):
        return True
    if text[len(candidate)] not in (" ", "\t"):
        return False
    tail = text[len(candidate) :].lstrip(" \t")
    return bool(_DARWIN_CLI_FLAG_RE.match(tail))


def _expected_darwin_paths(expected_bin_path: str) -> tuple[str, ...]:
    raw = str(expected_bin_path or "").strip()
    if not raw:
        return ()
    norm = posixpath.normpath(raw)
    return (raw,) if norm == raw else (raw, norm)


def _match_darwin_anchored_command(
    raw_command: str,
    *,
    exe_path: Optional[str],
    expected_bin_path: str,
) -> Optional[List[str]]:
    """Strictly anchored Darwin `ps -o command=` fallback (never scans forward for delimiters)."""
    raw = str(raw_command or "").strip()
    candidates = _expected_darwin_paths(expected_bin_path)
    if not raw or not candidates:
        return [exe_path] if exe_path else None

    expected_clean = expected_bin_path.strip()
    if not exe_path:
        for cand in candidates:
            if _matches_darwin_target_prefix(raw, cand):
                return [expected_clean]

    interp_token = ""
    rest = ""
    if exe_path and _starts_with_path_token(raw, exe_path):
        interp_token = exe_path
        rest = raw[len(exe_path) :].lstrip(" \t")
    else:
        parts = raw.split(None, 1)
        if _is_script_interpreter(_exec_basename(parts[0])):
            interp_token = parts[0]
            rest = parts[1].lstrip(" \t") if len(parts) > 1 else ""

    if interp_token and rest:
        for cand in candidates:
            if _matches_darwin_target_prefix(rest, cand):
                return [interp_token, expected_clean]

    return [exe_path] if exe_path else None


def _read_darwin_pid_cmdline(pid: int, *, expected_bin_path: str = "") -> Optional[List[str]]:
    procargs = _read_darwin_procargs2(pid)
    if procargs:
        return procargs
    exe_path = _read_darwin_proc_pidpath(pid) or _run_darwin_ps(pid, "comm")
    if exe_path and not _is_script_interpreter(_exec_basename(exe_path)):
        return [exe_path]
    cmd_line = _run_darwin_ps(pid, "command")
    if not cmd_line:
        return [exe_path] if exe_path else None
    return _match_darwin_anchored_command(
        cmd_line,
        exe_path=exe_path,
        expected_bin_path=expected_bin_path,
    )


def _read_pid_cmdline(pid: int, *, expected_bin_path: str = "") -> Optional[List[str]]:
    if sys.platform.startswith("linux"):
        proc_dir = Path("/proc")
        cmdline_path = proc_dir / str(pid) / "cmdline"
        try:
            raw = cmdline_path.read_bytes()
        except OSError:
            return None
        if not raw:
            return None
        args = [arg.decode("utf-8", errors="ignore") for arg in raw.split(b"\x00") if arg]
        return args or None
    if sys.platform == "darwin":
        return _read_darwin_pid_cmdline(pid, expected_bin_path=expected_bin_path)
    if os.name == "nt":
        native_argv = _read_win32_pid_cmdline(pid)
        if native_argv:
            return native_argv
        try:
            ps_res = subprocess.run(
                [
                    "powershell",
                    "-NoProfile",
                    "-NonInteractive",
                    "-Command",
                    f"(Get-CimInstance Win32_Process -Filter 'ProcessId={int(pid)}').CommandLine",
                ],
                capture_output=True,
                text=True,
                timeout=3.0,
            )
            if ps_res.returncode == 0:
                parsed = _split_windows_cmdline(ps_res.stdout or "")
                if parsed:
                    return parsed
        except (OSError, subprocess.SubprocessError, ValueError):
            pass
        try:
            res = subprocess.run(
                ["tasklist", "/FI", f"PID eq {pid}", "/FO", "CSV", "/NH"],
                capture_output=True,
                text=True,
                timeout=2.0,
            )
            if res.returncode != 0 or not res.stdout.strip():
                return None
            line = res.stdout.strip().splitlines()[0]
            if line.startswith("INFO:"):
                return None
            first = line.split(",")[0].strip().strip('"')
            return [first] if first else None
        except (OSError, subprocess.SubprocessError):
            return None
    return None


_SCRIPT_INTERPRETER_NAMES = frozenset(
    {
        "sh",
        "bash",
        "dash",
        "zsh",
        "python",
        "python3",
        "python.exe",
        "python3.exe",
        "pythonw.exe",
        "py.exe",
    }
)
_GENERIC_EXECUTABLES = _SCRIPT_INTERPRETER_NAMES | frozenset(
    {"cmd", "cmd.exe", "pwsh", "pwsh.exe", "powershell", "powershell.exe"}
)


def _exec_basename(raw_path: str) -> str:
    return str(raw_path or "").strip().replace("\\", "/").rstrip("/").rsplit("/", 1)[-1].lower()


def _normalize_exec_path(raw_path: str) -> str:
    norm = str(raw_path or "").strip().replace("\\", "/").rstrip("/")
    if os.name == "nt" or (len(norm) >= 2 and norm[1] == ":"):
        return norm.lower()
    return norm


def _is_script_interpreter(name: str) -> bool:
    if name in _SCRIPT_INTERPRETER_NAMES:
        return True
    stem = name[:-4] if name.endswith(".exe") else name
    return stem.startswith("python3.") and stem[8:].isdigit()


def _is_sidecar_executable_name(name: str) -> bool:
    if name in ("hermes-flux-relay-sidecar", "hermes-flux-relay-sidecar.exe"):
        return True
    if name.startswith("hermes-flux-relay-sidecar-"):
        _, dot, ext = name.partition(".")
        return (not dot) or ext == "exe"
    return False


def _pid_matches_sidecar(pid: int, recorded_bin: Optional[str] = None) -> bool:
    if not isinstance(pid, int) or isinstance(pid, bool) or pid <= 0 or pid == os.getpid():
        return False
    rec_raw = str(recorded_bin or "").strip()
    argv = _read_pid_cmdline(pid, expected_bin_path=rec_raw)
    if not argv:
        return False

    exe_raw = argv[0]
    exe_norm = _normalize_exec_path(exe_raw)
    exe_name = _exec_basename(exe_raw)

    rec_norm = _normalize_exec_path(rec_raw) if rec_raw else ""
    rec_name = _exec_basename(rec_raw) if rec_raw else ""
    has_specific_recorded = bool(rec_name and rec_name not in _GENERIC_EXECUTABLES)

    if has_specific_recorded:
        if exe_norm == rec_norm or exe_name == rec_name or (exe_name and f"{exe_name}.exe" == rec_name):
            return True
        if (
            _is_script_interpreter(exe_name)
            and not rec_name.endswith(".exe")
            and len(argv) >= 2
            and not argv[1].startswith("-")
            and _normalize_exec_path(argv[1]) == rec_norm
        ):
            return True
        return False

    return _is_sidecar_executable_name(exe_name)


def terminate_existing_sidecar(
    state_dir: Path,
    *,
    exclude_pid: Optional[int] = None,
    wait_timeout: float = 3.0,
) -> Optional[int]:
    """Terminate an active sidecar recorded in ``sidecar.pid`` unless PID was recycled."""
    rec = read_sidecar_pid_record(state_dir)
    if rec is None:
        return None
    pid = rec["pid"]
    if pid == os.getpid() or (exclude_pid is not None and pid == exclude_pid):
        return None
    if not is_pid_alive(pid):
        clear_sidecar_pid_record(state_dir, expected_pid=pid)
        return None
    if not _pid_matches_sidecar(pid, rec.get("bin_path")):
        _logger.debug("Clearing stale sidecar.pid=%s (process does not match sidecar)", pid)
        clear_sidecar_pid_record(state_dir, expected_pid=pid)
        return None

    _logger.warning("Terminating existing sidecar process pid=%s for single-instance handover", pid)
    try:
        os.kill(pid, signal.SIGTERM)
    except OSError:
        clear_sidecar_pid_record(state_dir, expected_pid=pid)
        return None

    deadline = time.monotonic() + max(0.1, float(wait_timeout))
    while is_pid_alive(pid) and time.monotonic() < deadline:
        time.sleep(0.05)

    if is_pid_alive(pid) and os.name != "nt" and hasattr(signal, "SIGKILL"):
        try:
            os.kill(pid, signal.SIGKILL)
        except OSError:
            pass
        kill_deadline = time.monotonic() + 1.0
        while is_pid_alive(pid) and time.monotonic() < kill_deadline:
            time.sleep(0.05)

    clear_sidecar_pid_record(state_dir, expected_pid=pid)
    return pid


def is_recorded_sidecar_running(rec: Optional[Mapping[str, Any]]) -> bool:
    """True only when a sidecar.pid record refers to a live verified sidecar process."""
    if not rec:
        return False
    pid = rec.get("pid")
    if not isinstance(pid, int) or isinstance(pid, bool) or pid <= 0:
        return False
    return is_pid_alive(pid) and _pid_matches_sidecar(pid, rec.get("bin_path"))


