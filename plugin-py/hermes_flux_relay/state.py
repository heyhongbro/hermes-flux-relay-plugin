"""Persistent gateway identity, control-plane config, and Sidecar env builder."""

from __future__ import annotations

import hashlib
import ipaddress
import json
import logging
import os
import posixpath
import re
import secrets
import signal
import socket
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, Iterator, List, Mapping, Optional

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

PLUGIN_VERSION = "0.1.18"
LEGACY_CONTROL_PLANE_URL = "https://cloud.hermesflux.com"
DEFAULT_CONTROL_PLANE_URL = "https://broker.hermesflux.com"


def migrate_legacy_control_plane_url(url: str) -> str:
    clean = str(url or "").strip().rstrip("/")
    if clean.lower() == LEGACY_CONTROL_PLANE_URL:
        return DEFAULT_CONTROL_PLANE_URL
    return clean
DEFAULT_GATEWAY_ADDR = "127.0.0.1:9119"
_INVALID_INSTALL_IDS = frozenset({"unknown", "default", "none", "null"})
_logger = logging.getLogger(__name__)


class GatewayDiscoveryError(RuntimeError):
    """Raised when no verified local Hermes Gateway instance could be discovered."""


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
    return Path(str(val).strip()).expanduser()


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
    baseline = Path(env_home).expanduser() if env_home else (Path.home() / ".hermes")
    try:
        return resolved_home.resolve(strict=False) != baseline.resolve(strict=False)
    except OSError:
        return resolved_home != baseline


def resolve_hermes_home_dir(
    explicit: Optional[str | Path] = None,
    *,
    env: Optional[Mapping[str, str]] = None,
) -> Path:
    if explicit is not None and str(explicit).strip():
        return Path(str(explicit).strip()).expanduser()
    if env is None:
        live_home = _call_hermes_get_hermes_home()
        if live_home is not None:
            return live_home
    env_map = os.environ if env is None else env
    override = str(env_map.get("HERMES_HOME") or "").strip()
    if override:
        return Path(override).expanduser()
    return Path.home() / ".hermes"


def default_gateway_addr() -> str:
    override = os.environ.get("HERMES_GATEWAY_ADDR", "").strip()
    if override:
        return override
    return DEFAULT_GATEWAY_ADDR


def validate_loopback_gateway_addr(addr: str) -> str:
    raw = addr.strip()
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
        raise ValueError(f"Gateway host must be a loopback IP (127.0.0.1 or ::1): {addr}") from exc
    if not ip.is_loopback:
        raise ValueError(f"Non-loopback gateway target rejected: {addr}")

    try:
        port = int(port_str)
    except ValueError as exc:
        raise ValueError(f"Invalid gateway port: {addr}") from exc
    if not (1 <= port <= 65535):
        raise ValueError(f"Gateway port out of range (1..65535): {addr}")
    return raw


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


def _normalize_valid_install_id(raw_id: Any) -> Optional[str]:
    if not isinstance(raw_id, str):
        return None
    norm = raw_id.strip()
    if len(norm) < 8 or len(norm) > 128 or norm.lower() in _INVALID_INSTALL_IDS:
        return None
    return norm


def read_local_install_id(
    *,
    hermes_home: Optional[str | Path] = None,
    saved_cfg: Optional[Mapping[str, Any]] = None,
    env: Optional[Mapping[str, str]] = None,
) -> Optional[str]:
    home = resolve_hermes_home_dir(hermes_home, env=env)
    id_file = home / "install_id"
    try:
        if id_file.is_file():
            found = _normalize_valid_install_id(id_file.read_text(encoding="utf-8", errors="ignore"))
            if found:
                return found
    except OSError:
        pass
    if saved_cfg:
        return _normalize_valid_install_id(saved_cfg.get("gateway_install_id"))
    return None


def _normalize_loopback_candidate(host: Any, port: Any) -> Optional[str]:
    try:
        port_num = int(port)
    except (TypeError, ValueError):
        return None
    if not (1 <= port_num <= 65535):
        return None
    raw_host = str(host or "").strip().strip("[]").lower()
    if raw_host in ("", "0.0.0.0", "localhost"):
        mapped = "127.0.0.1"
    elif raw_host in ("::",):
        mapped = "::1"
    else:
        mapped = raw_host
    try:
        ip = ipaddress.ip_address(mapped)
    except ValueError:
        return None
    if not ip.is_loopback:
        return None
    formatted = f"[{mapped}]:{port_num}" if ip.version == 6 else f"{mapped}:{port_num}"
    try:
        return validate_loopback_gateway_addr(formatted)
    except ValueError:
        return None


def _parse_url_loopback_candidate(raw_url: Any) -> Optional[str]:
    if not isinstance(raw_url, str) or "://" not in raw_url:
        return None
    try:
        from urllib.parse import urlparse

        parsed = urlparse(raw_url.strip())
        if parsed.scheme not in ("http", "https") or not parsed.hostname or not parsed.port:
            return None
        return _normalize_loopback_candidate(parsed.hostname, parsed.port)
    except Exception:  # noqa: BLE001
        return None


def _scan_proc_gateway_candidates(proc_root: Optional[Path] = None) -> List[str]:
    root = proc_root if proc_root is not None else Path("/proc")
    if not root.is_dir():
        return []
    found: List[str] = []
    try:
        entries = list(root.iterdir())
    except OSError:
        return []
    for entry in entries:
        if not entry.name.isdigit():
            continue
        try:
            raw = (entry / "cmdline").read_bytes()
        except OSError:
            continue
        if not raw:
            continue
        argv = [arg.decode("utf-8", errors="ignore") for arg in raw.split(b"\0") if arg]
        if not argv:
            continue
        joined = " ".join(argv)
        if "hermes" not in joined.lower():
            continue
        if not any(sub in argv for sub in ("serve", "dashboard")):
            continue
        host: Any = "127.0.0.1"
        port: Any = None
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
        if cand and cand not in found:
            found.append(cand)
    return found


def collect_gateway_candidates(
    *,
    hermes_home: Optional[str | Path] = None,
    saved_cfg: Optional[Mapping[str, Any]] = None,
    env: Optional[Mapping[str, str]] = None,
    proc_root: Optional[Path] = None,
) -> List[str]:
    env_map = os.environ if env is None else env
    home = resolve_hermes_home_dir(hermes_home, env=env)
    candidates: List[str] = []

    def add(cand: Optional[str]) -> None:
        if cand and cand not in candidates:
            candidates.append(cand)

    # 1. Official Hermes spawn-ledger.json records (`serve` / `dashboard`)
    ledger_path = home / "spawn-ledger.json"
    if ledger_path.is_file():
        try:
            rows = json.loads(ledger_path.read_text(encoding="utf-8", errors="ignore"))
            if isinstance(rows, list):
                home_resolved = str(home.resolve())
                relevant = [
                    r for r in rows
                    if isinstance(r, dict) and r.get("purpose") in ("serve", "dashboard")
                ]
                relevant.sort(
                    key=lambda r: (
                        str(Path(str(r.get("hermes_home") or "")).expanduser()) == str(home)
                        or str(Path(str(r.get("hermes_home") or "")).expanduser().resolve()) == home_resolved,
                        float(r.get("registered_at") or 0.0),
                    ),
                    reverse=True,
                )
                for row in relevant:
                    add(_normalize_loopback_candidate(row.get("host") or "127.0.0.1", row.get("port")))
        except (OSError, ValueError, TypeError):
            pass

    # 2. gateway_state.json listener_base (probe/install_id verifies it is not an unrelated service)
    state_json_path = home / "gateway_state.json"
    if state_json_path.is_file():
        try:
            st = json.loads(state_json_path.read_text(encoding="utf-8", errors="ignore"))
            if isinstance(st, dict):
                add(_parse_url_loopback_candidate(st.get("listener_base")))
                platforms = st.get("platforms")
                if isinstance(platforms, dict):
                    for plat_info in platforms.values():
                        if isinstance(plat_info, dict):
                            add(_parse_url_loopback_candidate(plat_info.get("listener_base")))
        except (OSError, ValueError, TypeError):
            pass

    # 3. Previously enrolled gateway_addr
    if saved_cfg and saved_cfg.get("gateway_addr"):
        try:
            add(validate_loopback_gateway_addr(str(saved_cfg["gateway_addr"])))
        except ValueError:
            pass

    # 4. Explicit dashboard/serve port environment hints
    for env_key in ("HERMES_DASHBOARD_PORT", "HERMES_SERVE_PORT"):
        raw_port = str(env_map.get(env_key) or "").strip()
        if raw_port:
            add(_normalize_loopback_candidate("127.0.0.1", raw_port))

    # 5. Live process scan on Linux (/proc/<pid>/cmdline)
    for proc_cand in _scan_proc_gateway_candidates(proc_root=proc_root):
        add(proc_cand)

    # 6. Legacy default port 9119
    add(DEFAULT_GATEWAY_ADDR)
    return candidates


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


def probe_gateway_install_id(gateway_addr: str) -> Optional[str]:
    payload = probe_gateway_status(gateway_addr)
    if not payload:
        return None
    return _normalize_valid_install_id(payload.get("install_id"))


def discover_gateway_addr(
    *,
    explicit_addr: Optional[str] = None,
    hermes_home: Optional[str | Path] = None,
    saved_cfg: Optional[Mapping[str, Any]] = None,
    env: Optional[Mapping[str, str]] = None,
    probe_status_fn: Optional[Callable[[str], Optional[Dict[str, Any]]]] = None,
    proc_root: Optional[Path] = None,
) -> str:
    env_map = os.environ if env is None else env
    if explicit_addr is not None and str(explicit_addr).strip():
        return validate_loopback_gateway_addr(str(explicit_addr))
    env_addr = str(env_map.get("HERMES_GATEWAY_ADDR") or "").strip()
    if env_addr:
        return validate_loopback_gateway_addr(env_addr)

    expected_id = read_local_install_id(hermes_home=hermes_home, saved_cfg=saved_cfg, env=env)
    candidates = collect_gateway_candidates(
        hermes_home=hermes_home,
        saved_cfg=saved_cfg,
        env=env,
        proc_root=proc_root,
    )
    probe = probe_status_fn or probe_gateway_status

    for cand in candidates:
        try:
            payload = probe(cand)
        except Exception:  # noqa: BLE001
            payload = None
        if not isinstance(payload, dict):
            continue
        cand_id = _normalize_valid_install_id(payload.get("install_id"))
        if expected_id:
            if cand_id == expected_id:
                return cand
            _logger.debug(
                "Skipping candidate %s: install_id mismatch (expected=%s got=%s)",
                cand,
                expected_id,
                cand_id,
            )
            continue
        if cand_id or ("gateway_running" in payload) or ("version" in payload):
            return cand

    tried = ", ".join(candidates) if candidates else DEFAULT_GATEWAY_ADDR
    raise GatewayDiscoveryError(
        f"No verified local Hermes Gateway found (tried: {tried}). "
        "Ensure Hermes backend (`hermes serve` / `hermes dashboard`) is running or set HERMES_GATEWAY_ADDR=127.0.0.1:<port>."
    )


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
) -> Dict[str, Any]:
    cfg = load_config(state_dir)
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

    if instance_id:
        if cfg.get("instance_id") != instance_id:
            cfg["instance_id"] = instance_id
            changed = True
    elif not cfg.get("instance_id"):
        install_id = (probe_fn or probe_gateway_install_id)(gateway_addr) if gateway_addr else None
        if install_id:
            cfg["gateway_install_id"] = install_id
            cfg["instance_id"] = derive_stable_instance_id(install_id, pubs["gw_pub_key_hex"])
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
        res = subprocess.run(
            ["ps", "-p", str(pid), "-o", f"{field}="],
            capture_output=True,
            text=True,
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


