"""Non-blocking, zero-PII error telemetry helper for the Hermes Relay Python plugin."""

from __future__ import annotations

import collections
import http.client
import json
import os
import platform
import re
import threading
import time
import traceback
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Deque, Dict, Iterable, List, Optional, Sequence

from .state import (
    PLUGIN_VERSION,
    is_telemetry_enabled,
    load_config,
    load_or_create_telemetry_state,
    urlopen_no_redirect,
)

RATE_LIMIT_WINDOW_SEC = 600.0
MAX_STACK_FRAMES = 32
_ALLOWED_STAGES = frozenset(
    {
        "bootstrap",
        "assign",
        "connect",
        "auth",
        "tunnel",
        "probe",
        "migrate",
        "proxy",
        "rotation",
        "telemetry",
        "plugin_host",
    }
)
_SAFE_TOKEN_RE = re.compile(r"\b([A-Z][A-Z0-9_]{3,40})\b")
_RATE_LOCK = threading.Lock()
_LAST_SENT_BY_FP: Dict[str, float] = {}


def _scrub_py_file(raw_path: str) -> str:
    norm = str(raw_path or "").replace("\\", "/").strip()
    if not norm:
        return "unknown"
    marker = "hermes_flux_relay/"
    idx = norm.find(marker)
    if idx >= 0:
        return norm[idx:][:120]
    name = norm.rsplit("/", 1)[-1]
    return name[:120] if name else "unknown"


def scrub_py_traceback(
    exc: Optional[BaseException] = None,
    *,
    max_frames: int = MAX_STACK_FRAMES,
) -> List[Dict[str, Any]]:
    """Extracts up to 32 traceback frames with zero local paths or PII."""
    limit = max(1, min(int(max_frames), MAX_STACK_FRAMES))
    if exc is not None and exc.__traceback__ is not None:
        raw_frames = traceback.extract_tb(exc.__traceback__)
    else:
        raw_frames = traceback.extract_stack()[:-1]
    out: List[Dict[str, Any]] = []
    for frame in raw_frames[-limit:]:
        out.append(
            {
                "file": _scrub_py_file(frame.filename),
                "line": max(0, int(frame.lineno or 0)),
                "col": 0,
                "fn": str(frame.name or "unknown")[:80],
            }
        )
    return out


def scrub_stderr_code(lines: Iterable[str], fallback: str = "SIDECAR_UNEXPECTED_EXIT") -> str:
    """Extracts a safe uppercase diagnostic code from sidecar stderr without raw text."""
    for line in reversed(list(lines)):
        text = str(line or "")
        for known in (
            "SPKI_PIN_MISMATCH",
            "TUF_COMMAND_REJECTED",
            "DEVICE_REVOKED",
            "SESSION_DISPLACED",
            "CREDIT_VIOLATION",
            "BLACKHOLE_TIMEOUT",
            "AUTH_ACK_REJECTED",
            "PANIC_UNCAUGHT",
        ):
            if known in text:
                return known
        match = _SAFE_TOKEN_RE.search(text)
        if match:
            token = match.group(1)
            if any(k in token for k in ("ERR", "FAIL", "PANIC", "TIMEOUT", "INVALID", "DENIED", "REFUSED")):
                return token[:64]
    return fallback


def _normalized_arch() -> str:
    m = platform.machine().lower()
    if m in ("x86_64", "amd64"):
        return "x86_64"
    if m in ("arm64", "aarch64"):
        return "arm64"
    if m in ("x86", "i386", "i686"):
        return "ia32"
    if m.startswith("arm"):
        return "arm"
    return "unknown"


def _clear_rate_limit_cache_for_tests() -> None:
    with _RATE_LOCK:
        _LAST_SENT_BY_FP.clear()


def _post_telemetry_payload(url: str, payload: Dict[str, Any], timeout_sec: float) -> None:
    data = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=data,
        method="POST",
        headers={
            "Content-Type": "application/json",
            "Accept": "application/json",
            "User-Agent": f"hermes-flux-relay-py/{PLUGIN_VERSION}",
        },
    )
    try:
        with urlopen_no_redirect(req, timeout=timeout_sec):  # noqa: S310
            pass
    except (urllib.error.URLError, http.client.HTTPException, TimeoutError, OSError, ValueError):
        pass


def report_plugin_error(
    state_dir: Path,
    *,
    code: str,
    stage: str = "plugin_host",
    cause_chain: Optional[Sequence[str]] = None,
    exc: Optional[BaseException] = None,
    exit_code: Optional[int] = None,
    os_errno: Optional[int] = None,
    stderr_lines: Optional[Sequence[str]] = None,
    cp_url: Optional[str] = None,
    timeout_sec: float = 3.0,
    async_send: bool = True,
    poster_fn: Optional[Any] = None,
) -> bool:
    """Queues or sends a rate-limited, zero-PII plugin_py_error report."""
    t_state = load_or_create_telemetry_state(state_dir)
    if not is_telemetry_enabled(t_state):
        return False

    resolved_cp = (cp_url or "").strip()
    if not resolved_cp:
        saved = load_config(state_dir)
        resolved_cp = str(saved.get("control_plane_url") or "").strip()
    if not resolved_cp:
        resolved_cp = str(os.environ.get("HERMES_RELAY_CONTROL_PLANE_URL") or "").strip()
    if not resolved_cp or not (
        resolved_cp.startswith("https://") or resolved_cp.startswith("http://")
    ):
        return False

    safe_stage = stage if stage in _ALLOWED_STAGES else "plugin_host"
    safe_code = re.sub(r"[^A-Za-z0-9_.:-]", "_", str(code or "PLUGIN_PY_ERROR"))[:64]
    if safe_code == "SIDECAR_UNEXPECTED_EXIT" and stderr_lines:
        safe_code = scrub_stderr_code(stderr_lines, fallback=safe_code)

    fp_key = f"plugin_py_error|{safe_code}|{safe_stage}"
    now_mono = time.monotonic()
    with _RATE_LOCK:
        last_at = _LAST_SENT_BY_FP.get(fp_key)
        if last_at is not None and (now_mono - last_at) < RATE_LIMIT_WINDOW_SEC:
            return False
        _LAST_SENT_BY_FP[fp_key] = now_mono

    frames = scrub_py_traceback(exc=exc, max_frames=MAX_STACK_FRAMES)
    clean_causes: List[str] = []
    for item in (cause_chain or [safe_code])[:6]:
        tok = re.sub(r"[^A-Za-z0-9_.:-]", "_", str(item))[:64]
        if tok:
            clean_causes.append(tok)
    if exc is not None:
        exc_name = type(exc).__name__[:64]
        if exc_name and exc_name not in clean_causes:
            clean_causes.insert(0, exc_name)

    context: Dict[str, Any] = {"stage": safe_stage}
    if exit_code is not None:
        context["exit_code"] = max(-255, min(int(exit_code), 65_535))
    if os_errno is not None:
        context["os_errno"] = max(-100_000, min(int(os_errno), 100_000))

    gw_ver = str(os.environ.get("HERMES_GATEWAY_VERSION") or PLUGIN_VERSION).strip()[:32]
    payload: Dict[str, Any] = {
        "schema_version": 1,
        "anon_id": str(t_state["anon_plugin_id"]),
        "entity_type": "plugin",
        "platform": "gateway_host",
        "arch": _normalized_arch(),
        "os_major": platform.system().lower()[:32] or "unknown",
        "app_version": PLUGIN_VERSION,
        "gateway_version": gw_ver or PLUGIN_VERSION,
        "errors": [
            {
                "category": "plugin_py_error",
                "code": safe_code,
                "count": 1,
                "cause_chain": clean_causes[:6],
                "context": context,
                "stack": frames,
            }
        ],
    }

    target_url = f"{resolved_cp.rstrip('/')}/v1/telemetry/ingest"
    send_fn = poster_fn or _post_telemetry_payload
    if async_send:
        t = threading.Thread(
            target=send_fn,
            args=(target_url, payload, float(timeout_sec)),
            name="hermes-flux-py-telemetry",
            daemon=True,
        )
        t.start()
    else:
        send_fn(target_url, payload, float(timeout_sec))
    return True


class StderrRingBuffer:
    """Thread-safe bounded stderr ring buffer for child sidecar output."""

    def __init__(self, maxlen: int = 32) -> None:
        self._buf: Deque[str] = collections.deque(maxlen=maxlen)
        self._lock = threading.Lock()

    def append(self, line: str) -> None:
        with self._lock:
            self._buf.append(line)

    def snapshot(self) -> List[str]:
        with self._lock:
            return list(self._buf)


def start_stderr_drain_thread(proc: Any) -> Optional[StderrRingBuffer]:
    """Reads stderr lines into a thread-safe bounded 32-line ring buffer without blocking pipes."""
    pipe = getattr(proc, "stderr", None)
    if pipe is None:
        return None
    buf = StderrRingBuffer(maxlen=32)

    def _drain() -> None:
        try:
            for raw in pipe:
                if isinstance(raw, bytes):
                    text = raw.decode("utf-8", errors="replace").strip()
                else:
                    text = str(raw).strip()
                if text:
                    buf.append(text[:256])
        except Exception:  # noqa: BLE001
            pass

    t = threading.Thread(target=_drain, name="hermes-flux-sidecar-stderr", daemon=True)
    t.start()
    return buf
