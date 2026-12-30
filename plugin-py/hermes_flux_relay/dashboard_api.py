"""FastAPI dashboard API router mounted by Hermes Gateway at /api/plugins/hermes-flux-relay."""

import asyncio
import ipaddress
import logging
import urllib.parse
from pathlib import Path
from typing import Any, Callable, Dict, Optional, Tuple

class _FallbackHTTPException(Exception):
    """Keyword-compatible HTTPException fallback when FastAPI is not installed."""

    def __init__(
        self,
        status_code: int,
        detail: Any = None,
        headers: Optional[Dict[str, str]] = None,
    ) -> None:
        self.status_code = int(status_code)
        self.detail = detail
        self.headers = headers
        super().__init__(str(detail) if detail is not None else f"HTTP {self.status_code}")


try:
    from fastapi import APIRouter, HTTPException, Request
    from fastapi.responses import JSONResponse
except ImportError:
    APIRouter = Any  # type: ignore[misc,assignment]
    HTTPException = _FallbackHTTPException  # type: ignore[misc,assignment]
    Request = Any  # type: ignore[misc,assignment]
    JSONResponse = Any  # type: ignore[misc,assignment]

from .enrollment import (
    EnrollmentError,
    enroll_with_pre_auth_key,
    get_enrollment_status,
    redact_enrollment_secrets,
)
from .state import _UNSPECIFIED

ENROLL_CUSTOM_HEADER = "x-hermes-flux-enroll"
_logger = logging.getLogger(__name__)


def _is_loopback_ip(raw_ip: Optional[str]) -> bool:
    if not raw_ip:
        return False
    text = raw_ip.strip()
    if text.startswith("::ffff:"):
        text = text[7:]
    try:
        return ipaddress.ip_address(text).is_loopback
    except ValueError:
        return text.lower() == "localhost"


def _extract_hostname(raw_host: str) -> str:
    text = raw_host.strip().lower()
    if not text:
        return ""
    if text.startswith("["):
        end = text.find("]")
        return text[1:end] if end != -1 else text
    return text.split(":", 1)[0]


def _is_loopback_hostname(hostname: str) -> bool:
    return hostname in ("localhost", "127.0.0.1", "::1")


def validate_enroll_security_headers(
    *,
    headers: Dict[str, str],
    client_host: Optional[str],
    auth_required: Optional[bool],
) -> Optional[Tuple[int, str, str]]:
    """Return ``(status_code, code, detail)`` when request must be rejected, else ``None``."""
    lower = {k.lower(): v for k, v in headers.items()}
    if str(lower.get(ENROLL_CUSTOM_HEADER) or "").strip() != "1":
        return (403, "MISSING_ENROLL_HEADER", "MISSING_ENROLL_HEADER: Missing X-Hermes-Flux-Enroll header.")

    has_forwarded_header = bool(
        str(lower.get("x-forwarded-for") or "").strip() or str(lower.get("forwarded") or "").strip()
    )
    if auth_required is not True and (not _is_loopback_ip(client_host) or has_forwarded_header):
        return (
            403,
            "PASSWORDLESS_REMOTE_FORBIDDEN",
            "PASSWORDLESS_REMOTE_FORBIDDEN: Enable Gateway password authentication or use host CLI to enroll.",
        )

    host_name = _extract_hostname(str(lower.get("host") or ""))
    if _is_loopback_ip(client_host) and host_name and not _is_loopback_hostname(host_name):
        return (
            403,
            "INVALID_HOST",
            "INVALID_HOST: Rejected non-loopback Host header on loopback request (DNS rebinding guard).",
        )

    origin = str(lower.get("origin") or "").strip()
    if origin:
        parsed = urllib.parse.urlparse(origin)
        origin_host = (parsed.hostname or "").strip().lower()
        if not origin_host or (host_name and origin_host != host_name):
            return (
                403,
                "ORIGIN_MISMATCH",
                "ORIGIN_MISMATCH: Request Origin does not match Host.",
            )
    return None


def _verify_gateway_auth(request: Any) -> None:
    """Explicitly enforce Hermes Gateway auth without importing private core modules statically."""
    import sys

    state = getattr(request, "state", None)
    if getattr(state, "hosted_http_authenticated", None) is True:
        return
    if getattr(state, "native_http_principal", None):
        return
    app_state = getattr(getattr(request, "app", None), "state", None)
    if getattr(app_state, "auth_required", False):
        if getattr(state, "session", None) is not None:
            return
        raise HTTPException(status_code=401, detail="Unauthorized")
    web_server_mod = sys.modules.get("hermes_cli.web_server")
    require_token = getattr(web_server_mod, "_require_token", None) if web_server_mod is not None else None
    if callable(require_token):
        require_token(request)
        return
    raise HTTPException(status_code=401, detail="Unauthorized")


def handle_plugin_status_request(
    request: Any,
    *,
    state_dir: Optional[Path] = None,
    hermes_home: Any = _UNSPECIFIED,
    active_host_bound: bool = False,
    auth_checker: Optional[Callable[[Any], None]] = None,
) -> Tuple[int, Dict[str, Any]]:
    """Production GET /status handler usable both inside FastAPI and stdlib-only tests."""
    check_auth = auth_checker or _verify_gateway_auth
    check_auth(request)
    return (
        200,
        get_enrollment_status(
            state_dir,
            hermes_home=hermes_home,
            active_host_bound=active_host_bound,
        ),
    )


async def handle_plugin_enroll_request(
    request: Any,
    *,
    state_dir: Optional[Path] = None,
    hermes_home: Any = _UNSPECIFIED,
    active_host_bound: bool = False,
    auth_checker: Optional[Callable[[Any], None]] = None,
    http_json: Optional[Callable[..., Any]] = None,
) -> Tuple[int, Dict[str, Any]]:
    """Production POST /enroll handler enforcing all 4 security guards unconditionally."""
    check_auth = auth_checker or _verify_gateway_auth
    check_auth(request)

    headers_map = dict(request.headers.items())
    client_host = request.client.host if getattr(request, "client", None) is not None else None
    auth_required = getattr(getattr(request, "app", None), "state", None)
    auth_required_val = getattr(auth_required, "auth_required", None) if auth_required is not None else None

    rejected = validate_enroll_security_headers(
        headers=headers_map,
        client_host=client_host,
        auth_required=auth_required_val,
    )
    if rejected is not None:
        status_code, code, detail = rejected
        return (status_code, {"ok": False, "code": code, "detail": detail})

    content_type = str(request.headers.get("content-type") or "").lower()
    if "application/json" not in content_type:
        return (
            400,
            {"ok": False, "code": "INVALID_CONTENT_TYPE", "detail": "Expected application/json."},
        )

    try:
        body = await request.json()
    except Exception:  # noqa: BLE001
        return (
            400,
            {"ok": False, "code": "INVALID_JSON", "detail": "Invalid JSON body."},
        )
    if not isinstance(body, dict):
        return (
            400,
            {"ok": False, "code": "INVALID_JSON", "detail": "JSON object required."},
        )

    # Never accept client-supplied control_plane_url (SSRF / key-swap guard).
    pre_auth_key = body.get("pre_auth_key")
    force_rebind = body.get("force_rebind") is True
    try:
        result = await asyncio.to_thread(
            enroll_with_pre_auth_key,
            pre_auth_key,
            state_dir=state_dir,
            hermes_home=hermes_home,
            active_host_bound=active_host_bound,
            reject_if_enrolled=not force_rebind,
            allow_loopback_http_probe=False,
            http_json=http_json,
        )
        if result.get("rebound"):
            _logger.warning(
                "Relay enrollment rebound via dashboard API (previousInstanceId=%s, instanceId=%s, clientHost=%s)",
                result.get("previousInstanceId"),
                result.get("instanceId"),
                client_host or "unknown",
            )
        return (200, result)
    except EnrollmentError as exc:
        payload: Dict[str, Any] = {
            "ok": False,
            "code": exc.code,
            "detail": str(exc),
        }
        if exc.instance_id:
            payload["instanceId"] = exc.instance_id
        return (exc.status_code, payload)
    except Exception as exc:  # noqa: BLE001
        return (
            500,
            {
                "ok": False,
                "code": "ENROLL_INTERNAL_ERROR",
                "detail": redact_enrollment_secrets(str(exc)),
            },
        )


def build_dashboard_router(
    *,
    state_dir: Optional[Path] = None,
    hermes_home: Any = _UNSPECIFIED,
    active_host_bound: bool = False,
    auth_checker: Optional[Callable[[Any], None]] = None,
    http_json: Optional[Callable[..., Any]] = None,
) -> Any:
    """Build the FastAPI ``APIRouter`` for ``/api/plugins/hermes-flux-relay``."""
    if APIRouter is Any:
        raise RuntimeError("fastapi is required to build the dashboard router")

    router = APIRouter()

    @router.get("/status")
    async def plugin_status(request: Request) -> JSONResponse:
        status_code, content = handle_plugin_status_request(
            request,
            state_dir=state_dir,
            hermes_home=hermes_home,
            active_host_bound=active_host_bound,
            auth_checker=auth_checker,
        )
        return JSONResponse(status_code=status_code, content=content)

    @router.post("/enroll")
    async def plugin_enroll(request: Request) -> JSONResponse:
        status_code, content = await handle_plugin_enroll_request(
            request,
            state_dir=state_dir,
            hermes_home=hermes_home,
            active_host_bound=active_host_bound,
            auth_checker=auth_checker,
            http_json=http_json,
        )
        return JSONResponse(status_code=status_code, content=content)

    return router
