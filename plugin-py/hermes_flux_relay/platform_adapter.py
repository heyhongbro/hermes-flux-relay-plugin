"""Official Hermes Gateway platform adapter wrapping SidecarLifecycleManager."""

from __future__ import annotations

import asyncio
import importlib.util
import logging
import os
from pathlib import Path
from typing import Any, Callable, Dict, Optional

from .state import (
    DEFAULT_GATEWAY_ADDR,
    config_path,
    default_state_dir,
    load_config,
    validate_loopback_gateway_addr,
)

logger = logging.getLogger(__name__)
PLATFORM_NAME = "flux_relay"
PLATFORM_LABEL = "Hermes Flux Relay"


def _resolve_runtime_state_dir(extra: Optional[Dict[str, Any]] = None) -> Path:
    raw = str((extra or {}).get("state_dir") or "").strip()
    return Path(raw) if raw else default_state_dir()


def _is_enrolled_at(state_dir: Path) -> bool:
    try:
        cfg = load_config(state_dir)
    except Exception:  # noqa: BLE001
        return False
    return bool(cfg.get("pop_manifest_b64") and cfg.get("instance_id"))


def check_requirements() -> bool:
    """Passive readiness check (never installs packages or downloads binaries)."""
    return importlib.util.find_spec("cryptography") is not None


def validate_config(config: Any) -> bool:
    if config is None:
        return False
    extra = getattr(config, "extra", None)
    if extra is not None and not isinstance(extra, dict):
        return False
    raw_addr = str((extra or {}).get("gateway_addr") or "").strip()
    if raw_addr:
        try:
            validate_loopback_gateway_addr(raw_addr)
        except ValueError:
            return False
    return True


def is_connected_check(config: Any, mgr: Optional[Any] = None) -> bool:
    """Platform enablement gate for Hermes config_env and reconcile_profile_platforms.

    Upstream Hermes calls entry.is_connected(PlatformConfig(enabled=True, extra=...))
    during gateway startup and profile reconciliation to decide whether flux_relay
    should remain configured and running. Returning False during standby (awaiting
    gateway Webapp bind, zero-restart hot enrollment, or transient sidecar restart)
    causes Hermes to stop the adapter and permanently kill its background watcher.
    Live sidecar connectivity is tracked separately on adapter.is_connected and
    mgr.is_running().
    """
    _ = mgr  # Signature kept for backward compatibility; live state lives on adapter.is_connected / mgr.is_running().
    if config is None or getattr(config, "enabled", True) is False:
        return False
    return validate_config(config)


def env_enablement() -> Optional[Dict[str, Any]]:
    """Seeds PlatformConfig.extra so the adapter starts in standby even before enrollment."""
    state_dir = default_state_dir()
    seed: Dict[str, Any] = {"state_dir": str(state_dir)}
    gw_env = os.environ.get("HERMES_GATEWAY_ADDR", "").strip()
    if gw_env:
        try:
            seed["gateway_addr"] = validate_loopback_gateway_addr(gw_env)
        except ValueError:
            logger.warning("Ignoring non-loopback HERMES_GATEWAY_ADDR=%r", gw_env)
    return seed


def build_relay_adapter(config: Any, mgr: Any) -> Any:
    """Lazily subclasses official BasePlatformAdapter so standalone CLI needs no hermes-agent install."""
    from gateway.config import Platform
    from gateway.platforms.base import BasePlatformAdapter, SendResult

    class HermesFluxRelayAdapter(BasePlatformAdapter):
        def __init__(self, plat_cfg: Any) -> None:
            super().__init__(config=plat_cfg, platform=Platform(PLATFORM_NAME))
            self._extra: Dict[str, Any] = dict(getattr(plat_cfg, "extra", None) or {})

        async def connect(self, *, is_reconnect: bool = False) -> bool:  # noqa: ARG002
            startup_ctx: Dict[str, Any] = {}
            for key in ("state_dir", "gateway_addr", "sidecar_bin", "cache_dir"):
                if self._extra.get(key):
                    startup_ctx[key] = str(self._extra[key])
            if "insecure_ws_test" in self._extra:
                startup_ctx["insecure_ws_test"] = bool(self._extra["insecure_ws_test"])
            watch_val = self._extra.get("watch_interval_sec")
            if watch_val is not None:
                startup_ctx["watch_interval_sec"] = float(watch_val)
            else:
                startup_ctx["watch_interval_sec"] = 2.0

            if hasattr(mgr, "set_running_change_callback"):
                mgr.set_running_change_callback(
                    lambda running: self._mark_connected() if running else self._mark_disconnected()
                )
            proc = await asyncio.to_thread(mgr.on_gateway_startup, startup_ctx)
            if proc is not None:
                self._mark_connected()
                logger.info(
                    "Hermes Flux Relay platform adapter connected (sidecar_running=True, state_dir=%s)",
                    startup_ctx.get("state_dir") or default_state_dir(),
                )
            else:
                self._mark_disconnected()
                logger.info(
                    "Hermes Flux Relay platform adapter in standby (awaiting enrollment or gateway discovery, state_dir=%s)",
                    startup_ctx.get("state_dir") or default_state_dir(),
                )
            return True

        async def disconnect(self) -> None:
            if hasattr(mgr, "set_running_change_callback"):
                mgr.set_running_change_callback(None)
            await asyncio.to_thread(mgr.on_gateway_shutdown)
            self._mark_disconnected()

        async def send(
            self,
            chat_id: str,  # noqa: ARG002
            content: str,  # noqa: ARG002
            reply_to: Optional[str] = None,  # noqa: ARG002
            metadata: Optional[Dict[str, Any]] = None,  # noqa: ARG002
        ) -> Any:
            return SendResult(
                success=False,
                error="hermes-flux-relay is a transparent E2EE tunnel transport, not a messaging channel",
            )

        async def get_chat_info(self, chat_id: str) -> Dict[str, Any]:  # noqa: ARG002
            return {"name": PLATFORM_LABEL, "type": "channel"}

    return HermesFluxRelayAdapter(config)
