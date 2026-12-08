"""Hermes Gateway plugin entrypoint for hermes-flux-relay."""

from __future__ import annotations

import os
import subprocess
from pathlib import Path
from typing import Any, Callable, Dict, Optional

from .bootstrap import resolve_sidecar_binary
from .state import build_sidecar_env, default_state_dir, load_config


class SidecarLifecycleManager:
    """Manages the Rust sidecar child process across gateway startup/shutdown hooks."""

    def __init__(
        self,
        popen_fn: Callable[..., subprocess.Popen[bytes]] = subprocess.Popen,
    ) -> None:
        self._popen_fn = popen_fn
        self._proc: Optional[subprocess.Popen[bytes]] = None

    @property
    def process(self) -> Optional[subprocess.Popen[bytes]]:
        return self._proc

    def on_gateway_startup(self, ctx: Optional[Dict[str, Any]] = None) -> subprocess.Popen[bytes]:
        if self._proc is not None and self._proc.poll() is None:
            return self._proc
        cfg = ctx or {}
        bin_path = resolve_sidecar_binary(
            explicit_path=cfg.get("sidecar_bin"),
            cache_dir=cfg.get("cache_dir"),
        )
        env = os.environ.copy()
        state_dir = Path(cfg["state_dir"]) if cfg.get("state_dir") else default_state_dir()
        saved_cfg = load_config(state_dir)
        if saved_cfg.get("pop_manifest_b64") and saved_cfg.get("instance_id"):
            try:
                env.update(
                    build_sidecar_env(
                        saved_cfg,
                        gateway_addr=str(cfg.get("gateway_addr") or "127.0.0.1:18789"),
                        state_dir=state_dir,
                        insecure_ws_test=bool(cfg.get("insecure_ws_test")),
                    )
                )
            except ValueError:
                pass
        if cfg.get("gateway_addr"):
            env["HERMES_GATEWAY_ADDR"] = str(cfg["gateway_addr"])
        if cfg.get("instance_id"):
            env["HERMES_RELAY_INSTANCE_ID"] = str(cfg["instance_id"])
        # Never pass auth tokens or pre-auth keys via command-line argv
        self._proc = self._popen_fn([str(bin_path)], env=env)
        return self._proc

    def on_gateway_shutdown(self, _ctx: Optional[Dict[str, Any]] = None) -> None:
        proc = self._proc
        self._proc = None
        if proc is None:
            return
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=2)


def register(registry: Any) -> SidecarLifecycleManager:
    """Registers gateway:startup and gateway:shutdown hooks on Hermes PluginManager."""
    mgr = SidecarLifecycleManager()
    if hasattr(registry, "register_hook"):
        registry.register_hook("gateway:startup", mgr.on_gateway_startup)
        registry.register_hook("gateway:shutdown", mgr.on_gateway_shutdown)
    elif hasattr(registry, "on"):
        registry.on("gateway:startup", mgr.on_gateway_startup)
        registry.on("gateway:shutdown", mgr.on_gateway_shutdown)
    return mgr
