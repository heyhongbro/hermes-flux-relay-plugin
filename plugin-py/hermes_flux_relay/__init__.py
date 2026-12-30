"""Hermes Gateway plugin entrypoint for hermes-flux-relay."""

from __future__ import annotations

import atexit
import contextvars
import json
import logging
import os
import subprocess
import threading
import time
from pathlib import Path
from typing import Any, Callable, Dict, Optional

from . import bootstrap as _bootstrap
from .bootstrap import resolve_sidecar_binary
from .cli import handle_hermes_cli_args, setup_hermes_cli_parser
from .isolation import (
    PluginHostIsolationError,
    format_host_isolation_remediation,
    is_plugin_host_unsupported_error,
    is_running_in_plugin_host,
)
from .plugin_install import find_installed_plugin_dir
from .telemetry import report_plugin_error, start_stderr_drain_thread
from .platform_adapter import (
    PLATFORM_LABEL,
    PLATFORM_NAME,
    build_relay_adapter,
    check_requirements,
    env_enablement,
    is_connected_check,
    validate_config,
)
from .state import (
    DEFAULT_GATEWAY_ADDR,
    PLUGIN_VERSION,
    GatewayDiscoveryError,
    GatewayDiscoveryResult,
    build_sidecar_env,
    build_sidecar_process_env,
    clear_sidecar_pid_record,
    config_file_lock,
    config_path,
    default_state_dir,
    discover_gateway_addr,
    discover_gateway_with_evidence,
    load_config,
    read_trusted_local_file,
    resolve_hermes_home_dir,
    revalidate_discovered_gateway,
    save_config,
    terminate_existing_sidecar,
    validate_loopback_gateway_addr,
    write_sidecar_pid_record,
)

from . import state as _state_mod
_logger = logging.getLogger(__name__)

SIDECAR_TERMINAL_STOP_EXIT_CODE = 78
__version__ = PLUGIN_VERSION
__all__ = [
    "SIDECAR_TERMINAL_STOP_EXIT_CODE",
    "SidecarLifecycleManager",
    "register",
    "__version__",
]


def _close_proc_pipes(proc: Any) -> None:
    for attr in ("stdin", "stderr"):
        pipe = getattr(proc, attr, None)
        if pipe is not None and hasattr(pipe, "close"):
            try:
                pipe.close()
            except OSError:
                pass


class SidecarLifecycleManager:
    """Manages the Rust sidecar child process across gateway startup/shutdown hooks."""

    def __init__(
        self,
        popen_fn: Optional[Callable[..., subprocess.Popen[bytes]]] = None,
        watch_interval_sec: Optional[float] = None,
        probe_status_fn: Optional[Callable[[str], Optional[Dict[str, Any]]]] = None,
        stale_upgrade_interval_sec: float = 30.0,
        plugin_manifest_path: Optional[str | Path] = None,
    ) -> None:
        self._popen_fn = popen_fn
        self._probe_status_fn = probe_status_fn
        self._explicit_manifest_path: Optional[Path] = (
            Path(plugin_manifest_path) if plugin_manifest_path is not None and str(plugin_manifest_path).strip() else None
        )
        self._watched_manifest_path: Optional[Path] = None
        self._proc: Optional[subprocess.Popen[bytes]] = None
        self._proc_pid: Optional[int] = None
        self._proc_state_dir: Optional[Path] = None
        self._terminal_stop_latched: bool = False
        self._running_stale_sidecar: bool = False
        self._last_stale_upgrade_attempt: float = 0.0
        self._stale_upgrade_interval_sec: float = max(0.0, float(stale_upgrade_interval_sec))
        self._startup_ctx: Dict[str, Any] = {}
        self._config_exists: bool = False
        self._config_stat_sig: Optional[tuple[int, int, int]] = None
        self._active_enrollment_fingerprint: Optional[tuple[str, ...]] = None
        self._watch_interval_sec = watch_interval_sec
        self._watch_stop = threading.Event()
        self._watch_thread: Optional[threading.Thread] = None
        self._started: bool = False
        self._stopped: bool = False
        self._running_change_cb: Optional[Callable[[bool], None]] = None
        self._fallback_timer: Optional[threading.Timer] = None
        self._stderr_tail = None
        self._lock = threading.Lock()

    def set_running_change_callback(self, cb: Optional[Callable[[bool], None]]) -> None:
        with self._lock:
            self._running_change_cb = cb

    def _notify_running_change(self, running: bool) -> None:
        with self._lock:
            cb = self._running_change_cb
        if cb is None:
            return
        try:
            cb(running)
        except Exception:  # noqa: BLE001
            _logger.debug("Ignoring exception in running-change callback", exc_info=True)

    @property
    def process(self) -> Optional[subprocess.Popen[bytes]]:
        return self._proc

    @property
    def started(self) -> bool:
        return self._started

    @property
    def stopped(self) -> bool:
        return self._stopped

    def is_running(self) -> bool:
        return self._proc is not None and self._proc.poll() is None

    @staticmethod
    def _resolve_state_dir(cfg: Dict[str, Any]) -> Path:
        return Path(cfg["state_dir"]) if cfg.get("state_dir") else default_state_dir()

    def _resolve_watched_manifest_path(self, cfg: Dict[str, Any]) -> Optional[Path]:
        if self._explicit_manifest_path is not None:
            return self._explicit_manifest_path if self._explicit_manifest_path.exists() else None
        cfg_manifest = str(cfg.get("plugin_manifest_path") or "").strip()
        if cfg_manifest:
            p = Path(cfg_manifest)
            return p if p.exists() else None
        pkg_dir = Path(__file__).resolve().parent
        if any(parent.name == "plugins" for parent in pkg_dir.parents):
            root_candidate = (
                pkg_dir.parent.parent / "plugin.yaml"
                if pkg_dir.parent.name == "plugin-py"
                else pkg_dir.parent / "plugin.yaml"
            )
            if root_candidate.exists():
                return root_candidate
        hermes_home_raw = cfg.get("hermes_home")
        if hermes_home_raw:
            installed_dir = find_installed_plugin_dir(Path(hermes_home_raw))
            if installed_dir is not None:
                candidate = installed_dir / "plugin.yaml"
                if candidate.exists():
                    return candidate
        return None

    @staticmethod
    def _is_enrolled(saved_cfg: Dict[str, Any]) -> bool:
        return bool(saved_cfg.get("pop_manifest_b64") and saved_cfg.get("instance_id"))

    def _resolve_gateway_with_evidence(
        self,
        cfg: Dict[str, Any],
        saved_cfg: Dict[str, Any],
    ) -> GatewayDiscoveryResult:
        if (
            "_resolve_gateway_addr" in self.__dict__
            or type(self)._resolve_gateway_addr is not SidecarLifecycleManager._resolve_gateway_addr
        ):
            addr = self._resolve_gateway_addr(cfg, saved_cfg)
            return GatewayDiscoveryResult(addr=addr, method="explicit")
        explicit = str(cfg.get("gateway_addr") or "").strip()
        if explicit:
            return GatewayDiscoveryResult(
                addr=validate_loopback_gateway_addr(explicit),
                method="explicit",
            )
        env_addr = os.environ.get("HERMES_GATEWAY_ADDR", "").strip()
        if env_addr:
            return GatewayDiscoveryResult(
                addr=validate_loopback_gateway_addr(env_addr),
                method="env",
            )
        if cfg.get("sidecar_bin") and cfg.get("instance_id") and not saved_cfg:
            return GatewayDiscoveryResult(
                addr=DEFAULT_GATEWAY_ADDR,
                method="explicit",
            )
        if discover_gateway_addr is not _state_mod.discover_gateway_addr:
            addr = discover_gateway_addr(
                hermes_home=cfg.get("hermes_home"),
                saved_cfg=saved_cfg,
                probe_status_fn=self._probe_status_fn,
            )
            return GatewayDiscoveryResult(addr=addr, method="explicit")
        return discover_gateway_with_evidence(
            hermes_home=cfg.get("hermes_home"),
            saved_cfg=saved_cfg,
            probe_status_fn=self._probe_status_fn,
            os_inspector=getattr(self, "_os_inspector", None),
        )

    def _resolve_gateway_addr(self, cfg: Dict[str, Any], saved_cfg: Dict[str, Any]) -> str:
        return self._resolve_gateway_with_evidence(cfg, saved_cfg).addr

    @staticmethod
    def _enrollment_fingerprint(saved_cfg: Dict[str, Any]) -> tuple[str, ...]:
        return (
            str(saved_cfg.get("instance_id") or ""),
            str(saved_cfg.get("pop_manifest_b64") or ""),
            str(saved_cfg.get("gateway_token") or ""),
            str(saved_cfg.get("session_token") or ""),
            str(saved_cfg.get("control_plane_url") or ""),
            str(saved_cfg.get("root_pub_key_hex") or ""),
            str(saved_cfg.get("gw_pub_key_hex") or ""),
            str(saved_cfg.get("gw_identity_pub_key_hex") or ""),
            str(saved_cfg.get("gateway_addr") or ""),
            str(saved_cfg.get("preferred_pop") or ""),
            str(saved_cfg.get("preferred_region") or ""),
        )

    def _record_config_stat(self, state_dir: Path) -> None:
        cfg_file = config_path(state_dir)
        if not cfg_file.exists():
            self._config_exists = False
            self._config_stat_sig = None
            return
        self._config_exists = True
        try:
            st = cfg_file.stat()
            self._config_stat_sig = (int(st.st_mtime_ns), int(st.st_size), int(getattr(st, "st_ino", 0)))
        except OSError:
            self._config_stat_sig = None

    def config_changed(self) -> bool:
        """Returns True if config.json appeared, disappeared, or its stat signature changed."""
        state_dir = self._resolve_state_dir(self._startup_ctx)
        cfg_file = config_path(state_dir)
        if not cfg_file.exists():
            return self._config_exists
        try:
            st = cfg_file.stat()
            sig = (int(st.st_mtime_ns), int(st.st_size), int(getattr(st, "st_ino", 0)))
        except OSError:
            return False
        return (not self._config_exists) or (self._config_stat_sig != sig)

    def _start_sidecar_locked(
        self,
        cfg: Dict[str, Any],
        saved_cfg: Dict[str, Any],
        state_dir: Path,
    ) -> subprocess.Popen[bytes]:
        try:
            bin_path = resolve_sidecar_binary(
                explicit_path=cfg.get("sidecar_bin"),
                cache_dir=cfg.get("cache_dir"),
                allow_stale_fallback=True,
            )
        except TypeError as exc:
            if "allow_stale_fallback" not in str(exc):
                raise
            bin_path = resolve_sidecar_binary(
                explicit_path=cfg.get("sidecar_bin"),
                cache_dir=cfg.get("cache_dir"),
            )
        has_explicit_bin = bool(cfg.get("sidecar_bin") or os.environ.get("HERMES_RELAY_SIDECAR_BIN"))
        self._running_stale_sidecar = False if has_explicit_bin else (
            not _bootstrap.is_target_sidecar_binary(bin_path, cache_dir=cfg.get("cache_dir"))
        )
        if self._running_stale_sidecar:
            self._last_stale_upgrade_attempt = time.monotonic()
        sidecar_env: Dict[str, str] = {}
        discovery_res = self._resolve_gateway_with_evidence(cfg, saved_cfg)
        gateway_addr = discovery_res.addr
        if self._is_enrolled(saved_cfg):
            if saved_cfg.get("gateway_addr") != gateway_addr:
                with config_file_lock(state_dir):
                    latest = load_config(state_dir)
                    if self._is_enrolled(latest) and latest.get("instance_id") == saved_cfg.get("instance_id"):
                        if not revalidate_discovered_gateway(
                            discovery_res,
                            os_inspector=getattr(self, "_os_inspector", None),
                            probe_status_fn=self._probe_status_fn,
                        ):
                            raise GatewayDiscoveryError(
                                f"Discovered gateway {gateway_addr} ownership changed before config commit.",
                                code="DISCOVERY_REVALIDATION_FAILED",
                            )
                        latest["gateway_addr"] = gateway_addr
                        try:
                            save_config(state_dir, latest)
                        except OSError:
                            pass
                        saved_cfg = latest
            try:
                sidecar_env.update(
                    build_sidecar_env(
                        saved_cfg,
                        gateway_addr=gateway_addr,
                        state_dir=state_dir,
                        insecure_ws_test=bool(cfg.get("insecure_ws_test")),
                    )
                )
            except ValueError:
                pass
        sidecar_env["HERMES_GATEWAY_ADDR"] = gateway_addr
        sidecar_env.setdefault("HERMES_RELAY_STATE_DIR", str(state_dir))
        if cfg.get("instance_id"):
            sidecar_env["HERMES_RELAY_INSTANCE_ID"] = str(cfg["instance_id"])
        if cfg.get("insecure_ws_test"):
            sidecar_env["HERMES_RELAY_INSECURE_WS_TEST"] = "1"
        if not revalidate_discovered_gateway(
            discovery_res,
            os_inspector=getattr(self, "_os_inspector", None),
            probe_status_fn=self._probe_status_fn,
        ):
            raise GatewayDiscoveryError(
                f"Discovered gateway {gateway_addr} ownership changed before sidecar spawn.",
                code="DISCOVERY_REVALIDATION_FAILED",
            )
        # Never pass auth tokens or pre-auth keys via command-line argv
        terminate_existing_sidecar(state_dir)
        popen = self._popen_fn or subprocess.Popen
        watched_manifest = self._watched_manifest_path or self._resolve_watched_manifest_path(cfg)
        if watched_manifest is not None:
            self._watched_manifest_path = watched_manifest
        env = build_sidecar_process_env(sidecar_env, watch_plugin_manifest=watched_manifest)
        env_with_stdin = build_sidecar_process_env(
            sidecar_env,
            watch_stdin_eof=True,
            watch_plugin_manifest=watched_manifest,
        )
        try:
            self._proc = popen(
                [str(bin_path)],
                env=env_with_stdin,
                stdin=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
        except TypeError:
            try:
                self._proc = popen([str(bin_path)], env=env, stderr=subprocess.PIPE)
            except TypeError:
                self._proc = popen([str(bin_path)], env=env)
        raw_pid = getattr(self._proc, "pid", None)
        pid = raw_pid if isinstance(raw_pid, int) and not isinstance(raw_pid, bool) and raw_pid > 0 else None
        self._proc_pid = pid
        self._proc_state_dir = state_dir
        self._terminal_stop_latched = False
        if pid is not None:
            try:
                write_sidecar_pid_record(
                    state_dir,
                    pid=pid,
                    bin_path=bin_path,
                    instance_id=str(cfg.get("instance_id") or saved_cfg.get("instance_id") or "").strip() or None,
                )
            except OSError:
                pass
        self._stderr_tail = start_stderr_drain_thread(self._proc)
        self._active_enrollment_fingerprint = (
            self._enrollment_fingerprint(saved_cfg) if self._is_enrolled(saved_cfg) else None
        )
        self._record_config_stat(state_dir)
        return self._proc

    def reload_on_config_change(self) -> bool:
        """Reloads or stops a running sidecar when config.json enrollment fingerprint changes."""
        with self._lock:
            if self._stopped or not self.is_running():
                return False
            if not self.config_changed():
                return False
            cfg_snapshot = dict(self._startup_ctx)
            state_dir = self._resolve_state_dir(cfg_snapshot)
            prev_fp = self._active_enrollment_fingerprint

        with config_file_lock(state_dir):
            saved_cfg = load_config(state_dir)
            self._record_config_stat(state_dir)

        enrolled = self._is_enrolled(saved_cfg)
        next_fp = self._enrollment_fingerprint(saved_cfg) if enrolled else None
        if enrolled and next_fp == prev_fp:
            return False

        if enrolled:
            try:
                pre_disc = self._resolve_gateway_with_evidence(cfg_snapshot, saved_cfg)
                if not revalidate_discovered_gateway(
                    pre_disc,
                    os_inspector=getattr(self, "_os_inspector", None),
                    probe_status_fn=self._probe_status_fn,
                ):
                    _logger.warning(
                        "Gateway revalidation failed before reload; keeping running sidecar alive."
                    )
                    return False
            except Exception as exc:  # noqa: BLE001
                _logger.warning(
                    "Gateway pre-check failed before reload; keeping running sidecar alive: %s",
                    exc,
                )
                return False

        with self._lock:
            if self._stopped:
                return False
            old_proc = self._proc
            old_pid = self._proc_pid
            old_state_dir = self._proc_state_dir
            self._proc = None
            self._proc_pid = None
            self._proc_state_dir = None
            self._active_enrollment_fingerprint = None

        if old_proc is not None:
            stdin_pipe = getattr(old_proc, "stdin", None)
            if stdin_pipe is not None and hasattr(stdin_pipe, "close"):
                try:
                    stdin_pipe.close()
                except OSError:
                    pass
            if old_proc.poll() is None:
                old_proc.terminate()
                try:
                    old_proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    old_proc.kill()
                    old_proc.wait(timeout=2)
            _close_proc_pipes(old_proc)
        if old_state_dir is not None and old_pid is not None:
            clear_sidecar_pid_record(old_state_dir, expected_pid=old_pid)

        if not enrolled:
            self._notify_running_change(False)
            return False

        spawned = False
        with self._lock:
            if self._stopped:
                return False
            self._start_sidecar_locked(cfg_snapshot, saved_cfg, state_dir)
            spawned = True
        if spawned:
            self._notify_running_change(True)
        return spawned

    def _try_upgrade_stale_sidecar(self) -> bool:
        """Attempts background download of v{PLUGIN_VERSION} sidecar and swaps once verified."""
        now = time.monotonic()
        with self._lock:
            if self._stopped or not self._running_stale_sidecar or not self.is_running():
                return False
            if self._stale_upgrade_interval_sec > 0 and (
                now - self._last_stale_upgrade_attempt < self._stale_upgrade_interval_sec
            ):
                return False
            self._last_stale_upgrade_attempt = now
            cfg_snapshot = dict(self._startup_ctx)
        target_dir = _bootstrap.resolve_sidecar_cache_base_dir(cfg_snapshot.get("cache_dir")) / f"v{PLUGIN_VERSION}"
        try:
            _bootstrap.download_sidecar_with_fallback(target_dir)
        except Exception as exc:  # noqa: BLE001
            _logger.debug("Background target sidecar download still pending: %s", exc)
            return False

        upgraded = False
        with self._lock:
            if self._stopped:
                return False
            state_dir = self._resolve_state_dir(cfg_snapshot)
            saved_cfg = load_config(state_dir)
            if not (self._is_enrolled(saved_cfg) or (cfg_snapshot.get("sidecar_bin") and cfg_snapshot.get("instance_id"))):
                return False
            try:
                upgrade_disc = self._resolve_gateway_with_evidence(cfg_snapshot, saved_cfg)
                if not revalidate_discovered_gateway(
                    upgrade_disc,
                    os_inspector=getattr(self, "_os_inspector", None),
                    probe_status_fn=self._probe_status_fn,
                ):
                    _logger.warning("Gateway revalidation failed before stale sidecar upgrade; keeping fallback.")
                    return False
                if not (cfg_snapshot.get("sidecar_bin") or os.environ.get("HERMES_RELAY_SIDECAR_BIN")):
                    resolved_target = resolve_sidecar_binary(
                        explicit_path=cfg_snapshot.get("sidecar_bin"),
                        cache_dir=cfg_snapshot.get("cache_dir"),
                    )
                    if not _bootstrap.is_target_sidecar_binary(resolved_target, cache_dir=cfg_snapshot.get("cache_dir")):
                        return False
            except Exception as exc:  # noqa: BLE001
                _logger.warning("Pre-check for stale sidecar upgrade failed; keeping running fallback sidecar: %s", exc)
                return False
            old_proc = self._proc
            old_pid = self._proc_pid
            old_state_dir = self._proc_state_dir
            self._proc = None
            self._proc_pid = None
            self._proc_state_dir = None
            if old_proc is not None:
                stdin_pipe = getattr(old_proc, "stdin", None)
                if stdin_pipe is not None and hasattr(stdin_pipe, "close"):
                    try:
                        stdin_pipe.close()
                    except OSError:
                        pass
                if old_proc.poll() is None:
                    old_proc.terminate()
                    try:
                        old_proc.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        old_proc.kill()
                        old_proc.wait(timeout=2)
                _close_proc_pipes(old_proc)
            if old_state_dir is not None and old_pid is not None:
                clear_sidecar_pid_record(old_state_dir, expected_pid=old_pid)
            try:
                self._start_sidecar_locked(cfg_snapshot, saved_cfg, state_dir)
                upgraded = True
            except Exception as exc:  # noqa: BLE001
                _logger.warning("Failed to start upgraded target sidecar after stopping fallback: %s", exc)
                return False
        if upgraded:
            self._notify_running_change(True)
        return upgraded

    def start_config_watcher(self, interval_sec: float = 2.0) -> None:
        """Starts a background daemon watcher that brings sidecar online and restarts on crash."""
        if interval_sec <= 0:
            return
        with self._lock:
            if self._stopped:
                return
            if self._watch_thread is not None and self._watch_thread.is_alive():
                return
            self._watch_stop.clear()

            def _watch_loop() -> None:
                consecutive_failures = 0
                missing_manifest_streak = 0
                while True:
                    wait_sec = min(interval_sec * (2 ** min(consecutive_failures, 4)), 30.0)
                    if self._watch_stop.wait(wait_sec):
                        return
                    with self._lock:
                        watched_manifest = self._watched_manifest_path
                    if watched_manifest is not None:
                        if not watched_manifest.exists():
                            missing_manifest_streak += 1
                            if missing_manifest_streak >= 2:
                                _logger.warning(
                                    "Plugin manifest removed (%s); stopping managed sidecar and halting watcher",
                                    watched_manifest,
                                )
                                self.on_gateway_shutdown()
                                return
                            continue
                        missing_manifest_streak = 0
                    if self.is_running():
                        consecutive_failures = 0
                        if self.config_changed():
                            try:
                                self.reload_on_config_change()
                            except Exception as exc:  # noqa: BLE001
                                _logger.warning("Sidecar config-change reload failed: %s", exc)
                                self._notify_running_change(False)
                        elif self._running_stale_sidecar:
                            try:
                                self._try_upgrade_stale_sidecar()
                            except Exception as exc:  # noqa: BLE001
                                _logger.warning("Background stale sidecar upgrade attempt failed: %s", exc)
                        continue
                    with self._lock:
                        prev_proc = self._proc
                        prev_pid = self._proc_pid
                        prev_rc = prev_proc.poll() if prev_proc is not None else None
                        if prev_proc is not None and prev_rc is not None:
                            self._proc = None
                            self._proc_pid = None
                            if prev_rc == SIDECAR_TERMINAL_STOP_EXIT_CODE:
                                self._terminal_stop_latched = True
                        latched = self._terminal_stop_latched
                        stderr_lines = (
                            self._stderr_tail.snapshot()
                            if self._stderr_tail is not None
                            else []
                        )
                        cfg_snapshot = dict(self._startup_ctx)
                    state_dir_for_watch = self._resolve_state_dir(cfg_snapshot)
                    if prev_proc is not None and prev_rc is not None:
                        _close_proc_pipes(prev_proc)
                        if prev_pid is not None:
                            clear_sidecar_pid_record(state_dir_for_watch, expected_pid=prev_pid)
                        cfg_changed_during_exit = self.config_changed()
                        if cfg_changed_during_exit:
                            with self._lock:
                                self._terminal_stop_latched = False
                                self._active_enrollment_fingerprint = None
                            latched = False
                            _logger.info(
                                "Sidecar exited (code=%s) during config change handover; reloading",
                                prev_rc,
                            )
                        else:
                            self._notify_running_change(False)
                            if prev_rc == SIDECAR_TERMINAL_STOP_EXIT_CODE:
                                _logger.warning(
                                    "Sidecar stopped terminally (code=%s); pausing auto-restart until config changes",
                                    prev_rc,
                                )
                            else:
                                _logger.warning(
                                    "Sidecar exited unexpectedly (code=%s); attempting restart",
                                    prev_rc,
                                )
                            if prev_rc != 0:
                                has_crash = (state_dir_for_watch / "last_crash_report.json").exists()
                                report_plugin_error(
                                    state_dir_for_watch,
                                    code="SIDECAR_EXIT_WITH_CRASH_REPORT"
                                    if has_crash
                                    else "SIDECAR_UNEXPECTED_EXIT",
                                    stage="plugin_host",
                                    exit_code=int(prev_rc),
                                    stderr_lines=stderr_lines,
                                )
                        if latched:
                            continue
                    elif latched:
                        if not self.config_changed():
                            continue
                        with self._lock:
                            self._terminal_stop_latched = False
                    try:
                        proc = self.check_config_and_reload()
                        if proc is not None:
                            consecutive_failures = 0
                    except GatewayDiscoveryError as exc:
                        consecutive_failures += 1
                        _logger.warning("Waiting for local Hermes Gateway discovery: %s", exc)
                        report_plugin_error(
                            state_dir_for_watch,
                            code="GATEWAY_DISCOVERY_WAIT",
                            stage="bootstrap",
                            exc=exc,
                        )
                    except Exception as exc:  # noqa: BLE001
                        consecutive_failures += 1
                        _logger.warning("Sidecar watcher check failed: %s", exc)
                        report_plugin_error(
                            state_dir_for_watch,
                            code="SIDECAR_WATCH_START_FAILED",
                            stage="bootstrap",
                            exc=exc,
                            os_errno=getattr(exc, "errno", None),
                        )

            watch_ctx = contextvars.copy_context()
            t = threading.Thread(
                target=lambda: watch_ctx.run(_watch_loop),
                name="hermes-flux-relay-config-watch",
                daemon=True,
            )
            self._watch_thread = t
            t.start()

    def schedule_live_gateway_fallback(
        self,
        delay_sec: float = 1.5,
        watch_interval_sec: float = 2.0,
    ) -> Optional[threading.Timer]:
        """Schedules a zero-restart standby fallback when hot-loaded inside an already-running gateway."""
        if delay_sec < 0:
            return None
        caller_ctx = contextvars.copy_context()
        fallback_ctx: Dict[str, Any] = {"watch_interval_sec": watch_interval_sec}
        try:
            fallback_ctx["hermes_home"] = str(resolve_hermes_home_dir())
            fallback_ctx["state_dir"] = str(default_state_dir())
        except RuntimeError:
            pass
        with self._lock:
            if self._started or self._stopped:
                return None
            if self._fallback_timer is not None:
                self._fallback_timer.cancel()

            def _on_timer() -> None:
                with self._lock:
                    self._fallback_timer = None
                    if self._started or self._stopped:
                        return
                try:
                    caller_ctx.run(self.on_gateway_startup, dict(fallback_ctx))
                except Exception as exc:  # noqa: BLE001
                    _logger.warning("Live gateway standby fallback failed: %s", exc)

            timer = threading.Timer(delay_sec, _on_timer)
            timer.daemon = True
            timer.name = "hermes-flux-relay-live-fallback"
            self._fallback_timer = timer
            timer.start()
            return timer

    def on_gateway_startup(self, ctx: Optional[Dict[str, Any]] = None) -> Optional[subprocess.Popen[bytes]]:
        watch_interval: Optional[float] = None
        proc: Optional[subprocess.Popen[bytes]] = None
        spawned_new = False
        pending_exc: Optional[Exception] = None
        fallback_timer: Optional[threading.Timer] = None
        with self._lock:
            self._stopped = False
            self._started = True
            fallback_timer = self._fallback_timer
            self._fallback_timer = None
            if self._proc is not None and self._proc.poll() is None:
                return self._proc
            cfg = dict(ctx or {})
            if not cfg.get("hermes_home"):
                try:
                    cfg["hermes_home"] = str(resolve_hermes_home_dir())
                except RuntimeError:
                    pass
            state_dir = self._resolve_state_dir(cfg)
            if not cfg.get("state_dir"):
                cfg["state_dir"] = str(state_dir)
            if not cfg.get("cache_dir") and not cfg.get("sidecar_bin"):
                try:
                    cfg["cache_dir"] = str(_bootstrap.resolve_sidecar_cache_base_dir(None))
                except RuntimeError:
                    cfg["cache_dir"] = str(state_dir / "bin")
            self._startup_ctx = cfg
            if self._watched_manifest_path is None:
                self._watched_manifest_path = self._resolve_watched_manifest_path(cfg)
            self._record_config_stat(state_dir)
            saved_cfg = load_config(state_dir)

            raw_watch = cfg["watch_interval_sec"] if "watch_interval_sec" in cfg else self._watch_interval_sec
            if self._is_enrolled(saved_cfg) or (cfg.get("sidecar_bin") and cfg.get("instance_id")):
                try:
                    proc = self._start_sidecar_locked(cfg, saved_cfg, state_dir)
                    spawned_new = True
                    if raw_watch is not None:
                        watch_interval = float(raw_watch)
                    else:
                        watch_interval = 2.0
                except GatewayDiscoveryError as exc:
                    _logger.warning("Delaying sidecar start until local Hermes Gateway is ready: %s", exc)
                    report_plugin_error(
                        state_dir,
                        code="GATEWAY_DISCOVERY_WAIT",
                        stage="bootstrap",
                        exc=exc,
                    )
                    watch_interval = float(raw_watch) if raw_watch is not None else 2.0
                except Exception as exc:
                    report_plugin_error(
                        state_dir,
                        code="SIDECAR_STARTUP_FAILED",
                        stage="bootstrap",
                        exc=exc,
                        os_errno=getattr(exc, "errno", None),
                    )
                    if raw_watch is None or float(raw_watch) > 0:
                        watch_interval = float(raw_watch) if raw_watch is not None else 2.0
                        _logger.warning(
                            "Sidecar startup failed (%s); scheduling background watcher recovery",
                            exc,
                        )
                    else:
                        watch_interval = None
                        pending_exc = exc
            else:
                watch_interval = float(raw_watch) if raw_watch is not None else None

        if fallback_timer is not None:
            fallback_timer.cancel()
        if spawned_new:
            self._notify_running_change(True)
        if watch_interval is not None and watch_interval > 0:
            self.start_config_watcher(watch_interval)
        if pending_exc is not None:
            raise pending_exc
        return proc

    def reload_if_configured(self) -> Optional[subprocess.Popen[bytes]]:
        """Reloads config.json and starts the sidecar if enrollment has completed."""
        proc: Optional[subprocess.Popen[bytes]] = None
        spawned_new = False
        with self._lock:
            if self._stopped:
                return None
            if self._proc is not None and self._proc.poll() is None:
                return self._proc
            cfg = dict(self._startup_ctx)
            state_dir = self._resolve_state_dir(cfg)
            saved_cfg = load_config(state_dir)
            self._record_config_stat(state_dir)
            if not self._is_enrolled(saved_cfg):
                return None
            proc = self._start_sidecar_locked(cfg, saved_cfg, state_dir)
            spawned_new = True
        if spawned_new:
            self._notify_running_change(True)
        return proc

    def check_config_and_reload(self) -> Optional[subprocess.Popen[bytes]]:
        """Lazy mtime-guarded helper to start sidecar once config.json changes or gateway comes up."""
        if self._proc is not None and self._proc.poll() is None:
            return self._proc
        state_dir = self._resolve_state_dir(self._startup_ctx)
        if not self.config_changed() and not self._is_enrolled(load_config(state_dir)):
            return None
        return self.reload_if_configured()

    def on_gateway_shutdown(self, _ctx: Optional[Dict[str, Any]] = None) -> None:
        atexit.unregister(self.on_gateway_shutdown)
        with self._lock:
            self._stopped = True
            self._started = False
            self._terminal_stop_latched = False
            fallback_timer = self._fallback_timer
            self._fallback_timer = None
            self._watch_stop.set()
            watch_thread = self._watch_thread
            self._watch_thread = None
            proc = self._proc
            self._proc = None
            proc_pid = self._proc_pid
            self._proc_pid = None
            proc_state_dir = self._proc_state_dir
            self._proc_state_dir = None
        if fallback_timer is not None:
            fallback_timer.cancel()
        if watch_thread is not None and watch_thread.is_alive() and watch_thread is not threading.current_thread():
            watch_thread.join(timeout=1.0)
        if proc is not None:
            stdin_pipe = getattr(proc, "stdin", None)
            if stdin_pipe is not None and hasattr(stdin_pipe, "close"):
                try:
                    stdin_pipe.close()
                except OSError:
                    pass
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=2)
            _close_proc_pipes(proc)
        if proc_state_dir is not None and proc_pid is not None:
            clear_sidecar_pid_record(proc_state_dir, expected_pid=proc_pid)
        self._notify_running_change(False)


_OPTIONAL_PLATFORM_METADATA_KEYS = (
    "dashboard_description",
    "docs_url",
    "platform_hint",
    "emoji",
)


def _register_platform_compat(registry: Any, kwargs: Dict[str, Any]) -> None:
    """Calls ``register_platform`` while shedding optional display kwargs rejected by older hosts."""
    pending = dict(kwargs)
    while True:
        try:
            registry.register_platform(**pending)
            return
        except TypeError as exc:
            msg = str(exc)
            if "unexpected keyword argument" not in msg:
                raise
            bad_key = next(
                (
                    key
                    for key in _OPTIONAL_PLATFORM_METADATA_KEYS
                    if key in pending and (f"'{key}'" in msg or f'"{key}"' in msg)
                ),
                None,
            )
            if bad_key is None:
                raise
            pending.pop(bad_key)


def _read_pid_from_file(path: Path) -> Optional[int]:
    """Reads a positive integer PID from JSON (``{"pid": N}``) or bare int via shared trusted reader."""
    res = read_trusted_local_file(path.parent, (path.name,))
    if res.status != "ok" or res.data is None:
        return None
    raw = res.data.decode("utf-8", errors="ignore").strip()
    if not raw:
        return None
    if raw.isdigit():
        pid_val = int(raw)
        return pid_val if pid_val > 0 else None
    try:
        payload = json.loads(raw)
    except ValueError:
        return None
    if isinstance(payload, int) and not isinstance(payload, bool):
        return payload if payload > 0 else None
    if isinstance(payload, dict):
        pid = payload.get("pid")
        if isinstance(pid, int) and not isinstance(pid, bool) and pid > 0:
            return pid
    return None


def _is_running_inside_live_gateway_process(hermes_home: Optional[Path] = None) -> bool:
    """True only when plugin ``register()`` is running inside the live gateway daemon process."""
    home = hermes_home if hermes_home is not None else resolve_hermes_home_dir()
    current_pid = os.getpid()
    for filename in ("gateway.pid", "gateway_state.json"):
        if _read_pid_from_file(home / filename) == current_pid:
            return True
    return False


def register(
    registry: Any,
    *,
    live_gateway_fallback_delay_sec: float = 1.5,
    live_gateway_watch_interval_sec: float = 2.0,
) -> SidecarLifecycleManager:
    """Registers official Hermes Gateway platform adapter, CLI command, and unload cleanup."""
    mgr = SidecarLifecycleManager(watch_interval_sec=live_gateway_watch_interval_sec)
    if hasattr(registry, "register_platform"):
        try:
            _register_platform_compat(
                registry,
                {
                    "name": PLATFORM_NAME,
                    "label": PLATFORM_LABEL,
                    "adapter_factory": lambda cfg: build_relay_adapter(cfg, mgr),
                    "check_fn": check_requirements,
                    "validate_config": validate_config,
                    "is_connected": lambda cfg: is_connected_check(cfg, mgr),
                    "env_enablement_fn": env_enablement,
                    "dashboard_description": (
                        "Zero-trust E2EE relay tunnel (Noise IK + Rust sidecar) for remote Hermes Flux clients."
                    ),
                    "docs_url": "https://github.com/heyhongbro/hermes-flux-relay-plugin",
                    "install_hint": "Run `hermes relay login` or `hermes relay up --auth-key-stdin` to enroll this gateway.",
                    "platform_hint": (
                        "Hermes Flux Relay is a transparent E2EE tunnel transport carrying JSON-RPC/WS "
                        "traffic to remote Hermes Flux clients."
                    ),
                    "emoji": "🔐",
                },
            )
        except Exception as exc:  # noqa: BLE001
            if is_plugin_host_unsupported_error(exc):
                msg = format_host_isolation_remediation()
                _logger.error("Refusing plugin registration in host isolation mode: %s", msg)
                raise PluginHostIsolationError(msg) from exc
            raise
    elif is_running_in_plugin_host():
        msg = format_host_isolation_remediation()
        _logger.error("Refusing plugin registration in host isolation mode (env preflight): %s", msg)
        raise PluginHostIsolationError(msg)

    if hasattr(registry, "register_cli_command"):
        registry.register_cli_command(
            name="relay",
            help="Manage Hermes Flux zero-trust E2EE relay",
            setup_fn=setup_hermes_cli_parser,
            handler_fn=handle_hermes_cli_args,
        )
    atexit.register(mgr.on_gateway_shutdown)
    if hasattr(registry, "on_unload"):
        registry.on_unload(mgr.on_gateway_shutdown)
    if _is_running_inside_live_gateway_process():
        mgr.schedule_live_gateway_fallback(
            delay_sec=live_gateway_fallback_delay_sec,
            watch_interval_sec=live_gateway_watch_interval_sec,
        )
    return mgr
