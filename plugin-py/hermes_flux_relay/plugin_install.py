"""Install/uninstall the self-contained Hermes Agent directory plugin shell."""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path
from typing import Any, Callable, Dict, Optional

from .state import PLUGIN_VERSION

PLUGIN_DIR_NAME = "hermes-flux-relay"

_DIRECTORY_INIT_PY = '''"""Hermes Agent directory plugin entrypoint for hermes-flux-relay."""

from __future__ import annotations

import sys

_PKG_NAME = f"{__package__ or __name__}.hermes_flux_relay"
_PKG_PREFIX = f"{_PKG_NAME}."
for _mod_name in [k for k in list(sys.modules) if k == _PKG_NAME or k.startswith(_PKG_PREFIX)]:
    sys.modules.pop(_mod_name, None)

from .hermes_flux_relay import SidecarLifecycleManager, register

__all__ = ["register", "SidecarLifecycleManager"]
'''


def resolve_hermes_home(explicit: Optional[str | Path] = None) -> Path:
    if explicit is not None and str(explicit).strip():
        return Path(str(explicit).strip()).expanduser()
    env_home = os.environ.get("HERMES_HOME", "").strip()
    if env_home:
        return Path(env_home).expanduser()
    return Path.home() / ".hermes"


def find_hermes_cli(explicit: Optional[str] = None) -> Optional[str]:
    if explicit and str(explicit).strip():
        return str(explicit).strip()
    on_path = shutil.which("hermes")
    if on_path:
        return on_path
    exe_name = "hermes.exe" if os.name == "nt" else "hermes"
    candidate = Path.home() / ".local" / "bin" / exe_name
    if candidate.is_file():
        return str(candidate)
    return None


def _load_plugin_yaml_bytes() -> bytes:
    pkg_dir = Path(__file__).resolve().parent
    for candidate in (
        pkg_dir / "plugin.yaml",
        pkg_dir.parent / "plugin.yaml",
        pkg_dir.parent.parent / "plugin.yaml",
    ):
        if candidate.is_file():
            return candidate.read_bytes()
    raise FileNotFoundError("Cannot locate plugin.yaml inside hermes_flux_relay package")


def _run_hermes_cli(
    runner: Callable[..., Any],
    cmd: list[str],
    env: Dict[str, str],
    *,
    allow_encoding: bool,
    timeout_sec: int = 240,
) -> Any:
    if allow_encoding:
        try:
            return runner(
                cmd,
                env=env,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=timeout_sec,
            )
        except TypeError:
            pass
    return runner(
        cmd,
        env=env,
        capture_output=True,
        text=True,
        timeout=timeout_sec,
    )


def install_plugin_dir(
    *,
    hermes_home: Optional[str | Path] = None,
    enable: bool = True,
    hermes_bin: Optional[str] = None,
    run_fn: Optional[Callable[..., Any]] = None,
) -> Dict[str, Any]:
    """Install self-contained directory plugin under ``$HERMES_HOME/plugins/hermes-flux-relay``."""
    home = resolve_hermes_home(hermes_home)
    plugins_root = home / "plugins"
    plugins_root.mkdir(parents=True, exist_ok=True)
    target = plugins_root / PLUGIN_DIR_NAME
    staging = plugins_root / f".{PLUGIN_DIR_NAME}.staging-{os.getpid()}"
    if staging.exists():
        shutil.rmtree(staging, ignore_errors=True)

    pkg_src = Path(__file__).resolve().parent
    pkg_dst = staging / "hermes_flux_relay"
    pkg_dst.mkdir(parents=True, exist_ok=True)

    (staging / "plugin.yaml").write_bytes(_load_plugin_yaml_bytes())
    (staging / "__init__.py").write_text(_DIRECTORY_INIT_PY, encoding="utf-8", newline="\n")

    for item in pkg_src.iterdir():
        if item.is_file() and (item.suffix == ".py" or item.name == "plugin.yaml"):
            shutil.copy2(item, pkg_dst / item.name)

    try:
        if target.exists():
            shutil.rmtree(target)
        staging.replace(target)
    finally:
        if staging.exists():
            shutil.rmtree(staging, ignore_errors=True)

    enabled = False
    enable_error: Optional[str] = None
    cli = find_hermes_cli(hermes_bin)
    runner = run_fn or subprocess.run
    if enable and cli:
        try:
            env = os.environ.copy()
            env["HERMES_HOME"] = str(home)
            env["PYTHONUTF8"] = "1"
            env["PYTHONIOENCODING"] = "utf-8"
            res = _run_hermes_cli(
                runner,
                [cli, "plugins", "enable", PLUGIN_DIR_NAME],
                env,
                allow_encoding=run_fn is None,
            )
            if getattr(res, "returncode", 1) == 0:
                enabled = True
            else:
                detail = (getattr(res, "stderr", "") or getattr(res, "stdout", "") or "").strip()
                enable_error = detail or f"hermes plugins enable exited with {getattr(res, 'returncode', 1)}"
        except Exception as exc:  # noqa: BLE001
            enable_error = str(exc)

    out: Dict[str, Any] = {
        "ok": True,
        "hermesHome": str(home),
        "pluginDir": str(target),
        "pluginName": PLUGIN_DIR_NAME,
        "version": PLUGIN_VERSION,
        "pluginEnabled": enabled,
        "enableHint": f"hermes plugins enable {PLUGIN_DIR_NAME}",
    }
    if enable_error:
        out["enableError"] = enable_error
    return out


def uninstall_plugin_dir(
    *,
    hermes_home: Optional[str | Path] = None,
    disable: bool = True,
    hermes_bin: Optional[str] = None,
    run_fn: Optional[Callable[..., Any]] = None,
) -> Dict[str, Any]:
    """Disable and remove ``$HERMES_HOME/plugins/hermes-flux-relay``."""
    home = resolve_hermes_home(hermes_home)
    target = home / "plugins" / PLUGIN_DIR_NAME
    disabled = False
    disable_error: Optional[str] = None
    cli = find_hermes_cli(hermes_bin)
    runner = run_fn or subprocess.run
    if disable and cli:
        try:
            env = os.environ.copy()
            env["HERMES_HOME"] = str(home)
            env["PYTHONUTF8"] = "1"
            env["PYTHONIOENCODING"] = "utf-8"
            res = _run_hermes_cli(
                runner,
                [cli, "plugins", "disable", PLUGIN_DIR_NAME],
                env,
                allow_encoding=run_fn is None,
            )
            if getattr(res, "returncode", 1) == 0:
                disabled = True
            else:
                detail = (getattr(res, "stderr", "") or getattr(res, "stdout", "") or "").strip()
                disable_error = detail or f"hermes plugins disable exited with {getattr(res, 'returncode', 1)}"
        except Exception as exc:  # noqa: BLE001
            disable_error = str(exc)

    removed = False
    if target.exists():
        shutil.rmtree(target)
        removed = True

    out: Dict[str, Any] = {
        "ok": True,
        "hermesHome": str(home),
        "pluginDir": str(target),
        "pluginName": PLUGIN_DIR_NAME,
        "removed": removed,
        "pluginDisabled": disabled,
    }
    if disable_error:
        out["disableError"] = disable_error
    return out
