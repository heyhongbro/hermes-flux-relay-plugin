"""Install/uninstall the self-contained Hermes Agent directory plugin shell."""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path
from typing import Any, Callable, Dict, Optional

from .state import PLUGIN_VERSION, resolve_hermes_home_dir, terminate_existing_sidecar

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

_DASHBOARD_MANIFEST_JSON = (
    '{\n'
    '  "name": "hermes-flux-relay",\n'
    '  "label": "Hermes Flux Relay",\n'
    f'  "version": "{PLUGIN_VERSION}",\n'
    '  "api": "api.py"\n'
    '}\n'
)

_DASHBOARD_API_PY = '''"""Hermes Agent dashboard API bridge for hermes-flux-relay."""

from __future__ import annotations

import importlib
import importlib.util
import sys
from pathlib import Path

_DASHBOARD_DIR = Path(__file__).resolve().parent
_ROOT_DIR = _DASHBOARD_DIR.parent
_CANDIDATES = (
    _ROOT_DIR / "hermes_flux_relay",
    _ROOT_DIR / "plugin-py" / "hermes_flux_relay",
)
_PKG_DIR = next((cand for cand in _CANDIDATES if (cand / "__init__.py").is_file()), None)
if _PKG_DIR is None:
    raise ImportError(f"Cannot locate hermes_flux_relay package from {_ROOT_DIR}")

_PKG_NAME = "hermes_flux_relay_dashboard_pkg"
_PKG_PREFIX = f"{_PKG_NAME}."
for _mod_name in [k for k in list(sys.modules) if k == _PKG_NAME or k.startswith(_PKG_PREFIX)]:
    sys.modules.pop(_mod_name, None)

_SPEC = importlib.util.spec_from_file_location(
    _PKG_NAME,
    str(_PKG_DIR / "__init__.py"),
    submodule_search_locations=[str(_PKG_DIR)],
)
if _SPEC is None or _SPEC.loader is None:
    raise ImportError(f"Cannot load hermes_flux_relay package from {_PKG_DIR}")
_MOD = importlib.util.module_from_spec(_SPEC)
sys.modules[_PKG_NAME] = _MOD
_SPEC.loader.exec_module(_MOD)

_API_MOD = importlib.import_module(f"{_PKG_NAME}.dashboard_api")
router = _API_MOD.build_dashboard_router(active_host_bound=True)

__all__ = ["router"]
'''


def resolve_hermes_home(explicit: Optional[str | Path] = None) -> Path:
    return resolve_hermes_home_dir(explicit)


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


def _manifest_declares_plugin(manifest_path: Path, plugin_name: str = PLUGIN_DIR_NAME) -> bool:
    """True if *manifest_path* declares ``name: <plugin_name>`` without requiring PyYAML."""
    if not manifest_path.is_file():
        return False
    try:
        for line in manifest_path.read_text(encoding="utf-8", errors="ignore").splitlines():
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            if stripped.startswith("name:"):
                raw = stripped.split(":", 1)[1].strip()
                if raw and raw[0] in ("'", '"') and len(raw) >= 2 and raw[-1] == raw[0]:
                    raw = raw[1:-1]
                elif "#" in raw:
                    raw = raw.split("#", 1)[0].strip()
                return raw == plugin_name
    except OSError:
        return False
    return False


def find_installed_plugin_dir(hermes_home: Optional[str | Path] = None) -> Optional[Path]:
    """Locate an existing installation (catalog, Git checkout, agent, or flat dir) under ``$HERMES_HOME/plugins``."""
    home = resolve_hermes_home(hermes_home)
    plugins_root = home / "plugins"
    direct = plugins_root / PLUGIN_DIR_NAME
    if (direct / "plugin.yaml").is_file() or (direct / ".git").exists():
        return direct
    if not plugins_root.is_dir():
        return None
    try:
        candidates = sorted(plugins_root.iterdir(), key=lambda p: p.name)
    except OSError:
        return None
    for entry in candidates:
        if entry.name.startswith(".") or not entry.is_dir():
            continue
        if _manifest_declares_plugin(entry / "plugin.yaml", PLUGIN_DIR_NAME):
            return entry
    return None


def find_all_installed_plugin_dirs(hermes_home: Optional[str | Path] = None) -> list[Path]:
    """Return all plugin directories under ``$HERMES_HOME/plugins`` declaring ``hermes-flux-relay``."""
    home = resolve_hermes_home(hermes_home)
    plugins_root = home / "plugins"
    if not plugins_root.is_dir():
        return []
    found: list[Path] = []
    try:
        candidates = sorted(plugins_root.iterdir(), key=lambda p: p.name)
    except OSError:
        return []
    for entry in candidates:
        if entry.name.startswith(".") or not entry.is_dir():
            continue
        if _manifest_declares_plugin(entry / "plugin.yaml", PLUGIN_DIR_NAME):
            found.append(entry)
    return found


def _enable_hermes_plugin(
    *,
    home: Path,
    enable: bool,
    hermes_bin: Optional[str],
    run_fn: Optional[Callable[..., Any]],
) -> tuple[bool, Optional[str]]:
    cli = find_hermes_cli(hermes_bin)
    runner = run_fn or subprocess.run
    if not (enable and cli):
        return False, None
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
            return True, None
        detail = (getattr(res, "stderr", "") or getattr(res, "stdout", "") or "").strip()
        return False, detail or f"hermes plugins enable exited with {getattr(res, 'returncode', 1)}"
    except Exception as exc:  # noqa: BLE001
        return False, str(exc)


def install_plugin_dir(
    *,
    hermes_home: Optional[str | Path] = None,
    enable: bool = True,
    hermes_bin: Optional[str] = None,
    run_fn: Optional[Callable[..., Any]] = None,
    preserve_existing: bool = False,
    force: bool = False,
) -> Dict[str, Any]:
    """Install self-contained directory plugin under ``$HERMES_HOME/plugins/hermes-flux-relay``.

    Preserves existing Git checkouts (and any existing Hermes plugin install when
    ``preserve_existing=True``) instead of replacing them with a flat copy.
    """
    home = resolve_hermes_home(hermes_home)
    plugins_root = home / "plugins"
    plugins_root.mkdir(parents=True, exist_ok=True)
    existing = find_installed_plugin_dir(home) if not force else None
    if existing is not None and (preserve_existing or (existing / ".git").exists()):
        enabled, enable_error = _enable_hermes_plugin(
            home=home,
            enable=enable,
            hermes_bin=hermes_bin,
            run_fn=run_fn,
        )
        out: Dict[str, Any] = {
            "ok": True,
            "hermesHome": str(home),
            "pluginDir": str(existing),
            "pluginName": PLUGIN_DIR_NAME,
            "version": PLUGIN_VERSION,
            "pluginEnabled": enabled,
            "preservedExisting": True,
            "enableHint": f"hermes plugins enable {PLUGIN_DIR_NAME}",
        }
        if enable_error:
            out["enableError"] = enable_error
        return out

    target = plugins_root / PLUGIN_DIR_NAME
    staging = plugins_root / f".{PLUGIN_DIR_NAME}.staging-{os.getpid()}"
    if staging.exists():
        shutil.rmtree(staging, ignore_errors=True)

    pkg_src = Path(__file__).resolve().parent
    pkg_dst = staging / "hermes_flux_relay"
    pkg_dst.mkdir(parents=True, exist_ok=True)

    (staging / "plugin.yaml").write_bytes(_load_plugin_yaml_bytes())
    (staging / "__init__.py").write_text(_DIRECTORY_INIT_PY, encoding="utf-8", newline="\n")
    dashboard_dst = staging / "dashboard"
    dashboard_dst.mkdir(parents=True, exist_ok=True)
    (dashboard_dst / "manifest.json").write_text(_DASHBOARD_MANIFEST_JSON, encoding="utf-8", newline="\n")
    (dashboard_dst / "api.py").write_text(_DASHBOARD_API_PY, encoding="utf-8", newline="\n")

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

    enabled, enable_error = _enable_hermes_plugin(
        home=home,
        enable=enable,
        hermes_bin=hermes_bin,
        run_fn=run_fn,
    )

    out = {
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
    state_dir: Optional[str | Path] = None,
) -> Dict[str, Any]:
    """Disable, stop managed sidecar, and remove ``$HERMES_HOME/plugins/hermes-flux-relay``."""
    home = resolve_hermes_home(hermes_home)
    target = find_installed_plugin_dir(home) or (home / "plugins" / PLUGIN_DIR_NAME)
    target_state_dir = Path(state_dir) if state_dir is not None else (home / "relay")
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

    sidecar_stopped = False
    try:
        sidecar_stopped = bool(terminate_existing_sidecar(target_state_dir))
    except OSError:
        sidecar_stopped = False

    out: Dict[str, Any] = {
        "ok": True,
        "hermesHome": str(home),
        "pluginDir": str(target),
        "pluginName": PLUGIN_DIR_NAME,
        "removed": removed,
        "pluginDisabled": disabled,
        "sidecarStopped": sidecar_stopped,
    }
    if disable_error:
        out["disableError"] = disable_error
    return out
