"""Hermes Agent dashboard API bridge for hermes-flux-relay."""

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
