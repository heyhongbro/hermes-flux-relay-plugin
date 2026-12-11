"""Hermes Agent plugin bridge for hermes-flux-relay."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

_PKG_DIR = Path(__file__).resolve().parent / "plugin-py" / "hermes_flux_relay"
_PKG_NAME = f"{__name__}._hermes_flux_relay"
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

SidecarLifecycleManager = _MOD.SidecarLifecycleManager
register = _MOD.register

__all__ = ["register", "SidecarLifecycleManager"]
