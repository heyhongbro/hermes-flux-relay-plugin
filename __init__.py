"""Hermes Agent plugin bridge for hermes-flux-relay."""

from __future__ import annotations

import sys
from pathlib import Path

_PLUGIN_PY_DIR = str(Path(__file__).resolve().parent / "plugin-py")
if _PLUGIN_PY_DIR not in sys.path:
    sys.path.insert(0, _PLUGIN_PY_DIR)

from hermes_flux_relay import SidecarLifecycleManager, register  # noqa: E402

__all__ = ["register", "SidecarLifecycleManager"]
