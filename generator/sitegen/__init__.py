"""Backward-compatibility alias for :mod:`generator.web.sitegen`.

The Web site-generation pipeline moved to ``generator/web/sitegen``. Importing
``generator.sitegen`` (or any ``generator.sitegen.<module>``) transparently
returns the relocated module objects, so existing scripts keep working.
"""

from __future__ import annotations

import importlib
import sys

_REAL = "generator.web.sitegen"
_SUBMODULES = ("clients", "context", "html_tools", "prompts", "pipeline", "cli", "tui")

_real_pkg = importlib.import_module(_REAL)

for _name in _SUBMODULES:
    try:
        sys.modules[f"{__name__}.{_name}"] = importlib.import_module(f"{_REAL}.{_name}")
    except ImportError:  # e.g. curses unavailable for tui, or missing optional deps
        pass

sys.modules[__name__] = _real_pkg
