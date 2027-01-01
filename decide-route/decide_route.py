"""Compatibility shim for the canonical repository-root router.

Keep this path importable for legacy callers, but maintain one policy
implementation: ../decide_route.py. The root module owns validation,
expiry semantics, and route vocabulary.
"""
from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

_MODULE_NAME = "_genesis_canonical_decide_route"
_MODULE_PATH = Path(__file__).resolve().parent.parent / "decide_route.py"
_SPEC = importlib.util.spec_from_file_location(_MODULE_NAME, _MODULE_PATH)
if _SPEC is None or _SPEC.loader is None:
    raise ImportError(f"cannot load canonical router: {_MODULE_PATH}")
_MODULE = importlib.util.module_from_spec(_SPEC)
sys.modules[_MODULE_NAME] = _MODULE
_SPEC.loader.exec_module(_MODULE)

ALLOWED_CONSTRAINT_KEYS = _MODULE.ALLOWED_CONSTRAINT_KEYS
REQUIRED_CONSTRAINT_KEYS = _MODULE.REQUIRED_CONSTRAINT_KEYS
RouteDecision = _MODULE.RouteDecision
decide_route = _MODULE.decide_route

__all__ = [
    "ALLOWED_CONSTRAINT_KEYS",
    "REQUIRED_CONSTRAINT_KEYS",
    "RouteDecision",
    "decide_route",
]
