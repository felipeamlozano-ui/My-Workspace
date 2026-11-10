#!/usr/bin/env python3
"""
scripts/path_guard.py — CLI Wrapper and Re-export for PathGuard Policy Module.

Provides command-line path validation, exit-code integration for scripts and
Makefile targets, and transparent sys.path bootstrap for core.agentos_core.
"""

from __future__ import annotations

import sys
from pathlib import Path

# Bootstrap sys.path to locate core package
_REPO_ROOT = Path(__file__).resolve().parent.parent
_CORE_PATH = _REPO_ROOT / "core"
if str(_CORE_PATH) not in sys.path:
    sys.path.insert(0, str(_CORE_PATH))
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from agentos_core.policy.path_guard import (
    DEFAULT_DENY_PATTERNS,
    DEFAULT_READ_ONLY_SUBTREES,
    RESERVED_DEVICE_NAMES,
    VALID_MODES,
    BlockedPatternError,
    DisallowedRootError,
    InvalidPathError,
    PathGuard,
    PathGuardError,
    PathTraversalError,
    ReadOnlyViolationError,
    SymlinkEscapeError,
    main,
    mask_secrets,
)

__all__ = [
    "BlockedPatternError",
    "DEFAULT_DENY_PATTERNS",
    "DEFAULT_READ_ONLY_SUBTREES",
    "DisallowedRootError",
    "InvalidPathError",
    "PathGuard",
    "PathGuardError",
    "PathTraversalError",
    "RESERVED_DEVICE_NAMES",
    "ReadOnlyViolationError",
    "SymlinkEscapeError",
    "VALID_MODES",
    "main",
    "mask_secrets",
]

if __name__ == "__main__":
    sys.exit(main())
