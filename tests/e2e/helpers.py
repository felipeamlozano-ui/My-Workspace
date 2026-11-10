#!/usr/bin/env python3
"""
tests/e2e/helpers.py — Shared test helpers and loader abstractions for E2E tests.

Provides safe resolution of PathGuard classes, CLI invokers, and contract
verification fallbacks when modules are in the process of being implemented.
"""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple, Type

REPO_ROOT = Path(__file__).resolve().parent.parent.parent


def get_repo_root() -> Path:
    return REPO_ROOT


def get_path_guard_module() -> Optional[Any]:
    """Attempts to import path_guard from core package or scripts fallback."""
    # Ensure REPO_ROOT and REPO_ROOT/core are in sys.path
    if str(REPO_ROOT) not in sys.path:
        sys.path.insert(0, str(REPO_ROOT))
    core_path = REPO_ROOT / "core"
    if core_path.exists() and str(core_path) not in sys.path:
        sys.path.insert(0, str(core_path))

    try:
        from core.agentos_core.policy import path_guard
        return path_guard
    except ImportError:
        try:
            from scripts import path_guard
            return path_guard
        except ImportError:
            return None


def get_path_guard_class() -> Optional[Type[Any]]:
    mod = get_path_guard_module()
    if mod and hasattr(mod, "PathGuard"):
        return getattr(mod, "PathGuard")
    return None


def get_path_guard_exceptions() -> Dict[str, Type[Exception]]:
    mod = get_path_guard_module()
    exceptions = {}
    expected_names = [
        "PathGuardError",
        "PathTraversalError",
        "SymlinkEscapeError",
        "DisallowedRootError",
        "BlockedPatternError",
        "InvalidPathError",
        "ReadOnlyViolationError",
    ]
    for name in expected_names:
        if mod and hasattr(mod, name):
            exceptions[name] = getattr(mod, name)
        else:
            # Fallback placeholder to allow type checks without crashing
            exceptions[name] = type(name, (Exception,), {})
    return exceptions


def run_cli_path_guard(args: List[str], cwd: Optional[Path] = None) -> Tuple[int, str, str]:
    """Executes scripts/path_guard.py via CLI and returns (exit_code, stdout, stderr)."""
    script_path = REPO_ROOT / "scripts" / "path_guard.py"
    if not script_path.exists():
        raise FileNotFoundError(f"scripts/path_guard.py not found at {script_path}")

    cmd = [sys.executable, str(script_path)] + args
    proc = subprocess.run(
        cmd,
        cwd=str(cwd or REPO_ROOT),
        capture_output=True,
        text=True,
    )
    return proc.returncode, proc.stdout, proc.stderr


def run_isolation_script(args: Optional[List[str]] = None, env: Optional[Dict[str, str]] = None) -> Tuple[int, str, str]:
    """Executes scripts/verify_isolation.sh and returns (exit_code, stdout, stderr)."""
    script_path = REPO_ROOT / "scripts" / "verify_isolation.sh"
    if not script_path.exists():
        raise FileNotFoundError(f"scripts/verify_isolation.sh not found at {script_path}")

    cmd = ["bash", str(script_path)] + (args or [])
    full_env = os.environ.copy()
    if env:
        full_env.update(env)

    proc = subprocess.run(
        cmd,
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        env=full_env,
    )
    return proc.returncode, proc.stdout, proc.stderr


def run_makefile_target(target: str, dry_run: bool = False, extra_args: Optional[List[str]] = None) -> Tuple[int, str, str]:
    """Executes a target in root Makefile and returns (exit_code, stdout, stderr)."""
    makefile_path = REPO_ROOT / "Makefile"
    if not makefile_path.exists():
        raise FileNotFoundError(f"Makefile not found at {makefile_path}")

    cmd = ["make"]
    if dry_run:
        cmd.append("-n")
    cmd.append(target)
    if extra_args:
        cmd.extend(extra_args)

    proc = subprocess.run(
        cmd,
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
    )
    return proc.returncode, proc.stdout, proc.stderr
