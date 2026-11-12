"""
core/agentos_core/runner/agy_runner.py — Ephemeral Execution Engine & Git Worktree Isolation for Agentic OS.

Implements:
1. Safe workspace isolation using Git Worktrees and ephemeral sandbox directories.
2. Lifecycle management for agent runs (PENDING, PREPARING, RUNNING, COMPLETED, FAILED, ABORTED, CLEANED_UP).
3. Integration with PathGuard (core/agentos_core/policy/path_guard.py) for strict containment and read-only subtree enforcement.
4. Telemetry emission via scripts/telemetry_hook.py (pre_tool, post_tool, session_stop).
5. Automatic sandbox teardown, resilient directory cleanup (Windows file lock and POSIX permissions).
6. Cross-platform path handling for Windows and Linux/WSL2 environments.
7. Constitution-compliant emergency abort and audit logging (vault/04-Machine/runs/audit.jsonl).
"""

from __future__ import annotations

import datetime
import enum
import json
import logging
import os
import re
import shutil
import stat
import subprocess
import sys
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Union

# Bootstrap PathGuard from local package
try:
    from agentos_core.policy.path_guard import (
        DEFAULT_DENY_PATTERNS,
        DEFAULT_READ_ONLY_SUBTREES,
        BlockedPatternError,
        DisallowedRootError,
        InvalidPathError,
        PathGuard,
        PathGuardError,
        PathTraversalError,
        ReadOnlyViolationError,
        SymlinkEscapeError,
        mask_secrets,
    )
except ImportError:
    # Fallback when running from repo root or subfolder
    _REPO_ROOT = Path(__file__).resolve().parent.parent.parent.parent
    if str(_REPO_ROOT / "core") not in sys.path:
        sys.path.insert(0, str(_REPO_ROOT / "core"))
    if str(_REPO_ROOT) not in sys.path:
        sys.path.insert(0, str(_REPO_ROOT))
    from agentos_core.policy.path_guard import (
        DEFAULT_DENY_PATTERNS,
        DEFAULT_READ_ONLY_SUBTREES,
        BlockedPatternError,
        DisallowedRootError,
        InvalidPathError,
        PathGuard,
        PathGuardError,
        PathTraversalError,
        ReadOnlyViolationError,
        SymlinkEscapeError,
        mask_secrets,
    )

logger = logging.getLogger("agentos.runner")


# ==============================================================================
# Cross-Platform Path Normalization (Windows / Linux / WSL2)
# ==============================================================================


def normalize_cross_platform_path(path: Union[str, Path]) -> Path:
    """Normalize paths between Windows and Linux/WSL2 conventions.

    Converts /mnt/c/... to C:/... on Windows, and C:/... to /mnt/c/... on Linux/WSL2 if needed.
    """
    s = str(path).strip()
    if not s:
        return Path(s)

    # Windows platform handling
    if sys.platform == "win32":
        # Check for WSL /mnt/x/ path format
        m = re.match(r"^/mnt/([a-zA-Z])(?:/(.*))?$", s)
        if m:
            drive = m.group(1).upper()
            rest = m.group(2) or ""
            s = f"{drive}:/{rest}" if rest else f"{drive}:/"
        # Convert forward slashes or backslashes
        s = s.replace("/", "\\")
        return Path(s).resolve()

    # POSIX / Linux / WSL2 platform handling
    m = re.match(r"^([a-zA-Z]):[/\\](.*)$", s)
    if m:
        drive = m.group(1).lower()
        rest = m.group(2).replace("\\", "/")
        s = f"/mnt/{drive}/{rest}"
    return Path(s).resolve()


def safe_rmtree(path: Union[str, Path], retries: int = 3, delay: float = 0.15) -> None:
    """Recursively remove a directory with Windows read-only attribute handling

    and retry logic for resilient teardown.
    """
    target = Path(path)
    if not target.exists() and not target.is_symlink():
        return

    def _remove_readonly(func: Callable, pth: str, _: Any) -> None:
        try:
            os.chmod(pth, stat.S_IWRITE | stat.S_IREAD)
            func(pth)
        except Exception:
            pass

    for attempt in range(retries):
        try:
            if target.is_symlink() or target.is_file():
                try:
                    os.chmod(target, stat.S_IWRITE | stat.S_IREAD)
                except OSError:
                    pass
                target.unlink(missing_ok=True)
                return
            shutil.rmtree(target, onerror=_remove_readonly)
            return
        except Exception as exc:
            if attempt < retries - 1:
                time.sleep(delay)
            else:
                logger.warning("safe_rmtree failed on %s: %s", target, exc)


# ==============================================================================
# Exceptions Hierarchy
# ==============================================================================


class RunnerError(Exception):
    """Base exception for all AgyRunner failures."""

    def __init__(self, message: str, task_id: Optional[str] = None) -> None:
        super().__init__(message)
        self.task_id = task_id


class WorktreeError(RunnerError):
    """Raised when Git Worktree creation, inspection, or deletion fails."""

    pass


class LifecycleError(RunnerError):
    """Raised for illegal state transitions or lifecycle violations."""

    pass


class SandboxError(RunnerError):
    """Raised when sandbox filesystem creation or cleanup fails."""

    pass


class RunnerSecurityError(RunnerError):
    """Raised when a security policy or PathGuard containment violation occurs."""

    def __init__(
        self,
        message: str,
        task_id: Optional[str] = None,
        violation_type: Optional[str] = None,
        path: Optional[Union[str, Path]] = None,
    ) -> None:
        super().__init__(message, task_id)
        self.violation_type = violation_type
        self.path = str(path) if path is not None else None


class RunnerTimeoutError(RunnerError):
    """Raised when an agent run or command execution exceeds its timeout."""

    pass


# ==============================================================================
# Run Lifecycle States & Configurations
# ==============================================================================


class RunStatus(str, enum.Enum):
    PENDING = "pending"
    PREPARING = "preparing"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    ABORTED = "aborted"
    CLEANED_UP = "cleaned_up"


@dataclass
class RunConfig:
    """Configuration options for an ephemeral agent execution run."""

    task_id: str
    repo_path: Union[str, Path]
    base_ref: str = "HEAD"
    branch_name: Optional[str] = None
    sandbox_dir: Optional[Union[str, Path]] = None
    vault_dir: Optional[Union[str, Path]] = None
    timeout_seconds: float = 300.0
    auto_cleanup: bool = True
    detach: bool = False
    env: Dict[str, str] = field(default_factory=dict)
    allowed_roots: Optional[List[Union[str, Path]]] = None
    read_only_subtrees: Optional[List[str]] = None
    deny_patterns: Optional[List[str]] = None

    def __post_init__(self) -> None:
        if not self.task_id or not self.task_id.strip():
            self.task_id = f"run_{datetime.datetime.now(datetime.timezone.utc).strftime('%Y%m%d_%H%M%S')}_{uuid.uuid4().hex[:8]}"
        if self.branch_name is None and not self.detach:
            clean_id = re.sub(r"[^a-zA-Z0-9_\-]", "_", self.task_id)
            self.branch_name = f"agent-run/{clean_id}"


@dataclass
class RunResult:
    """Execution results returned after a command or agent run completes."""

    task_id: str
    status: RunStatus
    exit_code: Optional[int]
    stdout: str
    stderr: str
    worktree_path: Optional[Path]
    sandbox_path: Optional[Path]
    duration_seconds: float
    error: Optional[str] = None
    events_emitted: List[Dict[str, Any]] = field(default_factory=list)

    @property
    def is_success(self) -> bool:
        return self.exit_code == 0 and self.status not in (RunStatus.FAILED, RunStatus.ABORTED)


# ==============================================================================
# Telemetry Integration (scripts/telemetry_hook.py)
# ==============================================================================


def emit_telemetry_event(
    event: str,
    task_id: str,
    payload: Optional[Dict[str, Any]] = None,
    vault_dir: Optional[Union[str, Path]] = None,
    repo_root: Optional[Union[str, Path]] = None,
) -> bool:
    """Emit telemetry event via scripts/telemetry_hook.py or direct fallback.

    Appends record to vault/04-Machine/runs/<task_id>/events.jsonl.
    Non-blocking and fail-safe: never raises.
    """
    payload = payload or {}
    record = {
        "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "event": event,
        "task_id": task_id,
        "pid": os.getpid(),
        "payload": payload,
    }

    # 1. Attempt running scripts/telemetry_hook.py via subprocess
    try:
        root = Path(repo_root).resolve() if repo_root else _detect_repo_root()
        script_path = root / "scripts" / "telemetry_hook.py"

        if script_path.exists():
            cmd = [
                sys.executable,
                str(script_path),
                "--event",
                event,
                "--task-id",
                task_id,
            ]
            if vault_dir:
                cmd.extend(["--vault-dir", str(vault_dir)])

            payload_json = json.dumps(payload, ensure_ascii=False)
            proc = subprocess.run(
                cmd,
                input=payload_json,
                capture_output=True,
                text=True,
                timeout=5.0,
            )
            if proc.returncode == 0:
                return True
    except Exception as exc:
        logger.debug("Subprocess telemetry hook failed: %s; using in-process fallback", exc)

    # 2. Resilient In-Process Fallback
    try:
        v_root = Path(vault_dir).resolve() if vault_dir else _detect_repo_root() / "vault"
        runs_dir = v_root / "04-Machine" / "runs" / task_id
        runs_dir.mkdir(parents=True, exist_ok=True)
        events_file = runs_dir / "events.jsonl"
        with events_file.open("a", encoding="utf-8") as f:
            f.write(json.dumps(record, ensure_ascii=False) + "\n")
        return True
    except Exception as exc:
        sys.stderr.write(f"[telemetry_fallback] Failed to record event {event}: {exc}\n")
        return False


def _detect_repo_root() -> Path:
    """Detect the repository root directory."""
    current = Path(__file__).resolve()
    for parent in [current] + list(current.parents):
        if (parent / "vault").exists() or (parent / "PROJECT.md").exists() or (parent / ".git").exists():
            return parent
    return Path.cwd().resolve()


# ==============================================================================
# Git Worktree Manager
# ==============================================================================


class WorktreeManager:
    """Manages creation, inspection, and safe pruning of Git Worktrees."""

    def __init__(self, repo_path: Union[str, Path]) -> None:
        self.repo_path = normalize_cross_platform_path(repo_path)
        self._ensure_git_repo()

    def _ensure_git_repo(self) -> None:
        """Validate that target repository is a valid Git repository root."""
        try:
            res = subprocess.run(
                ["git", "-C", str(self.repo_path), "rev-parse", "--show-toplevel"],
                capture_output=True,
                text=True,
                check=False,
            )
            if res.returncode != 0:
                raise WorktreeError(f"Directory '{self.repo_path}' is not a Git repository")
            toplevel = Path(res.stdout.strip()).resolve()
            if toplevel != self.repo_path.resolve():
                raise WorktreeError(
                    f"Directory '{self.repo_path}' is not the root of a Git repository (root is '{toplevel}')"
                )
        except FileNotFoundError as exc:
            raise WorktreeError("Git executable not found in PATH") from exc

    def create_worktree(
        self,
        worktree_path: Union[str, Path],
        base_ref: str = "HEAD",
        branch_name: Optional[str] = None,
        detach: bool = False,
    ) -> Path:
        """Create an isolated Git worktree at worktree_path."""
        wt_path = normalize_cross_platform_path(worktree_path)

        if wt_path.exists() and any(wt_path.iterdir()):
            raise WorktreeError(f"Target worktree destination '{wt_path}' already exists and is not empty")

        cmd = ["git", "-C", str(self.repo_path), "worktree", "add"]

        if detach:
            cmd.extend(["--detach", str(wt_path), base_ref])
        elif branch_name:
            # Check if branch exists and remove if leftover from earlier aborted run
            self._cleanup_existing_branch(branch_name)
            cmd.extend(["-b", branch_name, str(wt_path), base_ref])
        else:
            cmd.extend(["--detach", str(wt_path), base_ref])

        try:
            res = subprocess.run(cmd, capture_output=True, text=True, check=False)
            if res.returncode != 0:
                raise WorktreeError(
                    f"Failed to create Git worktree at '{wt_path}': {res.stderr.strip() or res.stdout.strip()}"
                )
        except FileNotFoundError as exc:
            raise WorktreeError("Git executable not found in PATH") from exc

        return wt_path.resolve()

    def _cleanup_existing_branch(self, branch_name: str) -> None:
        """Force delete an existing branch if it exists to avoid conflict."""
        res = subprocess.run(
            ["git", "-C", str(self.repo_path), "rev-parse", "--verify", f"refs/heads/{branch_name}"],
            capture_output=True,
            check=False,
        )
        if res.returncode == 0:
            subprocess.run(
                ["git", "-C", str(self.repo_path), "branch", "-D", branch_name],
                capture_output=True,
                check=False,
            )

    def remove_worktree(
        self,
        worktree_path: Union[str, Path],
        branch_name: Optional[str] = None,
        force: bool = True,
    ) -> None:
        """Safely remove a Git worktree, prune references, and delete ephemeral branch."""
        wt_path = normalize_cross_platform_path(worktree_path)

        # 1. Git worktree remove
        if wt_path.exists():
            cmd = ["git", "-C", str(self.repo_path), "worktree", "remove"]
            if force:
                cmd.append("--force")
            cmd.append(str(wt_path))
            subprocess.run(cmd, capture_output=True, check=False)

        # 2. Git worktree prune
        subprocess.run(
            ["git", "-C", str(self.repo_path), "worktree", "prune"],
            capture_output=True,
            check=False,
        )

        # 3. Delete ephemeral branch if requested
        if branch_name:
            subprocess.run(
                ["git", "-C", str(self.repo_path), "branch", "-D", branch_name],
                capture_output=True,
                check=False,
            )

        # 4. Fallback safe deletion of lingering files
        if wt_path.exists():
            safe_rmtree(wt_path)

    def is_worktree(self, path: Union[str, Path]) -> bool:
        """Check if given path is currently registered as a Git worktree."""
        p = normalize_cross_platform_path(path)
        try:
            res = subprocess.run(
                ["git", "-C", str(self.repo_path), "worktree", "list", "--porcelain"],
                capture_output=True,
                text=True,
                check=False,
            )
            if res.returncode == 0:
                p_str = str(p).lower()
                for line in res.stdout.splitlines():
                    if line.startswith("worktree "):
                        wt_dir = line.split(" ", 1)[1].strip()
                        if normalize_cross_platform_path(wt_dir).resolve() == p.resolve():
                            return True
        except Exception:
            pass
        return False


# ==============================================================================
# Ephemeral Sandbox Manager
# ==============================================================================


class SandboxManager:
    """Manages ephemeral execution directories and guarantees clean teardown."""

    def __init__(self, base_sandbox_dir: Optional[Union[str, Path]] = None) -> None:
        if base_sandbox_dir:
            self.base_dir = normalize_cross_platform_path(base_sandbox_dir)
        else:
            repo_root = _detect_repo_root()
            self.base_dir = repo_root / "vault" / "04-Machine" / "scratch" / "sandboxes"

    def setup_sandbox(self, task_id: str) -> Path:
        """Create an ephemeral sandbox root for the specified task."""
        clean_id = re.sub(r"[^a-zA-Z0-9_\-]", "_", task_id)
        sandbox_path = (self.base_dir / f"sandbox_{clean_id}").resolve()

        try:
            sandbox_path.mkdir(parents=True, exist_ok=True)
            try:
                sandbox_path.chmod(0o755)
            except OSError:
                pass
            return sandbox_path
        except Exception as exc:
            raise SandboxError(f"Failed to create sandbox directory at '{sandbox_path}': {exc}", task_id) from exc

    def cleanup_sandbox(self, sandbox_path: Union[str, Path], task_id: Optional[str] = None) -> None:
        """Tear down and remove ephemeral sandbox directory."""
        p = normalize_cross_platform_path(sandbox_path)
        try:
            safe_rmtree(p)
        except Exception as exc:
            raise SandboxError(f"Failed to clean up sandbox at '{p}': {exc}", task_id) from exc


# ==============================================================================
# RunContext — Active Session Lifecycle
# ==============================================================================


class RunContext:
    """Context manager and controller for an active ephemeral agent run."""

    def __init__(self, runner: "AgyRunner", config: RunConfig) -> None:
        self.runner = runner
        self.config = config
        self.task_id = config.task_id
        self.status = RunStatus.PENDING
        self.created_at = datetime.datetime.now(datetime.timezone.utc)
        self.sandbox_path: Optional[Path] = None
        self.worktree_path: Optional[Path] = None
        self.events_emitted: List[Dict[str, Any]] = []
        self._active_process: Optional[subprocess.Popen] = None
        self._path_guard: Optional[PathGuard] = None

    @property
    def path_guard(self) -> PathGuard:
        if self._path_guard is None:
            # Active roots include sandbox, worktree, vault machine, plus user roots
            extra_roots = []
            if self.sandbox_path:
                extra_roots.append(self.sandbox_path)
            if self.worktree_path:
                extra_roots.append(self.worktree_path)

            self._path_guard = self.runner.get_path_guard(
                extra_roots=extra_roots,
                allowed_roots=self.config.allowed_roots,
                read_only_subtrees=self.config.read_only_subtrees,
                deny_patterns=self.config.deny_patterns,
            )
        return self._path_guard

    def __enter__(self) -> "RunContext":
        self.prepare()
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        if exc_type is not None:
            if isinstance(exc_val, RunnerSecurityError):
                self.status = RunStatus.ABORTED
            else:
                self.status = RunStatus.FAILED
        elif self.status == RunStatus.RUNNING:
            self.status = RunStatus.COMPLETED

        if self.config.auto_cleanup:
            self.cleanup()

    def prepare(self) -> None:
        """Initialize ephemeral sandbox and Git worktree."""
        if self.status != RunStatus.PENDING:
            raise LifecycleError(f"Cannot prepare run in state '{self.status}'", self.task_id)

        self.status = RunStatus.PREPARING
        try:
            # 1. Setup Sandbox Directory
            self.sandbox_path = self.runner.sandbox_mgr.setup_sandbox(self.task_id)

            # 2. Setup Worktree inside Sandbox
            wt_dest = self.sandbox_path / "worktree"
            self.worktree_path = self.runner.worktree_mgr.create_worktree(
                worktree_path=wt_dest,
                base_ref=self.config.base_ref,
                branch_name=self.config.branch_name,
                detach=self.config.detach,
            )

            # 3. Emit pre_run / pre_tool telemetry
            self.emit_telemetry("pre_tool", {
                "action": "prepare_workspace",
                "worktree": str(self.worktree_path),
                "base_ref": self.config.base_ref,
            })

            self.status = RunStatus.RUNNING

        except Exception as exc:
            self.status = RunStatus.FAILED
            self.cleanup()
            if isinstance(exc, (RunnerError, PathGuardError)):
                raise
            raise RunnerError(f"Failed to prepare run context: {exc}", self.task_id) from exc

    def execute_command(
        self,
        command: Union[str, List[str]],
        timeout: Optional[float] = None,
        cwd: Optional[Union[str, Path]] = None,
        env: Optional[Dict[str, str]] = None,
        validate_cwd: bool = True,
    ) -> RunResult:
        """Execute a command within the isolated worktree with PathGuard and telemetry enforcement."""
        if self.status != RunStatus.RUNNING:
            raise LifecycleError(f"Cannot execute command in state '{self.status}'", self.task_id)

        start_time = time.monotonic()
        timeout = timeout or self.config.timeout_seconds

        # 1. Resolve and Validate Working Directory
        exec_cwd = normalize_cross_platform_path(cwd) if cwd else self.worktree_path
        if not exec_cwd or not exec_cwd.exists():
            raise SandboxError("Working directory does not exist", self.task_id)

        if validate_cwd:
            try:
                self.path_guard.validate_path(exec_cwd, mode="r")
            except PathGuardError as exc:
                self._handle_security_violation(f"Working directory violates PathGuard: {exc}", path=exec_cwd)

        # 2. Prepare Environment with AGY_TASK_ID
        exec_env = os.environ.copy()
        exec_env["AGY_TASK_ID"] = self.task_id
        exec_env["TASK_ID"] = self.task_id
        exec_env["WORKSPACE_ROOT"] = str(self.worktree_path)
        if self.config.env:
            exec_env.update(self.config.env)
        if env:
            exec_env.update(env)

        # 3. Emit PreToolUse Telemetry
        cmd_str = " ".join(command) if isinstance(command, list) else command
        masked_cmd = mask_secrets(cmd_str)
        self.emit_telemetry("pre_tool", {"command": masked_cmd, "cwd": str(exec_cwd)})

        # 4. Execute Subprocess
        try:
            shell_mode = isinstance(command, str)
            self._active_process = subprocess.Popen(
                command,
                cwd=str(exec_cwd),
                env=exec_env,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                shell=shell_mode,
            )

            stdout, stderr = self._active_process.communicate(timeout=timeout)
            exit_code = self._active_process.returncode
            self._active_process = None

            # 5. Mask Secrets in Output
            stdout_masked = mask_secrets(stdout or "")
            stderr_masked = mask_secrets(stderr or "")

            duration = time.monotonic() - start_time

            # 6. Emit PostToolUse Telemetry
            self.emit_telemetry("post_tool", {
                "command": masked_cmd,
                "exit_code": exit_code,
                "duration_seconds": round(duration, 4),
            })

            return RunResult(
                task_id=self.task_id,
                status=self.status,
                exit_code=exit_code,
                stdout=stdout_masked,
                stderr=stderr_masked,
                worktree_path=self.worktree_path,
                sandbox_path=self.sandbox_path,
                duration_seconds=duration,
                events_emitted=list(self.events_emitted),
            )

        except subprocess.TimeoutExpired as exc:
            self._kill_process_tree(self._active_process)
            self._active_process = None
            duration = time.monotonic() - start_time
            self.status = RunStatus.FAILED
            self.emit_telemetry("post_tool", {"error": "TimeoutExpired", "duration": duration})
            raise RunnerTimeoutError(f"Command execution timed out after {timeout}s", self.task_id) from exc

        except Exception as exc:
            self._kill_process_tree(self._active_process)
            self._active_process = None
            duration = time.monotonic() - start_time
            self.status = RunStatus.FAILED
            self.emit_telemetry("post_tool", {"error": str(exc), "duration": duration})
            raise RunnerError(f"Command execution failed: {exc}", self.task_id) from exc

    def _kill_process_tree(self, proc: Optional[subprocess.Popen]) -> None:
        """Forcefully terminate process and child processes."""
        if not proc:
            return
        try:
            if sys.platform == "win32":
                subprocess.run(
                    ["taskkill", "/F", "/T", "/PID", str(proc.pid)],
                    capture_output=True,
                    check=False,
                )
            else:
                proc.kill()
        except Exception:
            pass

    def _handle_security_violation(self, reason: str, path: Optional[Union[str, Path]] = None) -> None:
        """Trigger emergency abort, append audit record, and raise RunnerSecurityError."""
        self.status = RunStatus.ABORTED
        if self._active_process:
            self._kill_process_tree(self._active_process)
            self._active_process = None

        # Write to vault/04-Machine/runs/audit.jsonl
        audit_file = self.runner.vault_root / "04-Machine" / "runs" / "audit.jsonl"
        audit_file.parent.mkdir(parents=True, exist_ok=True)
        audit_record = {
            "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            "severity": "crítica",
            "rule": "GOV-001/GOV-004",
            "task_id": self.task_id,
            "error_type": "RunnerSecurityError",
            "reason": reason,
            "path": str(path) if path else None,
        }
        try:
            with audit_file.open("a", encoding="utf-8") as f:
                f.write(json.dumps(audit_record, ensure_ascii=False) + "\n")
        except Exception as exc:
            sys.stderr.write(f"[audit_log_error] {exc}\n")

        self.emit_telemetry("session_stop", {"status": "aborted", "reason": reason})
        raise RunnerSecurityError(reason, task_id=self.task_id, violation_type="SecurityPolicy", path=path)

    def validate_path(self, path: Union[str, Path], mode: str = "r") -> Path:
        """Validate path through PathGuard with security violation interception."""
        try:
            return self.path_guard.validate_path(path, mode=mode)
        except PathGuardError as exc:
            self._handle_security_violation(str(exc), path=path)
            raise

    def emit_telemetry(self, event: str, payload: Optional[Dict[str, Any]] = None) -> bool:
        """Emit telemetry event and track in session event list."""
        payload = payload or {}
        ok = emit_telemetry_event(
            event=event,
            task_id=self.task_id,
            payload=payload,
            vault_dir=self.runner.vault_root,
            repo_root=self.runner.repo_root,
        )
        self.events_emitted.append({"event": event, "payload": payload, "ok": ok})
        return ok

    def cleanup(self) -> None:
        """Tear down worktree, delete ephemeral branch, and prune sandbox directory."""
        if self.status == RunStatus.CLEANED_UP:
            return

        # 1. Session Stop Telemetry
        self.emit_telemetry("session_stop", {"final_status": self.status.value})

        # 2. Worktree Teardown
        if self.worktree_path:
            try:
                self.runner.worktree_mgr.remove_worktree(
                    worktree_path=self.worktree_path,
                    branch_name=self.config.branch_name,
                    force=True,
                )
            except Exception as exc:
                logger.warning("Worktree cleanup error: %s", exc)
            self.worktree_path = None

        # 3. Sandbox Teardown
        if self.sandbox_path:
            try:
                self.runner.sandbox_mgr.cleanup_sandbox(self.sandbox_path, task_id=self.task_id)
            except Exception as exc:
                logger.warning("Sandbox cleanup error: %s", exc)
            self.sandbox_path = None

        self.status = RunStatus.CLEANED_UP


# ==============================================================================
# AgyRunner — Main Engine Entry Point
# ==============================================================================


class AgyRunner:
    """Ephemeral execution engine managing Git Worktrees, PathGuard enforcement,

    and lifecycle telemetry for Google Antigravity CLI (agy) tasks.
    """

    def __init__(
        self,
        repo_root: Optional[Union[str, Path]] = None,
        vault_root: Optional[Union[str, Path]] = None,
        allowed_roots: Optional[Sequence[Union[str, Path]]] = None,
        read_only_subtrees: Optional[Sequence[str]] = None,
        deny_patterns: Optional[Sequence[str]] = None,
    ) -> None:
        self.repo_root = (
            normalize_cross_platform_path(repo_root) if repo_root else _detect_repo_root()
        )
        self.vault_root = (
            normalize_cross_platform_path(vault_root)
            if vault_root
            else (self.repo_root / "vault").resolve()
        )
        self.default_allowed_roots = list(allowed_roots) if allowed_roots else None
        self.default_read_only = list(read_only_subtrees) if read_only_subtrees else None
        self.default_deny_patterns = list(deny_patterns) if deny_patterns else None

        self.worktree_mgr = WorktreeManager(self.repo_root)
        self.sandbox_mgr = SandboxManager(self.vault_root / "04-Machine" / "scratch" / "sandboxes")

    def get_path_guard(
        self,
        extra_roots: Optional[Sequence[Union[str, Path]]] = None,
        allowed_roots: Optional[Sequence[Union[str, Path]]] = None,
        read_only_subtrees: Optional[Sequence[str]] = None,
        deny_patterns: Optional[Sequence[str]] = None,
    ) -> PathGuard:
        """Construct a configured PathGuard instance for current execution context."""
        roots: List[Union[str, Path]] = []
        if allowed_roots:
            roots.extend(allowed_roots)
        elif self.default_allowed_roots:
            roots.extend(self.default_allowed_roots)
        else:
            # Safe defaults: vault, repo_root
            roots.extend([self.vault_root, self.repo_root])

        if extra_roots:
            roots.extend(extra_roots)

        ro = read_only_subtrees or self.default_read_only or list(DEFAULT_READ_ONLY_SUBTREES)
        deny = deny_patterns or self.default_deny_patterns or list(DEFAULT_DENY_PATTERNS)

        return PathGuard(
            base_dir=self.repo_root,
            allowed_roots=roots,
            read_only_subtrees=ro,
            deny_patterns=deny,
        )

    def create_run(self, config: Optional[RunConfig] = None, **kwargs: Any) -> RunContext:
        """Create and return a new RunContext."""
        if config is None:
            if "repo_path" not in kwargs:
                kwargs["repo_path"] = self.repo_root
            if "vault_dir" not in kwargs:
                kwargs["vault_dir"] = self.vault_root
            if "task_id" not in kwargs:
                kwargs["task_id"] = f"run_{uuid.uuid4().hex[:12]}"
            config = RunConfig(**kwargs)
        return RunContext(self, config)

    def run(
        self,
        command: Union[str, List[str]],
        config: Optional[RunConfig] = None,
        **kwargs: Any,
    ) -> RunResult:
        """Convenience method to execute a command end-to-end inside an isolated run."""
        with self.create_run(config, **kwargs) as ctx:
            result = ctx.execute_command(command)
            result.status = RunStatus.COMPLETED
            return result

    def run_agy(
        self,
        prompt: str,
        config: Optional[RunConfig] = None,
        extra_args: Optional[List[str]] = None,
        **kwargs: Any,
    ) -> RunResult:
        """Execute Google Antigravity CLI (agy) inside isolated worktree with stream-json."""
        cmd = ["agy", "--output-format", "stream-json"]
        if extra_args:
            cmd.extend(extra_args)
        cmd.append(prompt)
        return self.run(cmd, config=config, **kwargs)


# Re-exports for convenience
__all__ = [
    "AgyRunner",
    "LifecycleError",
    "RunConfig",
    "RunContext",
    "RunResult",
    "RunStatus",
    "RunnerError",
    "RunnerSecurityError",
    "RunnerTimeoutError",
    "SandboxError",
    "SandboxManager",
    "WorktreeError",
    "WorktreeManager",
    "emit_telemetry_event",
    "normalize_cross_platform_path",
    "safe_rmtree",
]
