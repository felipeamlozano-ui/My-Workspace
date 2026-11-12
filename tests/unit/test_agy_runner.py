"""
tests/unit/test_agy_runner.py — Comprehensive unit and integration test suite for AgyRunner.

Tests:
1. Cross-platform path normalization (Linux/WSL2 and Windows).
2. Safe directory removal with Windows read-only file handling.
3. WorktreeManager: isolated Git worktree creation, branch management, and clean teardown.
4. SandboxManager: ephemeral directory setup and complete deletion.
5. Telemetry emission: pre_tool, post_tool, session_stop events recorded in events.jsonl.
6. AgyRunner & RunContext lifecycle: PENDING -> PREPARING -> RUNNING -> COMPLETED / ABORTED -> CLEANED_UP.
7. Secret masking: tokens and keys masked in command outputs.
8. PathGuard integration: containment enforcement, traversal blocking, and read-only subtree protection.
9. Security abort and audit logging in vault/04-Machine/runs/audit.jsonl upon violation.
10. Timeout enforcement and process cleanup.
"""

from __future__ import annotations

import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

# Ensure agentos_core is importable
REPO_ROOT = Path(__file__).resolve().parent.parent.parent
CORE_DIR = REPO_ROOT / "core"
if str(CORE_DIR) not in sys.path:
    sys.path.insert(0, str(CORE_DIR))
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from agentos_core.policy.path_guard import (
    PathGuard,
    PathGuardError,
    ReadOnlyViolationError,
)
from agentos_core.runner.agy_runner import (
    AgyRunner,
    LifecycleError,
    RunConfig,
    RunContext,
    RunResult,
    RunStatus,
    RunnerError,
    RunnerSecurityError,
    RunnerTimeoutError,
    SandboxError,
    SandboxManager,
    WorktreeError,
    WorktreeManager,
    emit_telemetry_event,
    normalize_cross_platform_path,
    safe_rmtree,
)


class TestCrossPlatformAndUtils(unittest.TestCase):
    """Test path normalization and filesystem utility functions."""

    def test_normalize_wsl_to_windows_path(self):
        wsl_path = "/mnt/c/Users/Felipe/agentic-os"
        norm = normalize_cross_platform_path(wsl_path)
        if sys.platform == "win32":
            self.assertTrue(str(norm).startswith("C:"), f"Expected C: prefix, got {norm}")
        else:
            self.assertTrue(str(norm).startswith("/mnt/c"), f"Expected /mnt/c, got {norm}")

    def test_normalize_windows_to_posix_path(self):
        win_path = "C:\\Users\\Felipe\\agentic-os"
        norm = normalize_cross_platform_path(win_path)
        self.assertIsNotNone(norm)

    def test_safe_rmtree_read_only_handling(self):
        temp_dir = Path(tempfile.mkdtemp(prefix="test_rmtree_"))
        ro_file = temp_dir / "readonly.txt"
        ro_file.write_text("protected content", encoding="utf-8")
        # Make read-only
        ro_file.chmod(stat.S_IREAD)

        self.assertTrue(temp_dir.exists())
        safe_rmtree(temp_dir)
        self.assertFalse(temp_dir.exists(), "Directory with read-only file must be removed cleanly")

    def test_safe_rmtree_non_existent(self):
        # Should not raise exception
        safe_rmtree(Path("/non/existent/path/12345"))


class TestWorktreeManager(unittest.TestCase):
    """Test Git worktree creation, tracking, and removal."""

    def setUp(self):
        self.test_root = Path(tempfile.mkdtemp(prefix="test_wt_repo_"))
        # Initialize a temporary git repository for testing
        subprocess.run(["git", "init", str(self.test_root)], check=True, capture_output=True)
        subprocess.run(["git", "-C", str(self.test_root), "config", "user.name", "TestUser"], check=True)
        subprocess.run(["git", "-C", str(self.test_root), "config", "user.email", "test@example.com"], check=True)
        # Create initial commit
        readme = self.test_root / "README.md"
        readme.write_text("# Test Repo\n", encoding="utf-8")
        subprocess.run(["git", "-C", str(self.test_root), "add", "README.md"], check=True)
        subprocess.run(["git", "-C", str(self.test_root), "commit", "-m", "Initial commit"], check=True)

        self.wt_manager = WorktreeManager(self.test_root)

    def tearDown(self):
        safe_rmtree(self.test_root)

    def test_create_and_remove_worktree_with_branch(self):
        wt_dest = self.test_root / "sandbox" / "worktree_01"
        branch_name = "agent-run/test-task-01"

        created_path = self.wt_manager.create_worktree(
            worktree_path=wt_dest,
            branch_name=branch_name,
            base_ref="HEAD",
        )
        self.assertTrue(created_path.exists())
        self.assertTrue((created_path / "README.md").exists())
        self.assertTrue(self.wt_manager.is_worktree(created_path))

        # Teardown
        self.wt_manager.remove_worktree(created_path, branch_name=branch_name)
        self.assertFalse(created_path.exists())
        self.assertFalse(self.wt_manager.is_worktree(created_path))

    def test_create_worktree_detached(self):
        wt_dest = self.test_root / "sandbox" / "worktree_detach"
        created_path = self.wt_manager.create_worktree(
            worktree_path=wt_dest,
            detach=True,
            base_ref="HEAD",
        )
        self.assertTrue(created_path.exists())
        self.assertTrue((created_path / "README.md").exists())

        self.wt_manager.remove_worktree(created_path)
        self.assertFalse(created_path.exists())

    def test_invalid_repo_raises_error(self):
        fake_dir = self.test_root / "not_a_repo"
        fake_dir.mkdir()
        with self.assertRaises(WorktreeError):
            WorktreeManager(fake_dir)


class TestSandboxManager(unittest.TestCase):
    """Test ephemeral sandbox setup and cleanup."""

    def setUp(self):
        self.base_dir = Path(tempfile.mkdtemp(prefix="test_sb_base_"))
        self.sb_manager = SandboxManager(self.base_dir)

    def tearDown(self):
        safe_rmtree(self.base_dir)

    def test_setup_and_cleanup_sandbox(self):
        task_id = "task_20261112_sandbox_test"
        sb_path = self.sb_manager.setup_sandbox(task_id)
        self.assertTrue(sb_path.exists())
        self.assertTrue(sb_path.is_dir())

        # Write dummy files inside
        (sb_path / "test.txt").write_text("ephemeral data", encoding="utf-8")

        self.sb_manager.cleanup_sandbox(sb_path, task_id=task_id)
        self.assertFalse(sb_path.exists(), "Sandbox must be completely removed")


class TestTelemetryEmission(unittest.TestCase):
    """Test telemetry hook invocation and event logging."""

    def setUp(self):
        self.temp_vault = Path(tempfile.mkdtemp(prefix="test_vault_telem_"))
        (self.temp_vault / "04-Machine" / "runs").mkdir(parents=True, exist_ok=True)

    def tearDown(self):
        safe_rmtree(self.temp_vault)

    def test_emit_telemetry_creates_events_file(self):
        task_id = "task_telem_test_01"
        ok = emit_telemetry_event(
            event="pre_tool",
            task_id=task_id,
            payload={"tool": "pytest", "arg": "tests/"},
            vault_dir=self.temp_vault,
            repo_root=REPO_ROOT,
        )
        self.assertTrue(ok)

        events_file = self.temp_vault / "04-Machine" / "runs" / task_id / "events.jsonl"
        self.assertTrue(events_file.exists())

        lines = events_file.read_text(encoding="utf-8").strip().splitlines()
        self.assertEqual(len(lines), 1)
        record = json.loads(lines[0])
        self.assertEqual(record["event"], "pre_tool")
        self.assertEqual(record["task_id"], task_id)
        self.assertEqual(record["payload"]["tool"], "pytest")


class TestAgyRunnerLifecycle(unittest.TestCase):
    """Test complete AgyRunner run lifecycle, workspace isolation, and security controls."""

    def setUp(self):
        self.test_root = Path(tempfile.mkdtemp(prefix="test_agy_runner_"))
        # Setup git repo
        subprocess.run(["git", "init", str(self.test_root)], check=True, capture_output=True)
        subprocess.run(["git", "-C", str(self.test_root), "config", "user.name", "TestUser"], check=True)
        subprocess.run(["git", "-C", str(self.test_root), "config", "user.email", "test@example.com"], check=True)
        
        # Setup vault layout inside test_root
        self.vault_dir = self.test_root / "vault"
        (self.vault_dir / "00-Meta").mkdir(parents=True, exist_ok=True)
        (self.vault_dir / "01-Projects").mkdir(parents=True, exist_ok=True)
        (self.vault_dir / "04-Machine" / "runs").mkdir(parents=True, exist_ok=True)
        (self.vault_dir / "04-Machine" / "scratch").mkdir(parents=True, exist_ok=True)

        (self.vault_dir / "00-Meta" / "hub.md").write_text("# Knowledge Hub\n", encoding="utf-8")
        (self.test_root / "app.py").write_text("print('Production App')\n", encoding="utf-8")

        subprocess.run(["git", "-C", str(self.test_root), "add", "."], check=True)
        subprocess.run(["git", "-C", str(self.test_root), "commit", "-m", "Initial commit"], check=True)

        self.runner = AgyRunner(
            repo_root=self.test_root,
            vault_root=self.vault_dir,
            read_only_subtrees=["00-Meta", "01-Projects"],
        )

    def tearDown(self):
        safe_rmtree(self.test_root)

    def test_run_context_normal_execution_and_cleanup(self):
        task_id = "task_exec_success_01"
        config = RunConfig(
            task_id=task_id,
            repo_path=self.test_root,
            vault_dir=self.vault_dir,
            auto_cleanup=True,
        )

        with self.runner.create_run(config) as run:
            self.assertEqual(run.status, RunStatus.RUNNING)
            self.assertIsNotNone(run.worktree_path)
            self.assertTrue(run.worktree_path.exists())

            # Verify files are isolated in worktree
            wt_app = run.worktree_path / "app.py"
            self.assertTrue(wt_app.exists())

            # Execute python command
            res = run.execute_command([sys.executable, "-c", "print('hello from isolated worktree')"])
            self.assertEqual(res.exit_code, 0)
            self.assertIn("hello from isolated worktree", res.stdout)

        # After exiting context manager, auto_cleanup must have cleaned up
        self.assertEqual(run.status, RunStatus.CLEANED_UP)
        self.assertFalse(run.worktree_path.exists() if run.worktree_path else False)

        # Check telemetry events recorded
        events_file = self.vault_dir / "04-Machine" / "runs" / task_id / "events.jsonl"
        self.assertTrue(events_file.exists())
        events = [json.loads(line) for line in events_file.read_text(encoding="utf-8").strip().splitlines()]
        event_names = [e["event"] for e in events]
        self.assertIn("pre_tool", event_names)
        self.assertIn("post_tool", event_names)
        self.assertIn("session_stop", event_names)

    def test_worktree_workspace_isolation(self):
        """Modifications in the worktree must NOT affect the base repo."""
        task_id = "task_isolation_check"
        config = RunConfig(task_id=task_id, repo_path=self.test_root, vault_dir=self.vault_dir, auto_cleanup=False)

        run = self.runner.create_run(config)
        run.prepare()

        try:
            wt_app = run.worktree_path / "app.py"
            wt_app.write_text("print('Mutated in Worktree')\n", encoding="utf-8")

            # Main repo must remain untouched
            orig_app = self.test_root / "app.py"
            self.assertEqual(orig_app.read_text(encoding="utf-8"), "print('Production App')\n")
        finally:
            run.cleanup()

    def test_secret_masking_in_execution_output(self):
        """Tokens and sensitive credentials must be masked with [REDACTED]."""
        task_id = "task_secret_mask_01"
        config = RunConfig(task_id=task_id, repo_path=self.test_root, vault_dir=self.vault_dir)

        secret_token = "sk-proj-abcdef1234567890abcdef"
        with self.runner.create_run(config) as run:
            res = run.execute_command([sys.executable, "-c", f"print('Key: {secret_token}')"])
            self.assertEqual(res.exit_code, 0)
            self.assertNotIn(secret_token, res.stdout)
            self.assertIn("[REDACTED]", res.stdout)

    def test_pathguard_containment_and_security_abort(self):
        """Access outside allowed roots must trigger emergency abort and audit log."""
        task_id = "task_security_violation_01"
        config = RunConfig(task_id=task_id, repo_path=self.test_root, vault_dir=self.vault_dir)

        with self.runner.create_run(config) as run:
            # Attempt to validate an illegal path (e.g. traversal outside allowed roots)
            with self.assertRaises(RunnerSecurityError):
                run.validate_path("/etc/shadow", mode="r")

            self.assertEqual(run.status, RunStatus.ABORTED)

        # Verify audit.jsonl was written with severity "crítica"
        audit_file = self.vault_dir / "04-Machine" / "runs" / "audit.jsonl"
        self.assertTrue(audit_file.exists())
        audit_records = [json.loads(line) for line in audit_file.read_text(encoding="utf-8").strip().splitlines()]
        found = any(r["task_id"] == task_id and r["severity"] == "crítica" for r in audit_records)
        self.assertTrue(found, "Audit record with severity 'crítica' must be recorded")

    def test_pathguard_read_only_subtree_violation(self):
        """Attempting to write to read-only subtree must trigger security abort."""
        task_id = "task_readonly_violation_01"
        config = RunConfig(task_id=task_id, repo_path=self.test_root, vault_dir=self.vault_dir)

        with self.runner.create_run(config) as run:
            target_ro = self.vault_dir / "00-Meta" / "malicious.md"
            with self.assertRaises(RunnerSecurityError):
                run.validate_path(target_ro, mode="w")

            self.assertEqual(run.status, RunStatus.ABORTED)

    def test_execution_timeout(self):
        """Commands exceeding timeout must raise RunnerTimeoutError and kill process."""
        task_id = "task_timeout_01"
        config = RunConfig(
            task_id=task_id,
            repo_path=self.test_root,
            vault_dir=self.vault_dir,
            timeout_seconds=1.0,
        )

        with self.runner.create_run(config) as run:
            with self.assertRaises(RunnerTimeoutError):
                run.execute_command(
                    [sys.executable, "-c", "import time; time.sleep(5.0)"],
                    timeout=1.0,
                )

    def test_runner_run_convenience_method(self):
        """Convenience AgyRunner.run method executes end-to-end and cleans up."""
        task_id = "task_convenience_01"
        res = self.runner.run(
            [sys.executable, "-c", "print('convenience executed')"],
            task_id=task_id,
            repo_path=self.test_root,
            vault_dir=self.vault_dir,
        )
        self.assertTrue(res.is_success)
        self.assertIn("convenience executed", res.stdout)
        self.assertEqual(res.status, RunStatus.COMPLETED)

    def test_lifecycle_illegal_state_transition(self):
        """Preparing an already active run must raise LifecycleError."""
        task_id = "task_lifecycle_error_01"
        config = RunConfig(task_id=task_id, repo_path=self.test_root, vault_dir=self.vault_dir)

        run = self.runner.create_run(config)
        run.prepare()
        try:
            with self.assertRaises(LifecycleError):
                run.prepare()
        finally:
            run.cleanup()

    def test_pathguard_denied_pattern_blocking(self):
        """Access to credential files (.env, id_rsa, .ssh) must be blocked and trigger security abort."""
        task_id = "task_denied_pattern_01"
        config = RunConfig(task_id=task_id, repo_path=self.test_root, vault_dir=self.vault_dir)

        with self.runner.create_run(config) as run:
            secret_file = run.worktree_path / ".env"
            with self.assertRaises(RunnerSecurityError):
                run.validate_path(secret_file, mode="r")

            self.assertEqual(run.status, RunStatus.ABORTED)


if __name__ == "__main__":
    unittest.main()
