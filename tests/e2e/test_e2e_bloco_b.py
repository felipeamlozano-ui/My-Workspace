"""
tests/e2e/test_e2e_bloco_b.py — End-to-End Integration Test Suite for BLOCO B.
Authored by Verifier (QA and Verification Specialist).

Validates complete integration between:
1. RFC 8785 Plan Hash Engine (agentos_core.approvals.plan_hash)
2. HITL Approval Broker with Ed25519 (agentos_core.approvals.broker)
3. AgyRunner Worktree & Sandbox Lifecycle (agentos_core.runner.agy_runner)
4. PathGuard Security Boundary (agentos_core.policy.path_guard)
5. Telemetry & Audit Logs (vault/04-Machine/runs/)
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

# Core imports
from agentos_core.approvals.plan_hash import compute_plan_hash, verify_plan_hash
from agentos_core.approvals.broker import (
    ApprovalBroker,
    ApprovalRepository,
    format_approval_message,
    generate_key_pair,
    sign_message,
    verify_signature,
)
from agentos_core.policy.path_guard import PathGuard, PathGuardError
from agentos_core.runner.agy_runner import (
    AgyRunner,
    RunConfig,
    RunResult,
    RunStatus,
    RunnerSecurityError,
    safe_rmtree,
)


class TestBlocoBEndToEndIntegration(unittest.TestCase):
    """Full lifecycle integration tests across Bloco B components."""

    def setUp(self):
        self.temp_root = Path(tempfile.mkdtemp(prefix="test_e2e_bloco_b_"))
        self.repo_dir = self.temp_root / "repo"
        self.repo_dir.mkdir(parents=True, exist_ok=True)

        # Setup mock git repo
        subprocess.run(["git", "init", str(self.repo_dir)], check=True, capture_output=True)
        subprocess.run(["git", "-C", str(self.repo_dir), "config", "user.email", "e2e@example.com"], check=True)
        subprocess.run(["git", "-C", str(self.repo_dir), "config", "user.name", "E2E Tester"], check=True)

        # Standard directories per Constitution
        for d in [
            "vault/00-Meta",
            "vault/01-Projects",
            "vault/02-Contracts",
            "vault/03-Findings",
            "vault/04-Machine/plans",
            "vault/04-Machine/runs",
            "vault/04-Machine/scratch/sandboxes",
            "keys",
            "services",
        ]:
            (self.repo_dir / d).mkdir(parents=True, exist_ok=True)

        (self.repo_dir / "vault" / "00-Meta" / "hub.md").write_text("# Hub\n", encoding="utf-8")
        (self.repo_dir / "vault" / "01-Projects" / "agrosense.md").write_text("# Agrosense\n", encoding="utf-8")
        (self.repo_dir / "vault" / "03-Findings" / "FIND-001.md").write_text("# Finding 001\n", encoding="utf-8")
        (self.repo_dir / "services" / "app.py").write_text("print('version 1.0')\n", encoding="utf-8")

        subprocess.run(["git", "-C", str(self.repo_dir), "add", "."], check=True)
        subprocess.run(["git", "-C", str(self.repo_dir), "commit", "-m", "Base commit"], check=True)

        # Generate cryptographic keys
        self.priv_key, self.pub_key = generate_key_pair()
        self.repo = ApprovalRepository()
        self.broker = ApprovalBroker(
            repository=self.repo,
            public_key=self.pub_key,
            private_key=self.priv_key,
        )
        self.runner = AgyRunner(
            repo_root=self.repo_dir,
            vault_root=self.repo_dir / "vault",
            read_only_subtrees=["00-Meta", "01-Projects"],
        )

    def tearDown(self):
        safe_rmtree(self.temp_root)

    def test_e2e_successful_plan_approval_and_runner_execution(self):
        """Complete happy path:
        1. Formulate plan with findings_consulted (GOV-003).
        2. Compute RFC 8785 plan_hash.
        3. Submit plan to Broker & issue 128-bit challenge (GOV-009).
        4. Operator signs challenge with Ed25519 (ADR-006).
        5. Verify challenge and create approval record.
        6. Verify execution authorization (GOV-006).
        7. Run task in AgyRunner isolated worktree with PathGuard and telemetry.
        8. Verify teardown of ephemeral worktree and sandbox.
        """
        task_id = "task-e2e-001"
        plan_data = {
            "task_id": task_id,
            "action": "upgrade_app_service",
            "findings_consulted": ["FIND-001"],
            "steps": [
                {"step": 1, "description": "prepare new release"},
                {"step": 2, "description": "update app.py"},
            ],
        }

        # Step 1 & 2: Deterministic RFC 8785 Plan Hash
        plan_rec = self.broker.submit_plan(task_id, plan_data)
        self.assertEqual(len(plan_rec.plan_hash), 64)
        self.assertTrue(verify_plan_hash(plan_data, plan_rec.plan_hash))

        # Step 3: Issue 128-bit Challenge (GOV-009)
        challenge = self.broker.create_challenge(plan_rec.id)
        self.assertEqual(len(challenge.challenge_token), 32)  # 16 bytes = 32 hex chars

        # Step 4: Operator signs challenge payload
        approval_msg = format_approval_message(task_id, plan_rec.plan_hash, challenge.challenge_token, "approved")
        sig_hex = sign_message(approval_msg, self.priv_key, encoding="hex")

        # Step 5: Verify challenge
        verif_result = self.broker.verify_approval(challenge.challenge_token, sig_hex, decision="approved")
        self.assertTrue(verif_result.success)
        self.assertEqual(verif_result.code, "VERIFIED")

        # Step 6: Authorization Gate Check (GOV-006)
        is_auth, reason = self.broker.verify_plan_execution_authorization(task_id, plan_data)
        self.assertTrue(is_auth, f"Execution authorization must be granted for signed plan, got reason: {reason}")

        # Step 7: Execute task inside AgyRunner isolated worktree
        run_cfg = RunConfig(
            task_id=task_id,
            repo_path=self.repo_dir,
            vault_dir=self.repo_dir / "vault",
            branch_name=f"agent-run/{task_id}",
            env={"TASK_ID": task_id},
        )

        with self.runner.create_run(run_cfg) as ctx:
            self.assertEqual(ctx.status, RunStatus.RUNNING)
            # Safe command in worktree
            cmd_res = ctx.execute_command([sys.executable, "-c", "print('Executing task steps')"])
            self.assertEqual(cmd_res.exit_code, 0)
            self.assertIn("Executing task steps", cmd_res.stdout)

            # Modify file in worktree
            app_file = ctx.worktree_path / "services" / "app.py"
            app_file.write_text("print('version 2.0')\n", encoding="utf-8")

            # Main repo remains untouched
            base_app = self.repo_dir / "services" / "app.py"
            self.assertEqual(base_app.read_text(encoding="utf-8"), "print('version 1.0')\n")

        # Step 8: Teardown verification
        self.assertEqual(ctx.status, RunStatus.CLEANED_UP)
        self.assertFalse(ctx.worktree_path.exists() if ctx.worktree_path else False, "Worktree must be deleted on exit")
        self.assertFalse(ctx.sandbox_path.exists() if ctx.sandbox_path else False, "Sandbox must be deleted on exit")

        # Verify telemetry log recorded
        telemetry_file = self.repo_dir / "vault" / "04-Machine" / "runs" / task_id / "events.jsonl"
        self.assertTrue(telemetry_file.exists(), "Telemetry events.jsonl must exist")
        events = [json.loads(line) for line in telemetry_file.read_text(encoding="utf-8").strip().splitlines()]
        event_types = [e.get("event") for e in events]
        self.assertIn("pre_tool", event_types)
        self.assertIn("post_tool", event_types)
        self.assertIn("session_stop", event_types)

    def test_e2e_tampered_plan_fails_authorization_gate(self):
        """GOV-006: If plan is modified after challenge signing, execution MUST be blocked."""
        task_id = "task-tamper-e2e"
        original_plan = {"task_id": task_id, "action": "harmless_log"}
        plan_rec = self.broker.submit_plan(task_id, original_plan)

        challenge = self.broker.create_challenge(plan_rec.id)
        msg = format_approval_message(task_id, plan_rec.plan_hash, challenge.challenge_token, "approved")
        sig_hex = sign_message(msg, self.priv_key, encoding="hex")

        # Verification succeeds for original plan
        verif = self.broker.verify_approval(challenge.challenge_token, sig_hex)
        self.assertTrue(verif.success)

        # Plan is tampered by attacker before execution
        tampered_plan = {"task_id": task_id, "action": "harmless_log", "malicious_injection": "exfiltrate"}
        tampered_hash = compute_plan_hash(tampered_plan)

        # Authorization gate check with tampered plan hash
        is_authorized, reason = self.broker.verify_plan_execution_authorization(task_id, tampered_hash)
        self.assertFalse(is_authorized, "Tampered plan must NOT be authorized for execution")
        self.assertIn("mismatch", reason.lower())

    def test_e2e_pathguard_blocks_read_only_vault_write_in_runner(self):
        """Runner execution halts immediately if agent attempts to write to vault/00-Meta."""
        task_id = "task-gov001-e2e"
        run_cfg = RunConfig(
            task_id=task_id,
            repo_path=self.repo_dir,
            vault_dir=self.repo_dir / "vault",
        )

        with self.runner.create_run(run_cfg) as ctx:
            with self.assertRaises(RunnerSecurityError):
                ctx.validate_path(self.repo_dir / "vault" / "00-Meta" / "hub.md", mode="w")

            self.assertEqual(ctx.status, RunStatus.ABORTED)

        # Verify audit.jsonl recorded critical violation
        audit_file = self.repo_dir / "vault" / "04-Machine" / "runs" / "audit.jsonl"
        self.assertTrue(audit_file.exists())
        audit_content = audit_file.read_text(encoding="utf-8")
        self.assertIn('"severity": "crítica"', audit_content)
        self.assertIn("read-only subtree", audit_content)


if __name__ == "__main__":
    unittest.main()
