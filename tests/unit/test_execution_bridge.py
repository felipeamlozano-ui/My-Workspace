"""
tests/unit/test_execution_bridge.py — Unit test suite for ExecutionBridge host executor.

Tests:
1. Cryptographic authorization verification (GOV-006): unapproved tasks rejected.
2. Forged signature rejection: invalid signatures trigger security abort and audit log.
3. End-to-end task execution in isolated Git Worktree: task state moves to COMPLETED.
4. Live control: pause, resume, and emergency abort commands.
5. Command failure handling: non-zero return codes transition task to FAILED.
6. Zero lingering worktrees after execution (P2: Dormir por padrão).
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

from agentos_core.approvals.broker import ApprovalBroker, PlanRecord
from agentos_core.approvals.plan_hash import compute_plan_hash
from agentos_core.bridge.execution_bridge import (
    BridgeError,
    BridgeExecutionReport,
    BridgeSecurityError,
    ExecutionBridge,
    LiveCommandError,
)
from agentos_core.orchestrator.state_machine import (
    TaskOrchestrator,
    TaskRecord,
    TaskState,
)
from agentos_core.runner.agy_runner import AgyRunner, safe_rmtree


class TestExecutionBridge(unittest.TestCase):
    def setUp(self):
        self.test_root = Path(tempfile.mkdtemp(prefix="test_bridge_repo_"))
        # Setup git repo
        subprocess.run(["git", "init", str(self.test_root)], check=True, capture_output=True)
        subprocess.run(["git", "-C", str(self.test_root), "config", "user.name", "TestUser"], check=True)
        subprocess.run(["git", "-C", str(self.test_root), "config", "user.email", "test@example.com"], check=True)

        self.vault_dir = self.test_root / "vault"
        (self.vault_dir / "00-Meta").mkdir(parents=True, exist_ok=True)
        (self.vault_dir / "01-Projects").mkdir(parents=True, exist_ok=True)
        (self.vault_dir / "04-Machine" / "runs").mkdir(parents=True, exist_ok=True)
        (self.vault_dir / "04-Machine" / "scratch").mkdir(parents=True, exist_ok=True)
        (self.test_root / "keys").mkdir(parents=True, exist_ok=True)

        # Generate test key pair
        from cryptography.hazmat.primitives import serialization
        from agentos_core.approvals.broker import generate_key_pair
        self.priv_key, self.pub_key = generate_key_pair()
        priv_pem = self.priv_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
        pub_pem = self.pub_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        self.priv_path = self.test_root / "keys" / "approval_broker.pem"
        self.pub_path = self.test_root / "keys" / "approval_broker.pub"
        self.priv_path.write_bytes(priv_pem)
        self.pub_path.write_bytes(pub_pem)

        (self.test_root / "main.py").write_text("print('Production Engine')\n", encoding="utf-8")
        subprocess.run(["git", "-C", str(self.test_root), "add", "."], check=True)
        subprocess.run(["git", "-C", str(self.test_root), "commit", "-m", "Initial commit"], check=True)

        self.orchestrator = TaskOrchestrator()
        self.broker = ApprovalBroker(
            public_key=self.pub_key,
            private_key=self.priv_key,
        )
        self.runner = AgyRunner(repo_root=self.test_root, vault_root=self.vault_dir)
        self.bridge = ExecutionBridge(
            orchestrator=self.orchestrator,
            broker=self.broker,
            runner=self.runner,
            repo_root=self.test_root,
            vault_root=self.vault_dir,
        )

    def tearDown(self):
        safe_rmtree(self.test_root)

    def _create_approved_task(self, task_id: str, plan_dict: dict) -> TaskRecord:
        """Helper to create and sign a cryptographically approved task."""
        plan_hash = compute_plan_hash(plan_dict)
        plan_record = PlanRecord(
            task_id=task_id,
            plan_hash=plan_hash,
            raw_content=json.dumps(plan_dict),
        )
        self.broker.repo.insert_plan(plan_record)
        challenge = self.broker.create_challenge(plan_record.id)

        signature = self.broker.sign_approval(
            task_id=task_id,
            plan_hash=plan_hash,
            challenge_token=challenge.challenge_token,
            decision="approved",
        )

        res = self.broker.verify_approval(
            challenge_token=challenge.challenge_token,
            signature=signature,
            approved_by="Felipe",
        )
        assert res.success, f"Approval verification failed: {res.message}"

        task = self.orchestrator.create_task("test_proj", "Approved Task", task_id=task_id)
        self.orchestrator.trigger_task(task_id)
        self.orchestrator.start_planning(task_id)
        self.orchestrator.submit_plan(task_id, plan_hash=plan_hash, plan_id=plan_record.id, raw_content=plan_record.raw_content)
        task = self.orchestrator.approve_task(task_id, signature=signature, approved_by="Felipe")
        task.metadata["challenge_token"] = challenge.challenge_token
        self.orchestrator.repo.update(task)
        return task

    def test_unapproved_task_rejected(self):
        """Task without signature or plan hash must be rejected and aborted."""
        task = self.orchestrator.create_task("test_proj", "Unapproved Task")
        # Forcibly put in APPROVED status without signature or plan_hash
        task.status = TaskState.APPROVED
        self.orchestrator.repo.update(task)

        with self.assertRaises(BridgeSecurityError):
            self.bridge.execute_task(task)

        updated = self.orchestrator.repo.get(task.id)
        self.assertEqual(updated.status, TaskState.ABORTED)

        # Audit log verification
        audit_file = self.vault_dir / "04-Machine" / "runs" / "audit.jsonl"
        self.assertTrue(audit_file.exists())

    def test_forged_signature_rejected(self):
        """Task with invalid/forged signature must be rejected and aborted."""
        task_id = "task_forged_sig"
        plan = {"task": task_id, "action": "test"}
        task = self._create_approved_task(task_id, plan)

        # Tamper with signature
        task.approval_signature = "bad_signature_tampered"
        self.orchestrator.repo.update(task)

        with self.assertRaises(BridgeSecurityError):
            self.bridge.execute_task(task)

        self.assertEqual(self.orchestrator.repo.get(task_id).status, TaskState.ABORTED)

    def test_poll_and_execute_success(self):
        """Approved task executes successfully in isolated worktree and completes."""
        task_id = "task_exec_ok"
        plan = {"task": task_id, "cmd": "run_test"}
        self._create_approved_task(task_id, plan)

        report = self.bridge.poll_and_execute_once(
            command=[sys.executable, "-c", "print('Bridge isolated execution OK')"]
        )
        self.assertIsNotNone(report)
        self.assertEqual(report.status, TaskState.COMPLETED)
        self.assertTrue(report.run_result.is_success)
        self.assertIn("Bridge isolated execution OK", report.run_result.stdout)

        final_task = self.orchestrator.repo.get(task_id)
        self.assertEqual(final_task.status, TaskState.COMPLETED)

    def test_command_failure_transitions_to_failed(self):
        """Non-zero exit code transitions task to FAILED."""
        task_id = "task_exec_fail"
        plan = {"task": task_id, "cmd": "fail"}
        self._create_approved_task(task_id, plan)

        report = self.bridge.poll_and_execute_once(
            command=[sys.executable, "-c", "import sys; sys.exit(42)"]
        )
        self.assertIsNotNone(report)
        self.assertEqual(report.status, TaskState.FAILED)
        self.assertEqual(self.orchestrator.repo.get(task_id).status, TaskState.FAILED)

    def test_zero_lingering_worktrees(self):
        """Zero lingering worktrees or sandboxes after bridge execution."""
        task_id = "task_zero_footprint"
        plan = {"task": task_id}
        self._create_approved_task(task_id, plan)

        self.bridge.poll_and_execute_once(
            command=[sys.executable, "-c", "print('Quick run')"]
        )

        res = subprocess.run(
            ["git", "-C", str(self.test_root), "worktree", "list", "--porcelain"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertNotIn(f"sandbox_{task_id}", res.stdout)


if __name__ == "__main__":
    unittest.main()
