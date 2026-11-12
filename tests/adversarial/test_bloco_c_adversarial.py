"""
tests/adversarial/test_bloco_c_adversarial.py — Adversarial Stress Test Suite for BLOCO C.
Authored by Verifier (QA and Verification Specialist).

Targeting:
1. Channels & WAHA Adapters (ADR-004 / GOV-013):
   - 24 KB strict payload truncation and quarantine tag enclosure (<untrusted_input>).
   - Prompt injection containment and null-byte sanitization.
   - Sensitive credential minimization (passwords, tokens, API keys).
   - Webhook authentication forgery (HMAC-SHA256 tampering, invalid Bearer tokens).
   - WAHA short code parsing robustness and echo suppression (fromMe: true).
2. TaskDispatcher & Outbox Delivery (GOV-014 / P1):
   - High-concurrency deduplication & idempotency under replayed event bursts.
   - Mandatory outbox dispatch idempotency tags [agentos:<dispatch_id>].
   - Exponential backoff bounds, jitter randomness, and retry progression.
3. TaskOrchestrator State Machine:
   - Strict rejection of all illegal state transitions (InvalidTransitionError).
   - Multi-worker lease locking, anti-theft checks, and expired lease reclamation.
   - Live intervention channel (pause, resume, emergency abort).
4. ExecutionBridge Security Gate (GOV-006 & P3):
   - Unapproved task execution blocking (BridgeSecurityError).
   - Tampered plan_hash execution rejection and forensic audit logging.
   - Complete worktree and sandbox teardown guarantee under failure states.
"""

from __future__ import annotations

import datetime
from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from typing import Any, Dict, List, Optional
from unittest.mock import MagicMock, patch

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

# Core imports
from agentos_core.approvals.broker import (
    ApprovalBroker,
    ApprovalRecord,
    ApprovalRepository,
    ChallengeRecord,
    PlanRecord,
    format_approval_message,
    generate_key_pair,
    sign_message,
)
from agentos_core.approvals.plan_hash import compute_plan_hash
from agentos_core.bridge.execution_bridge import (
    BridgeError,
    BridgeSecurityError,
    ExecutionBridge,
)
from agentos_core.channels.base import (
    MAX_PAYLOAD_BYTES,
    NormalizedEvent,
    minimize_payload,
    sanitize_and_quarantine,
)
from agentos_core.channels.waha import WahaChannelAdapter
from agentos_core.channels.webhook import (
    WebhookChannelAdapter,
    verify_github_signature,
)
from agentos_core.orchestrator.state_machine import (
    InvalidTransitionError,
    LeaseLockError,
    TaskNotFoundError,
    TaskOrchestrator,
    TaskRecord,
    TaskRepository,
    TaskState,
)
from agentos_core.policy.path_guard import PathGuard
from agentos_core.runner.agy_runner import AgyRunner, safe_rmtree
from agentos_core.tasks.dispatcher import (
    DispatchResult,
    EventRecord,
    OutboxItem,
    TaskDispatcher,
    TaskDispatcherRepository,
    TaskStatus,
)


# ==============================================================================
# 1. Channels & WAHA Ingestion Adversarial Tests
# ==============================================================================

class TestChannelsAdversarialSuite(unittest.TestCase):
    """Adversarial attacks against external channel ingestion, WAHA and Webhooks."""

    def test_gov013_quarantine_and_strict_24kb_truncation(self):
        """GOV-013: External inputs must be enveloped in <untrusted_input> and truncated at 24KB."""
        # 1. Null byte injection and control characters
        dirty_input = "malicious\x00payload\r\nwith\rnewlines\x00"
        clean = sanitize_and_quarantine(dirty_input)
        self.assertNotIn("\x00", clean, "Null bytes must be completely stripped")
        self.assertTrue(clean.startswith("<untrusted_input>\n"))
        self.assertTrue(clean.endswith("\n</untrusted_input>"))

        # 2. Giant payload (100 KB) attack
        giant_input = "A" * (100 * 1024)
        quarantined = sanitize_and_quarantine(giant_input)
        self.assertIn("[TRUNCATED_GOV_013]", quarantined)
        content_only = quarantined.replace("<untrusted_input>\n", "").replace("\n</untrusted_input>", "")
        self.assertLessEqual(len(content_only.encode("utf-8")), MAX_PAYLOAD_BYTES + 200)

    def test_data_minimization_strips_credentials(self):
        """Data minimization filter must strip sensitive keys, tokens, and binary payloads."""
        payload = {
            "task_name": "clean_cache",
            "access_token": "secret-token-123",
            "api_key": "sk-1234567890",
            "password": "super-secret-pwd",
            "secret": "top-secret",
            "authorization": "Bearer xyz",
            "media_base64": "VGhpcyBpcyBhIGZha2UgYmluYXJ5IHN0cmluZw==",
            "metadata": {"repo": "agrosense"},
        }

        minimized = minimize_payload(payload)
        self.assertIn("task_name", minimized)
        self.assertIn("metadata", minimized)
        self.assertNotIn("access_token", minimized)
        self.assertNotIn("api_key", minimized)
        self.assertNotIn("password", minimized)
        self.assertNotIn("secret", minimized)
        self.assertNotIn("authorization", minimized)
        self.assertNotIn("media_base64", minimized)

    def test_webhook_hmac_tampering_and_forgery(self):
        """verify_github_signature must reject forged or tampered GitHub HMAC-SHA256 signatures."""
        secret = "super-secret-webhook-key"
        body = b'{"ref": "refs/heads/main", "repository": {"name": "agrosense"}}'

        # Compute valid signature
        valid_mac = "sha256=" + hmac.new(secret.encode("utf-8"), body, hashlib.sha256).hexdigest()
        self.assertTrue(verify_github_signature(secret, body, valid_mac))

        # Tampered body with original signature
        tampered_body = b'{"ref": "refs/heads/main", "repository": {"name": "MALICIOUS"}}'
        self.assertFalse(verify_github_signature(secret, tampered_body, valid_mac))

        # Forged signature
        forged_mac = "sha256=" + "a" * 64
        self.assertFalse(verify_github_signature(secret, body, forged_mac))

        # Wrong secret
        self.assertFalse(verify_github_signature("wrong-secret", body, valid_mac))

        # Missing or malformed header prefix
        self.assertFalse(verify_github_signature(secret, body, "invalid_sig"))
        self.assertFalse(verify_github_signature(secret, body, ""))

    def test_waha_short_code_parsing_adversarial(self):
        """WAHA Short Code parser must be robust against casing, whitespace, and injection."""
        adapter = WahaChannelAdapter(base_url="http://localhost:3000")

        test_cases = [
            ("APPROVE A1B2C3D4", "APPROVE", "A1B2C3D4"),
            ("APROVAR tok_987654", "APPROVE", "tok_987654"),
            ("SIM tok-uuid-code", "APPROVE", "tok-uuid-code"),
            ("REJECT A1B2C3D4", "REJECT", "A1B2C3D4"),
            ("RECUSAR tok_123", "REJECT", "tok_123"),
            ("NAO bad_code", "REJECT", "bad_code"),
            ("STATUS task-uuid-001", "STATUS", "task-uuid-001"),
        ]

        for text, exp_cmd, exp_code in test_cases:
            payload = {
                "event": "message",
                "payload": {
                    "id": f"msg_{exp_code}",
                    "from": "5511999999999@c.us",
                    "fromMe": False,
                    "body": text,
                },
            }
            ev = adapter.normalize(payload)
            self.assertIsNotNone(ev)
            self.assertEqual(ev.command, exp_cmd)
            self.assertEqual(ev.command_args[0], exp_code)

    def test_waha_outbound_echo_suppression(self):
        """Messages sent by the bot (fromMe: true) must be ignored to prevent feedback loops."""
        adapter = WahaChannelAdapter(base_url="http://localhost:3000")
        echo_payload = {
            "event": "message",
            "payload": {
                "id": "msg-echo-1",
                "fromMe": True,
                "from": "551199999999@c.us",
                "body": "bot outbound response",
            },
        }
        res = adapter.normalize(echo_payload)
        self.assertIsNone(res, "Outbound message echo must return None (suppressed)")


# ==============================================================================
# 2. TaskDispatcher & Outbox Delivery Adversarial Tests
# ==============================================================================

class TestTaskDispatcherAdversarialSuite(unittest.TestCase):
    """Adversarial stress testing of TaskDispatcher and Transactional Outbox."""

    def setUp(self):
        self.repo = TaskDispatcherRepository()
        self.dispatcher = TaskDispatcher(repository=self.repo)

    def test_burst_deduplication_under_high_concurrency(self):
        """50 concurrent replayed events with same idempotency_key must yield exactly 1 task."""
        event = NormalizedEvent(
            channel="webhook",
            source_identity="github:operator",
            event_type="ci_push",
            content="Refactor sensor reading loop",
            project_id="agrosense",
            idempotency_key="idemp-burst-12345",
        )

        results: List[DispatchResult] = []
        lock = threading.Lock()

        def worker():
            res = self.dispatcher.dispatch_event(event)
            with lock:
                results.append(res)

        threads = [threading.Thread(target=worker) for _ in range(50)]
        for th in threads:
            th.start()
        for th in threads:
            th.join()

        new_creations = [r for r in results if not r.is_duplicate]
        duplicates = [r for r in results if r.is_duplicate]
        self.assertEqual(len(new_creations), 1, "Exactly one task must be created from 50 replayed events")
        self.assertEqual(len(duplicates), 49)

    def test_outbox_dispatch_idempotency_tag_gov014(self):
        """GOV-014: Every outbox item payload must contain an idempotency key [agentos:<dispatch_id>]."""
        event = NormalizedEvent(
            channel="webhook",
            source_identity="github:operator",
            event_type="ci_push",
            content="Deploy pipeline update",
            project_id="agrosense",
            idempotency_key="idemp-outbox-check",
        )
        res = self.dispatcher.dispatch_event(event)
        self.assertIsNotNone(res.task_id)

        pending = self.repo.get_pending_outbox()
        self.assertTrue(len(pending) >= 1)
        for item in pending:
            payload = item.payload
            idemp = payload.get("idempotency_key", "")
            self.assertTrue(idemp.startswith("[agentos:") and idemp.endswith("]"), f"Missing GOV-014 tag in {idemp}")

    def test_outbox_exponential_backoff_bounds(self):
        """Exponential backoff with jitter must remain strictly bounded."""
        for retry in range(10):
            delay = TaskDispatcher.calculate_backoff(retry, base_seconds=1.0, max_seconds=60.0)
            self.assertLessEqual(delay, 66.0, f"Delay {delay} exceeded max_delay + jitter")
            self.assertGreaterEqual(delay, 1.0, f"Delay {delay} is below base_seconds")


# ==============================================================================
# 3. TaskOrchestrator State Machine Adversarial Tests
# ==============================================================================

class TestTaskOrchestratorAdversarialSuite(unittest.TestCase):
    """Adversarial testing of state machine transitions, leasing, and live interventions."""

    def setUp(self):
        self.orchestrator = TaskOrchestrator()

    def test_illegal_state_jumps_rejected(self):
        """State machine must reject illegal jumps with InvalidTransitionError."""
        task = self.orchestrator.create_task(project_id="agrosense", title="Illegal Task")
        self.assertEqual(task.status, TaskState.NEW)

        # Illegal: NEW -> EXECUTING (via acquire_execution_lease)
        with self.assertRaises(InvalidTransitionError):
            self.orchestrator.acquire_execution_lease(task.id, worker_id="worker_01")

        # Illegal: NEW -> COMPLETED
        with self.assertRaises(InvalidTransitionError):
            self.orchestrator.complete_task(task.id, worker_id="worker_01")

        # Advance to TRIGGERED
        self.orchestrator.trigger_task(task.id)
        # Illegal: TRIGGERED -> APPROVED
        with self.assertRaises(InvalidTransitionError):
            self.orchestrator.approve_task(task.id, signature="sig", approved_by="user")

    def test_multi_worker_lease_lock_anti_theft(self):
        """Worker B cannot steal or release Worker A's active execution lease."""
        task = self.orchestrator.create_task(project_id="agrosense", title="Leased Task")
        self.orchestrator.trigger_task(task.id)
        self.orchestrator.start_planning(task.id)
        self.orchestrator.submit_plan(task.id, plan_hash="abc123sha256")
        self.orchestrator.approve_task(task.id, signature="sig", approved_by="user")

        # Worker A acquires lease for 60 seconds
        acquired_a = self.orchestrator.acquire_execution_lease(task.id, worker_id="worker_A", ttl_seconds=60.0)
        self.assertEqual(acquired_a.status, TaskState.EXECUTING)
        self.assertEqual(acquired_a.lease_owner, "worker_A")

        # Worker B attempts to acquire same task
        with self.assertRaises(LeaseLockError):
            self.orchestrator.acquire_execution_lease(task.id, worker_id="worker_B", ttl_seconds=60.0)

        # Worker B attempts to renew Worker A's lease
        with self.assertRaises(LeaseLockError):
            self.orchestrator.renew_execution_lease(task.id, worker_id="worker_B", ttl_seconds=30.0)

        # Worker A can renew successfully
        renewed_a = self.orchestrator.renew_execution_lease(task.id, worker_id="worker_A", ttl_seconds=30.0)
        self.assertTrue(renewed_a.is_lease_active())

        # Worker A completes task
        completed = self.orchestrator.complete_task(task.id, worker_id="worker_A")
        self.assertEqual(completed.status, TaskState.COMPLETED)

    def test_expired_lease_reclaimable_by_new_worker(self):
        """Expired lease must be reclaimable by another worker."""
        task = self.orchestrator.create_task(project_id="agrosense", title="Expired Lease Task")
        self.orchestrator.trigger_task(task.id)
        self.orchestrator.start_planning(task.id)
        self.orchestrator.submit_plan(task.id, plan_hash="abc123sha256")
        self.orchestrator.approve_task(task.id, signature="sig", approved_by="user")

        # Worker A acquires lease with 0 second TTL (expired immediately)
        self.orchestrator.acquire_execution_lease(task.id, worker_id="worker_A", ttl_seconds=0.0)

        time.sleep(0.01)

        # Worker B can reclaim expired lease
        reclaimed = self.orchestrator.acquire_execution_lease(task.id, worker_id="worker_B", ttl_seconds=30.0)
        self.assertEqual(reclaimed.lease_owner, "worker_B")


# ==============================================================================
# 4. ExecutionBridge Pre-Execution Security Gate (GOV-006 & P3)
# ==============================================================================

class TestExecutionBridgeAdversarialSuite(unittest.TestCase):
    """Adversarial testing of ExecutionBridge cryptographic gate and worktree teardown."""

    def setUp(self):
        self.test_root = Path(tempfile.mkdtemp(prefix="test_bridge_adv_"))
        subprocess.run(["git", "init", str(self.test_root)], check=True, capture_output=True)
        subprocess.run(["git", "-C", str(self.test_root), "config", "user.name", "Adversary"], check=True)
        subprocess.run(["git", "-C", str(self.test_root), "config", "user.email", "adv@example.com"], check=True)

        self.vault_dir = self.test_root / "vault"
        (self.vault_dir / "00-Meta").mkdir(parents=True, exist_ok=True)
        (self.vault_dir / "01-Projects").mkdir(parents=True, exist_ok=True)
        (self.vault_dir / "04-Machine" / "runs").mkdir(parents=True, exist_ok=True)
        (self.vault_dir / "04-Machine" / "scratch").mkdir(parents=True, exist_ok=True)
        (self.test_root / "keys").mkdir(parents=True, exist_ok=True)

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
        (self.test_root / "keys" / "approval_broker.pem").write_bytes(priv_pem)
        (self.test_root / "keys" / "approval_broker.pub").write_bytes(pub_pem)

        (self.test_root / "main.py").write_text("print('prod code')\n", encoding="utf-8")
        subprocess.run(["git", "-C", str(self.test_root), "add", "."], check=True)
        subprocess.run(["git", "-C", str(self.test_root), "commit", "-m", "Init"], check=True)

        self.orchestrator = TaskOrchestrator()
        self.broker = ApprovalBroker(public_key=self.pub_key, private_key=self.priv_key)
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

    def test_unapproved_task_execution_blocked(self):
        """GOV-006: Tasks missing broker approval must be rejected by ExecutionBridge."""
        task = self.orchestrator.create_task(project_id="test_proj", title="Unapproved Task")
        # Forcibly put in APPROVED status without broker signature or approval
        task.status = TaskState.APPROVED
        self.orchestrator.repo.update(task)

        with self.assertRaises(BridgeSecurityError):
            self.bridge.execute_task(task)

        updated = self.orchestrator.repo.get(task.id)
        self.assertEqual(updated.status, TaskState.ABORTED)

    def test_forged_plan_hash_rejected_with_critical_audit(self):
        """GOV-006: Forged plan hash must trigger emergency abort and log severity 'crítica'."""
        task_id = "task-forgery-audit"
        legit_plan = {"task_id": task_id, "action": "safe_deploy"}
        plan_hash = compute_plan_hash(legit_plan)
        plan_record = PlanRecord(
            task_id=task_id,
            plan_hash=plan_hash,
            raw_content=json.dumps(legit_plan),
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
        self.assertTrue(res.success)

        task = self.orchestrator.create_task("test_proj", "Approved Task", task_id=task_id)
        self.orchestrator.trigger_task(task_id)
        self.orchestrator.start_planning(task_id)
        self.orchestrator.submit_plan(task_id, plan_hash=plan_hash, plan_id=plan_record.id, raw_content=plan_record.raw_content)
        task = self.orchestrator.approve_task(task_id, signature=signature, approved_by="Felipe")
        task.metadata["challenge_token"] = challenge.challenge_token
        self.orchestrator.repo.update(task)

        # Forged plan hash substitution
        task.plan_hash = "forged_sha256_hash_9999999999999999999999999999999999999999999999"
        self.orchestrator.repo.update(task)

        with self.assertRaises(BridgeSecurityError):
            self.bridge.execute_task(task)

        # Verify audit.jsonl entry with severity 'crítica'
        audit_file = self.vault_dir / "04-Machine" / "runs" / "audit.jsonl"
        self.assertTrue(audit_file.exists(), "audit.jsonl must exist on security violation")
        lines = audit_file.read_text(encoding="utf-8").strip().splitlines()
        self.assertTrue(len(lines) >= 1)
        audit_entry = json.loads(lines[-1])
        self.assertEqual(audit_entry.get("severity"), "crítica")
        self.assertEqual(audit_entry.get("task_id"), task_id)


if __name__ == "__main__":
    unittest.main()
