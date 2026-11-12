"""
tests/unit/test_approval_broker.py — Unit Tests for HITL Approval Broker.

Tests:
1. Ed25519 key generation, loading from keys/approval_broker.pub and memory.
2. 128-bit challenge tokens (GOV-009).
3. 15-minute expiration enforcement (GOV-009).
4. 3-strike lockout enforcement (GOV-009).
5. Anti-replay / single use enforcement (GOV-009).
6. Cryptographic binding payload signing and verification (ADR-006).
7. Supabase tables integration (plans, approval_challenges, approvals).
8. GOV-006 authorization gate verification.
"""

import datetime
from datetime import datetime, timedelta, timezone
from pathlib import Path
import unittest

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from agentos_core.approvals.broker import (
    ApprovalBroker,
    ApprovalRecord,
    ApprovalRepository,
    ChallengeRecord,
    PlanRecord,
    VerificationResult,
    format_approval_message,
    generate_key_pair,
    load_private_key,
    load_public_key,
    sign_message,
    verify_signature,
)
from agentos_core.approvals.plan_hash import compute_plan_hash


class TestApprovalBrokerCrypto(unittest.TestCase):
    """Test Ed25519 key operations, signing, and verification."""

    def setUp(self):
        self.priv_key, self.pub_key = generate_key_pair()

    def test_key_pair_generation(self):
        self.assertIsInstance(self.priv_key, Ed25519PrivateKey)
        self.assertIsInstance(self.pub_key, Ed25519PublicKey)

    def test_sign_and_verify_hex(self):
        msg = b"agentos.approval.v2\ntask-123hash456tok789approved"
        sig_hex = sign_message(msg, self.priv_key, encoding="hex")
        self.assertEqual(len(sig_hex), 128)
        self.assertTrue(verify_signature(sig_hex, msg, self.pub_key))

    def test_sign_and_verify_base64(self):
        msg = "agentos.approval.v2\ntask-abc"
        sig_b64 = sign_message(msg, self.priv_key, encoding="base64")
        self.assertTrue(verify_signature(sig_b64, msg, self.pub_key))

    def test_signature_tamper_fails(self):
        msg = b"test-message"
        sig_hex = sign_message(msg, self.priv_key, encoding="hex")
        # Tamper with message
        self.assertFalse(verify_signature(sig_hex, b"tampered-message", self.pub_key))
        # Tamper with signature
        tampered_sig = ("00" if sig_hex[:2] != "00" else "ff") + sig_hex[2:]
        self.assertFalse(verify_signature(tampered_sig, msg, self.pub_key))

    def test_load_real_public_key_from_disk(self):
        # Must load keys/approval_broker.pub successfully
        pub = load_public_key()
        self.assertIsInstance(pub, Ed25519PublicKey)

    def test_malformed_signature_handling(self):
        # Broker must fail safely without uncaught exception
        self.assertFalse(verify_signature("not-a-valid-sig", "msg", self.pub_key))
        self.assertFalse(verify_signature("", "msg", self.pub_key))
        self.assertFalse(verify_signature(b"short", "msg", self.pub_key))


class TestApprovalBrokerWorkflow(unittest.TestCase):
    """Test full HITL approval flow with 128-bit challenges and table updates."""

    def setUp(self):
        self.priv_key, self.pub_key = generate_key_pair()
        self.repo = ApprovalRepository()
        self.broker = ApprovalBroker(
            repository=self.repo,
            public_key=self.pub_key,
            private_key=self.priv_key,
        )

    def test_submit_plan(self):
        plan_dict = {
            "task_id": "task-uuid-1",
            "findings_consulted": ["FIND-AST-01"],
            "actions": ["refactor"],
        }
        record = self.broker.submit_plan("task-uuid-1", plan_dict)
        self.assertIsInstance(record, PlanRecord)
        self.assertEqual(record.task_id, "task-uuid-1")
        self.assertEqual(len(record.plan_hash), 64)
        self.assertEqual(record.findings_consulted, ["FIND-AST-01"])

        # Check retrieval from repo
        retrieved = self.repo.get_plan(record.id)
        self.assertIsNotNone(retrieved)
        self.assertEqual(retrieved.plan_hash, record.plan_hash)

    def test_128_bit_challenge_token_generation(self):
        plan = self.broker.submit_plan("task-uuid-1", {"sample": 1})
        ch = self.broker.create_challenge(plan.id)
        self.assertIsInstance(ch, ChallengeRecord)
        self.assertEqual(ch.plan_id, plan.id)
        # 128 bits = 16 bytes = 32 hexadecimal characters
        self.assertEqual(len(ch.challenge_token), 32)
        # Check hexadecimal chars
        int(ch.challenge_token, 16)
        self.assertEqual(ch.attempts, 0)
        self.assertEqual(ch.max_attempts, 3)
        self.assertEqual(ch.status, "active")

    def test_successful_approval_and_table_integration(self):
        plan = self.broker.submit_plan("task-uuid-1", {"sample": 1})
        ch = self.broker.create_challenge(plan.id)

        # Operator signs the challenge
        sig = self.broker.sign_approval(
            task_id=plan.task_id,
            plan_hash=plan.plan_hash,
            challenge_token=ch.challenge_token,
            decision="approved",
        )

        # Verification
        res = self.broker.verify_approval(ch.challenge_token, sig)
        self.assertTrue(res.success)
        self.assertEqual(res.code, "VERIFIED")
        self.assertEqual(res.plan_id, plan.id)

        # Challenge table status updated to verified
        updated_ch = self.repo.get_challenge(ch.challenge_token)
        self.assertEqual(updated_ch.status, "verified")

        # Approvals table has record
        approval = self.repo.get_approval(plan.id)
        self.assertIsNotNone(approval)
        self.assertEqual(approval.status, "approved")
        self.assertEqual(approval.signature, sig)

        # GOV-006 check passes
        authorized, reason = self.broker.verify_plan_execution_authorization(
            "task-uuid-1", {"sample": 1}
        )
        self.assertTrue(authorized)
        self.assertEqual(reason, "Authorized")

    def test_anti_replay_single_use(self):
        plan = self.broker.submit_plan("task-uuid-1", {"sample": 1})
        ch = self.broker.create_challenge(plan.id)
        sig = self.broker.sign_approval(
            task_id=plan.task_id,
            plan_hash=plan.plan_hash,
            challenge_token=ch.challenge_token,
        )

        res1 = self.broker.verify_approval(ch.challenge_token, sig)
        self.assertTrue(res1.success)

        # Replay attempt must fail with ALREADY_USED
        res2 = self.broker.verify_approval(ch.challenge_token, sig)
        self.assertFalse(res2.success)
        self.assertEqual(res2.code, "ALREADY_USED")

    def test_15_minute_expiration(self):
        plan = self.broker.submit_plan("task-uuid-1", {"sample": 1})
        ch = self.broker.create_challenge(plan.id, ttl_minutes=15)
        sig = self.broker.sign_approval(
            task_id=plan.task_id,
            plan_hash=plan.plan_hash,
            challenge_token=ch.challenge_token,
        )

        # Fast forward time past 15 minutes
        future_time = datetime.now(timezone.utc) + timedelta(minutes=16)
        res = self.broker.verify_approval(ch.challenge_token, sig, current_time=future_time)
        self.assertFalse(res.success)
        self.assertEqual(res.code, "CHALLENGE_EXPIRED")

        updated_ch = self.repo.get_challenge(ch.challenge_token)
        self.assertEqual(updated_ch.status, "expired")

    def test_three_strikes_lockout(self):
        plan = self.broker.submit_plan("task-uuid-1", {"sample": 1})
        ch = self.broker.create_challenge(plan.id, max_attempts=3)
        bad_sig = "00" * 64

        # Strike 1
        res1 = self.broker.verify_approval(ch.challenge_token, bad_sig)
        self.assertFalse(res1.success)
        self.assertEqual(res1.code, "INVALID_SIGNATURE")
        self.assertEqual(res1.attempts, 1)

        # Strike 2
        res2 = self.broker.verify_approval(ch.challenge_token, bad_sig)
        self.assertFalse(res2.success)
        self.assertEqual(res2.attempts, 2)

        # Strike 3
        res3 = self.broker.verify_approval(ch.challenge_token, bad_sig)
        self.assertFalse(res3.success)
        self.assertEqual(res3.attempts, 3)
        self.assertEqual(self.repo.get_challenge(ch.challenge_token).status, "locked")

        # 4th attempt even with valid signature must be blocked
        good_sig = self.broker.sign_approval(
            task_id=plan.task_id,
            plan_hash=plan.plan_hash,
            challenge_token=ch.challenge_token,
        )
        res4 = self.broker.verify_approval(ch.challenge_token, good_sig)
        self.assertFalse(res4.success)
        self.assertEqual(res4.code, "MAX_ATTEMPTS_EXCEEDED")

    def test_gov_006_tampered_plan_execution_blocked(self):
        plan = self.broker.submit_plan("task-uuid-1", {"step": 1})
        ch = self.broker.create_challenge(plan.id)
        sig = self.broker.sign_approval(
            task_id=plan.task_id,
            plan_hash=plan.plan_hash,
            challenge_token=ch.challenge_token,
        )
        self.broker.verify_approval(ch.challenge_token, sig)

        # Trying to authorize execution of tampered plan must fail
        authorized, reason = self.broker.verify_plan_execution_authorization(
            "task-uuid-1", {"step": 2}
        )
        self.assertFalse(authorized)
        self.assertIn("Plan hash mismatch", reason)


if __name__ == "__main__":
    unittest.main()
