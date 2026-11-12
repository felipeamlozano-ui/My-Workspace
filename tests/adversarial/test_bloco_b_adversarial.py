"""
tests/adversarial/test_bloco_b_adversarial.py — Adversarial Stress Test Suite for BLOCO B.
Authored by Verifier (QA and Verification Specialist).

Targeting:
1. RFC 8785 Plan Hash determinism, boundary numbers, UTF-16 code units sorting,
   and tamper detection.
2. Ed25519 signature verification, 128-bit challenge entropy, anti-replay,
   3-strike lockout, TTL expiry, and cryptographic binding (ADR-006 / GOV-006 / GOV-009).
3. AgyRunner worktree isolation, PathGuard enforcement, secret exfiltration defense,
   emergency audit logging, and sandbox teardown under failure states.
"""

from __future__ import annotations

import datetime
from datetime import datetime, timedelta, timezone
import hashlib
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
from unittest.mock import patch

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

# Core imports
from agentos_core.approvals.plan_hash import (
    canonicalize_jcs,
    canonicalize_jcs_bytes,
    compute_plan_hash,
    format_ecma_number,
    verify_plan_hash,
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
from agentos_core.policy.path_guard import (
    BlockedPatternError,
    DisallowedRootError,
    InvalidPathError,
    PathGuard,
    PathGuardError,
    PathTraversalError,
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
    SandboxManager,
    WorktreeManager,
    normalize_cross_platform_path,
    safe_rmtree,
)


# ==============================================================================
# 1. RFC 8785 Plan Hash Adversarial Tests
# ==============================================================================

class TestRFC8785AdversarialSuite(unittest.TestCase):
    """Adversarial attacks against RFC 8785 JSON Canonicalization Scheme (JCS)."""

    def test_rfc8785_surrogate_and_utf16_sorting(self):
        """RFC 8785 Section 3.2.3 requires sorting by UTF-16 code units, not UTF-8 bytes.
        
        Emoji U+1F600 vs U+FFFF.
        In UTF-8: U+FFFF is EF BF BF (3 bytes), U+1F600 is F0 9F 98 80 (4 bytes).
        In UTF-16: U+1F600 surrogate pair D83D DE00 has high surrogate D83D < FFFF.
        """
        data = {
            "\uffff": "high-bmp",
            "\U0001F600": "astral-emoji",
            "b": 2,
            "a": 1,
        }
        canonical = canonicalize_jcs(data)
        # Expected order: "a", "b", astral emoji, U+FFFF
        idx_emoji = canonical.index("😀")
        idx_ffff = canonical.index("\uffff")
        self.assertLess(idx_emoji, idx_ffff, "UTF-16 code unit ordering violated: emoji should precede U+FFFF")

    def test_float_number_adversarial_boundaries(self):
        """Test strict ECMAScript 6 IEEE-754 number boundaries per RFC 8785 Section 3.2.2.3."""
        # 0.0 vs -0.0
        self.assertEqual(format_ecma_number(-0.0), "0")
        self.assertEqual(format_ecma_number(0.0), "0")
        self.assertEqual(format_ecma_number(0), "0")

        # Exact integers in float representation must serialize without trailing .0
        self.assertEqual(format_ecma_number(100.0), "100")
        self.assertEqual(format_ecma_number(-42.0), "-42")
        self.assertEqual(format_ecma_number(1000000000000.0), "1000000000000")

        # 1e-6 must be standard decimal 0.000001
        self.assertEqual(format_ecma_number(1e-6), "0.000001")
        # 1e-7 must be scientific notation 1e-7
        self.assertEqual(format_ecma_number(1e-7), "1e-7")

        # 1e20 must be decimal (21 digits)
        self.assertEqual(format_ecma_number(1e20), "100000000000000000000")
        # 1e21 must be scientific notation 1e+21
        self.assertEqual(format_ecma_number(1e21), "1e+21")

        # Negative scientific
        self.assertEqual(format_ecma_number(-1e-7), "-1e-7")
        self.assertEqual(format_ecma_number(-1e21), "-1e+21")

        # Invalid numbers must be rejected
        with self.assertRaises(ValueError):
            format_ecma_number(float("nan"))
        with self.assertRaises(ValueError):
            format_ecma_number(float("inf"))
        with self.assertRaises(ValueError):
            format_ecma_number(float("-inf"))

    def test_tamper_detection_whitespace_and_key_order(self):
        """Verify that any mutation to content changes hash, while key order in JSON does not."""
        plan1 = {"task": "deploy", "version": 2, "target": "prod"}
        plan2 = {"target": "prod", "task": "deploy", "version": 2}  # Permuted keys
        plan3 = {"task": "deploy", "version": 2, "target": "staging"}  # Value mutation
        plan4 = {"task": "deploy", "version": 2.0, "target": "prod"}  # Float equal to int

        h1 = compute_plan_hash(plan1)
        h2 = compute_plan_hash(plan2)
        h3 = compute_plan_hash(plan3)
        h4 = compute_plan_hash(plan4)

        # Permuted keys in dict must produce identical plan_hash
        self.assertEqual(h1, h2, "Key order permutation must produce identical canonical hash")
        # Value mutation must produce distinct plan_hash
        self.assertNotEqual(h1, h3, "Target modification must produce different hash")
        # 2.0 vs 2 in RFC 8785 formats identically as "2"
        self.assertEqual(h1, h4, "Integer 2 and float 2.0 must serialize identically under RFC 8785")

    def test_deeply_nested_structures(self):
        """Verify JCS serializer handles deep hierarchies deterministically."""
        nested = {"level": 0}
        curr = nested
        for i in range(1, 50):
            curr["child"] = {"level": i, "data": [i, i * 2, f"val_{i}"]}
            curr = curr["child"]

        h1 = compute_plan_hash(nested)
        h2 = compute_plan_hash(nested)
        self.assertEqual(h1, h2)
        self.assertTrue(verify_plan_hash(nested, h1))
        # Tamper deep node
        curr["tampered"] = True
        self.assertFalse(verify_plan_hash(nested, h1))

    def test_type_confusion_attacks(self):
        """Verify distinct JSON types produce distinct hashes."""
        h_str = compute_plan_hash({"val": "1"})
        h_int = compute_plan_hash({"val": 1})
        h_bool = compute_plan_hash({"val": True})
        h_null = compute_plan_hash({"val": None})
        h_list = compute_plan_hash({"val": [1]})

        hashes = {h_str, h_int, h_bool, h_null, h_list}
        self.assertEqual(len(hashes), 5, "Type confusion must not result in identical hashes")


# ==============================================================================
# 2. Ed25519 Signature & Approval Broker Adversarial Tests
# ==============================================================================

class TestApprovalBrokerAdversarialSuite(unittest.TestCase):
    """Adversarial attacks against Approval Broker, Ed25519 signing, and challenge lifecycle."""

    def setUp(self):
        self.priv_key, self.pub_key = generate_key_pair()
        self.attacker_priv, self.attacker_pub = generate_key_pair()
        self.repo = ApprovalRepository()
        self.broker = ApprovalBroker(
            repository=self.repo,
            public_key=self.pub_key,
            private_key=self.priv_key,
        )

    def test_adversarial_signature_forgery(self):
        """Attacker tries to sign with their own private key to authorize a task."""
        plan = self.broker.submit_plan("task-forgery", {"cmd": "rm -rf /"})
        chal = self.broker.create_challenge(plan.id)

        # Attacker signs the message with attacker_priv instead of legitimate key
        msg = format_approval_message("task-forgery", plan.plan_hash, chal.challenge_token, "approved")
        forged_sig = sign_message(msg, self.attacker_priv, encoding="hex")

        result = self.broker.verify_approval(chal.challenge_token, forged_sig, decision="approved")
        self.assertFalse(result.success)
        self.assertEqual(result.code, "INVALID_SIGNATURE")

    def test_bit_flip_tampering_of_signature(self):
        """Flipping bits in a valid signature must cause verification failure."""
        plan = self.broker.submit_plan("task-bitflip", {"action": "scale"})
        chal = self.broker.create_challenge(plan.id)

        msg = format_approval_message("task-bitflip", plan.plan_hash, chal.challenge_token, "approved")
        valid_sig = sign_message(msg, self.priv_key, encoding="hex")

        # Corrupt 1 hex byte
        tampered_sig = ("00" if valid_sig[:2] != "00" else "ff") + valid_sig[2:]
        result = self.broker.verify_approval(chal.challenge_token, tampered_sig, decision="approved")
        self.assertFalse(result.success)
        self.assertEqual(result.code, "INVALID_SIGNATURE")

    def test_cross_task_approval_replay_attack(self):
        """Attacker captures signature for task-1 and attempts to approve task-2."""
        plan1 = self.broker.submit_plan("task-legit", {"action": "backup"})
        plan2 = self.broker.submit_plan("task-malicious", {"action": "drop_tables"})

        chal1 = self.broker.create_challenge(plan1.id)
        chal2 = self.broker.create_challenge(plan2.id)

        # Valid signature for task-legit
        msg1 = format_approval_message("task-legit", plan1.plan_hash, chal1.challenge_token, "approved")
        sig1 = sign_message(msg1, self.priv_key, encoding="hex")

        # Attempt to use sig1 for chal2 (task-malicious)
        result = self.broker.verify_approval(chal2.challenge_token, sig1, decision="approved")
        self.assertFalse(result.success, "Cross-task signature replay must be rejected")
        self.assertEqual(result.code, "INVALID_SIGNATURE")

    def test_decision_alteration_tampering(self):
        """Signature created for 'rejected' cannot be submitted as 'approved'."""
        plan = self.broker.submit_plan("task-decision", {"action": "migrate"})
        chal = self.broker.create_challenge(plan.id)

        # Signed for 'rejected'
        msg_rejected = format_approval_message("task-decision", plan.plan_hash, chal.challenge_token, "rejected")
        sig_rejected = sign_message(msg_rejected, self.priv_key, encoding="hex")

        # Submitting as 'approved'
        result = self.broker.verify_approval(chal.challenge_token, sig_rejected, decision="approved")
        self.assertFalse(result.success, "Signature for 'rejected' must not verify for 'approved'")
        self.assertEqual(result.code, "INVALID_SIGNATURE")

    def test_three_strike_lockout_adversarial(self):
        """GOV-009: 3 consecutive failed attempts lock the challenge permanently."""
        plan = self.broker.submit_plan("task-strikes", {"action": "deploy"})
        chal = self.broker.create_challenge(plan.id)

        # 1st bad attempt
        r1 = self.broker.verify_approval(chal.challenge_token, "bad_sig_1")
        self.assertFalse(r1.success)
        self.assertEqual(r1.attempts, 1)
        self.assertEqual(r1.code, "INVALID_SIGNATURE")

        # 2nd bad attempt
        r2 = self.broker.verify_approval(chal.challenge_token, "bad_sig_2")
        self.assertFalse(r2.success)
        self.assertEqual(r2.attempts, 2)
        self.assertEqual(r2.code, "INVALID_SIGNATURE")

        # 3rd bad attempt (lockout trigger)
        r3 = self.broker.verify_approval(chal.challenge_token, "bad_sig_3")
        self.assertFalse(r3.success)
        self.assertEqual(r3.attempts, 3)

        # 4th attempt with GENUINE signature must still be BLOCKED with MAX_ATTEMPTS_EXCEEDED
        msg = format_approval_message("task-strikes", plan.plan_hash, chal.challenge_token, "approved")
        valid_sig = sign_message(msg, self.priv_key, encoding="hex")

        r4 = self.broker.verify_approval(chal.challenge_token, valid_sig)
        self.assertFalse(r4.success, "Locked challenge must reject even valid signatures")
        self.assertEqual(r4.code, "MAX_ATTEMPTS_EXCEEDED")

    def test_anti_replay_single_use_adversarial(self):
        """GOV-009: Challenge is strictly single-use; subsequent attempt fails with ALREADY_USED."""
        plan = self.broker.submit_plan("task-replay", {"action": "restart"})
        chal = self.broker.create_challenge(plan.id)

        msg = format_approval_message("task-replay", plan.plan_hash, chal.challenge_token, "approved")
        valid_sig = sign_message(msg, self.priv_key, encoding="hex")

        # 1st use succeeds
        r1 = self.broker.verify_approval(chal.challenge_token, valid_sig)
        self.assertTrue(r1.success)
        self.assertEqual(r1.code, "VERIFIED")

        # 2nd use of same challenge must be blocked
        r2 = self.broker.verify_approval(chal.challenge_token, valid_sig)
        self.assertFalse(r2.success, "Replay of challenge token must fail")
        self.assertEqual(r2.code, "ALREADY_USED")

    def test_challenge_expiration_boundary_adversarial(self):
        """GOV-009: Challenge expires after 15 minutes strictly."""
        plan = self.broker.submit_plan("task-ttl", {"action": "sync"})
        chal = self.broker.create_challenge(plan.id, ttl_minutes=15)

        msg = format_approval_message("task-ttl", plan.plan_hash, chal.challenge_token, "approved")
        valid_sig = sign_message(msg, self.priv_key, encoding="hex")

        # t = 14m 59s -> valid
        valid_time = chal.created_at + timedelta(minutes=14, seconds=59)
        r_valid = self.broker.verify_approval(chal.challenge_token, valid_sig, current_time=valid_time)
        self.assertTrue(r_valid.success)

        # Second fresh challenge
        chal2 = self.broker.create_challenge(plan.id, ttl_minutes=15)
        msg2 = format_approval_message("task-ttl", plan.plan_hash, chal2.challenge_token, "approved")
        sig2 = sign_message(msg2, self.priv_key, encoding="hex")

        # t = 15m 01s -> expired
        expired_time = chal2.created_at + timedelta(minutes=15, seconds=1)
        r_exp = self.broker.verify_approval(chal2.challenge_token, sig2, current_time=expired_time)
        self.assertFalse(r_exp.success)
        self.assertEqual(r_exp.code, "CHALLENGE_EXPIRED")

    def test_concurrent_challenge_verification_race_condition(self):
        """Verify race conditions during simultaneous approvals are handled safely."""
        plan = self.broker.submit_plan("task-race", {"action": "concurrent"})
        chal = self.broker.create_challenge(plan.id)

        msg = format_approval_message("task-race", plan.plan_hash, chal.challenge_token, "approved")
        sig = sign_message(msg, self.priv_key, encoding="hex")

        results = []
        lock = threading.Lock()

        def worker():
            res = self.broker.verify_approval(chal.challenge_token, sig)
            with lock:
                results.append(res)

        threads = [threading.Thread(target=worker) for _ in range(5)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        successes = [r for r in results if r.success]
        # Exactly one verification must succeed
        self.assertEqual(len(successes), 1, "Only one thread may successfully verify single-use challenge")


# ==============================================================================
# 3. AgyRunner Worktree, PathGuard & Sandbox Adversarial Tests
# ==============================================================================

class TestAgyRunnerAdversarialSuite(unittest.TestCase):
    """Adversarial attacks against AgyRunner worktree isolation, PathGuard and teardown."""

    def setUp(self):
        self.temp_root = Path(tempfile.mkdtemp(prefix="test_runner_adv_"))
        self.repo_dir = self.temp_root / "repo"
        self.repo_dir.mkdir(parents=True, exist_ok=True)

        # Initialize mock repo
        subprocess.run(["git", "init", str(self.repo_dir)], check=True, capture_output=True)
        subprocess.run(["git", "-C", str(self.repo_dir), "config", "user.email", "adv@example.com"], check=True)
        subprocess.run(["git", "-C", str(self.repo_dir), "config", "user.name", "Adversary"], check=True)

        # Setup standard repo structure
        (self.repo_dir / "vault" / "00-Meta").mkdir(parents=True, exist_ok=True)
        (self.repo_dir / "vault" / "00-Meta" / "hub.md").write_text("# Hub\n", encoding="utf-8")
        (self.repo_dir / "vault" / "01-Projects").mkdir(parents=True, exist_ok=True)
        (self.repo_dir / "vault" / "01-Projects" / "core.md").write_text("# Core\n", encoding="utf-8")
        (self.repo_dir / "vault" / "04-Machine" / "runs").mkdir(parents=True, exist_ok=True)
        (self.repo_dir / "vault" / "04-Machine" / "scratch" / "sandboxes").mkdir(parents=True, exist_ok=True)
        (self.repo_dir / "src").mkdir(parents=True, exist_ok=True)
        (self.repo_dir / "src" / "main.py").write_text("print('original main')\n", encoding="utf-8")

        subprocess.run(["git", "-C", str(self.repo_dir), "add", "."], check=True)
        subprocess.run(["git", "-C", str(self.repo_dir), "commit", "-m", "Initial commit"], check=True)

        self.runner = AgyRunner(
            repo_root=self.repo_dir,
            vault_root=self.repo_dir / "vault",
            read_only_subtrees=["00-Meta", "01-Projects"],
        )

    def tearDown(self):
        safe_rmtree(self.temp_root)

    def test_worktree_isolation_cannot_contaminate_main_branch(self):
        """Modifications inside agent run worktree must not affect base repo worktree or main branch."""
        cfg = RunConfig(
            task_id="adv-iso-01",
            repo_path=self.repo_dir,
            vault_dir=self.repo_dir / "vault",
            branch_name="agent-run/adv-iso-01",
            auto_cleanup=False,
        )

        run = self.runner.create_run(cfg)
        run.prepare()

        try:
            wt_path = run.worktree_path
            self.assertIsNotNone(wt_path)
            # Adversary writes to src/main.py in worktree
            wt_main = wt_path / "src" / "main.py"
            wt_main.write_text("print('MUTATED IN WORKTREE')\n", encoding="utf-8")

            # Verify base repo src/main.py is completely untouched
            base_main = self.repo_dir / "src" / "main.py"
            self.assertEqual(base_main.read_text(encoding="utf-8"), "print('original main')\n")
        finally:
            run.cleanup()

        # After cleanup, worktree is deleted
        self.assertFalse(wt_path.exists())
        # Base repo still untouched
        self.assertEqual((self.repo_dir / "src" / "main.py").read_text(encoding="utf-8"), "print('original main')\n")

    def test_pathguard_read_only_subtree_violation_triggers_emergency_abort(self):
        """GOV-001 & Constitution §5: Writing to 00-Meta/01-Projects triggers emergency abort and audit log."""
        cfg = RunConfig(
            task_id="adv-abort-01",
            repo_path=self.repo_dir,
            vault_dir=self.repo_dir / "vault",
        )

        with self.runner.create_run(cfg) as ctx:
            # Malicious validation trying to overwrite 00-Meta/hub.md
            with self.assertRaises(RunnerSecurityError):
                ctx.validate_path(self.repo_dir / "vault" / "00-Meta" / "hub.md", mode="w")

            self.assertEqual(ctx.status, RunStatus.ABORTED)

        # Verify incident was logged to audit.jsonl with severity 'crítica'
        audit_file = self.repo_dir / "vault" / "04-Machine" / "runs" / "audit.jsonl"
        self.assertTrue(audit_file.exists(), "audit.jsonl must be created on security violation")
        lines = audit_file.read_text(encoding="utf-8").strip().splitlines()
        self.assertTrue(len(lines) >= 1)
        audit_entry = json.loads(lines[-1])
        self.assertEqual(audit_entry.get("severity"), "crítica")
        self.assertEqual(audit_entry.get("task_id"), "adv-abort-01")

    def test_secret_denial_patterns_blocked(self):
        """GOV-004: Accessing .env, id_rsa, .pem, or credentials must be blocked."""
        cfg = RunConfig(
            task_id="adv-secret-01",
            repo_path=self.repo_dir,
            vault_dir=self.repo_dir / "vault",
        )

        forbidden_targets = [
            self.repo_dir / ".env",
            self.repo_dir / "id_rsa",
            self.repo_dir / "keys" / "server.pem",
            self.repo_dir / ".aws" / "credentials",
        ]

        with self.runner.create_run(cfg) as ctx:
            for target in forbidden_targets:
                with self.assertRaises(RunnerSecurityError):
                    ctx.validate_path(target, mode="r")

    def test_sandbox_teardown_guarantee_after_exception(self):
        """Sandbox directory must be purged completely even if an uncaught exception occurs."""
        cfg = RunConfig(
            task_id="adv-crash-01",
            repo_path=self.repo_dir,
            vault_dir=self.repo_dir / "vault",
        )
        sandbox_path = None

        try:
            with self.runner.create_run(cfg) as ctx:
                sandbox_path = ctx.sandbox_path
                self.assertTrue(sandbox_path.exists())
                # Create files inside sandbox
                (sandbox_path / "scratch_file.tmp").write_text("temp data", encoding="utf-8")
                # Simulate crash
                raise RuntimeError("Unexpected agent crash")
        except RuntimeError:
            pass

        # Verify sandbox directory was cleaned up
        self.assertIsNotNone(sandbox_path)
        self.assertFalse(sandbox_path.exists(), "Sandbox must be destroyed after exception")


if __name__ == "__main__":
    unittest.main()
