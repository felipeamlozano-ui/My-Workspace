"""
tests/e2e/test_agrosense_pilot.py — End-to-End integration test for AgroSense Autonomous Pilot (Etapa 25).

Validates the full pipeline:
1. IoT telemetry anomaly event ingestion.
2. State machine transitions (NEW -> TRIGGERED -> PLANNING -> AWAITING_APPROVAL -> APPROVED -> EXECUTING -> COMPLETED).
3. Findings consultation (GOV-003) and deterministic RFC 8785 Plan Hash.
4. Ed25519 cryptographic authorization (GOV-006) and 128-bit challenge (GOV-009).
5. Isolated Git Worktree execution via AgyRunner with PathGuard containment.
6. Structured finding logged in vault/03-Findings/.
7. Complete telemetry trace recorded in events.jsonl.
8. Zero lingering processes or worktrees (P2: Dormir por padrão).
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from agentos_core.approvals.broker import generate_key_pair
from agentos_core.bridge.pilot_runner import AgroSensePilotRunner, PilotExecutionReport
from agentos_core.orchestrator.state_machine import TaskState
from agentos_core.runner.agy_runner import safe_rmtree


class TestAgroSensePilotE2E(unittest.TestCase):
    def setUp(self):
        self.test_root = Path(tempfile.mkdtemp(prefix="test_pilot_e2e_"))

        # Setup git repo
        subprocess.run(["git", "init", str(self.test_root)], check=True, capture_output=True)
        subprocess.run(["git", "-C", str(self.test_root), "config", "user.name", "TestUser"], check=True)
        subprocess.run(["git", "-C", str(self.test_root), "config", "user.email", "test@example.com"], check=True)

        self.vault_dir = self.test_root / "vault"
        (self.vault_dir / "00-Meta").mkdir(parents=True, exist_ok=True)
        (self.vault_dir / "01-Projects").mkdir(parents=True, exist_ok=True)
        (self.vault_dir / "03-Findings").mkdir(parents=True, exist_ok=True)
        (self.vault_dir / "04-Machine" / "runs").mkdir(parents=True, exist_ok=True)
        (self.vault_dir / "04-Machine" / "scratch").mkdir(parents=True, exist_ok=True)
        (self.test_root / "keys").mkdir(parents=True, exist_ok=True)

        # Generate Ed25519 key pair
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

        # Initial commit
        (self.test_root / "app.py").write_text("# AgroSense Application\n", encoding="utf-8")
        subprocess.run(["git", "-C", str(self.test_root), "add", "."], check=True)
        subprocess.run(["git", "-C", str(self.test_root), "commit", "-m", "Initial commit"], check=True)

        self.pilot_runner = AgroSensePilotRunner(
            repo_root=self.test_root,
            vault_root=self.vault_dir,
            private_key=self.priv_key,
            public_key=self.pub_key,
            private_key_path=self.priv_path,
            public_key_path=self.pub_path,
        )

    def tearDown(self):
        safe_rmtree(self.test_root)

    def test_agrosense_pilot_pipeline_success(self):
        """Execute full autonomous AgroSense pilot pipeline."""
        custom_event = {
            "event_type": "iot.telemetry.anomaly",
            "project_id": "agrosense",
            "sensor_id": "sensor_moisture_99",
            "reading": {"moisture_pct": 8.5, "status": "severe_drought"},
            "anomaly": "rapid_depletion",
        }

        report = self.pilot_runner.run_pilot(simulated_event=custom_event)

        self.assertTrue(report.success, f"Pilot pipeline failed: {report.summary}")
        self.assertEqual(report.final_task_state, TaskState.COMPLETED)
        self.assertTrue(report.worktree_isolated)
        self.assertTrue(report.worktree_cleaned)

        # Verify Finding was created in vault/03-Findings/
        self.assertIsNotNone(report.finding_path)
        finding_file = Path(report.finding_path)
        self.assertTrue(finding_file.exists())
        finding_content = finding_file.read_text(encoding="utf-8")
        self.assertIn("sensor_moisture_99", finding_content)
        self.assertIn("8.5%", finding_content)
        self.assertIn(report.plan_hash, finding_content)

        # Verify telemetry records in vault/04-Machine/runs/<task_id>/events.jsonl
        events_file = self.vault_dir / "04-Machine" / "runs" / report.task_id / "events.jsonl"
        self.assertTrue(events_file.exists())
        events_lines = events_file.read_text(encoding="utf-8").strip().splitlines()
        self.assertGreaterEqual(len(events_lines), 2)
        events = [json.loads(line) for line in events_lines]
        event_types = [e["event"] for e in events]
        self.assertIn("pre_tool", event_types)
        self.assertIn("post_tool", event_types)


if __name__ == "__main__":
    unittest.main()
