"""
tests/unit/test_serve_vibecraft.py — Unit test suite for Vibecraft Visual Office HTTP Server.

Tests:
1. Visual state machine mapping (4 canonical visual states: repouso, alerta, execução, espera).
2. VibecraftServerState snapshot generation (stations, HUD, tasks, pending approvals).
3. Live trigger endpoint /api/office/trigger (AgroSense telemetry anomaly).
4. Live approval endpoint /api/office/approve (Ed25519 signature verification and execution advance).
5. HTTP Server loopback endpoints and defensive security headers.
"""

from __future__ import annotations

import json
import socketserver
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import Request, urlopen

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
CORE_DIR = REPO_ROOT / "core"
SCRIPTS_DIR = REPO_ROOT / "scripts"
if str(CORE_DIR) not in sys.path:
    sys.path.insert(0, str(CORE_DIR))
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from agentos_core.approvals.broker import generate_key_pair
from agentos_core.orchestrator.state_machine import TaskState
from agentos_core.runner.agy_runner import safe_rmtree
from scripts.serve_vibecraft import (
    CANONICAL_STATION_IDS,
    VibecraftHandler,
    VibecraftServerState,
    map_task_to_visual_state,
)


class TestVibecraftState(unittest.TestCase):
    def setUp(self):
        self.test_root = Path(tempfile.mkdtemp(prefix="test_vibecraft_state_"))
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
        priv_key, pub_key = generate_key_pair()
        priv_pem = priv_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
        pub_pem = pub_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        (self.test_root / "keys" / "approval_broker.pem").write_bytes(priv_pem)
        (self.test_root / "keys" / "approval_broker.pub").write_bytes(pub_pem)

        (self.test_root / "app.py").write_text("# App\n", encoding="utf-8")
        subprocess.run(["git", "-C", str(self.test_root), "add", "."], check=True)
        subprocess.run(["git", "-C", str(self.test_root), "commit", "-m", "Initial commit"], check=True)

        self.server_state = VibecraftServerState(repo_root=self.test_root, vault_dir=self.vault_dir)

    def tearDown(self):
        safe_rmtree(self.test_root)

    def test_visual_state_mapping(self):
        """Validate mapping of TaskState to 4 canonical visual states (Etapa 28.1)."""
        self.assertEqual(map_task_to_visual_state(TaskState.NEW), "repouso")
        self.assertEqual(map_task_to_visual_state(TaskState.COMPLETED), "repouso")
        self.assertEqual(map_task_to_visual_state(TaskState.TRIGGERED), "alerta")
        self.assertEqual(map_task_to_visual_state(TaskState.PLANNING), "execucao")
        self.assertEqual(map_task_to_visual_state(TaskState.EXECUTING), "execucao")
        self.assertEqual(map_task_to_visual_state(TaskState.AWAITING_APPROVAL), "espera")
        self.assertEqual(map_task_to_visual_state(TaskState.APPROVED), "espera")

    def test_initial_consolidated_state(self):
        """Initial state contains 8 canonical project stations in repouso state."""
        state = self.server_state.get_consolidated_state()
        self.assertEqual(state["status"], "online")
        self.assertIn("stations", state)
        self.assertIn("hud", state)

        for s_id in CANONICAL_STATION_IDS:
            self.assertIn(s_id, state["stations"])
            self.assertEqual(state["stations"][s_id]["state"], "repouso")

    def test_trigger_anomaly_and_approval_flow(self):
        """Triggering anomaly creates task in espera; approving executes and finishes."""
        # 1. Trigger anomaly
        trig = self.server_state.trigger_anomaly(project_id="agrosense", sensor_id="sensor_07")
        self.assertTrue(trig["success"])
        task_id = trig["task_id"]
        self.assertEqual(trig["state"], "espera")

        # Verify state snapshot reflects espera for agrosense
        state1 = self.server_state.get_consolidated_state()
        self.assertEqual(state1["stations"]["agrosense"]["state"], "espera")
        self.assertEqual(len(state1["pending_approvals"]), 1)
        self.assertEqual(state1["pending_approvals"][0]["task_id"], task_id)

        # 2. Approve Task
        appr = self.server_state.approve_task_and_execute(task_id=task_id)
        self.assertTrue(appr["success"])
        self.assertEqual(appr["status"], "approved")

        # Allow execution thread to finish
        time.sleep(1.0)
        final_task = self.server_state.orchestrator.repo.get(task_id)
        self.assertIn(final_task.status, (TaskState.EXECUTING, TaskState.COMPLETED))


class TestVibecraftHttpServer(unittest.TestCase):
    """Test HTTP endpoints and security headers via loopback test server."""

    @classmethod
    def setUpClass(cls):
        cls.test_root = Path(tempfile.mkdtemp(prefix="test_vibecraft_http_"))
        subprocess.run(["git", "init", str(cls.test_root)], check=True, capture_output=True)
        subprocess.run(["git", "-C", str(cls.test_root), "config", "user.name", "TestUser"], check=True)
        subprocess.run(["git", "-C", str(cls.test_root), "config", "user.email", "test@example.com"], check=True)

        cls.vault_dir = cls.test_root / "vault"
        (cls.vault_dir / "00-Meta").mkdir(parents=True, exist_ok=True)
        (cls.vault_dir / "01-Projects").mkdir(parents=True, exist_ok=True)
        (cls.vault_dir / "04-Machine" / "runs").mkdir(parents=True, exist_ok=True)
        (cls.vault_dir / "04-Machine" / "scratch").mkdir(parents=True, exist_ok=True)
        (cls.test_root / "keys").mkdir(parents=True, exist_ok=True)

        from cryptography.hazmat.primitives import serialization
        priv_key, pub_key = generate_key_pair()
        priv_pem = priv_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
        pub_pem = pub_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        (cls.test_root / "keys" / "approval_broker.pem").write_bytes(priv_pem)
        (cls.test_root / "keys" / "approval_broker.pub").write_bytes(pub_pem)

        (cls.test_root / "main.py").write_text("# Main\n", encoding="utf-8")
        subprocess.run(["git", "-C", str(cls.test_root), "add", "."], check=True)
        subprocess.run(["git", "-C", str(cls.test_root), "commit", "-m", "Initial commit"], check=True)

        cls.web_dir = REPO_ROOT / "web" / "office"
        cls.server_state = VibecraftServerState(repo_root=cls.test_root, vault_dir=cls.vault_dir)

        # Pick random available port
        import socket
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            cls.port = s.getsockname()[1]

        def handler_factory(*args, **kwargs):
            return VibecraftHandler(*args, web_dir=cls.web_dir, server_state=cls.server_state, **kwargs)

        cls.httpd = socketserver.TCPServer(("127.0.0.1", cls.port), handler_factory)
        cls.server_thread = threading.Thread(target=cls.httpd.serve_forever, daemon=True)
        cls.server_thread.start()
        time.sleep(0.3)

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown()
        cls.httpd.server_close()
        safe_rmtree(cls.test_root)

    def test_get_index_html_and_security_headers(self):
        url = f"http://127.0.0.1:{self.port}/"
        req = Request(url)
        with urlopen(req) as resp:
            self.assertEqual(resp.status, 200)
            self.assertEqual(resp.getheader("X-Content-Type-Options"), "nosniff")
            self.assertEqual(resp.getheader("X-Frame-Options"), "DENY")
            self.assertEqual(resp.getheader("Referrer-Policy"), "no-referrer")
            self.assertIn("default-src 'self'", resp.getheader("Content-Security-Policy", ""))
            content = resp.read().decode("utf-8")
            self.assertIn("VIBECRAFT OFFICE", content)

    def test_get_api_office_state(self):
        url = f"http://127.0.0.1:{self.port}/api/office/state"
        req = Request(url)
        with urlopen(req) as resp:
            self.assertEqual(resp.status, 200)
            data = json.loads(resp.read().decode("utf-8"))
            self.assertEqual(data["status"], "online")
            self.assertIn("stations", data)
            self.assertIn("agrosense", data["stations"])

    def test_post_trigger_and_approve_endpoints(self):
        # 1. POST /api/office/trigger
        trig_url = f"http://127.0.0.1:{self.port}/api/office/trigger"
        body = json.dumps({"project_id": "agrosense"}).encode("utf-8")
        req = Request(trig_url, data=body, headers={"Content-Type": "application/json"})
        with urlopen(req) as resp:
            self.assertEqual(resp.status, 200)
            trig_data = json.loads(resp.read().decode("utf-8"))
            self.assertTrue(trig_data["success"])
            task_id = trig_data["task_id"]

        # 2. POST /api/office/approve
        appr_url = f"http://127.0.0.1:{self.port}/api/office/approve"
        appr_body = json.dumps({"task_id": task_id, "decision": "approved"}).encode("utf-8")
        appr_req = Request(appr_url, data=appr_body, headers={"Content-Type": "application/json"})
        with urlopen(appr_req) as resp:
            self.assertEqual(resp.status, 200)
            appr_data = json.loads(resp.read().decode("utf-8"))
            self.assertTrue(appr_data["success"])
            self.assertEqual(appr_data["status"], "approved")


if __name__ == "__main__":
    unittest.main()
