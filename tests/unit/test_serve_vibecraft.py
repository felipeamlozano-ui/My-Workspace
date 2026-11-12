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
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen
from unittest.mock import MagicMock, patch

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
        self.assertIn("building", state)
        self.assertIn("departments", state)
        self.assertIn("agents_summary", state)
        self.assertIn("commands", state)
        self.assertIn("command_history", state)

        self.assertEqual(state["building"]["total_floors"], 3)
        self.assertEqual(state["building"]["total_departments"], 10)
        self.assertEqual(state["building"]["total_agents"], 60)
        self.assertEqual(state["agents_summary"]["total"], 60)
        self.assertIn("navegacao_browser", state["departments"])
        self.assertEqual(state["departments"]["navegacao_browser"]["floor"], "terreo")
        self.assertEqual(state["departments"]["navegacao_browser"]["agent_count"], 4)

        # Verify HQ 1 floor payload includes navegacao_browser and sums to 60
        terreo_floor = next(f for f in state["building"]["floors"] if f["id"] == "terreo")
        self.assertIn("navegacao_browser", terreo_floor["departments"])
        self.assertEqual(terreo_floor["agent_count"], 22)

        # Verify additive Prédio 2 (Annex) & Campus keys
        self.assertIn("buildings", state)
        self.assertEqual(len(state["buildings"]), 2)
        self.assertEqual(state["campus_summary"]["total_agents"], 96)
        self.assertEqual(state["campus_summary"]["total_departments"], 16)
        self.assertIn("annex_departments", state)
        self.assertEqual(len(state["annex_departments"]), 6)
        self.assertIn("comunicacao_formatacao", state["annex_departments"])
        self.assertIn("agents_activity", state)
        self.assertIn("agent_messages", state)
        self.assertIn("inter_building_links", state)

        for s_id in CANONICAL_STATION_IDS:
            self.assertIn(s_id, state["stations"])
            self.assertEqual(state["stations"][s_id]["state"], "repouso")

    def test_dispatch_command_flow(self):
        """Dispatching a custom command assigns task to agent/department, computes plan hash, and records history."""
        cmd_res = self.server_state.dispatch_command(
            agent_id="agent_iot_02",
            department="automacao_dispositivos",
            project_id="agrosense",
            prompt="Calibrar relé de irrigação no dispositivo MQTT 04",
        )
        self.assertTrue(cmd_res["success"])
        self.assertEqual(cmd_res["agent_id"], "agent_iot_02")
        self.assertEqual(cmd_res["department"], "automacao_dispositivos")
        self.assertEqual(cmd_res["project_id"], "agrosense")
        self.assertEqual(cmd_res["state"], "espera")
        self.assertTrue(len(cmd_res["plan_hash"]) == 64)
        self.assertTrue(len(cmd_res["challenge_token"]) == 32)
        self.assertIn("office_state", cmd_res)

        state = cmd_res["office_state"]
        self.assertEqual(state["departments"]["automacao_dispositivos"]["state"], "espera")
        self.assertEqual(state["departments"]["automacao_dispositivos"]["waiting_approval"], 1)
        self.assertEqual(len(state["commands"]), 1)
        self.assertEqual(state["commands"][0]["task_id"], cmd_res["task_id"])

        # Empty prompt should fail gracefully
        empty_res = self.server_state.dispatch_command(prompt="   ")
        self.assertFalse(empty_res["success"])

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

    def test_waha_status_probe_states(self):
        """Verify WAHA probe returns online, qr_pending, and offline accurately."""
        def _mock_resp(payload: list):
            cm = MagicMock()
            resp = MagicMock()
            resp.read.return_value = json.dumps(payload).encode("utf-8")
            cm.__enter__.return_value = resp
            cm.__exit__.return_value = False
            return cm

        with patch("scripts.serve_vibecraft.urllib.request.urlopen", side_effect=URLError("conn refused")):
            res_off = self.server_state.get_waha_status()
            self.assertEqual(res_off["status"], "offline")
            self.assertEqual(res_off["dashboard_url"], "http://127.0.0.1:3000/dashboard")
            state_off = self.server_state.get_consolidated_state()
            self.assertEqual(state_off["hud"]["waha"], "offline")

        for pending_status in ("SCAN_QR_CODE", "STARTING", "STOPPED"):
            with patch(
                "scripts.serve_vibecraft.urllib.request.urlopen",
                return_value=_mock_resp([{"name": "default", "status": pending_status}]),
            ):
                res_qr = self.server_state.get_waha_status()
                self.assertEqual(res_qr["status"], "qr_pending")

        with patch(
            "scripts.serve_vibecraft.urllib.request.urlopen",
            return_value=_mock_resp([{"name": "default", "status": "WORKING"}]),
        ):
            res_on = self.server_state.get_waha_status()
            self.assertEqual(res_on["status"], "online")
            state_on = self.server_state.get_consolidated_state()
            self.assertEqual(state_on["hud"]["waha"], "online")

    def test_waha_webhook_owner_only_and_hitl_flow(self):
        """External messages notify only owner; owner commands queue HITL and approve via short code."""
        sent_messages: list[tuple[str, str]] = []
        self.server_state.owner_whatsapp_jid = "553588242754@c.us"
        self.server_state.waha_adapter.send_message = (
            lambda chat_id, text, session_name=None: sent_messages.append((chat_id, text)) or True
        )

        # 1. API echo must be ignored
        echo_res = self.server_state.handle_waha_webhook({
            "event": "message.any",
            "payload": {"id": "msg_echo_1", "from": "553588242754@c.us", "fromMe": True, "source": "api", "body": "bot"},
        })
        self.assertFalse(echo_res["handled"])
        self.assertEqual(len(sent_messages), 0)

        # 2. External contact message -> ignored silently (no double notification, never replies to sender)
        ext_res = self.server_state.handle_waha_webhook({
            "event": "message",
            "payload": {"id": "msg_ext_1", "from": "5511999999999@c.us", "fromMe": False, "body": "Oi, tudo bem?"},
        })
        self.assertFalse(ext_res["handled"])
        self.assertEqual(ext_res["reason"], "external_chat_ignored")
        self.assertEqual(len(sent_messages), 0)

        # 3. Owner sends command -> creates AWAITING_APPROVAL task and asks owner to confirm
        cmd_res = self.server_state.handle_waha_webhook({
            "event": "message.any",
            "payload": {
                "id": "msg_owner_1",
                "from": "553588242754@c.us",
                "to": "553588242754@c.us",
                "fromMe": True,
                "source": "app",
                "body": "Preparar envio de confirmação da Fect",
            },
        })
        self.assertTrue(cmd_res["handled"])
        self.assertEqual(cmd_res["mode"], "owner_command_queued_hitl")
        short_code = cmd_res["short_code"]
        self.assertEqual(sent_messages[-1][0], "553588242754@c.us")
        self.assertIn(short_code, sent_messages[-1][1])

        # 4. Owner replies APPROVE <short_code> -> approves task and confirms to owner
        appr_res = self.server_state.handle_waha_webhook({
            "event": "message.any",
            "payload": {
                "id": "msg_owner_2",
                "from": "553588242754@c.us",
                "to": "553588242754@c.us",
                "fromMe": True,
                "source": "app",
                "body": f"APPROVE {short_code}",
            },
        })
        self.assertTrue(appr_res["handled"])
        self.assertEqual(appr_res["mode"], "approval_processed")
        self.assertEqual(appr_res["decision"], "approved")
        self.assertEqual(sent_messages[-1][0], "553588242754@c.us")

        # 5. Owner self-chat via WhatsApp @lid (without 'to' field) works too
        lid_res = self.server_state.handle_waha_webhook({
            "event": "message.any",
            "me": {"id": "553588242754@c.us", "lid": "22054774534287@lid"},
            "payload": {
                "id": "msg_owner_lid_1",
                "from": "22054774534287@lid",
                "fromMe": True,
                "source": "app",
                "body": "STATUS",
            },
        })
        self.assertTrue(lid_res["handled"])
        self.assertEqual(lid_res["mode"], "status_reply")
        self.assertEqual(sent_messages[-1][0], "553588242754@c.us")

    def test_waha_webhook_natural_language_status_and_dynamic_routing(self):
        """Natural-language status queries reply immediately without HITL; tasks route dynamically (never hardcoded agrosense)."""
        sent_messages: list[tuple[str, str]] = []
        self.server_state.owner_whatsapp_jid = "553588242754@c.us"
        self.server_state.waha_adapter.send_message = (
            lambda chat_id, text, session_name=None: sent_messages.append((chat_id, text)) or True
        )

        # 1. Natural-language status query -> immediate status_reply with WAHA + tasks, zero tasks created
        tasks_before = len(self.server_state.orchestrator.repo.list_all())
        with patch.object(
            self.server_state,
            "get_waha_status",
            return_value={"status": "online", "dashboard_url": "http://127.0.0.1:3000/dashboard", "sessions": []},
        ):
            nl_status_res = self.server_state.handle_waha_webhook({
                "event": "message.any",
                "me": {"id": "553588242754@c.us", "lid": "22054774534287@lid"},
                "payload": {
                    "id": "msg_nl_status_1",
                    "from": "22054774534287@lid",
                    "fromMe": True,
                    "source": "app",
                    "body": "Como está a situação atual dos Agentes de IA?",
                },
            })

        self.assertTrue(nl_status_res["handled"])
        self.assertEqual(nl_status_res["mode"], "status_reply")
        self.assertEqual(nl_status_res["waha_status"], "online")
        self.assertEqual(len(self.server_state.orchestrator.repo.list_all()), tasks_before)
        self.assertEqual(sent_messages[-1][0], "553588242754@c.us")
        self.assertIn("WAHA WhatsApp: `online`", sent_messages[-1][1])
        self.assertNotIn("agrosense", sent_messages[-1][1].lower())

        # 2. Actionable owner command (Fect/email) -> routes to operacoes_conteudo/workspace, NOT agrosense
        fect_res = self.server_state.handle_waha_webhook({
            "event": "message.any",
            "payload": {
                "id": "msg_fect_1",
                "from": "553588242754@c.us",
                "to": "553588242754@c.us",
                "fromMe": True,
                "source": "app",
                "body": "Preparar envio de confirmação da Fect por email",
            },
        })
        self.assertTrue(fect_res["handled"])
        self.assertEqual(fect_res["mode"], "owner_command_queued_hitl")
        self.assertEqual(fect_res["department"], "operacoes_conteudo")
        self.assertEqual(fect_res["agent_id"], "agent_ops_01")
        self.assertEqual(fect_res["project_id"], "workspace")
        self.assertNotIn("agrosense", sent_messages[-1][1].lower())

        # 3. dispatch_command without explicit department/agent/project routes dynamically
        dyn_cmd = self.server_state.dispatch_command(prompt="Organizar fotos e documentos da Fect no email")
        self.assertTrue(dyn_cmd["success"])
        self.assertEqual(dyn_cmd["department"], "operacoes_conteudo")
        self.assertEqual(dyn_cmd["agent_id"], "agent_ops_01")
        self.assertEqual(dyn_cmd["project_id"], "workspace")

        # 4. Third-party external message still ignored (strict owner-only outbound policy)
        ext_res = self.server_state.handle_waha_webhook({
            "event": "message",
            "payload": {"id": "msg_ext_2", "from": "5511988887777@c.us", "fromMe": False, "body": "Como está a situação atual dos Agentes de IA?"},
        })
        self.assertFalse(ext_res["handled"])
        self.assertEqual(ext_res["reason"], "external_chat_ignored")

    def test_autonomous_browser_execution_whatsapp_completion(self):
        """Approved browser task runs execute_autonomous_task and sends real extracted output to owner WhatsApp."""
        from agentos_core.browser.local_browser import BrowserResult

        sent_messages: list[tuple[str, str]] = []
        self.server_state.owner_whatsapp_jid = "553588242754@c.us"
        self.server_state.waha_adapter.send_message = (
            lambda chat_id, text, session_name=None: sent_messages.append((chat_id, text)) or True
        )

        mock_browser_res = BrowserResult(
            ok=True,
            url="https://example.com",
            final_url="https://example.com/",
            title="Example Domain",
            summary="This domain is for use in illustrative examples in documents.",
            browser_used="chrome.exe",
        )

        with patch(
            "agentos_core.browser.local_browser.LocalBrowserAgent.navigate_and_extract",
            return_value=mock_browser_res,
        ):
            cmd_res = self.server_state.handle_waha_webhook({
                "event": "message.any",
                "payload": {
                    "id": "msg_browser_1",
                    "from": "553588242754@c.us",
                    "to": "553588242754@c.us",
                    "fromMe": True,
                    "source": "app",
                    "body": "Abra o site https://example.com e me diga o título",
                },
            })
            self.assertTrue(cmd_res["handled"])
            self.assertEqual(cmd_res["department"], "navegacao_browser")
            short_code = cmd_res["short_code"]

            appr_res = self.server_state.handle_waha_webhook({
                "event": "message.any",
                "payload": {
                    "id": "msg_browser_2",
                    "from": "553588242754@c.us",
                    "to": "553588242754@c.us",
                    "fromMe": True,
                    "source": "app",
                    "body": f"APPROVE {short_code}",
                },
            })
            self.assertTrue(appr_res["handled"])
            self.assertEqual(appr_res["decision"], "approved")

            # Wait briefly for background autonomous executor thread to notify WhatsApp
            for _ in range(30):
                if any("Example Domain" in m[1] for m in sent_messages):
                    break
                time.sleep(0.1)

        completion_msgs = [m[1] for m in sent_messages if "Example Domain" in m[1]]
        self.assertTrue(
            completion_msgs,
            f"Expected real browser title in WhatsApp completion messages, got: {sent_messages}",
        )

    def test_autonomous_audit_execution_whatsapp_completion(self):
        """Approved code audit task runs execute_autonomous_task and sends real file:line findings to WhatsApp."""
        sent_messages: list[tuple[str, str]] = []
        self.server_state.owner_whatsapp_jid = "553588242754@c.us"
        self.server_state.waha_adapter.send_message = (
            lambda chat_id, text, session_name=None: sent_messages.append((chat_id, text)) or True
        )

        # Create a local ruin_runner folder inside test_root so autonomous_executor finds it
        ruin_dir = self.test_root / "ruin_runner"
        ruin_dir.mkdir(parents=True, exist_ok=True)
        (ruin_dir / "game.js").write_text(
            "const coins = Number(localStorage.getItem('coins') || 0);\n"
            "eval('console.log(1)');\n",
            encoding="utf-8",
        )

        cmd_res = self.server_state.handle_waha_webhook({
            "event": "message.any",
            "payload": {
                "id": "msg_audit_1",
                "from": "553588242754@c.us",
                "to": "553588242754@c.us",
                "fromMe": True,
                "source": "app",
                "body": "Faça uma auditoria de segurança no projeto ruin_runner",
            },
        })
        self.assertTrue(cmd_res["handled"])
        self.assertEqual(cmd_res["department"], "engenharia_projetos")
        self.assertEqual(cmd_res["project_id"], "ruinrunner")
        short_code = cmd_res["short_code"]

        appr_res = self.server_state.handle_waha_webhook({
            "event": "message.any",
            "payload": {
                "id": "msg_audit_2",
                "from": "553588242754@c.us",
                "to": "553588242754@c.us",
                "fromMe": True,
                "source": "app",
                "body": f"APPROVE {short_code}",
            },
        })
        self.assertTrue(appr_res["handled"])
        self.assertEqual(appr_res["decision"], "approved")

        for _ in range(30):
            if any("game.js" in m[1] for m in sent_messages):
                break
            time.sleep(0.1)

        audit_msgs = [m[1] for m in sent_messages if "game.js" in m[1]]
        self.assertTrue(
            audit_msgs,
            f"Expected real file:line audit findings in WhatsApp completion messages, got: {sent_messages}",
        )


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

    def test_get_api_waha_status(self):
        url = f"http://127.0.0.1:{self.port}/api/waha/status"
        req = Request(url)
        with urlopen(req) as resp:
            self.assertEqual(resp.status, 200)
            data = json.loads(resp.read().decode("utf-8"))
            self.assertIn(data["status"], ("online", "qr_pending", "offline"))
            self.assertEqual(data["dashboard_url"], "http://127.0.0.1:3000/dashboard")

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

    def test_post_command_endpoint(self):
        cmd_url = f"http://127.0.0.1:{self.port}/api/office/command"
        cmd_body = json.dumps({
            "agent_id": "agent_waha_01",
            "department": "recepcao_waha",
            "project_id": "tupilingo",
            "prompt": "Enviar relatório diário de status via WhatsApp WAHA",
        }).encode("utf-8")
        req = Request(cmd_url, data=cmd_body, headers={"Content-Type": "application/json"})
        with urlopen(req) as resp:
            self.assertEqual(resp.status, 200)
            data = json.loads(resp.read().decode("utf-8"))
            self.assertTrue(data["success"])
            self.assertEqual(data["agent_id"], "agent_waha_01")
            self.assertEqual(data["department"], "recepcao_waha")
            self.assertEqual(data["project_id"], "tupilingo")
            self.assertEqual(data["state"], "espera")
            self.assertIn("office_state", data)
            self.assertEqual(
                data["office_state"]["departments"]["recepcao_waha"]["state"],
                "espera",
            )
            task_id = data["task_id"]

        # Approve the custom command task via /api/office/approve
        appr_url = f"http://127.0.0.1:{self.port}/api/office/approve"
        appr_body = json.dumps({"task_id": task_id, "decision": "approved"}).encode("utf-8")
        appr_req = Request(appr_url, data=appr_body, headers={"Content-Type": "application/json"})
        with urlopen(appr_req) as resp:
            self.assertEqual(resp.status, 200)
            appr_data = json.loads(resp.read().decode("utf-8"))
            self.assertTrue(appr_data["success"])
            self.assertEqual(appr_data["status"], "approved")

    def test_get_api_office_messages_and_agent_endpoints(self):
        msgs_url = f"http://127.0.0.1:{self.port}/api/office/messages"
        with urlopen(Request(msgs_url)) as resp:
            self.assertEqual(resp.status, 200)
            data = json.loads(resp.read().decode("utf-8"))
            self.assertIn("messages", data)
            self.assertIn("inter_building_links", data)
            self.assertIn("agents_activity", data)

        agent_url = f"http://127.0.0.1:{self.port}/api/office/agent/agent_alfred_01"
        with urlopen(Request(agent_url)) as resp:
            self.assertEqual(resp.status, 200)
            ag_data = json.loads(resp.read().decode("utf-8"))
            self.assertEqual(ag_data["agent_id"], "agent_alfred_01")
            self.assertIn("messages", ag_data)


if __name__ == "__main__":
    unittest.main()
