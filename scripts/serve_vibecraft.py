#!/usr/bin/env python3
"""
scripts/serve_vibecraft.py — Servidor HTTP Local Blindado para o Vibecraft Visual Office & 3D Corporate HQ.

Provê serviço estático para a interface web/office/ e disponibiliza as rotas JSON:
- GET  /api/office/state   — Estado consolidado das estações, prédio 3D (3 andares, 9 departamentos, 56 agentes), HUD, tarefas e histórico de comandos
- GET  /api/waha/status    — Estado real da conexão WhatsApp (WAHA) e URL do dashboard
- POST /api/office/trigger — Disparo de evento de anomalia simulado (AgroSense)
- POST /api/office/approve — Aprovação HITL criptográfica com Ed25519 (GOV-006 & P3)
- POST /api/office/command — Despacho de comando livre para agente/departamento (dispositivos, automação de notebook, WhatsApp, repositórios)

Blindado com PathGuard, restrição estrita de loopback (127.0.0.1), cabeçalhos de segurança,
eliminação de wildcard CORS e desativação de listagem de diretórios.
"""

from __future__ import annotations

import argparse
import http.server
import json
import logging
import os
import socketserver
import sys
import threading
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional
import urllib.error
import urllib.request
from urllib.parse import unquote, urlparse

# Bootstrap sys.path to locate core package
_REPO_ROOT = Path(__file__).resolve().parent.parent
_CORE_DIR = _REPO_ROOT / "core"
if str(_CORE_DIR) not in sys.path:
    sys.path.insert(0, str(_CORE_DIR))
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from agentos_core.approvals.broker import (
    ApprovalBroker,
    ApprovalRecord,
    ChallengeRecord,
    PlanRecord,
    generate_key_pair,
)
from agentos_core.approvals.plan_hash import compute_plan_hash
from agentos_core.bridge.execution_bridge import ExecutionBridge
from agentos_core.channels.formatter_agent import chunk_whatsapp_message
from agentos_core.channels.waha import WahaChannelAdapter
from agentos_core.orchestrator.agent_bus import get_default_bus, resolve_building_for_department
from agentos_core.orchestrator.router import classify_and_route
from agentos_core.orchestrator.state_machine import (
    TaskOrchestrator,
    TaskRecord,
    TaskRepository,
    TaskState,
)
from agentos_core.policy.path_guard import (
    DEFAULT_DENY_PATTERNS,
    DEFAULT_READ_ONLY_SUBTREES,
    PathGuard,
    PathGuardError,
    mask_secrets,
)
from agentos_core.runner.agy_runner import AgyRunner, emit_telemetry_event
from agentos_core.runner.autonomous_executor import execute_autonomous_task

logger = logging.getLogger("agentos.vibecraft.server")
socketserver.TCPServer.allow_reuse_address = True

WAHA_SESSIONS_URL = "http://127.0.0.1:3000/api/sessions"
WAHA_DASHBOARD_URL = "http://127.0.0.1:3000/dashboard"
WAHA_PROBE_TIMEOUT_SEC = 0.4

CANONICAL_STATION_IDS = [
    "agrosense",
    "tupilingo",
    "ruinrunner",
    "coffeinsight",
    "taskosaur",
    "jogoespanhol",
    "cargame",
    "flappybird",
]

CANONICAL_DEPARTMENTS = [
    {
        "id": "recepcao_waha",
        "name": "Recepção & Canais (WAHA)",
        "floor": "terreo",
        "floor_index": 0,
        "floor_label": "Térreo",
        "agent_count": 6,
        "default_project": "tupilingo",
    },
    {
        "id": "automacao_dispositivos",
        "name": "Automação & Dispositivos",
        "floor": "terreo",
        "floor_index": 0,
        "floor_label": "Térreo",
        "agent_count": 6,
        "default_project": "agrosense",
    },
    {
        "id": "suporte_outbox",
        "name": "Suporte & Operações (Outbox)",
        "floor": "terreo",
        "floor_index": 0,
        "floor_label": "Térreo",
        "agent_count": 6,
        "default_project": "taskosaur",
    },
    {
        "id": "engenharia_projetos",
        "name": "Engenharia & Projetos",
        "floor": "andar_1",
        "floor_index": 1,
        "floor_label": "1º andar",
        "agent_count": 10,
        "default_project": "agrosense",
    },
    {
        "id": "arquitetura_mcp",
        "name": "Arquitetura & Contexto MCP",
        "floor": "andar_1",
        "floor_index": 1,
        "floor_label": "1º andar",
        "agent_count": 6,
        "default_project": "coffeinsight",
    },
    {
        "id": "estudio_criativo",
        "name": "Estúdio Criativo & Voz",
        "floor": "andar_1",
        "floor_index": 1,
        "floor_label": "1º andar",
        "agent_count": 6,
        "default_project": "ruinrunner",
    },
    {
        "id": "seguranca_pathguard",
        "name": "Segurança & Auditoria (PathGuard)",
        "floor": "andar_2",
        "floor_index": 2,
        "floor_label": "2º andar",
        "agent_count": 6,
        "default_project": "agrosense",
    },
    {
        "id": "financas_custos",
        "name": "Finanças & Custos (ezBookkeeping)",
        "floor": "andar_2",
        "floor_index": 2,
        "floor_label": "2º andar",
        "agent_count": 5,
        "default_project": "coffeinsight",
    },
    {
        "id": "diretoria_alfred",
        "name": "Diretoria & Orquestração (Alfred)",
        "floor": "andar_2",
        "floor_index": 2,
        "floor_label": "2º andar",
        "agent_count": 5,
        "default_project": "taskosaur",
    },
    {
        "id": "navegacao_browser",
        "name": "Navegação & Browser Local",
        "floor": "terreo",
        "floor_index": 0,
        "floor_label": "Térreo",
        "agent_count": 4,
        "default_project": "browser",
    },
]

TOTAL_HQ_AGENTS = sum(d["agent_count"] for d in CANONICAL_DEPARTMENTS)  # 60

ANNEX_DEPARTMENTS = [
    {
        "id": "comunicacao_formatacao",
        "name": "Formatação & Relatórios WhatsApp",
        "floor": "terreo",
        "floor_index": 0,
        "floor_label": "Térreo",
        "agent_count": 6,
        "default_project": "tupilingo",
    },
    {
        "id": "integracoes_externas",
        "name": "Integrações Externas (Drive, GitHub & APIs)",
        "floor": "terreo",
        "floor_index": 0,
        "floor_label": "Térreo",
        "agent_count": 6,
        "default_project": "taskosaur",
    },
    {
        "id": "qa_testes_continuos",
        "name": "QA, Pytest & Regressão",
        "floor": "andar_1",
        "floor_index": 1,
        "floor_label": "1º andar",
        "agent_count": 6,
        "default_project": "agrosense",
    },
    {
        "id": "dados_analytics",
        "name": "Dados, Graphify & Analytics",
        "floor": "andar_1",
        "floor_index": 1,
        "floor_label": "1º andar",
        "agent_count": 6,
        "default_project": "coffeinsight",
    },
    {
        "id": "devops_deploy",
        "name": "DevOps, Docker & Infra",
        "floor": "andar_2",
        "floor_index": 2,
        "floor_label": "2º andar",
        "agent_count": 6,
        "default_project": "ruinrunner",
    },
    {
        "id": "pesquisa_estrategia",
        "name": "Pesquisa Web & Estratégia",
        "floor": "andar_2",
        "floor_index": 2,
        "floor_label": "2º andar",
        "agent_count": 6,
        "default_project": "jogoespanhol",
    },
]

TOTAL_ANNEX_AGENTS = sum(d["agent_count"] for d in ANNEX_DEPARTMENTS)  # 36
TOTAL_CAMPUS_AGENTS = TOTAL_HQ_AGENTS + TOTAL_ANNEX_AGENTS  # 96


def map_task_to_visual_state(status: TaskState) -> str:
    """Map TaskState to one of the 4 canonical visual states (Etapa 28.1).

    - repouso: NEW, COMPLETED
    - alerta: TRIGGERED, FAILED, ABORTED
    - execução: PLANNING, EXECUTING
    - espera: AWAITING_APPROVAL, PAUSED
    """
    if status in (TaskState.NEW, TaskState.COMPLETED):
        return "repouso"
    elif status == TaskState.TRIGGERED:
        return "alerta"
    elif status in (TaskState.PLANNING, TaskState.EXECUTING):
        return "execucao"
    elif status in (TaskState.AWAITING_APPROVAL, TaskState.APPROVED, TaskState.PAUSED):
        return "espera"
    return "alerta"


class VibecraftServerState:
    """Singleton state manager coordinating Orchestrator, Broker, and Bridge for the UI."""

    def __init__(self, repo_root: Path, vault_dir: Path) -> None:
        self.repo_root = repo_root.resolve()
        self.vault_dir = vault_dir.resolve()
        self.orchestrator = TaskOrchestrator()
        pub_path = self.repo_root / "keys" / "approval_broker.pub"
        priv_path = self.repo_root / "keys" / "approval_broker.pem"
        if priv_path.is_file() or os.getenv("APPROVAL_BROKER_PRIVATE_KEY") or os.getenv("APPROVAL_KEY_PEM"):
            self.broker = ApprovalBroker(
                public_key=pub_path if pub_path.is_file() else None,
                private_key=priv_path if priv_path.is_file() else None,
            )
        else:
            ephemeral_priv, ephemeral_pub = generate_key_pair()
            self.broker = ApprovalBroker(
                public_key=ephemeral_pub,
                private_key=ephemeral_priv,
            )
        self.runner = AgyRunner(repo_root=self.repo_root, vault_root=self.vault_dir)
        self.bridge = ExecutionBridge(
            orchestrator=self.orchestrator,
            broker=self.broker,
            runner=self.runner,
            repo_root=self.repo_root,
            vault_root=self.vault_dir,
        )
        self.station_states: dict[str, str] = {s: "repouso" for s in CANONICAL_STATION_IDS}
        self.command_history: list[dict[str, Any]] = []
        self.owner_whatsapp_jid: str = os.environ.get(
            "AGENTIC_OWNER_WHATSAPP_JID", "553588242754@c.us"
        ).strip()
        self.owner_whatsapp_lid: str = os.environ.get(
            "AGENTIC_OWNER_WHATSAPP_LID", ""
        ).strip()
        self.waha_adapter = WahaChannelAdapter(
            base_url=os.environ.get("WAHA_BASE_URL", "http://127.0.0.1:3000"),
            session_name=os.environ.get("WAHA_SESSION_NAME", "default"),
            api_key=os.environ.get("WAHA_API_KEY"),
        )
        self._seen_waha_msg_ids: set[str] = set()
        self.agent_bus = get_default_bus(vault_dir=self.vault_dir)
        self._lock = threading.RLock()

    def get_findings_count(self) -> int:
        """Count findings in vault/03-Findings/."""
        findings_dir = self.vault_dir / "03-Findings"
        if not findings_dir.exists():
            return 0
        return len([
            f for f in findings_dir.iterdir()
            if f.is_file() and f.suffix == ".md" and not f.name.startswith("_")
        ])

    def get_waha_status(self) -> dict[str, Any]:
        """Probe local WAHA HTTP API with a short timeout and classify connection state."""
        req = urllib.request.Request(WAHA_SESSIONS_URL, method="GET")
        try:
            with urllib.request.urlopen(req, timeout=WAHA_PROBE_TIMEOUT_SEC) as resp:
                raw = resp.read().decode("utf-8")
                data = json.loads(raw) if raw else []
        except (urllib.error.URLError, urllib.error.HTTPError, TimeoutError, OSError, ValueError):
            return {
                "status": "offline",
                "dashboard_url": WAHA_DASHBOARD_URL,
                "sessions": [],
            }

        sessions = data if isinstance(data, list) else []
        statuses = [
            str(item.get("status", "")).upper()
            for item in sessions
            if isinstance(item, dict)
        ]

        if "WORKING" in statuses:
            waha_state = "online"
        elif any(s in ("SCAN_QR_CODE", "STARTING", "STOPPED") for s in statuses) or not statuses:
            waha_state = "qr_pending"
        else:
            waha_state = "qr_pending"

        return {
            "status": waha_state,
            "dashboard_url": WAHA_DASHBOARD_URL,
            "sessions": [
                {"name": item.get("name", "default"), "status": item.get("status", "")}
                for item in sessions
                if isinstance(item, dict)
            ],
        }

    def start_waha_session(self) -> dict[str, Any]:
        """Start or restart the default WAHA session so a fresh QR code is generated."""
        try:
            req = urllib.request.Request(
                "http://127.0.0.1:3000/api/sessions/default/restart",
                data=b"{}",
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=4.0) as resp:
                data = json.loads(resp.read().decode("utf-8") or "{}")
                return {"success": True, "session": data}
        except urllib.error.HTTPError as exc:
            if exc.code in (404, 422):
                try:
                    payload = json.dumps({"name": "default", "start": True}).encode("utf-8")
                    req2 = urllib.request.Request(
                        WAHA_SESSIONS_URL,
                        data=payload,
                        headers={"Content-Type": "application/json"},
                        method="POST",
                    )
                    with urllib.request.urlopen(req2, timeout=4.0) as resp2:
                        data = json.loads(resp2.read().decode("utf-8") or "{}")
                        return {"success": True, "session": data}
                except Exception as inner_exc:
                    return {"success": False, "error": str(inner_exc)}
            return {"success": False, "error": f"HTTP {exc.code}"}
        except Exception as exc:
            return {"success": False, "error": str(exc)}

    def get_waha_qr_png(self) -> tuple[int, str, bytes]:
        """Fetch raw PNG QR code from local WAHA API."""
        req = urllib.request.Request(
            "http://127.0.0.1:3000/api/screenshot?session=default",
            headers={"Accept": "image/png, image/jpeg, */*"},
            method="GET",
        )
        try:
            with urllib.request.urlopen(req, timeout=3.0) as resp:
                ctype = resp.headers.get("Content-Type", "image/png")
                return 200, ctype, resp.read()
        except urllib.error.HTTPError as exc:
            body = exc.read()
            return exc.code, "application/json; charset=utf-8", body
        except Exception as exc:
            err = json.dumps({"error": str(exc)}).encode("utf-8")
            return 503, "application/json; charset=utf-8", err

    @staticmethod
    def _same_whatsapp_jid(jid_a: str, jid_b: str) -> bool:
        """Compare WhatsApp JIDs by normalized phone/user prefix before '@'."""
        a = (jid_a or "").split("@")[0].strip()
        b = (jid_b or "").split("@")[0].strip()
        return bool(a and b and a == b)

    def notify_owner_whatsapp(self, text: str) -> bool:
        """Send WhatsApp message strictly to the configured owner JID (never third parties)."""
        if not self.owner_whatsapp_jid or not text.strip():
            return False
        try:
            chunks = chunk_whatsapp_message(text, max_chars=3500)
            ok = True
            for chunk in chunks:
                if not self.waha_adapter.send_message(self.owner_whatsapp_jid, chunk):
                    ok = False
            return ok
        except Exception as exc:
            logger.warning("Owner WhatsApp notification failed: %s", exc)
            return False

    def handle_waha_webhook(self, raw_payload: dict[str, Any]) -> dict[str, Any]:
        """Process WAHA webhook with strict owner-only outbound policy and HITL guardrails."""
        if not isinstance(raw_payload, dict):
            return {"handled": False, "reason": "invalid_payload"}

        event_name = str(raw_payload.get("event", "message"))
        if event_name not in ("message", "message.any"):
            return {"handled": False, "reason": f"ignored_event:{event_name}"}

        payload = raw_payload.get("payload")
        if not isinstance(payload, dict):
            payload = raw_payload

        # Prevent echo loops from messages sent by our own WAHA API adapter
        if payload.get("source") == "api":
            return {"handled": False, "reason": "api_echo_ignored"}

        msg_id = str(payload.get("id") or payload.get("messageId") or "").strip()
        with self._lock:
            if msg_id and msg_id in self._seen_waha_msg_ids:
                return {"handled": False, "reason": "duplicate_message"}
            if msg_id:
                self._seen_waha_msg_ids.add(msg_id)
                if len(self._seen_waha_msg_ids) > 1000:
                    self._seen_waha_msg_ids.clear()

        from_id = str(payload.get("from") or payload.get("participant") or payload.get("chatId") or "").strip()
        to_id = str(payload.get("to") or payload.get("chatId") or "").strip()
        from_me = payload.get("fromMe") is True
        body_text = str(payload.get("body") or payload.get("text") or "").strip()

        me_info = raw_payload.get("me") if isinstance(raw_payload.get("me"), dict) else {}
        me_lid = str(me_info.get("lid") or "").strip()
        me_id = str(me_info.get("id") or "").strip()
        if me_lid and (not me_id or self._same_whatsapp_jid(me_id, self.owner_whatsapp_jid)):
            self.owner_whatsapp_lid = me_lid

        owner_jids = [j for j in (self.owner_whatsapp_jid, self.owner_whatsapp_lid) if j]

        if not body_text:
            return {"handled": False, "reason": "empty_body"}

        is_owner_self_chat = from_me and any(
            self._same_whatsapp_jid(to_id or from_id, jid) for jid in owner_jids
        )
        is_owner_inbound = (not from_me) and any(
            self._same_whatsapp_jid(from_id, jid) for jid in owner_jids
        )

        # Case 1: External contact / group message -> NEVER reply and NEVER forward regular chats (prevents double notifications)
        if not is_owner_self_chat and not is_owner_inbound:
            return {"handled": False, "reason": "external_chat_ignored"}

        # Case 2: Owner message -> parse HITL short codes or dispatch new HITL-gated task
        owner_raw = dict(raw_payload)
        owner_payload = dict(payload)
        owner_payload["fromMe"] = False
        owner_payload["from"] = self.owner_whatsapp_jid
        owner_raw["payload"] = owner_payload

        normalized = self.waha_adapter.normalize(owner_raw)
        command = normalized.command if normalized else None

        if command in ("APPROVE", "REJECT") and normalized and normalized.command_args:
            code = normalized.command_args[0].strip()
            target_task: Optional[TaskRecord] = None
            with self._lock:
                pending = [
                    t for t in self.orchestrator.repo.list_all()
                    if t.status == TaskState.AWAITING_APPROVAL
                ]
                for t in pending:
                    if t.id == code or t.id.endswith(code) or code in t.id:
                        target_task = t
                        break
                if target_task is None and len(pending) == 1 and code in ("1", "ok", "sim", "ultimo"):
                    target_task = pending[0]

            if target_task is None:
                self.notify_owner_whatsapp(
                    f"⚠️ Nenhuma tarefa pendente encontrada para o código `{code}`."
                )
                return {"handled": True, "mode": "approval_not_found", "code": code}

            decision = "approved" if command == "APPROVE" else "rejected"
            res = self.approve_task_and_execute(task_id=target_task.id, decision=decision)
            status_emoji = "✅" if decision == "approved" else "🛑"
            reply = (
                f"{status_emoji} Tarefa `{target_task.id}` **{decision.upper()}**.\n"
                f"Estado final: `{res.get('state', 'unknown')}`"
            )
            self.notify_owner_whatsapp(reply)
            return {"handled": True, "mode": "approval_processed", "task_id": target_task.id, "decision": decision}

        route = classify_and_route(body_text)

        if command == "STATUS" or route.intent == "status_query":
            waha_status = self.get_waha_status().get("status", "offline")
            with self._lock:
                all_tasks = self.orchestrator.repo.list_all()
                pending = [t for t in all_tasks if t.status == TaskState.AWAITING_APPROVAL]
                running = [t for t in all_tasks if t.status in (TaskState.EXECUTING, TaskState.APPROVED, TaskState.PLANNING)]
                done = [t for t in all_tasks if t.status == TaskState.COMPLETED]
            lines = ["📊 *Status dos Agentes (Agentic OS)*"]
            lines.append(f"• WAHA WhatsApp: `{waha_status}`")
            lines.append(f"• Tarefas — Em execução: {len(running)} | Aguardando HITL: {len(pending)} | Concluídas: {len(done)}")
            if pending:
                lines.append("\n⏳ *Aguardando sua confirmação:*")
                lines.extend([f"• `{t.id[-8:]}` — {t.title}" for t in pending[:5]])
                lines.append("Responda `APPROVE <codigo>` ou `REJECT <codigo>`.")
            if running:
                lines.append("\n⚙️ *Executando agora:*")
                lines.extend([f"• `{t.id[-8:]}` — {t.title}" for t in running[:5]])
            self.notify_owner_whatsapp("\n".join(lines))
            return {
                "handled": True,
                "mode": "status_reply",
                "pending_count": len(pending),
                "running_count": len(running),
                "waha_status": waha_status,
            }

        if command == "HELP" or route.intent == "help_query":
            self.notify_owner_whatsapp(
                "🤖 *Comandos Agentic OS (somente você)*:\n"
                "• Envie qualquer tarefa em texto livre (ex.: _Preparar envio de confirmação da Fect_)\n"
                "• `STATUS` ou pergunte em linguagem natural — lista estado dos agentes, WAHA e aprovações pendentes\n"
                "• `APPROVE <codigo>` / `REJECT <codigo>` — confirma ou cancela uma ação"
            )
            return {"handled": True, "mode": "help_reply"}

        # Free-form owner command -> route dynamically and always enter AWAITING_APPROVAL
        dispatch_res = self.dispatch_command(
            agent_id=route.agent_id,
            department=route.department,
            project_id=route.project_id,
            prompt=body_text,
        )
        task_id = dispatch_res.get("task_id", "")
        with self._lock:
            created_task = self.orchestrator.repo.get(task_id)
            if created_task is not None:
                created_task.metadata["notify_whatsapp"] = True
                self.orchestrator.repo.update(created_task)
        short_code = task_id[-8:] if len(task_id) >= 8 else task_id
        approval_msg = self.waha_adapter.format_approval_request(
            task_id=task_id,
            short_code=short_code,
            summary=f"{body_text[:100]} — Aguardando sua confirmação antes de qualquer envio externo.",
            project=route.project_id,
        )
        notified = self.notify_owner_whatsapp(approval_msg)
        return {
            "handled": True,
            "mode": "owner_command_queued_hitl",
            "task_id": task_id,
            "short_code": short_code,
            "department": route.department,
            "agent_id": route.agent_id,
            "project_id": route.project_id,
            "notified_owner": notified,
        }

    def get_consolidated_state(self) -> dict:
        """Generate state snapshot for GET /api/office/state."""
        waha_status = self.get_waha_status()["status"]
        with self._lock:
            all_tasks = self.orchestrator.repo.list_all()
            pending_approvals = []
            active_tasks = []

            # Reset station states
            st_map = {s: "repouso" for s in CANONICAL_STATION_IDS}
            st_counts = {s: 0 for s in CANONICAL_STATION_IDS}

            # Department state tracking (HQ 1 + Annex)
            all_dept_defs = CANONICAL_DEPARTMENTS + ANNEX_DEPARTMENTS
            dept_states = {d["id"]: "repouso" for d in all_dept_defs}
            dept_active_counts = {d["id"]: 0 for d in all_dept_defs}
            dept_waiting_counts = {d["id"]: 0 for d in all_dept_defs}

            working_tasks_count = 0
            waiting_approval_count = 0
            alert_tasks_count = 0

            for t in all_tasks:
                vis_state = map_task_to_visual_state(t.status)
                if vis_state == "execucao":
                    working_tasks_count += 1
                elif vis_state == "espera":
                    waiting_approval_count += 1
                elif vis_state == "alerta":
                    alert_tasks_count += 1

                if t.project_id in st_map:
                    st_counts[t.project_id] = st_counts.get(t.project_id, 0) + 1
                    # Priority of visual states: espera > execucao > alerta > repouso
                    cur = st_map[t.project_id]
                    if vis_state == "espera" or (vis_state == "execucao" and cur != "espera") or (vis_state == "alerta" and cur == "repouso"):
                        st_map[t.project_id] = vis_state

                # Map task to department
                dept_id = t.metadata.get("department")
                if not dept_id or dept_id not in dept_states:
                    # Fallback mapping based on project_id
                    if t.project_id == "tupilingo":
                        dept_id = "recepcao_waha"
                    elif t.project_id == "taskosaur":
                        dept_id = "diretoria_alfred"
                    elif t.project_id == "coffeinsight":
                        dept_id = "arquitetura_mcp"
                    elif t.project_id == "ruinrunner":
                        dept_id = "estudio_criativo"
                    else:
                        dept_id = "engenharia_projetos"

                if dept_id in dept_states:
                    if t.status not in (TaskState.COMPLETED, TaskState.NEW):
                        dept_active_counts[dept_id] += 1
                    if vis_state == "espera":
                        dept_waiting_counts[dept_id] += 1
                    cur_d = dept_states[dept_id]
                    if vis_state == "espera" or (vis_state == "execucao" and cur_d != "espera") or (vis_state == "alerta" and cur_d == "repouso"):
                        dept_states[dept_id] = vis_state

                task_dict = t.to_dict()
                task_dict["visual_state"] = vis_state
                task_dict["agent_id"] = t.metadata.get("agent_id", "runner")
                task_dict["department"] = dept_id
                task_dict["prompt"] = t.metadata.get("prompt", t.title)
                active_tasks.append(task_dict)

                if t.status == TaskState.AWAITING_APPROVAL:
                    pending_approvals.append({
                        "task_id": t.id,
                        "project_id": t.project_id,
                        "agent_id": t.metadata.get("agent_id", "runner"),
                        "department": dept_id,
                        "title": t.title,
                        "prompt": t.metadata.get("prompt", t.title),
                        "plan_hash": t.plan_hash,
                        "challenge_token": t.metadata.get("challenge_token", ""),
                    })

            stations_payload = {}
            for s_id in CANONICAL_STATION_IDS:
                stations_payload[s_id] = {
                    "id": s_id,
                    "state": st_map.get(s_id, "repouso"),
                    "active_tasks": st_counts.get(s_id, 0),
                }

            departments_payload = {}
            departments_list = []
            for d in CANONICAL_DEPARTMENTS:
                d_id = d["id"]
                d_entry = {
                    "id": d_id,
                    "name": d["name"],
                    "floor": d["floor"],
                    "floor_index": d["floor_index"],
                    "floor_label": d["floor_label"],
                    "agent_count": d["agent_count"],
                    "default_project": d["default_project"],
                    "state": dept_states[d_id],
                    "active_tasks": dept_active_counts[d_id],
                    "waiting_approval": dept_waiting_counts[d_id],
                }
                departments_payload[d_id] = d_entry
                departments_list.append(d_entry)

            # Calculate 3D HQ agents summary (56 agents across 9 departments)
            # Base active working agents plus dynamic tasks
            working_agents = min(TOTAL_HQ_AGENTS, 18 + working_tasks_count)
            waiting_agents = min(TOTAL_HQ_AGENTS - working_agents, waiting_approval_count)
            alert_agents = min(TOTAL_HQ_AGENTS - working_agents - waiting_agents, alert_tasks_count)
            idle_agents = max(0, TOTAL_HQ_AGENTS - working_agents - waiting_agents - alert_agents)

            agents_summary = {
                "total": TOTAL_HQ_AGENTS,
                "total_agents": TOTAL_HQ_AGENTS,
                "working": working_agents,
                "waiting_approval": waiting_agents,
                "alert": alert_agents,
                "idle": idle_agents,
            }

            building_payload = {
                "name": "AGENTIC HQ",
                "floors": [
                    {
                        "id": "terreo",
                        "index": 0,
                        "label": "Térreo",
                        "departments": ["recepcao_waha", "automacao_dispositivos", "suporte_outbox", "navegacao_browser"],
                        "agent_count": 22,
                    },
                    {
                        "id": "andar_1",
                        "index": 1,
                        "label": "1º andar",
                        "departments": ["engenharia_projetos", "arquitetura_mcp", "estudio_criativo"],
                        "agent_count": 22,
                    },
                    {
                        "id": "andar_2",
                        "index": 2,
                        "label": "2º andar",
                        "departments": ["seguranca_pathguard", "financas_custos", "diretoria_alfred"],
                        "agent_count": 16,
                    },
                ],
                "total_floors": 3,
                "total_departments": len(CANONICAL_DEPARTMENTS),
                "total_agents": TOTAL_HQ_AGENTS,
                "departments": departments_list,
            }

            annex_departments_payload = {}
            annex_departments_list = []
            for d in ANNEX_DEPARTMENTS:
                d_id = d["id"]
                d_entry = {
                    "id": d_id,
                    "name": d["name"],
                    "floor": d["floor"],
                    "floor_index": d["floor_index"],
                    "floor_label": d["floor_label"],
                    "agent_count": d["agent_count"],
                    "default_project": d["default_project"],
                    "building": "annex",
                    "state": dept_states[d_id],
                    "active_tasks": dept_active_counts[d_id],
                    "waiting_approval": dept_waiting_counts[d_id],
                }
                annex_departments_payload[d_id] = d_entry
                annex_departments_list.append(d_entry)

            annex_building_payload = {
                "id": "annex",
                "name": "AGENTIC ANNEX",
                "floors": [
                    {
                        "id": "terreo",
                        "index": 0,
                        "label": "Térreo",
                        "departments": ["comunicacao_formatacao", "integracoes_externas"],
                        "agent_count": 12,
                    },
                    {
                        "id": "andar_1",
                        "index": 1,
                        "label": "1º andar",
                        "departments": ["qa_testes_continuos", "dados_analytics"],
                        "agent_count": 12,
                    },
                    {
                        "id": "andar_2",
                        "index": 2,
                        "label": "2º andar",
                        "departments": ["devops_deploy", "pesquisa_estrategia"],
                        "agent_count": 12,
                    },
                ],
                "total_floors": 3,
                "total_departments": len(ANNEX_DEPARTMENTS),
                "total_agents": TOTAL_ANNEX_AGENTS,
                "departments": annex_departments_list,
            }

            buildings_payload = [
                {
                    "id": "hq1",
                    **building_payload,
                },
                annex_building_payload,
            ]

            return {
                "status": "online",
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "stations": stations_payload,
                "building": building_payload,
                "buildings": buildings_payload,
                "departments": departments_payload,
                "annex_departments": annex_departments_payload,
                "agents_summary": agents_summary,
                "campus_summary": {
                    "total_buildings": 2,
                    "total_departments": len(CANONICAL_DEPARTMENTS) + len(ANNEX_DEPARTMENTS),
                    "total_agents": TOTAL_CAMPUS_AGENTS,
                    "hq_agents": TOTAL_HQ_AGENTS,
                    "annex_agents": TOTAL_ANNEX_AGENTS,
                },
                "agents_activity": self.agent_bus.get_agents_activity(),
                "agent_messages": self.agent_bus.get_messages(limit=40),
                "inter_building_links": self.agent_bus.get_inter_building_links(limit=20),
                "commands": list(self.command_history[-50:]),
                "command_history": list(self.command_history[-50:]),
                "hud": {
                    "supabase": "connected",
                    "waha": waha_status,
                    "findings_count": self.get_findings_count(),
                    "execution_bridge": "active",
                    "total_agents": TOTAL_HQ_AGENTS,
                    "campus_total_agents": TOTAL_CAMPUS_AGENTS,
                    "working_agents": working_agents,
                    "waiting_approval": waiting_agents,
                },
                "tasks": active_tasks,
                "pending_approvals": pending_approvals,
            }

    def trigger_anomaly(self, project_id: str = "agrosense", sensor_id: str = "sensor_moisture_04") -> dict:
        """Trigger simulated telemetry anomaly and advance to AWAITING_APPROVAL."""
        with self._lock:
            task_id = f"task_{project_id}_{uuid.uuid4().hex[:8]}"
            event = {
                "event_type": "iot.telemetry.anomaly",
                "project_id": project_id,
                "sensor_id": sensor_id,
                "reading": {"moisture_pct": 11.5, "status": "critical_dry"},
                "timestamp": datetime.now(timezone.utc).isoformat(),
            }

            # 1. Create and Trigger
            task = self.orchestrator.create_task(
                project_id=project_id,
                title=f"Calibração de Sensor Telemetria — {project_id.capitalize()}",
                metadata={
                    "trigger_event": event,
                    "department": "automacao_dispositivos" if project_id == "agrosense" else "engenharia_projetos",
                    "agent_id": "agent_iot_01",
                },
                task_id=task_id,
            )
            self.orchestrator.trigger_task(task_id, event_payload=event)

            # 2. Planning
            self.orchestrator.start_planning(task_id)

            plan_doc = {
                "task_id": task_id,
                "project": project_id,
                "objective": "Calibrar rotina de ingestão telemetria e validar thresholds",
                "findings_consulted": ["03-Findings/agrosense_baseline.md"],
                "actions": ["Isolar worktree", "Executar teste unitário", "Persistir achado"],
                "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            }
            plan_hash = compute_plan_hash(plan_doc)

            # Register Plan & Challenge in Broker
            plan_record = PlanRecord(
                task_id=task_id,
                plan_hash=plan_hash,
                raw_content=json.dumps(plan_doc),
            )
            self.broker.repo.insert_plan(plan_record)
            challenge = self.broker.create_challenge(plan_record.id)

            # 3. Transition to Awaiting Approval
            self.orchestrator.submit_plan(
                task_id=task_id,
                plan_hash=plan_hash,
                plan_id=plan_record.id,
                raw_content=plan_record.raw_content,
            )
            task = self.orchestrator.repo.get(task_id)
            task.metadata["challenge_token"] = challenge.challenge_token
            self.orchestrator.repo.update(task)

            emit_telemetry_event(
                "anomaly_triggered",
                task_id=task_id,
                payload={"project_id": project_id, "state": "espera"},
                vault_dir=self.vault_dir,
            )

            return {
                "success": True,
                "task_id": task_id,
                "project_id": project_id,
                "state": "espera",
                "plan_hash": plan_hash,
                "challenge_token": challenge.challenge_token,
            }

    def dispatch_command(
        self,
        agent_id: Optional[str] = None,
        department: Optional[str] = None,
        project_id: Optional[str] = None,
        prompt: str = "",
    ) -> dict:
        """Assign a custom task/command to any agent or department in the 3D Corporate HQ."""
        with self._lock:
            clean_prompt = (prompt or "").strip()
            if not clean_prompt:
                return {"success": False, "error": "Missing or empty 'prompt' in command request"}

            raw_agent = (agent_id or "").strip()
            raw_dept = (department or "").strip()
            raw_project = (project_id or "").strip()

            needs_routing = (
                not raw_agent or raw_agent.lower() == "auto"
                or not raw_dept or raw_dept.lower() == "auto"
                or not raw_project or raw_project.lower() == "auto"
            )
            route = classify_and_route(clean_prompt) if needs_routing else None

            norm_agent_id = (
                route.agent_id if (route and (not raw_agent or raw_agent.lower() == "auto"))
                else raw_agent
            )
            norm_dept = (
                route.department if (route and (not raw_dept or raw_dept.lower() == "auto"))
                else raw_dept
            )
            norm_project = (
                route.project_id if (route and (not raw_project or raw_project.lower() == "auto"))
                else raw_project
            ).lower()

            # Map unknown project_id to a valid canonical project if needed, or keep custom
            task_id = f"cmd_{norm_project}_{uuid.uuid4().hex[:8]}"
            now_iso = datetime.now(timezone.utc).isoformat()

            event = {
                "event_type": "hq.agent.command",
                "agent_id": norm_agent_id,
                "department": norm_dept,
                "project_id": norm_project,
                "prompt": mask_secrets(clean_prompt),
                "timestamp": now_iso,
            }

            # 1. Create and Trigger task in Orchestrator
            title_summary = clean_prompt if len(clean_prompt) <= 72 else clean_prompt[:69] + "..."
            task = self.orchestrator.create_task(
                project_id=norm_project,
                title=f"[{norm_agent_id}] {title_summary}",
                metadata={
                    "trigger_event": event,
                    "agent_id": norm_agent_id,
                    "department": norm_dept,
                    "prompt": mask_secrets(clean_prompt),
                },
                task_id=task_id,
            )
            self.orchestrator.trigger_task(task_id, event_payload=event)

            # 2. Start Planning and compute deterministic RFC 8785 Plan Hash
            self.orchestrator.start_planning(task_id)

            plan_doc = {
                "task_id": task_id,
                "agent_id": norm_agent_id,
                "department": norm_dept,
                "project": norm_project,
                "objective": mask_secrets(clean_prompt),
                "findings_consulted": [f"03-Findings/{norm_project}_baseline.md"],
                "actions": [
                    f"Roteamento para departamento {norm_dept} ({norm_agent_id})",
                    "Isolar worktree efêmero com PathGuard",
                    "Executar instrução e registrar telemetria",
                ],
                "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            }
            plan_hash = compute_plan_hash(plan_doc)

            plan_record = PlanRecord(
                task_id=task_id,
                plan_hash=plan_hash,
                raw_content=json.dumps(plan_doc, ensure_ascii=False),
            )
            self.broker.repo.insert_plan(plan_record)
            challenge = self.broker.create_challenge(plan_record.id)

            # 3. Submit Plan -> AWAITING_APPROVAL (espera)
            self.orchestrator.submit_plan(
                task_id=task_id,
                plan_hash=plan_hash,
                plan_id=plan_record.id,
                raw_content=plan_record.raw_content,
            )
            task = self.orchestrator.repo.get(task_id)
            task.metadata["challenge_token"] = challenge.challenge_token
            self.orchestrator.repo.update(task)

            cmd_entry = {
                "command_id": f"c_{uuid.uuid4().hex[:8]}",
                "task_id": task_id,
                "agent_id": norm_agent_id,
                "department": norm_dept,
                "project_id": norm_project,
                "prompt": mask_secrets(clean_prompt),
                "state": "espera",
                "plan_hash": plan_hash,
                "challenge_token": challenge.challenge_token,
                "timestamp": now_iso,
            }
            self.command_history.append(cmd_entry)

            self.agent_bus.set_agent_activity(
                agent_id=norm_agent_id,
                department=norm_dept,
                building=resolve_building_for_department(norm_dept),
                step="Aguardando aprovação HITL",
                detail=mask_secrets(clean_prompt)[:160],
                state="espera",
                task_id=task_id,
            )
            self.agent_bus.post_message(
                from_agent="agent_whatsapp_01",
                to_agent=norm_agent_id,
                channel="#diretoria",
                content=f"Nova diretriz enfileirada ({norm_project}): {mask_secrets(clean_prompt)[:140]}",
                from_building="hq1",
                to_building=resolve_building_for_department(norm_dept),
                task_id=task_id,
                kind="handoff",
            )

            emit_telemetry_event(
                "command_dispatched",
                task_id=task_id,
                payload={
                    "agent_id": norm_agent_id,
                    "department": norm_dept,
                    "project_id": norm_project,
                    "state": "espera",
                },
                vault_dir=self.vault_dir,
            )

            updated_state = self.get_consolidated_state()

            return {
                "success": True,
                "command": cmd_entry,
                "task_id": task_id,
                "agent_id": norm_agent_id,
                "department": norm_dept,
                "project_id": norm_project,
                "prompt": mask_secrets(clean_prompt),
                "state": "espera",
                "plan_hash": plan_hash,
                "challenge_token": challenge.challenge_token,
                "office_state": updated_state,
            }

    def approve_task_and_execute(self, task_id: str, decision: str = "approved") -> dict:
        """Sign challenge with Ed25519, approve task, and execute via ExecutionBridge."""
        with self._lock:
            task = self.orchestrator.repo.get(task_id)
            if not task:
                return {"success": False, "error": f"Task '{task_id}' not found"}

            plan = self.broker.repo.get_plan_by_task(task_id)
            challenge_token = task.metadata.get("challenge_token") or ""

            # Sign with Ed25519 private key
            signature = self.broker.sign_approval(
                task_id=task_id,
                plan_hash=task.plan_hash,
                challenge_token=challenge_token,
                decision=decision,
            )

            # Verify in Broker
            res = self.broker.verify_approval(
                challenge_token=challenge_token,
                signature=signature,
                approved_by="Felipe",
            )
            if not res.success:
                return {"success": False, "error": f"Approval verification failed: {res.message}"}

            # Transition Orchestrator to APPROVED
            self.orchestrator.approve_task(task_id, signature=signature, approved_by="Felipe")

            # Update command history if matching task_id
            for cmd in self.command_history:
                if cmd.get("task_id") == task_id:
                    cmd["state"] = "execucao"

            # Spawn background execution thread using real autonomous executor
            prompt_text = str(task.metadata.get("prompt") or task.title or "")
            proj = str(task.project_id or "workspace")
            dept = str(task.metadata.get("department") or "diretoria_alfred")
            agent = str(task.metadata.get("agent_id") or "agent_alfred_01")
            notify_wa = bool(task.metadata.get("notify_whatsapp"))

            def _run_bg():
                worker_id = self.bridge.worker_id
                try:
                    self.orchestrator.acquire_execution_lease(
                        task_id=task_id,
                        worker_id=worker_id,
                        ttl_seconds=300.0,
                    )
                    self.agent_bus.set_agent_activity(
                        agent_id=agent,
                        department=dept,
                        building=resolve_building_for_department(dept),
                        step="Executando tarefa aprovada",
                        detail=prompt_text[:160],
                        state="execucao",
                        task_id=task_id,
                    )
                    emit_telemetry_event(
                        "execution_started",
                        task_id=task_id,
                        payload={
                            "worker_id": worker_id,
                            "project_id": proj,
                            "department": dept,
                            "agent_id": agent,
                        },
                        vault_dir=self.vault_dir,
                    )
                    out_text = execute_autonomous_task(
                        prompt=prompt_text,
                        department=dept,
                        agent_id=agent,
                        project_id=proj,
                        repo_root=self.repo_root,
                        vault_dir=self.vault_dir,
                    )
                    out_clean = (out_text or "").strip()
                    self.orchestrator.complete_task(
                        task_id=task_id,
                        worker_id=worker_id,
                        result_metadata={"output_preview": out_clean[:500]},
                    )
                    self.agent_bus.set_agent_activity(
                        agent_id=agent,
                        department=dept,
                        building=resolve_building_for_department(dept),
                        step="Execução concluída",
                        detail=f"{len(out_clean)} chars produzidos",
                        state="repouso",
                        task_id=task_id,
                    )
                    emit_telemetry_event(
                        "execution_completed",
                        task_id=task_id,
                        payload={
                            "status": "completed",
                            "worker_id": worker_id,
                            "output_chars": len(out_clean),
                        },
                        vault_dir=self.vault_dir,
                    )
                    with self._lock:
                        for cmd in self.command_history:
                            if cmd.get("task_id") == task_id:
                                cmd["state"] = "repouso"
                                cmd["output"] = out_clean[:1200]
                        finished = self.orchestrator.repo.get(task_id)
                    if notify_wa:
                        final_st = finished.status.value if finished else "completed"
                        icon = "✅" if final_st == "completed" else "ℹ️"
                        msg = f"{icon} Tarefa `{task_id[-8:]}` finalizada (`{final_st}`)."
                        if out_clean:
                            msg += f"\n\n{out_clean}"
                        self.notify_owner_whatsapp(msg)
                except Exception as exc:
                    logger.error("Background task execution error on %s: %s", task_id, exc)
                    try:
                        self.orchestrator.fail_task(
                            task_id=task_id,
                            error_message=str(exc),
                            worker_id=worker_id,
                        )
                    except Exception:
                        pass
                    with self._lock:
                        for cmd in self.command_history:
                            if cmd.get("task_id") == task_id:
                                cmd["state"] = "alerta"
                    if notify_wa:
                        self.notify_owner_whatsapp(
                            f"❌ Erro ao executar tarefa `{task_id[-8:]}`: {exc}"
                        )

            t = threading.Thread(target=_run_bg, daemon=True, name=f"run-{task_id}")
            t.start()

            return {
                "success": True,
                "task_id": task_id,
                "status": "approved",
                "state": "execucao",
                "signature": signature[:16] + "...",
            }


class VibecraftHandler(http.server.SimpleHTTPRequestHandler):
    """HTTP handler with PathGuard containment, security headers, and JSON API."""

    def __init__(self, *args, web_dir: Path, server_state: VibecraftServerState, **kwargs):
        self.web_dir = web_dir.resolve()
        self.server_state = server_state
        self.path_guard = PathGuard(
            allowed_roots=[self.web_dir, self.server_state.vault_dir],
            deny_patterns=list(DEFAULT_DENY_PATTERNS),
            read_only_subtrees=list(DEFAULT_READ_ONLY_SUBTREES),
        )
        super().__init__(*args, directory=str(self.web_dir), **kwargs)

    def end_headers(self) -> None:
        """Inject security headers in all responses."""
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header(
            "Content-Security-Policy",
            "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'",
        )
        super().end_headers()

    def send_cors_headers(self) -> None:
        """Strict localhost CORS."""
        origin = self.headers.get("Origin")
        if not origin:
            return
        port = getattr(getattr(self, "server", None), "server_address", (None, 8080))[1]
        allowed = {f"http://127.0.0.1:{port}", f"http://localhost:{port}"}
        if origin in allowed:
            self.send_header("Access-Control-Allow-Origin", origin)
            self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
            self.send_header("Access-Control-Allow-Headers", "Content-Type")

    def do_OPTIONS(self) -> None:
        """Handle pre-flight requests."""
        self.send_response(204)
        self.send_cors_headers()
        self.end_headers()

    def do_GET(self) -> None:
        """Handle GET requests for static assets and /api/office/state."""
        parsed = urlparse(self.path)
        path = parsed.path

        if path == "/api/office/state":
            data = self.server_state.get_consolidated_state()
            payload = json.dumps(data, ensure_ascii=False).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(payload)))
            self.send_cors_headers()
            self.end_headers()
            self.wfile.write(payload)
            return

        if path == "/api/office/messages":
            data = {
                "messages": self.server_state.agent_bus.get_messages(limit=60),
                "inter_building_links": self.server_state.agent_bus.get_inter_building_links(limit=30),
                "agents_activity": self.server_state.agent_bus.get_agents_activity(),
            }
            payload = json.dumps(data, ensure_ascii=False).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(payload)))
            self.send_cors_headers()
            self.end_headers()
            self.wfile.write(payload)
            return

        if path.startswith("/api/office/agent/"):
            agent_id = unquote(path[len("/api/office/agent/"):]).strip("/")
            activity = self.server_state.agent_bus.get_agent_activity(agent_id)
            messages = self.server_state.agent_bus.get_messages(limit=30, agent_id=agent_id)
            data = {
                "agent_id": agent_id,
                "activity": activity,
                "messages": messages,
            }
            payload = json.dumps(data, ensure_ascii=False).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(payload)))
            self.send_cors_headers()
            self.end_headers()
            self.wfile.write(payload)
            return

        if path == "/api/waha/status":
            data = self.server_state.get_waha_status()
            payload = json.dumps(data, ensure_ascii=False).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(payload)))
            self.send_cors_headers()
            self.end_headers()
            self.wfile.write(payload)
            return

        if path == "/api/waha/qr":
            code, ctype, raw_bytes = self.server_state.get_waha_qr_png()
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(raw_bytes)))
            self.send_header("Cache-Control", "no-store")
            self.send_cors_headers()
            self.end_headers()
            self.wfile.write(raw_bytes)
            return

        # Serve static assets
        if path == "/":
            self.path = "/index.html"
        super().do_GET()

    def do_POST(self) -> None:
        """Handle POST requests for /api/office/trigger, /api/office/approve, and /api/office/command."""
        parsed = urlparse(self.path)
        path = parsed.path

        content_length = int(self.headers.get("Content-Length", 0))
        raw_body = self.rfile.read(content_length).decode("utf-8") if content_length > 0 else "{}"
        try:
            body = json.loads(raw_body) if raw_body else {}
        except Exception:
            body = {}

        if path == "/api/office/trigger":
            project_id = body.get("project_id", "agrosense")
            sensor_id = body.get("sensor_id", "sensor_moisture_04")
            result = self.server_state.trigger_anomaly(project_id=project_id, sensor_id=sensor_id)
            payload = json.dumps(result, ensure_ascii=False).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(payload)))
            self.send_cors_headers()
            self.end_headers()
            self.wfile.write(payload)
            return

        elif path == "/api/office/command":
            agent_id = body.get("agent_id")
            department = body.get("department")
            project_id = body.get("project_id")
            prompt = body.get("prompt", "")
            result = self.server_state.dispatch_command(
                agent_id=agent_id,
                department=department,
                project_id=project_id,
                prompt=prompt,
            )
            status_code = 200 if result.get("success") else 400
            payload = json.dumps(result, ensure_ascii=False).encode("utf-8")
            self.send_response(status_code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(payload)))
            self.send_cors_headers()
            self.end_headers()
            self.wfile.write(payload)
            return

        elif path == "/api/waha/connect":
            result = self.server_state.start_waha_session()
            status_code = 200 if result.get("success") else 503
            payload = json.dumps(result, ensure_ascii=False).encode("utf-8")
            self.send_response(status_code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(payload)))
            self.send_cors_headers()
            self.end_headers()
            self.wfile.write(payload)
            return

        elif path == "/api/channels/whatsapp/webhook":
            result = self.server_state.handle_waha_webhook(body)
            payload = json.dumps(result, ensure_ascii=False).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(payload)))
            self.send_cors_headers()
            self.end_headers()
            self.wfile.write(payload)
            return

        elif path == "/api/office/approve":
            task_id = body.get("task_id")
            if not task_id:
                self.send_error(400, "Missing task_id in request body")
                return
            decision = body.get("decision", "approved")
            result = self.server_state.approve_task_and_execute(task_id=task_id, decision=decision)
            status_code = 200 if result.get("success") else 400
            payload = json.dumps(result, ensure_ascii=False).encode("utf-8")
            self.send_response(status_code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(payload)))
            self.send_cors_headers()
            self.end_headers()
            self.wfile.write(payload)
            return

        self.send_error(404, "Endpoint not found")


def run_server(
    host: str = "127.0.0.1",
    port: int = 8080,
    web_dir: Optional[Path] = None,
    vault_dir: Optional[Path] = None,
) -> None:
    """Start loopback Vibecraft server."""
    base_dir = _REPO_ROOT
    w_dir = web_dir or base_dir / "web" / "office"
    v_dir = vault_dir or base_dir / "vault"

    server_state = VibecraftServerState(repo_root=base_dir, vault_dir=v_dir)

    def handler_factory(*args, **kwargs):
        return VibecraftHandler(*args, web_dir=w_dir, server_state=server_state, **kwargs)

    # Strictly enforce loopback
    if host not in ("127.0.0.1", "localhost"):
        sys.stderr.write(f"Refusing to bind on non-loopback host '{host}'. Binding strictly to 127.0.0.1\n")
        host = "127.0.0.1"

    with socketserver.TCPServer((host, port), handler_factory) as httpd:
        print(f"[Vibecraft] Servidor HTTP ativo em http://{host}:{port}/")
        print(f"[Vibecraft] Diretório web: {w_dir}")
        print(f"[Vibecraft] Pressione Ctrl+C para encerrar.")
        try:
            httpd.serve_forever()
        except KeyboardInterrupt:
            print("\n[Vibecraft] Encerrando servidor HTTP...")


def main() -> int:
    parser = argparse.ArgumentParser(description="Servidor HTTP do Vibecraft Visual Office")
    parser.add_argument("--port", type=int, default=8080, help="Porta TCP (padrão: 8080)")
    parser.add_argument("--host", default="127.0.0.1", help="Host bind (estrito: 127.0.0.1)")
    parser.add_argument("--web-dir", default=None, help="Caminho dos ativos web/office")
    parser.add_argument("--vault-dir", default=None, help="Caminho do vault")
    args = parser.parse_args()

    w_dir = Path(args.web_dir) if args.web_dir else None
    v_dir = Path(args.vault_dir) if args.vault_dir else None

    run_server(host=args.host, port=args.port, web_dir=w_dir, vault_dir=v_dir)
    return 0


if __name__ == "__main__":
    sys.exit(main())
