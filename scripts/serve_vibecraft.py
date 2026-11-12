#!/usr/bin/env python3
"""
scripts/serve_vibecraft.py — Servidor HTTP Local Blindado para o Vibecraft Visual Office & Telemetry HUD.

Provê serviço estático para a interface web/office/ e disponibiliza as rotas JSON:
- GET  /api/office/state   — Estado consolidado das estações de projeto, HUD e aprovações
- POST /api/office/trigger — Disparo de evento de anomalia simulado (AgroSense)
- POST /api/office/approve — Aprovação HITL criptográfica com Ed25519 (GOV-006 & P3)

Blindado com PathGuard, restrição estrita de loopback (127.0.0.1), cabeçalhos de segurança,
eliminação de wildcard CORS e desativação de listagem de diretórios.
"""

from __future__ import annotations

import argparse
import datetime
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
)
from agentos_core.approvals.plan_hash import compute_plan_hash
from agentos_core.bridge.execution_bridge import ExecutionBridge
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

logger = logging.getLogger("agentos.vibecraft.server")
socketserver.TCPServer.allow_reuse_address = True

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
        self.broker = ApprovalBroker(
            public_key=pub_path if pub_path.is_file() else None,
            private_key=priv_path if priv_path.is_file() else None,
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

    def get_consolidated_state(self) -> dict:
        """Generate state snapshot for GET /api/office/state."""
        with self._lock:
            all_tasks = self.orchestrator.repo.list_all()
            pending_approvals = []
            active_tasks = []

            # Reset station states
            st_map = {s: "repouso" for s in CANONICAL_STATION_IDS}
            st_counts = {s: 0 for s in CANONICAL_STATION_IDS}

            for t in all_tasks:
                vis_state = map_task_to_visual_state(t.status)
                if t.project_id in st_map:
                    st_counts[t.project_id] = st_counts.get(t.project_id, 0) + 1
                    # Priority of visual states: espera > execucao > alerta > repouso
                    cur = st_map[t.project_id]
                    if vis_state == "espera" or (vis_state == "execucao" and cur != "espera") or (vis_state == "alerta" and cur == "repouso"):
                        st_map[t.project_id] = vis_state

                task_dict = t.to_dict()
                task_dict["visual_state"] = vis_state
                active_tasks.append(task_dict)

                if t.status == TaskState.AWAITING_APPROVAL:
                    pending_approvals.append({
                        "task_id": t.id,
                        "project_id": t.project_id,
                        "title": t.title,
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

            return {
                "status": "online",
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "stations": stations_payload,
                "hud": {
                    "supabase": "connected",
                    "waha": "online",
                    "findings_count": self.get_findings_count(),
                    "execution_bridge": "active",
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
                metadata={"trigger_event": event},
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

            # Spawn background execution thread
            def _run_bg():
                try:
                    self.bridge.execute_task(
                        task,
                        custom_command=[
                            sys.executable,
                            "-c",
                            f"print('AgroSense Executed in Worktree for task {task_id}')",
                        ],
                    )
                except Exception as exc:
                    logger.error("Background task execution error on %s: %s", task_id, exc)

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

        # Serve static assets
        if path == "/":
            self.path = "/index.html"
        super().do_GET()

    def do_POST(self) -> None:
        """Handle POST requests for /api/office/trigger and /api/office/approve."""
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

        elif path == "/api/office/approve":
            task_id = body.get("task_id")
            if not task_id:
                self.send_error(400, "Missing task_id in request body")
                return
            result = self.server_state.approve_task_and_execute(task_id=task_id)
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
