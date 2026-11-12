"""
core/agentos_core/orchestrator/agent_bus.py — Thread-safe Inter-Agent & Inter-Building Message Bus.

Provides:
- Direct and channel-based messaging between agents across HQ 1 and Prédio 2 (Annex Tower).
- Live per-agent activity registry (state, step, detail, department, building, logs).
- Optional append-only JSONL persistence to `vault/04-Machine/events.jsonl`.
- Process-wide singleton accessor (`get_default_bus`) for seamless coordination between
  `autonomous_executor.py`, `mcp_context.py`, `formatter_agent.py`, and `serve_vibecraft.py`.
"""

from __future__ import annotations

import json
import threading
import uuid
from collections import deque
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Deque, Dict, List, Optional

CANONICAL_CHANNELS: tuple[str, ...] = (
    "#contexto-mcp",
    "#seguranca",
    "#engenharia",
    "#qa-testes",
    "#formatacao",
    "#diretoria",
)

ANNEX_DEPARTMENT_IDS: frozenset[str] = frozenset(
    {
        "comunicacao_formatacao",
        "integracoes_externas",
        "qa_testes_continuos",
        "dados_analytics",
        "devops_deploy",
        "pesquisa_estrategia",
    }
)


def resolve_building_for_department(department: str) -> str:
    """Return 'annex' for Prédio 2 departments and 'hq1' for HQ 1 departments."""
    dept = (department or "").strip().lower()
    return "annex" if dept in ANNEX_DEPARTMENT_IDS else "hq1"


class AgentMessageBus:
    """Thread-safe message bus and live activity registry for the Agentic OS campus."""

    def __init__(
        self,
        vault_dir: Optional[Path] = None,
        max_messages: int = 250,
        max_agent_logs: int = 20,
    ) -> None:
        self._lock = threading.RLock()
        self._vault_dir = Path(vault_dir) if vault_dir is not None else None
        self._messages: Deque[Dict[str, Any]] = deque(maxlen=max(10, int(max_messages)))
        self._max_agent_logs = max(5, int(max_agent_logs))
        self._agents_activity: Dict[str, Dict[str, Any]] = {}

    def set_vault_dir(self, vault_dir: Optional[Path]) -> None:
        with self._lock:
            self._vault_dir = Path(vault_dir) if vault_dir is not None else None

    def _persist_event(self, event_type: str, payload: Dict[str, Any]) -> None:
        """Append a telemetry event to vault/04-Machine/events.jsonl when vault_dir is set."""
        if self._vault_dir is None:
            return
        try:
            machine_dir = self._vault_dir / "04-Machine"
            machine_dir.mkdir(parents=True, exist_ok=True)
            events_file = machine_dir / "events.jsonl"
            record = {
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "event_type": event_type,
                "payload": payload,
            }
            with events_file.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(record, ensure_ascii=False) + "\n")
        except OSError:
            # Never crash agent execution if telemetry disk write fails
            pass

    def set_agent_activity(
        self,
        agent_id: str,
        department: str,
        building: Optional[str] = None,
        step: str = "",
        detail: str = "",
        state: str = "execucao",
        task_id: str = "",
        log_line: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Update live execution state and step for a specific agent."""
        aid = (agent_id or "agent_alfred_01").strip()
        dept = (department or "diretoria_alfred").strip()
        bldg = building or resolve_building_for_department(dept)
        now_iso = datetime.now(timezone.utc).isoformat()

        with self._lock:
            prev = self._agents_activity.get(aid)
            logs: List[str] = list(prev.get("logs", [])) if prev else []
            entry_log = log_line or (f"{step}: {detail}" if step and detail else (step or detail))
            if entry_log:
                ts_short = now_iso[11:19]
                logs.append(f"[{ts_short}] {entry_log[:220]}")
                if len(logs) > self._max_agent_logs:
                    logs = logs[-self._max_agent_logs :]

            record: Dict[str, Any] = {
                "agent_id": aid,
                "department": dept,
                "building": bldg,
                "state": state,
                "step": step,
                "detail": detail,
                "task_id": task_id,
                "updated_at": now_iso,
                "logs": logs,
            }
            self._agents_activity[aid] = record
            self._persist_event(
                "agent_activity",
                {
                    "agent_id": aid,
                    "department": dept,
                    "building": bldg,
                    "state": state,
                    "step": step,
                    "task_id": task_id,
                },
            )
            return dict(record)

    def post_message(
        self,
        from_agent: str,
        to_agent: str,
        channel: str,
        content: str,
        from_building: Optional[str] = None,
        to_building: Optional[str] = None,
        task_id: str = "",
        kind: str = "handoff",
        metadata: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """Post a direct or channel message between agents / buildings."""
        now_iso = datetime.now(timezone.utc).isoformat()
        msg_id = f"msg_{uuid.uuid4().hex[:10]}"
        src_bldg = from_building or "hq1"
        dst_bldg = to_building or "hq1"

        msg: Dict[str, Any] = {
            "id": msg_id,
            "timestamp": now_iso,
            "channel": channel or "#diretoria",
            "from_agent": from_agent or "agent_alfred_01",
            "to_agent": to_agent or "broadcast",
            "from_building": src_bldg,
            "to_building": dst_bldg,
            "cross_building": src_bldg != dst_bldg,
            "task_id": task_id,
            "kind": kind,
            "content": (content or "").strip()[:2000],
            "metadata": dict(metadata) if metadata else {},
        }
        with self._lock:
            self._messages.append(msg)
            self._persist_event("agent_bus_message", msg)
        return dict(msg)

    def get_messages(
        self,
        limit: int = 50,
        channel: Optional[str] = None,
        task_id: Optional[str] = None,
        agent_id: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        """Return recent messages filtered optionally by channel, task_id, or agent_id."""
        with self._lock:
            items = list(self._messages)
        if channel:
            items = [m for m in items if m.get("channel") == channel]
        if task_id:
            items = [m for m in items if m.get("task_id") == task_id]
        if agent_id:
            items = [
                m
                for m in items
                if m.get("from_agent") == agent_id or m.get("to_agent") == agent_id
            ]
        if limit > 0:
            items = items[-limit:]
        return [dict(m) for m in items]

    def get_inter_building_links(self, limit: int = 20) -> List[Dict[str, Any]]:
        """Return recent cross-building or cross-department handoff links for 3D Skybridge animation."""
        with self._lock:
            items = [
                m
                for m in self._messages
                if m.get("cross_building") or m.get("from_agent") != m.get("to_agent")
            ]
        if limit > 0:
            items = items[-limit:]
        return [
            {
                "id": m["id"],
                "timestamp": m["timestamp"],
                "from_agent": m["from_agent"],
                "to_agent": m["to_agent"],
                "from_building": m["from_building"],
                "to_building": m["to_building"],
                "cross_building": bool(m.get("cross_building")),
                "channel": m["channel"],
                "kind": m["kind"],
            }
            for m in items
        ]

    def get_agents_activity(self) -> Dict[str, Dict[str, Any]]:
        """Return a snapshot dictionary of all tracked agents' live activity."""
        with self._lock:
            return {k: dict(v) for k, v in self._agents_activity.items()}

    def get_agent_activity(self, agent_id: str) -> Optional[Dict[str, Any]]:
        """Return live activity snapshot for a single agent, if present."""
        with self._lock:
            rec = self._agents_activity.get(agent_id)
            return dict(rec) if rec is not None else None

    def clear(self) -> None:
        """Clear in-memory messages and activity (primarily for tests)."""
        with self._lock:
            self._messages.clear()
            self._agents_activity.clear()


_DEFAULT_BUS_LOCK = threading.Lock()
_DEFAULT_BUS: Optional[AgentMessageBus] = None


def get_default_bus(vault_dir: Optional[Path] = None) -> AgentMessageBus:
    """Return the process-wide default AgentMessageBus singleton."""
    global _DEFAULT_BUS
    with _DEFAULT_BUS_LOCK:
        if _DEFAULT_BUS is None:
            _DEFAULT_BUS = AgentMessageBus(vault_dir=vault_dir)
        elif vault_dir is not None:
            _DEFAULT_BUS.set_vault_dir(vault_dir)
        return _DEFAULT_BUS


def reset_default_bus() -> None:
    """Reset the process-wide default bus (for unit test isolation)."""
    global _DEFAULT_BUS
    with _DEFAULT_BUS_LOCK:
        _DEFAULT_BUS = None


__all__ = [
    "ANNEX_DEPARTMENT_IDS",
    "AgentMessageBus",
    "CANONICAL_CHANNELS",
    "get_default_bus",
    "reset_default_bus",
    "resolve_building_for_department",
]
