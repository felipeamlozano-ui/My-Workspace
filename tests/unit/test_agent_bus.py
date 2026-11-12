"""Unit tests for core/agentos_core/orchestrator/agent_bus.py."""

from __future__ import annotations

import json
import threading
from pathlib import Path

from agentos_core.orchestrator.agent_bus import (
    AgentMessageBus,
    get_default_bus,
    reset_default_bus,
    resolve_building_for_department,
)


def test_resolve_building_for_department() -> None:
    assert resolve_building_for_department("diretoria_alfred") == "hq1"
    assert resolve_building_for_department("seguranca_pathguard") == "hq1"
    assert resolve_building_for_department("comunicacao_formatacao") == "annex"
    assert resolve_building_for_department("qa_testes_continuos") == "annex"
    assert resolve_building_for_department("dados_analytics") == "annex"


def test_agent_bus_activity_and_messages_persisted_to_events_jsonl(tmp_path: Path) -> None:
    vault_dir = tmp_path / "vault"
    bus = AgentMessageBus(vault_dir=vault_dir)

    act = bus.set_agent_activity(
        agent_id="agent_seguranca_01",
        department="seguranca_pathguard",
        step="Auditando economy.js",
        detail="Verificando localStorage",
        state="execucao",
        task_id="task_123",
    )
    assert act["building"] == "hq1"
    assert act["state"] == "execucao"
    assert len(act["logs"]) == 1

    msg = bus.post_message(
        from_agent="agent_seguranca_01",
        to_agent="agent_comunicacao_formatacao_01",
        channel="#seguranca",
        content="Encontrado client-side trust em economy.js:2",
        from_building="hq1",
        to_building="annex",
        task_id="task_123",
        kind="finding",
    )
    assert msg["cross_building"] is True

    assert len(bus.get_messages(channel="#seguranca")) == 1
    assert len(bus.get_messages(agent_id="agent_comunicacao_formatacao_01")) == 1
    assert len(bus.get_inter_building_links()) == 1

    events_file = vault_dir / "04-Machine" / "events.jsonl"
    assert events_file.is_file()
    lines = [json.loads(ln) for ln in events_file.read_text(encoding="utf-8").splitlines() if ln.strip()]
    assert len(lines) == 2
    assert lines[0]["event_type"] == "agent_activity"
    assert lines[1]["event_type"] == "agent_bus_message"


def test_agent_bus_thread_safety_and_singleton(tmp_path: Path) -> None:
    reset_default_bus()
    bus = get_default_bus(vault_dir=tmp_path)

    def _worker(idx: int) -> None:
        bus.set_agent_activity(
            agent_id=f"ag_{idx}",
            department="engenharia_projetos",
            step=f"step_{idx}",
            state="execucao",
        )
        bus.post_message(
            from_agent=f"ag_{idx}",
            to_agent="agent_alfred_01",
            channel="#engenharia",
            content=f"msg_{idx}",
        )

    threads = [threading.Thread(target=_worker, args=(i,)) for i in range(15)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    assert len(bus.get_agents_activity()) == 15
    assert len(bus.get_messages(limit=50)) == 15
    reset_default_bus()
