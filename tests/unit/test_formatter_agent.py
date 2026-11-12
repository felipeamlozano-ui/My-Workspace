"""Unit tests for core/agentos_core/channels/formatter_agent.py."""

from __future__ import annotations

from agentos_core.channels.formatter_agent import (
    chunk_whatsapp_message,
    deduplicate_findings,
    format_whatsapp_report,
)
from agentos_core.orchestrator.agent_bus import AgentMessageBus


def test_deduplicate_findings_removes_duplicate_file_line() -> None:
    outputs = [
        (
            "Segurança & Auditoria (PathGuard)",
            "- [HIGH] js/economy.js:2 (Client-Side State): localStorage.setItem('coins', c)\n"
            "- [CRITICAL] config.py:10 (Hardcoded Secret): api_key = 'sk-1234***'",
        ),
        (
            "Engenharia & Projetos",
            "- [HIGH] js/economy.js:2 (Client-Side State): localStorage.setItem('coins', c)\n"
            "- Lógica de cliques sem validação no servidor em js/clicker.js:45",
        ),
    ]
    deduped = deduplicate_findings(outputs)
    joined = "\n".join(b for _, b in deduped)
    assert joined.count("js/economy.js:2") == 1
    assert "config.py:10" in joined
    assert "js/clicker.js:45" in joined


def test_format_whatsapp_report_executive_structure_and_bus() -> None:
    bus = AgentMessageBus()
    outputs = [
        ("Segurança & Auditoria (PathGuard)", "- [CRITICAL] auth.py:12: secret exposto"),
        ("Engenharia & Projetos", "- [HIGH] economy.js:4: localStorage manipulável"),
        ("Arquitetura & Contexto MCP", "Fronteira cliente/servidor sem assinatura."),
    ]
    report = format_whatsapp_report(
        project_name="ruin_runner",
        project_dir="C:/Users/Felipe/Downloads/Game/ruin_runner",
        department_outputs=outputs,
        bus=bus,
        task_id="task_fmt_1",
    )

    assert "Alfred (Diretoria Central)" in report
    assert "Delegação paralela (3 departamentos)" in report
    assert "ruin_runner" in report
    assert "Resumo Executivo" in report
    assert "CRITICAL (1)" in report
    assert "HIGH (1)" in report

    msgs = bus.get_messages(channel="#formatacao")
    assert len(msgs) == 1
    assert msgs[0]["from_building"] == "annex"
    assert msgs[0]["to_building"] == "hq1"


def test_chunk_whatsapp_message_splits_without_mid_sentence_cut() -> None:
    sentences = [f"Achado numero {i}: arquivo src/mod_{i}.py:{i} possui vulnerabilidade." for i in range(120)]
    long_text = "\n".join(sentences)
    assert len(long_text) > 3500

    chunks = chunk_whatsapp_message(long_text, max_chars=3500)
    assert len(chunks) >= 2
    for chunk in chunks:
        assert len(chunk) <= 3500
        # Every line/sentence in the chunk should end cleanly with '.' (never cut mid-word)
        last_line = chunk.splitlines()[-1].strip()
        assert last_line.endswith(".")
