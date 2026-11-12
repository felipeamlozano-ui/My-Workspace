"""Unit tests for core/agentos_core/orchestrator/mcp_context.py."""

from __future__ import annotations

import json
from pathlib import Path

from agentos_core.orchestrator.agent_bus import AgentMessageBus
from agentos_core.orchestrator.mcp_context import build_mcp_project_context


def test_build_mcp_context_reads_graphify_and_ranks_relevant_files(tmp_path: Path) -> None:
    proj = tmp_path / "ruin_runner"
    (proj / "src").mkdir(parents=True)
    (proj / "graphify-out").mkdir(parents=True)
    (proj / "node_modules" / "pkg").mkdir(parents=True)

    (proj / "src" / "coins_economy.py").write_text("coins = 0\n", encoding="utf-8")
    (proj / "src" / "readme_helper.py").write_text("x = 1\n", encoding="utf-8")
    (proj / "node_modules" / "pkg" / "index.js").write_text("ignored\n", encoding="utf-8")

    (proj / "graphify-out" / "GRAPH_REPORT.md").write_text(
        "# Graph Report\nGod Nodes: EconomyManager, SaveSystem\n",
        encoding="utf-8",
    )
    (proj / "graphify-out" / "graph_data.json").write_text(
        json.dumps({"nodes": [{"id": "EconomyManager", "label": "EconomyManager"}]}),
        encoding="utf-8",
    )

    bus = AgentMessageBus()
    ctx = build_mcp_project_context(
        project_dir=proj,
        prompt="Auditar sistema de moedas e cheats no ruin_runner",
        bus=bus,
        task_id="task_mcp_1",
    )

    assert ctx["has_graphify"] is True
    assert "EconomyManager" in ctx["graph_nodes_sample"]
    assert "src/coins_economy.py" in ctx["relevant_files"]
    assert ctx["relevant_files"][0] == "src/coins_economy.py"
    assert ctx["source_file_count"] == 2
    assert "GRAPH_REPORT.md" in ctx["summary_text"]

    msgs = bus.get_messages(channel="#contexto-mcp")
    assert len(msgs) == 1
    assert msgs[0]["from_agent"] == "agent_arquitetura_mcp_01"
    assert msgs[0]["to_building"] == "annex"


def test_build_mcp_context_handles_missing_dir() -> None:
    ctx = build_mcp_project_context(project_dir=None, prompt="teste")
    assert ctx["has_graphify"] is False
    assert ctx["summary_text"] == ""
