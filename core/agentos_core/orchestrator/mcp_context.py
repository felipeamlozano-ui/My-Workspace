"""
core/agentos_core/orchestrator/mcp_context.py — Pre-Execution MCP & Graphify Context Builder.

Used by the `arquitetura_mcp` department BEFORE specialist departments run in parallel:
1. Reads `graphify-out/GRAPH_REPORT.md` and `graphify-out/graph_data.json` (or `graph.json`) if present.
2. Maps top-level folders and ranks source files relevant to the prompt intent.
3. Publishes the structured context packet onto `AgentMessageBus` (`#contexto-mcp`).
"""

from __future__ import annotations

import json
import os
import re
from pathlib import Path
from typing import TYPE_CHECKING, Any, Dict, List, Optional, Sequence

if TYPE_CHECKING:
    from agentos_core.orchestrator.agent_bus import AgentMessageBus

_SKIP_DIRS = frozenset(
    {
        ".git",
        "node_modules",
        ".venv",
        "venv",
        "__pycache__",
        "dist",
        "build",
        ".pytest_cache",
        "graphify-out",
        ".next",
        ".expo",
        "coverage",
        "target",
        ".gradle",
        ".idea",
        ".vscode",
        "out",
        "bin",
        "obj",
        ".agents",
    }
)

_SOURCE_EXTS = frozenset(
    {
        ".py",
        ".js",
        ".ts",
        ".tsx",
        ".jsx",
        ".gd",
        ".cs",
        ".go",
        ".rs",
        ".java",
        ".cpp",
        ".c",
        ".h",
        ".php",
        ".rb",
        ".lua",
        ".sql",
        ".html",
        ".css",
    }
)

# Domain-relevant terms used to prioritize files for security/cheat/architecture audits
_INTENT_FILE_HINTS: Dict[str, tuple[str, ...]] = {
    "security_cheat": (
        "coin",
        "moeda",
        "gold",
        "gem",
        "money",
        "economy",
        "shop",
        "store",
        "save",
        "storage",
        "score",
        "click",
        "player",
        "cheat",
        "anticheat",
        "auth",
        "login",
        "token",
        "secret",
        "security",
        "admin",
        "server",
        "api",
        "route",
        "webhook",
        "db",
        "database",
        "state",
    ),
}


def _extract_prompt_keywords(prompt: str) -> List[str]:
    tokens = [t.lower() for t in re.findall(r"[a-zA-Z0-9_]{3,}", prompt or "")]
    # Expand common PT -> EN terms for file matching
    pt_en = {
        "moeda": "coin",
        "moedas": "coin",
        "clique": "click",
        "cliques": "click",
        "pontuacao": "score",
        "pontos": "score",
        "economia": "economy",
        "loja": "shop",
        "salvar": "save",
        "jogador": "player",
        "seguranca": "security",
        "autenticacao": "auth",
        "servidor": "server",
        "banco": "db",
        "rotas": "route",
    }
    expanded: List[str] = []
    for tok in tokens:
        expanded.append(tok)
        if tok in pt_en:
            expanded.append(pt_en[tok])
    return list(dict.fromkeys(expanded))


def _read_graphify_summary(project_dir: Path, max_report_chars: int = 1400) -> tuple[bool, str, List[str]]:
    graph_dir = project_dir / "graphify-out"
    if not graph_dir.is_dir():
        return False, "", []

    report_excerpt = ""
    for report_name in ("GRAPH_REPORT.md", "report.md"):
        report_path = graph_dir / report_name
        if report_path.is_file():
            try:
                raw = report_path.read_text(encoding="utf-8", errors="ignore").strip()
                report_excerpt = raw[:max_report_chars]
                break
            except OSError:
                pass

    nodes_sample: List[str] = []
    for json_name in ("graph_data.json", "graph.json"):
        json_path = graph_dir / json_name
        if json_path.is_file():
            try:
                if json_path.stat().st_size <= 2_500_000:
                    data = json.loads(json_path.read_text(encoding="utf-8", errors="ignore"))
                    raw_nodes = data.get("nodes") if isinstance(data, dict) else None
                    if isinstance(raw_nodes, list):
                        for node in raw_nodes[:25]:
                            if isinstance(node, dict):
                                label = str(node.get("label") or node.get("id") or "").strip()
                                if label:
                                    nodes_sample.append(label)
                        break
            except Exception:
                pass

    return bool(report_excerpt or nodes_sample or graph_dir.exists()), report_excerpt, nodes_sample


def build_mcp_project_context(
    project_dir: Optional[Path],
    prompt: str,
    max_chars: int = 3500,
    bus: Optional["AgentMessageBus"] = None,
    task_id: str = "",
) -> Dict[str, Any]:
    """Build pre-execution architectural & Graphify context for specialist agents."""
    if project_dir is None or not Path(project_dir).exists():
        return {
            "project_name": "",
            "project_dir": "",
            "has_graphify": False,
            "graph_report_excerpt": "",
            "graph_nodes_sample": [],
            "key_folders": [],
            "relevant_files": [],
            "source_file_count": 0,
            "summary_text": "",
        }

    root = Path(project_dir)
    if bus is not None:
        bus.set_agent_activity(
            agent_id="agent_arquitetura_mcp_01",
            department="arquitetura_mcp",
            building="hq1",
            step="Mapeando contexto MCP & Graphify",
            detail=f"Indexando {root.name}",
            state="execucao",
            task_id=task_id,
        )

    has_graphify, report_excerpt, nodes_sample = _read_graphify_summary(root)

    key_folders: List[str] = []
    try:
        for entry in sorted(root.iterdir(), key=lambda p: p.name.lower()):
            if entry.is_dir() and entry.name not in _SKIP_DIRS and not entry.name.startswith("."):
                key_folders.append(entry.name)
    except OSError:
        pass

    prompt_kws = _extract_prompt_keywords(prompt)
    hint_pool = set(prompt_kws) | set(_INTENT_FILE_HINTS["security_cheat"])

    scored_files: List[tuple[int, str]] = []
    source_count = 0
    max_walk_files = 2500

    for walk_root, dirs, fnames in os.walk(root):
        dirs[:] = [d for d in dirs if d not in _SKIP_DIRS and not d.startswith(".")]
        for fn in fnames:
            fpath = Path(walk_root) / fn
            if fpath.suffix.lower() not in _SOURCE_EXTS:
                continue
            source_count += 1
            try:
                rel = str(fpath.relative_to(root)).replace("\\", "/")
            except ValueError:
                rel = fpath.name
            rel_low = rel.lower()
            score = 0
            for kw in prompt_kws:
                if kw in rel_low:
                    score += 5
            for hint in hint_pool:
                if hint in rel_low:
                    score += 2
            if rel.count("/") <= 2:
                score += 1
            scored_files.append((score, rel))
            if source_count >= max_walk_files:
                break
        if source_count >= max_walk_files:
            break

    scored_files.sort(key=lambda item: (-item[0], len(item[1]), item[1]))
    relevant_files = [rel for _, rel in scored_files[:20]]

    lines: List[str] = [
        f"Projeto: {root.name} ({root})",
        f"Arquivos-fonte indexados: {source_count}{'+' if source_count >= max_walk_files else ''}",
    ]
    if key_folders:
        lines.append(f"Pastas principais: {', '.join(key_folders[:15])}")
    if relevant_files:
        lines.append("Arquivos prioritários para leitura:")
        lines.extend(f"  - {rf}" for rf in relevant_files[:12])
    if has_graphify:
        lines.append("Graphify: disponível (graphify-out/)")
        if nodes_sample:
            lines.append(f"Nós centrais do grafo: {', '.join(nodes_sample[:12])}")
        if report_excerpt:
            lines.append(f"Resumo GRAPH_REPORT.md:\n{report_excerpt}")

    summary_text = "\n".join(lines)[:max_chars]

    if bus is not None:
        bus.post_message(
            from_agent="agent_arquitetura_mcp_01",
            to_agent="broadcast",
            channel="#contexto-mcp",
            content=summary_text[:1200],
            from_building="hq1",
            to_building="annex",
            task_id=task_id,
            kind="context",
            metadata={
                "project": root.name,
                "has_graphify": has_graphify,
                "relevant_files": relevant_files[:10],
            },
        )
        bus.set_agent_activity(
            agent_id="agent_arquitetura_mcp_01",
            department="arquitetura_mcp",
            building="hq1",
            step="Contexto MCP publicado",
            detail=f"{len(relevant_files)} arquivos prioritários enviados para #contexto-mcp",
            state="repouso",
            task_id=task_id,
        )

    return {
        "project_name": root.name,
        "project_dir": str(root),
        "has_graphify": has_graphify,
        "graph_report_excerpt": report_excerpt,
        "graph_nodes_sample": nodes_sample,
        "key_folders": key_folders,
        "relevant_files": relevant_files,
        "source_file_count": source_count,
        "summary_text": summary_text,
    }


__all__ = ["build_mcp_project_context"]
