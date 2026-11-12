"""
core/agentos_core/channels/formatter_agent.py — Dedicated WhatsApp Executive Formatter (`comunicacao_formatacao`).

Receives raw findings from parallel specialist departments (via `AgentMessageBus` or direct list),
deduplicates overlapping findings, organizes into an executive WhatsApp report (with project header,
3-line summary, and severity-grouped findings citing `file:line`), and chunks long reports cleanly
at <= 3,500 chars without cutting mid-sentence.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import TYPE_CHECKING, Any, Dict, List, Optional, Sequence, Tuple

if TYPE_CHECKING:
    from agentos_core.orchestrator.agent_bus import AgentMessageBus

WHATSAPP_MAX_CHUNK_CHARS = 3500

_SEVERITY_ORDER = ("CRITICAL", "HIGH", "MEDIUM", "LOW")
_SEVERITY_RE = re.compile(r"\[(CRITICAL|HIGH|MEDIUM|LOW)\]", re.IGNORECASE)
_FILE_LINE_RE = re.compile(r"([A-Za-z0-9_.\-/\\]+?\.[a-zA-Z0-9]{1,8}:\d+)")


def deduplicate_findings(
    department_outputs: Sequence[Tuple[str, str]],
) -> List[Tuple[str, str]]:
    """Remove duplicate finding lines / repeated file:line citations across departments."""
    seen_lines: set[str] = set()
    seen_file_lines: set[str] = set()
    cleaned: List[Tuple[str, str]] = []

    for label, body in department_outputs:
        kept_lines: List[str] = []
        for raw_line in (body or "").splitlines():
            line = raw_line.strip()
            if not line:
                if kept_lines and kept_lines[-1] != "":
                    kept_lines.append("")
                continue
            norm_line = re.sub(r"\s+", " ", line.lower())
            if norm_line in seen_lines:
                continue

            fl_match = _FILE_LINE_RE.search(line)
            if fl_match:
                fl_key = fl_match.group(1).replace("\\", "/").lower()
                if fl_key in seen_file_lines:
                    continue
                seen_file_lines.add(fl_key)

            seen_lines.add(norm_line)
            kept_lines.append(raw_line.rstrip())

        body_clean = "\n".join(kept_lines).strip()
        if body_clean:
            cleaned.append((label, body_clean))
    return cleaned


def _extract_severity_findings(
    department_outputs: Sequence[Tuple[str, str]],
) -> tuple[Dict[str, List[str]], List[Tuple[str, str]]]:
    """Separate explicit [CRITICAL/HIGH/MEDIUM/LOW] findings from narrative blocks."""
    grouped: Dict[str, List[str]] = {sev: [] for sev in _SEVERITY_ORDER}
    narrative: List[Tuple[str, str]] = []

    for label, body in department_outputs:
        other_lines: List[str] = []
        for raw_line in (body or "").splitlines():
            line = raw_line.strip()
            if not line:
                continue
            sev_m = _SEVERITY_RE.search(line)
            if sev_m:
                sev = sev_m.group(1).upper()
                bullet = line if line.startswith("-") else f"- {line}"
                grouped[sev].append(f"{bullet} _({label})_")
            else:
                other_lines.append(raw_line)
        if other_lines:
            narrative.append((label, "\n".join(other_lines).strip()))

    return grouped, narrative


def format_whatsapp_report(
    project_name: str,
    project_dir: Optional[Path | str],
    department_outputs: Sequence[Tuple[str, str]],
    summary_lines: Optional[Sequence[str]] = None,
    bus: Optional["AgentMessageBus"] = None,
    task_id: str = "",
) -> str:
    """Format parallel department outputs into a clean WhatsApp executive report."""
    if bus is not None:
        bus.set_agent_activity(
            agent_id="agent_comunicacao_formatacao_01",
            department="comunicacao_formatacao",
            building="annex",
            step="Formatando relatório executivo",
            detail=f"Consolidando {len(department_outputs)} departamentos",
            state="execucao",
            task_id=task_id,
        )

    deduped = deduplicate_findings(department_outputs)
    if not deduped:
        deduped = [(lbl, txt.strip()) for lbl, txt in department_outputs if (txt or "").strip()]

    dept_count = len(deduped)
    proj_label = project_name or (Path(project_dir).name if project_dir else "workspace")
    dir_label = str(project_dir) if project_dir else "N/A"
    participants = ", ".join(lbl for lbl, _ in deduped) if deduped else "N/A"

    grouped_sev, narrative = _extract_severity_findings(deduped)
    total_sev_findings = sum(len(v) for v in grouped_sev.values())

    header = (
        f"🏛️ *Alfred (Diretoria Central)* — Delegação paralela ({dept_count} departamentos):\n"
        f"📁 *Projeto:* `{proj_label}`\n"
        f"📂 *Diretório:* `{dir_label}`\n"
        f"👥 *Agentes:* {participants}"
    )

    if summary_lines:
        exec_summary = [ln.strip() for ln in summary_lines if ln.strip()][:3]
    else:
        exec_summary = [
            f"• Análise consolidada por {dept_count} equipe(s) em `{proj_label}`.",
            (
                f"• {total_sev_findings} achado(s) classificados por severidade com referência arquivo:linha."
                if total_sev_findings
                else "• Relatórios técnicos consolidados e deduplicados pela equipe de Formatação."
            ),
            "• Nenhum corte abrupto; use os arquivos citados para correção imediata.",
        ]

    sections: List[str] = [
        header,
        "📋 *Resumo Executivo:*\n" + "\n".join(exec_summary[:3]),
    ]

    if total_sev_findings > 0:
        sev_icons = {"CRITICAL": "🔴", "HIGH": "🟠", "MEDIUM": "🟡", "LOW": "🔵"}
        sev_blocks: List[str] = []
        for sev in _SEVERITY_ORDER:
            items = grouped_sev[sev]
            if items:
                sev_blocks.append(f"{sev_icons[sev]} *{sev} ({len(items)})*\n" + "\n".join(items))
        if sev_blocks:
            sections.append("🔍 *Achados por Severidade:*\n\n" + "\n\n".join(sev_blocks))

    if narrative:
        dept_blocks = [f"*{lbl}:*\n{body}" for lbl, body in narrative]
        sections.append("\n\n".join(dept_blocks))

    report = "\n\n".join(s for s in sections if s.strip()).strip()

    if bus is not None:
        bus.post_message(
            from_agent="agent_comunicacao_formatacao_01",
            to_agent="agent_alfred_01",
            channel="#formatacao",
            content=f"Relatório formatado para `{proj_label}` ({len(report)} chars, {dept_count} equipes).",
            from_building="annex",
            to_building="hq1",
            task_id=task_id,
            kind="report",
            metadata={"chars": len(report), "departments": [lbl for lbl, _ in deduped]},
        )
        bus.set_agent_activity(
            agent_id="agent_comunicacao_formatacao_01",
            department="comunicacao_formatacao",
            building="annex",
            step="Relatório WhatsApp pronto",
            detail=f"{len(report)} caracteres formatados",
            state="repouso",
            task_id=task_id,
        )

    return report


def _split_segment_cleanly(text: str, limit: int) -> tuple[str, str]:
    """Split `text` at <= `limit` preferring paragraph, line, sentence, then space boundaries."""
    if len(text) <= limit:
        return text, ""

    window = text[:limit]
    # 1. Paragraph boundary
    idx = window.rfind("\n\n")
    if idx >= int(limit * 0.35):
        return text[:idx].rstrip(), text[idx:].lstrip()

    # 2. Line boundary
    idx = window.rfind("\n")
    if idx >= int(limit * 0.35):
        return text[:idx].rstrip(), text[idx:].lstrip()

    # 3. Sentence boundary (". ", "! ", "? ")
    best_sent = -1
    for sep in (". ", "! ", "? "):
        pos = window.rfind(sep)
        if pos > best_sent:
            best_sent = pos + 1  # keep punctuation with first chunk
    if best_sent >= int(limit * 0.35):
        return text[:best_sent].rstrip(), text[best_sent:].lstrip()

    # 4. Word boundary
    idx = window.rfind(" ")
    if idx >= int(limit * 0.35):
        return text[:idx].rstrip(), text[idx:].lstrip()

    # 5. Last resort hard split
    return text[:limit], text[limit:]


def chunk_whatsapp_message(text: str, max_chars: int = WHATSAPP_MAX_CHUNK_CHARS) -> List[str]:
    """Split a WhatsApp message into sequential chunks <= max_chars without cutting mid-sentence."""
    clean = (text or "").strip()
    if not clean:
        return []
    limit = max(200, int(max_chars))
    if len(clean) <= limit:
        return [clean]

    # Reserve space for "📄 *(Parte 99/99)*\n" prefix so every final chunk is strictly <= limit
    prefix_reserve = 24
    body_limit = max(100, limit - prefix_reserve)

    raw_chunks: List[str] = []
    remaining = clean
    while remaining:
        if len(remaining) <= body_limit:
            raw_chunks.append(remaining)
            break
        head, tail = _split_segment_cleanly(remaining, body_limit)
        if not head:
            head, tail = remaining[:body_limit], remaining[body_limit:]
        raw_chunks.append(head)
        remaining = tail

    if len(raw_chunks) == 1:
        return raw_chunks

    total = len(raw_chunks)
    return [f"📄 *(Parte {idx}/{total})*\n{chunk}" for idx, chunk in enumerate(raw_chunks, start=1)]


__all__ = [
    "WHATSAPP_MAX_CHUNK_CHARS",
    "chunk_whatsapp_message",
    "deduplicate_findings",
    "format_whatsapp_report",
]
