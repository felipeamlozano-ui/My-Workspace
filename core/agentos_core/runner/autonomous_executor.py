"""
core/agentos_core/runner/autonomous_executor.py — Real Autonomous Task Executor.

Replaces stub echo runners with concrete local execution across three domains:
1. Browser navigation & extraction (`LocalBrowserAgent`).
2. Engineering project discovery, source/line counting, and security/cheat audits.
3. Local workspace, system, device, Docker, WAHA, and CLI checks.
"""

from __future__ import annotations

import logging
import os
import platform
import re
import shutil
import subprocess
import urllib.parse
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable, List, Optional, Sequence, Tuple

logger = logging.getLogger("agentos.autonomous_executor")

# ==============================================================================
# Constants & Patterns
# ==============================================================================

SKIP_DIRS = frozenset(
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
    }
)

# Source extensions counted as code (explicitly excludes .json, .md, lockfiles, media)
SOURCE_EXTENSIONS = frozenset(
    {
        ".py",
        ".js",
        ".ts",
        ".tsx",
        ".jsx",
        ".html",
        ".htm",
        ".css",
        ".scss",
        ".sass",
        ".sql",
        ".sh",
        ".ps1",
        ".java",
        ".c",
        ".cpp",
        ".h",
        ".hpp",
        ".cs",
        ".go",
        ".rs",
        ".rb",
        ".php",
        ".swift",
        ".kt",
        ".kts",
        ".lua",
        ".dart",
        ".vue",
        ".svelte",
    }
)

STOP_TOKENS = frozenset(
    {
        "faca",
        "faça",
        "uma",
        "verificacao",
        "verificação",
        "rapida",
        "rápida",
        "para",
        "mim",
        "verifique",
        "quantas",
        "linhas",
        "linha",
        "projeto",
        "projetos",
        "tem",
        "codigo",
        "código",
        "arquivos",
        "arquivo",
        "que",
        "com",
        "sem",
        "por",
        "favor",
        "auditoria",
        "audit",
        "seguranca",
        "segurança",
        "vulnerabilidade",
        "vulnerabilidades",
        "cheat",
        "cheats",
        "trapaca",
        "trapaça",
        "exploit",
        "exploits",
        "inspecione",
        "inspecionar",
        "analise",
        "analisar",
        "revisar",
        "revisao",
        "revisão",
        "scan",
        "contar",
        "conte",
        "engenharia",
        "workspace",
        "geral",
        "default",
        "sistema",
        "repositorio",
        "repositório",
        "repo",
        "github",
        "local",
        "sobre",
        "esse",
        "este",
        "essa",
        "esta",
        "the",
        "and",
        "for",
        "check",
        "code",
        "lines",
        "files",
        "project",
    }
)

BROWSER_KEYWORDS = (
    "navegador",
    "browser",
    "abrir site",
    "abra o site",
    "abrir o site",
    "acessar",
    "acesse",
    "pesquise no google",
    "pesquisar no google",
    "buscar no google",
    "google.com",
    "http://",
    "https://",
)

VISIBLE_BROWSER_KEYWORDS = (
    "abrir no navegador",
    "abra no navegador",
    "abra o site",
    "abrir o site",
    "open in browser",
    "modo visivel",
    "modo visível",
    "visivelmente",
    "abrir aba",
)

AUDIT_KEYWORDS = (
    "audit",
    "auditoria",
    "seguranca",
    "segurança",
    "vulnerabilidade",
    "vulnerabilidades",
    "cheat",
    "trapaca",
    "trapaça",
    "exploit",
    "hack",
    "falha",
    "falhas",
    "risco",
    "riscos",
    "hardcoded",
    "secret",
    "xss",
    "injection",
)

COUNT_KEYWORDS = (
    "linha",
    "linhas",
    "loc",
    "contar",
    "conte",
    "quantas",
    "quantos",
    "arquivos",
    "arquivo",
    "tamanho",
)

ENGINEERING_KEYWORDS = AUDIT_KEYWORDS + COUNT_KEYWORDS + ("codigo", "código", "projeto", "repo", "repositório")


@dataclass(frozen=True)
class AuditPattern:
    """Regex pattern for static security and cheat-surface scanning."""

    category: str
    severity: str
    regex: re.Pattern[str]
    description: str


AUDIT_PATTERNS: Tuple[AuditPattern, ...] = (
    AuditPattern(
        category="Client-Side State / Cheat Trust",
        severity="HIGH",
        regex=re.compile(
            r"\b(?:localStorage|sessionStorage)\.(?:setItem|getItem)\s*\([^)]*"
            r"(?:score|coin|coins|gold|gem|gems|money|balance|cash|hp|health|level|xp|ammo|admin|role|token|unlock)",
            re.IGNORECASE,
        ),
        description="Tamperable browser storage used for game/economy/auth state",
    ),
    AuditPattern(
        category="XSS / Code Injection",
        severity="HIGH",
        regex=re.compile(
            r"(?:\beval\s*\(|new\s+Function\s*\(|\.(?:innerHTML|outerHTML)\s*=|document\.write\s*\(|dangerouslySetInnerHTML)",
            re.IGNORECASE,
        ),
        description="Dynamic code evaluation or unescaped DOM HTML injection",
    ),
    AuditPattern(
        category="Command Injection",
        severity="HIGH",
        regex=re.compile(r"(?:subprocess\.\w+\([^)]*shell\s*=\s*True|\bos\.system\s*\()", re.IGNORECASE),
        description="Shell execution with shell=True or os.system",
    ),
    AuditPattern(
        category="Hardcoded Secret",
        severity="CRITICAL",
        regex=re.compile(
            r"(?:(?:api_?key|secret_?key|password|passwd|auth_?token|private_?key|jwt_?secret)\s*[:=]\s*['\"][^'\"]{8,}['\"]"
            r"|sk-[A-Za-z0-9]{20,}|ghp_[A-Za-z0-9]{20,}|AIza[0-9A-Za-z\-_]{35}|-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----)",
            re.IGNORECASE,
        ),
        description="Potential hardcoded credential, token, or private key",
    ),
    AuditPattern(
        category="Unsafe Deserialization / SQLi",
        severity="HIGH",
        regex=re.compile(
            r"(?:pickle\.loads\s*\(|yaml\.load\s*\([^)]*\)|f['\"](?:SELECT|INSERT|UPDATE|DELETE)\b[^'\"]*\{)",
            re.IGNORECASE,
        ),
        description="Unsafe deserialization or f-string SQL interpolation",
    ),
    AuditPattern(
        category="Permissive CORS / Debug / TLS",
        severity="MEDIUM",
        regex=re.compile(
            r"(?:Access-Control-Allow-Origin['\"]?\s*[:,]\s*['\"]\*['\"]|app\.run\([^)]*debug\s*=\s*True|verify\s*=\s*False)",
            re.IGNORECASE,
        ),
        description="Wildcard CORS, Flask debug=True, or disabled TLS verification",
    ),
)


# ==============================================================================
# Helper Functions
# ==============================================================================


def _normalize_name(name: str) -> str:
    return re.sub(r"[^a-z0-9]", "", name.lower())


def _extract_url(prompt: str) -> Optional[str]:
    """Extract an explicit URL or domain from the prompt."""
    m = re.search(r"https?://[^\s<>\"'\)\]]+", prompt, re.IGNORECASE)
    if m:
        return m.group(0).rstrip(".,;:")

    domain_match = re.search(
        r"\b((?:localhost|127\.0\.0\.1)(?::\d{2,5})?(?:/[^\s]*)?|(?:[a-z0-9-]+\.)+(?:com|org|net|io|dev|ai|br|app|gov|edu)(?:/[^\s]*)?)\b",
        prompt,
        re.IGNORECASE,
    )
    if domain_match:
        raw = domain_match.group(1).rstrip(".,;:")
        scheme = "http" if raw.lower().startswith(("localhost", "127.0.0.1")) else "https"
        return f"{scheme}://{raw}"
    return None


def _build_search_url(prompt: str) -> str:
    """Convert a natural-language search prompt into a Google search URL."""
    cleaned = re.sub(
        r"^(?:por favor\s+)?(?:pesquise|pesquisar|busque|buscar|procure|procurar|abra|abrir|acesse|acessar|navegue|navegar)\s+(?:no\s+google\s+)?(?:sobre\s+|por\s+)?",
        "",
        prompt.strip(),
        flags=re.IGNORECASE,
    ).strip()
    query = cleaned or prompt.strip()
    return f"https://www.google.com/search?q={urllib.parse.quote_plus(query)}"


def _extract_project_candidates(prompt: str, project_id: str) -> List[str]:
    """Extract normalized candidate project names ordered by specificity."""
    candidates: List[str] = []
    generic_projects = {"engenharia", "workspace", "geral", "default", "navegacao", "browser", "dispositivos", "comunicacao"}
    if project_id:
        norm_proj = _normalize_name(project_id)
        if norm_proj and norm_proj not in generic_projects:
            candidates.append(norm_proj)

    # Extract quoted names first
    for q in re.findall(r"['\"]([a-zA-Z0-9_.\- ]{2,40})['\"]", prompt):
        nq = _normalize_name(q)
        if nq and nq not in STOP_TOKENS and nq not in candidates:
            candidates.append(nq)

    # If a specific canonical project was already identified by the router, do NOT pollute
    # candidates with random prompt verbs/nouns (which could match unrelated folders).
    if candidates:
        return candidates

    # Extract identifier tokens only when no canonical project_id matched
    for tok in re.findall(r"[a-zA-Z0-9_-]{3,}", prompt):
        nt = _normalize_name(tok)
        if nt and tok.lower() not in STOP_TOKENS and nt not in STOP_TOKENS and nt not in candidates:
            candidates.append(nt)

    return candidates


_SKIP_SEARCH_DIRS = {
    ".git",
    "node_modules",
    ".venv",
    "venv",
    "__pycache__",
    "appdata",
    ".gemini",
    "obsidianvault",
    "dist",
    "build",
    "target",
}


def _candidate_search_roots(repo_root: Path) -> List[Path]:
    """Return deduplicated existing local roots to search for projects."""
    home = Path.home()
    raw_roots = [
        repo_root,
        home,
        home / "Desktop",
        home / "Documents",
        home / "Downloads",
        home / "Projects",
        home / "Workspace",
        home / "Repos",
        home / "Dev",
    ]
    roots: List[Path] = []
    seen: set[str] = set()
    for r in raw_roots:
        try:
            resolved = r.resolve()
        except OSError:
            resolved = r
        key = str(resolved).lower()
        if key not in seen and resolved.exists() and resolved.is_dir():
            seen.add(key)
            roots.append(resolved)
    return roots


def _iter_project_dirs(roots: Sequence[Path], max_depth: int = 2) -> List[Path]:
    """Collect candidate project directories up to max_depth, ordered by shallowest first."""
    depth1: List[Path] = []
    depth2: List[Path] = []
    for root in roots:
        try:
            entries = sorted(root.iterdir(), key=lambda p: p.name.lower())
        except OSError:
            continue
        for entry in entries:
            if not entry.is_dir() or entry.name.startswith(".") or entry.name.lower() in _SKIP_SEARCH_DIRS:
                continue
            depth1.append(entry)
            if max_depth >= 2:
                try:
                    sub_entries = sorted(entry.iterdir(), key=lambda p: p.name.lower())
                except OSError:
                    continue
                for sub in sub_entries:
                    if sub.is_dir() and not sub.name.startswith(".") and sub.name.lower() not in _SKIP_SEARCH_DIRS:
                        depth2.append(sub)
    return depth1 + depth2


def _score_project_dir(entry: Path, depth_rank: int = 0, in_primary_root: bool = False) -> tuple[int, int]:
    """Score a candidate project directory so real codebases beat empty/stub folders."""
    score = 0
    if (entry / ".git").exists():
        score += 50
    if (entry / "graphify-out").exists():
        score += 35

    code_subdirs = ("src", "core", "app", "lib", "scripts", "assets", "scenes", "js", "py", "server", "client")
    if any((entry / sub).is_dir() for sub in code_subdirs):
        score += 20

    manifests = ("package.json", "pyproject.toml", "requirements.txt", "project.godot", "Cargo.toml", "go.mod")
    if any((entry / mf).is_file() for mf in manifests):
        score += 15

    src_count = 0
    try:
        for walk_root, dirs, fnames in os.walk(entry):
            dirs[:] = [d for d in dirs if d not in SKIP_DIRS and not d.startswith(".")]
            for fn in fnames:
                if Path(fn).suffix.lower() in SOURCE_EXTENSIONS or fn.lower().endswith(".gd"):
                    src_count += 1
                    if src_count >= 40:
                        break
            if src_count >= 40:
                break
    except OSError:
        pass

    score += src_count

    if in_primary_root and (src_count > 0 or (entry / ".git").exists()):
        score += 200

    # Penalize stub folders that only contain .agents / AGENTS.md and zero source code
    if src_count == 0 and not (entry / ".git").exists() and not (entry / "graphify-out").exists():
        score -= 25

    return score, -depth_rank


def _find_local_project(candidates: Sequence[str], roots: Sequence[Path]) -> Optional[Path]:
    """Find the best local project directory matching any normalized candidate (depth 1-2)."""
    if not candidates:
        return None

    primary_root = roots[0] if roots else None

    def _is_in_primary(p: Path) -> bool:
        if primary_root is None:
            return False
        try:
            p.resolve().relative_to(primary_root.resolve())
            return True
        except ValueError:
            return False

    exact_matches: List[tuple[Path, int]] = []

    # Check if any root itself matches (e.g. repo_root is agentic-os)
    for root in roots:
        if _normalize_name(root.name) in candidates:
            exact_matches.append((root, 0))

    dirs = _iter_project_dirs(roots, max_depth=2)

    for idx, entry in enumerate(dirs):
        if _normalize_name(entry.name) in candidates:
            exact_matches.append((entry, idx + 1))

    if exact_matches:
        best_path, _ = max(
            exact_matches,
            key=lambda item: _score_project_dir(item[0], item[1], _is_in_primary(item[0])),
        )
        return best_path

    # High-similarity fuzzy match (difflib >= 0.86) on directory names, never arbitrary substrings
    import difflib

    fuzzy_matches: List[tuple[Path, int]] = []
    long_candidates = [c for c in candidates if len(c) >= 5]
    if long_candidates:
        for idx, entry in enumerate(dirs):
            norm = _normalize_name(entry.name)
            if any(difflib.SequenceMatcher(None, c, norm).ratio() >= 0.86 for c in long_candidates):
                fuzzy_matches.append((entry, idx + 1))

    if fuzzy_matches:
        best_path, _ = max(
            fuzzy_matches,
            key=lambda item: _score_project_dir(item[0], item[1], _is_in_primary(item[0])),
        )
        return best_path

    return None


def _find_agy_cli() -> Optional[str]:
    """Locate installed Antigravity CLI (agy.EXE) unless disabled for unit tests."""
    if os.environ.get("AGENTIC_DISABLE_AGY_CLI") == "1" or "PYTEST_CURRENT_TEST" in os.environ:
        return None
    which = shutil.which("agy")
    if which:
        return which
    win_default = Path.home() / "AppData" / "Local" / "agy" / "bin" / "agy.EXE"
    if win_default.is_file():
        return str(win_default)
    return None


DEPARTMENT_PERSONAS = {
    "diretoria_alfred": (
        "Diretor Central (Alfred)",
        "Coordene a resposta executiva, sintetize riscos e aponte próximos passos objetivos.",
    ),
    "seguranca_pathguard": (
        "Segurança & Auditoria (PathGuard)",
        "Audite vulnerabilidades, confiança no cliente (client-side trust), manipulação de memória/estado, validação de servidor, cheats/exploits e segredos expostos, citando arquivos e linhas reais.",
    ),
    "engenharia_projetos": (
        "Engenharia & Projetos",
        "Inspecione código-fonte, lógica de moedas/cliques/pontuação, handlers de eventos, persistência e fluxo de execução, citando arquivos e símbolos reais.",
    ),
    "arquitetura_mcp": (
        "Arquitetura & Contexto MCP",
        "Mapeie fronteiras entre cliente/servidor, persistência local (save/localStorage/arquivos), APIs e pontos de acoplamento que permitam adulteração.",
    ),
    "navegacao_browser": (
        "Navegação & Browser Local",
        "Analise fluxos web, requisições de rede, DOM e automação no navegador.",
    ),
    "automacao_dispositivos": (
        "Automação & Dispositivos",
        "Verifique processos locais, containers Docker, sistema operacional e serviços.",
    ),
    "recepcao_waha": (
        "Recepção & Canais (WAHA)",
        "Verifique integração WhatsApp/WAHA, webhooks e filas de mensagens.",
    ),
    "suporte_outbox": (
        "Suporte & Operações (Outbox)",
        "Verifique entregas, logs de outbox e estabilidade operacional.",
    ),
    "estudio_criativo": (
        "Estúdio Criativo & Voz",
        "Analise UX, assets, interface, áudio e feedback ao jogador/usuário.",
    ),
    "financas_custos": (
        "Finanças & Custos",
        "Analise economia interna, custos de execução e métricas financeiras.",
    ),
    "comunicacao_formatacao": (
        "Comunicação & Formatação (Prédio 2)",
        "Consolide achados sem duplicação em relatório executivo limpo para WhatsApp.",
    ),
    "qa_testes_continuos": (
        "QA, Pytest & Regressão (Prédio 2)",
        "Verifique cobertura de testes, casos de borda e regressões.",
    ),
    "dados_analytics": (
        "Dados, Graphify & Analytics (Prédio 2)",
        "Analise grafos de dependência, métricas e logs estruturados.",
    ),
    "devops_deploy": (
        "DevOps, Docker & Infra (Prédio 2)",
        "Analise containers, pipelines, variáveis de ambiente e hardening de infraestrutura.",
    ),
    "integracoes_externas": (
        "Integrações Externas (Prédio 2)",
        "Analise integrações com Drive, GitHub, APIs e webhooks.",
    ),
    "pesquisa_estrategia": (
        "Pesquisa Web & Estratégia (Prédio 2)",
        "Sintetize referências externas, benchmarks e plano de ação.",
    ),
}


def _select_delegated_departments(prompt: str, primary_dept: str) -> List[str]:
    """Select specialist departments that Alfred should delegate to in parallel."""
    low = (prompt or "").lower()
    depts: List[str] = []

    if any(
        k in low
        for k in (
            "audit",
            "auditoria",
            "vulnerab",
            "cheat",
            "hack",
            "burlar",
            "bular",
            "seguranca",
            "segurança",
            "exploit",
        )
    ):
        depts = ["seguranca_pathguard", "engenharia_projetos", "arquitetura_mcp"]
    elif any(k in low for k in ENGINEERING_KEYWORDS):
        depts = ["engenharia_projetos", "arquitetura_mcp"]
    elif any(k in low for k in ("status", "sistema", "docker", "waha", "whatsapp", "infra")):
        depts = ["automacao_dispositivos", "recepcao_waha", "suporte_outbox"]
    elif primary_dept and primary_dept != "diretoria_alfred":
        depts = [primary_dept]
    else:
        depts = ["diretoria_alfred", "engenharia_projetos"]

    if primary_dept and primary_dept != "diretoria_alfred" and primary_dept not in depts:
        depts.insert(0, primary_dept)
    return depts[:3]


def _invoke_agy_agent(
    prompt: str,
    target_dir: Optional[Path],
    department: str,
    agent_id: str,
) -> Optional[str]:
    """Invoke the real Antigravity CLI agent in non-interactive print mode."""
    agy_bin = _find_agy_cli()
    if not agy_bin:
        return None

    from agentos_core.orchestrator.agent_bus import get_default_bus, resolve_building_for_department

    bus = get_default_bus()
    bldg = resolve_building_for_department(department)
    dept_label, dept_role = DEPARTMENT_PERSONAS.get(
        department,
        (department, "Execute a análise técnica solicitada com base nos arquivos reais."),
    )
    bus.set_agent_activity(
        agent_id=agent_id,
        department=department,
        building=bldg,
        step=f"Executando {dept_label}",
        detail=f"Alvo: {target_dir.name if target_dir else 'workspace'}",
        state="execucao",
    )
    full_prompt = (
        f"[Agente: {agent_id} | Departamento: {dept_label}]\n"
        f"Papel do departamento: {dept_role}\n"
        "Responda em português, de forma direta, técnica e objetiva (máx. 12 linhas), "
        "citando apenas arquivos, símbolos e fatos que você realmente leu.\n\n"
        f"Pedido:\n{prompt}"
    )
    cmd = [
        agy_bin,
        "-p",
        full_prompt,
        "--output-format",
        "text",
        "--print-timeout",
        "150s",
        "--disable-slash-commands",
    ]
    if target_dir and target_dir.exists():
        cmd.extend(["--add-dir", str(target_dir)])
    try:
        proc = subprocess.run(
            cmd,
            cwd=str(target_dir) if target_dir and target_dir.exists() else None,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=160,
            check=False,
        )
        out = (proc.stdout or "").strip()
        err = (proc.stderr or "").strip()
        if proc.returncode == 0 and out:
            bus.set_agent_activity(
                agent_id=agent_id,
                department=department,
                building=bldg,
                step="Análise concluída",
                detail=f"{len(out)} chars produzidos (rc=0)",
                state="repouso",
            )
            return out

        err_summary = err[:280] if err else "stdout vazio"
        logger.warning(
            "agy CLI failed for %s (%s): rc=%s stderr=%s",
            agent_id,
            department,
            proc.returncode,
            err_summary,
        )
        bus.set_agent_activity(
            agent_id=agent_id,
            department=department,
            building=bldg,
            step=f"Falha CLI (rc={proc.returncode})",
            detail=err_summary,
            state="alerta",
        )
    except subprocess.TimeoutExpired as exc:
        logger.warning("agy CLI timeout for %s (%s): %s", agent_id, department, exc)
        bus.set_agent_activity(
            agent_id=agent_id,
            department=department,
            building=bldg,
            step="Timeout CLI (160s)",
            detail=str(exc)[:240],
            state="alerta",
        )
    except Exception as exc:
        logger.warning("agy CLI exception for %s (%s): %s", agent_id, department, exc)
        bus.set_agent_activity(
            agent_id=agent_id,
            department=department,
            building=bldg,
            step="Erro ao invocar CLI",
            detail=str(exc)[:240],
            state="alerta",
        )
    return None


def _run_alfred_parallel_delegation(
    prompt: str,
    target_dir: Optional[Path],
    departments: Sequence[str],
    context_hint: str = "",
) -> Optional[str]:
    """Run multiple department agents in parallel and consolidate their reports under Alfred."""
    if not _find_agy_cli() or not departments:
        return None

    from concurrent.futures import ThreadPoolExecutor
    from agentos_core.channels.formatter_agent import format_whatsapp_report
    from agentos_core.orchestrator.agent_bus import get_default_bus, resolve_building_for_department
    from agentos_core.orchestrator.mcp_context import build_mcp_project_context

    bus = get_default_bus()
    mcp_ctx = build_mcp_project_context(target_dir, prompt, bus=bus) if target_dir and target_dir.exists() else {}
    mcp_summary = str(mcp_ctx.get("summary_text") or "").strip()

    combined_context_parts = [p for p in (mcp_summary, context_hint.strip()) if p]
    combined_context = "\n\n".join(combined_context_parts)[:3500]
    task_prompt = prompt if not combined_context else f"{prompt}\n\nContexto técnico prévio (MCP):\n{combined_context}"

    bus.post_message(
        from_agent="agent_alfred_01",
        to_agent=",".join(departments),
        channel="#diretoria",
        content=f"Delegando em paralelo para {len(departments)} departamentos: {', '.join(departments)}",
        from_building="hq1",
        to_building="hq1",
        kind="handoff",
    )

    def _run_one(dept_id: str) -> tuple[str, Optional[str]]:
        agent_name = f"agent_{dept_id}_01"
        return dept_id, _invoke_agy_agent(task_prompt, target_dir, dept_id, agent_name)

    results: List[tuple[str, str]] = []
    with ThreadPoolExecutor(max_workers=min(4, len(departments))) as pool:
        for dept_id, out in pool.map(_run_one, departments):
            if out:
                label = DEPARTMENT_PERSONAS.get(dept_id, (dept_id, ""))[0]
                clean_out = out.strip()
                results.append((label, clean_out))
                bus.post_message(
                    from_agent=f"agent_{dept_id}_01",
                    to_agent="agent_comunicacao_formatacao_01",
                    channel="#seguranca" if "seguranca" in dept_id else "#engenharia",
                    content=clean_out[:800],
                    from_building=resolve_building_for_department(dept_id),
                    to_building="annex",
                    kind="finding",
                )

    if not results:
        return None
    if len(results) == 1:
        return f"🏛️ *{results[0][0]}*\n{results[0][1]}"

    proj_name = target_dir.name if target_dir else "workspace"
    return format_whatsapp_report(
        project_name=proj_name,
        project_dir=target_dir,
        department_outputs=results,
        bus=bus,
    )


def _check_github_cli(candidates: Sequence[str]) -> Optional[str]:
    """Read-only check via `gh repo list` if gh CLI is installed and authenticated."""
    gh_bin = shutil.which("gh")
    if not gh_bin or not candidates:
        return None
    try:
        proc = subprocess.run(
            [gh_bin, "repo", "list", "--limit", "100", "--json", "name,nameWithOwner,url,isPrivate"],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        if proc.returncode != 0 or not proc.stdout.strip():
            return None
        import json

        repos = json.loads(proc.stdout)
        for repo in repos:
            rname = _normalize_name(str(repo.get("name") or ""))
            if rname and (rname in candidates or any(c in rname for c in candidates if len(c) >= 4)):
                nwo = repo.get("nameWithOwner", "")
                url = repo.get("url", "")
                vis = "privado" if repo.get("isPrivate") else "público"
                return (
                    f"Encontrado no GitHub ({vis}): `{nwo}` ({url}).\n"
                    f"Para clonar localmente: `gh repo clone {nwo}`"
                )
    except Exception as exc:
        logger.debug("gh repo list check failed: %s", exc)
    return None


def _iter_source_files(project_dir: Path) -> Iterable[Path]:
    """Yield source code files under project_dir, skipping build/vendor/doc dirs."""
    for root, dirs, fnames in os.walk(project_dir):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
        for fn in fnames:
            p = Path(root) / fn
            if p.suffix.lower() in SOURCE_EXTENSIONS:
                yield p


def _count_project_lines(project_dir: Path) -> str:
    """Count real source files and lines in project_dir."""
    total_files = 0
    total_lines = 0
    non_empty_lines = 0
    by_ext: dict[str, Tuple[int, int]] = {}

    for src in _iter_source_files(project_dir):
        try:
            with src.open("r", encoding="utf-8", errors="ignore") as fh:
                lines = fh.readlines()
        except OSError:
            continue
        f_lines = len(lines)
        f_non_empty = sum(1 for ln in lines if ln.strip())
        total_files += 1
        total_lines += f_lines
        non_empty_lines += f_non_empty
        ext = src.suffix.lower()
        prev_f, prev_l = by_ext.get(ext, (0, 0))
        by_ext[ext] = (prev_f + 1, prev_l + f_lines)

    top_exts = sorted(by_ext.items(), key=lambda kv: kv[1][1], reverse=True)[:5]
    ext_summary = ", ".join(f"{ext}: {cnt} arq ({lns} linhas)" for ext, (cnt, lns) in top_exts)
    lines_out = [
        f"Projeto localizado: {project_dir}",
        f"Arquivos de código-fonte: {total_files}",
        f"Total de linhas: {total_lines} ({non_empty_lines} não vazias)",
    ]
    if ext_summary:
        lines_out.append(f"Principais linguagens: {ext_summary}")
    return "\n".join(lines_out)


def _mask_finding_snippet(line: str, max_len: int = 90) -> str:
    """Truncate and mask sensitive literals in audit snippets."""
    masked = re.sub(
        r"(['\"])([A-Za-z0-9_\-+/=]{10,})(['\"])",
        lambda m: f"{m.group(1)}{m.group(2)[:4]}***{m.group(3)}",
        line.strip(),
    )
    return masked[:max_len] + ("..." if len(masked) > max_len else "")


def _audit_project_security(project_dir: Path, max_findings: int = 25) -> str:
    """Scan source files for security, cheat-surface, and secret patterns."""
    scanned_files = 0
    findings: List[str] = []

    for src in _iter_source_files(project_dir):
        scanned_files += 1
        try:
            rel = src.relative_to(project_dir)
        except ValueError:
            rel = src
        try:
            with src.open("r", encoding="utf-8", errors="ignore") as fh:
                for lineno, line in enumerate(fh, start=1):
                    for pat in AUDIT_PATTERNS:
                        if pat.regex.search(line):
                            snippet = _mask_finding_snippet(line)
                            findings.append(
                                f"- [{pat.severity}] {rel}:{lineno} ({pat.category}): `{snippet}`"
                            )
                            break
                    if len(findings) >= max_findings:
                        break
        except OSError:
            continue
        if len(findings) >= max_findings:
            break

    header = f"Auditoria estática em {project_dir} ({scanned_files} arquivos-fonte analisados):"
    if not findings:
        return f"{header}\nNenhum padrão de vulnerabilidade, segredo hardcoded ou estado manipulável detectado."
    return header + "\n" + "\n".join(findings)


# ==============================================================================
# Domain Executors
# ==============================================================================


def _execute_browser_task(prompt: str, vault_dir: Path) -> str:
    """Execute browser navigation or visible launch using LocalBrowserAgent."""
    try:
        from agentos_core.browser.local_browser import LocalBrowserAgent
    except ImportError as exc:
        return f"Erro: módulo LocalBrowserAgent indisponível ({exc})."

    url = _extract_url(prompt) or _build_search_url(prompt)
    low = prompt.lower()
    wants_visible = any(kw in low for kw in VISIBLE_BROWSER_KEYWORDS)
    wants_extract = any(
        k in low for k in ("título", "titulo", "title", "resumo", "extrair", "conteúdo", "conteudo", "ler", "diga")
    )

    runs_dir = vault_dir / "04-Machine" / "runs"
    agent = LocalBrowserAgent(runs_dir=runs_dir)

    if wants_visible and hasattr(agent, "open_in_user_browser"):
        vis_res = agent.open_in_user_browser(url)
        vis_ok = getattr(vis_res, "ok", True)
        if not vis_ok:
            return vis_res.format_summary() if hasattr(vis_res, "format_summary") else f"Falha ao abrir {url}."
        if not wants_extract:
            return vis_res.format_summary() if hasattr(vis_res, "format_summary") else f"Navegador aberto em {url}."

    result = agent.navigate_and_extract(url, query=prompt)
    if hasattr(result, "format_summary"):
        return result.format_summary()

    # Fallback for dict-like mocks
    if isinstance(result, dict):
        if not result.get("ok", result.get("success", False)):
            return f"Falha na navegação para {url}: {result.get('error') or result.get('blocked_reason') or 'erro'}"
        return f"Title: {result.get('title', '')}\nURL: {result.get('final_url', url)}\nSummary: {result.get('summary', '')}"
    return str(result)


def _execute_engineering_task(prompt: str, project_id: str, repo_root: Path) -> str:
    """Locate project locally (or on GitHub) and run line count / security audit."""
    roots = _candidate_search_roots(repo_root)
    candidates = _extract_project_candidates(prompt, project_id)
    project_dir = _find_local_project(candidates, roots)

    if project_dir is None:
        searched = ", ".join(str(r) for r in roots)
        gh_msg = _check_github_cli(candidates)
        base_msg = (
            f"Projeto não encontrado localmente (candidatos: {', '.join(candidates) or 'nenhum'}). "
            f"Diretórios verificados: {searched}."
        )
        if gh_msg:
            return f"{base_msg}\n{gh_msg}"
        return base_msg

    low = prompt.lower()
    wants_audit = any(kw in low for kw in AUDIT_KEYWORDS)
    wants_count = any(kw in low for kw in COUNT_KEYWORDS)

    sections: List[str] = []
    if wants_count or not wants_audit:
        sections.append(_count_project_lines(project_dir))
    if wants_audit:
        sections.append(_audit_project_security(project_dir))

    return "\n\n".join(sections)


def _check_docker_containers() -> Optional[str]:
    docker_bin = shutil.which("docker")
    if not docker_bin:
        return "Docker CLI: não instalado."
    try:
        proc = subprocess.run(
            [docker_bin, "ps", "--format", "{{.Names}} ({{.Status}})"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        if proc.returncode != 0:
            err = (proc.stderr or "").strip() or "daemon indisponível"
            return f"Docker: erro ao consultar containers ({err})."
        lines = [ln.strip() for ln in proc.stdout.splitlines() if ln.strip()]
        if not lines:
            return "Docker: nenhum container em execução."
        return "Docker containers ativos: " + ", ".join(lines[:10])
    except Exception as exc:
        return f"Docker: falha na verificação ({exc})."


def _check_waha_status() -> str:
    waha_url = os.environ.get("WAHA_BASE_URL", "http://localhost:3000").rstrip("/")
    try:
        req = urllib.request.Request(f"{waha_url}/api/sessions", method="GET")
        with urllib.request.urlopen(req, timeout=3) as resp:
            return f"WAHA ({waha_url}): HTTP {resp.status} acessível."
    except Exception as exc:
        return f"WAHA ({waha_url}): inacessível ({exc})."


def _list_directory_summary(target: Path, limit: int = 20) -> str:
    if not target.exists():
        return f"Diretório não encontrado: {target}"
    try:
        entries = sorted(target.iterdir(), key=lambda p: (not p.is_dir(), p.name.lower()))
    except OSError as exc:
        return f"Erro ao listar {target}: {exc}"
    items = [f"{'[DIR] ' if e.is_dir() else ''}{e.name}" for e in entries[:limit]]
    suffix = f" (+{len(entries) - limit} itens)" if len(entries) > limit else ""
    return f"Conteúdo de {target} ({len(entries)} itens): " + (", ".join(items) if items else "(vazio)") + suffix


def _execute_general_task(
    prompt: str,
    department: str,
    agent_id: str,
    project_id: str,
    repo_root: Path,
    vault_dir: Path,
) -> str:
    """Perform real local system, device, Docker, WAHA, or workspace inspections."""
    low = prompt.lower()
    report_lines: List[str] = []

    # Directory listing requests (Desktop, Documents, Vault, Workspace)
    if "desktop" in low or "área de trabalho" in low or "area de trabalho" in low:
        report_lines.append(_list_directory_summary(Path.home() / "Desktop"))
    if "documents" in low or "documentos" in low:
        report_lines.append(_list_directory_summary(Path.home() / "Documents"))
    if "vault" in low or department == "operacoes_conteudo":
        inbox = vault_dir / "01-Inbox"
        if inbox.exists():
            report_lines.append(_list_directory_summary(inbox))
        elif vault_dir.exists():
            report_lines.append(_list_directory_summary(vault_dir))

    # WAHA / Reception checks
    if department == "recepcao_waha" or "waha" in low or "whatsapp" in low:
        report_lines.append(_check_waha_status())

    # Docker / Device / OS checks
    if department == "automacao_dispositivos" or any(
        k in low for k in ("docker", "disco", "disk", "espaco", "espaço", "sistema", "os", "maquina", "máquina", "status", "pc")
    ):
        usage = shutil.disk_usage(repo_root if repo_root.exists() else Path.home())
        free_gb = usage.free / (1024 ** 3)
        total_gb = usage.total / (1024 ** 3)
        report_lines.append(
            f"Sistema: {platform.system()} {platform.release()} ({platform.machine()}) | "
            f"CPUs: {os.cpu_count() or 'N/A'} | Disco: {free_gb:.1f} GB livres de {total_gb:.1f} GB"
        )
        if "docker" in low or department == "automacao_dispositivos":
            docker_info = _check_docker_containers()
            if docker_info:
                report_lines.append(docker_info)

    # Git workspace status if repo_root is a git repo or nothing else matched yet
    if not report_lines or any(k in low for k in ("git", "status", "workspace", "repositório", "repositorio")):
        if (repo_root / ".git").exists() and shutil.which("git"):
            try:
                proc = subprocess.run(
                    ["git", "-C", str(repo_root), "status", "--short", "--branch"],
                    capture_output=True,
                    text=True,
                    timeout=5,
                    check=False,
                )
                if proc.returncode == 0 and proc.stdout.strip():
                    lines = proc.stdout.strip().splitlines()[:12]
                    report_lines.append(f"Git ({repo_root.name}): " + " | ".join(lines))
            except Exception:
                pass

    if not report_lines:
        usage = shutil.disk_usage(repo_root if repo_root.exists() else Path.home())
        free_gb = usage.free / (1024 ** 3)
        report_lines.append(
            f"Verificação local ({department}/{agent_id}, projeto={project_id}): "
            f"OS={platform.system()} {platform.release()}, Python={platform.python_version()}, "
            f"Workspace={repo_root} ({'existe' if repo_root.exists() else 'ausente'}), "
            f"Disco livre={free_gb:.1f} GB."
        )

    return "\n".join(report_lines)


# ==============================================================================
# Public Entrypoint
# ==============================================================================


def execute_autonomous_task(
    prompt: str,
    department: str,
    agent_id: str,
    project_id: str,
    repo_root: Path,
    vault_dir: Path,
) -> str:
    """Execute a real local task based on department and prompt intent.

    Never returns a fake stub echo.
    """
    prompt_clean = (prompt or "").strip()
    dept = (department or "diretoria_alfred").strip().lower()
    low = prompt_clean.lower()

    has_url = _extract_url(prompt_clean) is not None
    is_browser = dept == "navegacao_browser" or has_url or any(kw in low for kw in BROWSER_KEYWORDS)
    is_engineering = dept == "engenharia_projetos" or any(kw in low for kw in ENGINEERING_KEYWORDS)

    if is_browser:
        return _execute_browser_task(prompt_clean, vault_dir)
    if is_engineering:
        eng_res = _execute_engineering_task(prompt_clean, project_id, repo_root)
        # If static check ran on a real local repo and agy CLI is available, Alfred delegates to specialist departments in parallel
        if "não encontrado localmente" not in eng_res.lower():
            target_dir = _find_local_project(
                _extract_project_candidates(prompt_clean, project_id),
                _candidate_search_roots(repo_root),
            )
            delegated = _select_delegated_departments(prompt_clean, dept)
            alfred_out = _run_alfred_parallel_delegation(
                prompt_clean,
                target_dir,
                delegated,
                context_hint=eng_res,
            )
            if alfred_out:
                return alfred_out
        return eng_res

    delegated = _select_delegated_departments(prompt_clean, dept)
    alfred_out = _run_alfred_parallel_delegation(
        prompt_clean,
        repo_root if repo_root.exists() else None,
        delegated,
    )
    if alfred_out:
        return alfred_out
    return _execute_general_task(prompt_clean, dept, agent_id, project_id, repo_root, vault_dir)
