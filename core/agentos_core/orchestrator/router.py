"""
core/agentos_core/orchestrator/router.py — Deterministic Intent & Department Router.

Classifies incoming natural-language messages (Portuguese & English) into:
  - ``status_query``: agent/system status requests
  - ``help_query``: help and command discovery requests
  - ``task``: actionable commands routed to the appropriate department, agent, and project

Zero external dependencies; purely deterministic rule/keyword scoring with
accent-insensitive normalization and word-boundary matching.
"""

from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass

KNOWN_REPOS: tuple[str, ...] = (
    "agrosense",
    "tupilingo",
    "ruinrunner",
    "coffeinsight",
    "taskosaur",
    "jogoespanhol",
    "cargame",
    "flappybird",
)


@dataclass(frozen=True, slots=True)
class RouteDecision:
    """Deterministic routing result for an incoming message."""

    intent: str
    department: str
    agent_id: str
    project_id: str
    matched_keywords: tuple[str, ...] = ()
    reason: str = ""

    def to_dict(self) -> dict[str, object]:
        return {
            "intent": self.intent,
            "department": self.department,
            "agent_id": self.agent_id,
            "project_id": self.project_id,
            "matched_keywords": list(self.matched_keywords),
            "reason": self.reason,
        }


def _normalize(text: str) -> str:
    """Lowercase, strip accents (NFKD), and collapse whitespace."""
    if not text:
        return ""
    nfkd = unicodedata.normalize("NFKD", str(text))
    ascii_folded = "".join(ch for ch in nfkd if not unicodedata.combining(ch))
    return re.sub(r"\s+", " ", ascii_folded.lower()).strip()


def _compile_word_pattern(terms: tuple[str, ...]) -> re.Pattern[str]:
    escaped = [re.escape(t) for t in sorted(terms, key=len, reverse=True)]
    return re.compile(r"\b(?:" + "|".join(escaped) + r")\b")


# ---------------------------------------------------------------------------
# Status & Help query patterns (checked before actionable task routing)
# ---------------------------------------------------------------------------

_ACTION_LEAD_VERBS = re.compile(
    r"^(?:enviar|envia|mandar|manda|preparar|prepara|criar|cria|fazer|faz|"
    r"corrigir|corrige|rodar|roda|executar|executa|agendar|agenda|deploy|"
    r"abrir|abre|fechar|fecha|atualizar|atualiza|gerar|gera|send|create|"
    r"fix|run|deploy|schedule|prepare)\b"
)

_STATUS_EXACT_OR_SHORT = {
    "status",
    "/status",
    "status?",
    "status geral",
    "status dos agentes",
    "status das tarefas",
    "status do sistema",
    "agents status",
    "agent status",
    "system status",
    "situacao",
    "situacao atual",
    "situacao dos agentes",
}

_STATUS_PHRASE_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\bcomo\b.*\b(?:esta|estao)\b.*\b(?:agente|agentes|sistema|trabalho|trabalhando|tarefas|rodando|tudo)\b"),
    re.compile(r"\bcomo\b.*\b(?:agente|agentes)\b.*\b(?:esta|estao|trabalhando|rodando|indo)\b"),
    re.compile(r"\b(?:situacao|estado|status)\b.*\b(?:agente|agentes|ia|sistema|tarefas|atual)\b"),
    re.compile(r"\bo\s+que\s+(?:esta|ta)\s+(?:rodando|acontecendo|executando|pendente)\b"),
    re.compile(r"\bquais\s+(?:agentes|tarefas)\b.*\b(?:ativos|rodando|pendentes|executando)\b"),
    re.compile(r"\b(?:how\s+are|how\s+is)\s+(?:the\s+)?(?:agents?|system|tasks?)\b"),
    re.compile(r"\bwhat(?:'s|\s+is)\s+(?:running|happening|pending)\b"),
    re.compile(r"\b(?:ver|mostrar|check|show)\s+(?:o\s+)?status\b"),
)

_HELP_EXACT_OR_SHORT = {
    "ajuda",
    "/ajuda",
    "ajuda?",
    "help",
    "/help",
    "help?",
    "comandos",
    "/comandos",
    "commands",
    "/commands",
    "menu",
}

_HELP_PHRASE_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\bo\s+que\s+(?:voce|vc)\s+(?:faz|pode\s+fazer|consegue\s+fazer)\b"),
    re.compile(r"\bquais\s+(?:sao\s+os\s+|os\s+)?comandos\b"),
    re.compile(r"\bcomo\s+(?:voce\s+)?(?:funciona|usar|utilizar)\b"),
    re.compile(r"\bwhat\s+(?:can\s+you\s+do|do\s+you\s+do)\b"),
    re.compile(r"\b(?:show|list)\s+commands\b"),
)


def _is_status_query(norm: str) -> bool:
    if not norm:
        return False
    stripped = norm.rstrip("?!. ")
    if norm in _STATUS_EXACT_OR_SHORT or stripped in _STATUS_EXACT_OR_SHORT:
        return True
    if _ACTION_LEAD_VERBS.match(norm):
        return False
    return any(p.search(norm) for p in _STATUS_PHRASE_PATTERNS)


def _is_help_query(norm: str) -> bool:
    if not norm:
        return False
    stripped = norm.rstrip("?!. ")
    if norm in _HELP_EXACT_OR_SHORT or stripped in _HELP_EXACT_OR_SHORT:
        return True
    if _ACTION_LEAD_VERBS.match(norm):
        return False
    return any(p.search(norm) for p in _HELP_PHRASE_PATTERNS)


# ---------------------------------------------------------------------------
# Department keyword tables
# ---------------------------------------------------------------------------

_REPO_PATTERN_PARTS: dict[str, str] = {
    "agrosense": r"agro[\s_-]*sense",
    "tupilingo": r"tupi[\s_-]*lingo",
    "ruinrunner": r"ruin[\s_-]*runner",
    "coffeinsight": r"coffe+[\s_-]*insight",
    "taskosaur": r"task[\s_-]*osaur",
    "jogoespanhol": r"jogo[\s_-]*espanhol",
    "cargame": r"car[\s_-]*game",
    "flappybird": r"flappy[\s_-]*bird",
}

_REPO_PATTERN = re.compile(
    "|".join(rf"(?P<{repo}>\b{pattern}\b)" for repo, pattern in _REPO_PATTERN_PARTS.items())
)


def _match_repos(norm: str) -> tuple[str, ...]:
    """Return canonical repo names matched in normalized text, preserving order."""
    return tuple(
        dict.fromkeys(m.lastgroup for m in _REPO_PATTERN.finditer(norm) if m.lastgroup)
    )

_OPERACOES_TERMS: tuple[str, ...] = (
    "email",
    "e-mail",
    "emails",
    "outlook",
    "foto",
    "fotos",
    "imagem",
    "imagens",
    "documento",
    "documentos",
    "doc",
    "docs",
    "pdf",
    "planilha",
    "planilhas",
    "relatorio",
    "relatorios",
    "confirmacao",
    "confirmacoes",
    "confirmar",
    "fect",
    "agenda",
    "calendario",
    "reuniao",
    "reunioes",
    "arquivo",
    "arquivos",
    "pasta",
    "pastas",
    "drive",
    "contrato",
    "contratos",
    "apresentacao",
    "conteudo",
    "resumo",
    "resumir",
    "redigir",
)

_RECEPCAO_WAHA_TERMS: tuple[str, ...] = (
    "whatsapp",
    "waha",
    "zap",
    "mensagem",
    "mensagens",
    "contato",
    "contatos",
    "atendimento",
    "cliente",
    "clientes",
    "grupo",
    "grupos",
    "chat",
    "conversa",
    "conversas",
    "recado",
    "telefone",
)

_DISPOSITIVOS_TERMS: tuple[str, ...] = (
    "dispositivo",
    "dispositivos",
    "celular",
    "celulares",
    "smartphone",
    "iphone",
    "android",
    "notebook",
    "laptop",
    "pc",
    "computador",
    "desktop",
    "iot",
    "sensor",
    "sensores",
    "telemetria",
    "umidade",
    "temperatura",
    "arduino",
    "esp32",
    "raspberry",
    "smart home",
    "casa inteligente",
    "impressora",
    "camera",
    "bateria",
    "wifi",
    "bluetooth",
)

_SECURITY_AUDIT_TERMS: tuple[str, ...] = (
    "auditoria",
    "audit",
    "vulnerabilidade",
    "vulnerabilidades",
    "cheat",
    "anticheat",
    "burlar",
    "seguranca",
    "analisar codigo",
)

_ENGENHARIA_TERMS: tuple[str, ...] = (
    "codigo",
    "code",
    "git",
    "github",
    "commit",
    "branch",
    "merge",
    "pr",
    "pull request",
    "deploy",
    "bug",
    "bugs",
    "erro",
    "erros",
    "error",
    "fix",
    "corrigir",
    "refatorar",
    "refactor",
    "teste",
    "testes",
    "test",
    "pytest",
    "build",
    "docker",
    "api",
    "backend",
    "frontend",
    "script",
    "scripts",
    "repositorio",
    "repositorios",
    "repo",
    "python",
    "typescript",
    "javascript",
    "sql",
    "database",
    "servidor",
    "endpoint",
    "webhook",
    "vibecraft",
    "auditoria",
    "audit",
    "vulnerabilidade",
    "vulnerabilidades",
    "cheat",
    "anticheat",
    "burlar",
    "seguranca",
    "analisar codigo",
)

_SECURITY_AUDIT_PATTERN = _compile_word_pattern(_SECURITY_AUDIT_TERMS)

_BROWSER_TERMS: tuple[str, ...] = (
    "navegar",
    "navegador",
    "browser",
    "chrome",
    "edge",
    "firefox",
    "site",
    "sites",
    "abrir site",
    "acessar",
    "pesquisar no google",
    "youtube",
    "google fotos",
    "gmail",
    "url",
)


_ARQUITETURA_MCP_TERMS: tuple[str, ...] = (
    "mcp",
    "graphify",
    "grafo",
    "arquitetura",
    "contexto",
    "obsidian",
    "vault",
)

_FORMATACAO_TERMS: tuple[str, ...] = (
    "formatar",
    "formatacao",
    "relatorio executivo",
    "resumo whatsapp",
    "deduplicar",
)

_INTEGRACOES_TERMS: tuple[str, ...] = (
    "google drive",
    "gdrive",
    "notion",
    "slack",
    "jira",
    "integracao",
    "integracoes",
)

_QA_TESTES_TERMS: tuple[str, ...] = (
    "regressao",
    "qa",
    "cobertura",
    "coverage",
    "e2e",
    "suite de testes",
)

_DADOS_ANALYTICS_TERMS: tuple[str, ...] = (
    "analytics",
    "metricas",
    "dashboard",
    "estatisticas",
)

_DEVOPS_DEPLOY_TERMS: tuple[str, ...] = (
    "kubernetes",
    "k8s",
    "ci/cd",
    "pipeline",
    "terraform",
    "nginx",
)

_PESQUISA_ESTRATEGIA_TERMS: tuple[str, ...] = (
    "pesquisa web",
    "benchmark",
    "concorrente",
    "mercado",
    "roadmap",
)


def _compile_browser_pattern(terms: tuple[str, ...]) -> re.Pattern[str]:
    escaped = [re.escape(t) for t in sorted(terms, key=len, reverse=True)]
    return re.compile(r"\bhttps?://|\b(?:" + "|".join(escaped) + r")\b")


_DEPARTMENT_SPECS: tuple[tuple[str, str, str, re.Pattern[str]], ...] = (
    ("navegacao_browser", "agent_browser_01", "browser", _compile_browser_pattern(_BROWSER_TERMS)),
    ("operacoes_conteudo", "agent_ops_01", "workspace", _compile_word_pattern(_OPERACOES_TERMS)),
    ("recepcao_waha", "agent_whatsapp_01", "comunicacao", _compile_word_pattern(_RECEPCAO_WAHA_TERMS)),
    ("automacao_dispositivos", "agent_iot_01", "dispositivos", _compile_word_pattern(_DISPOSITIVOS_TERMS)),
    ("engenharia_projetos", "agent_eng_01", "engenharia", _compile_word_pattern(_ENGENHARIA_TERMS)),
    ("arquitetura_mcp", "agent_mcp_01", "arquitetura", _compile_word_pattern(_ARQUITETURA_MCP_TERMS)),
    ("comunicacao_formatacao", "agent_fmt_01", "comunicacao", _compile_word_pattern(_FORMATACAO_TERMS)),
    ("integracoes_externas", "agent_int_01", "integracoes", _compile_word_pattern(_INTEGRACOES_TERMS)),
    ("qa_testes_continuos", "agent_qa_01", "qa", _compile_word_pattern(_QA_TESTES_TERMS)),
    ("dados_analytics", "agent_dados_01", "dados", _compile_word_pattern(_DADOS_ANALYTICS_TERMS)),
    ("devops_deploy", "agent_devops_01", "infra", _compile_word_pattern(_DEVOPS_DEPLOY_TERMS)),
    ("pesquisa_estrategia", "agent_pesq_01", "estrategia", _compile_word_pattern(_PESQUISA_ESTRATEGIA_TERMS)),
)


def classify_and_route(text: str) -> RouteDecision:
    """Classify a user message into an intent and deterministic department route."""
    norm = _normalize(text)

    if _is_status_query(norm):
        return RouteDecision(
            intent="status_query",
            department="diretoria_alfred",
            agent_id="agent_alfred_01",
            project_id="workspace",
            matched_keywords=("status_query",),
            reason="Detected natural-language status query.",
        )

    if _is_help_query(norm):
        return RouteDecision(
            intent="help_query",
            department="diretoria_alfred",
            agent_id="agent_alfred_01",
            project_id="workspace",
            matched_keywords=("help_query",),
            reason="Detected help/commands query.",
        )

    matched_repos = _match_repos(norm)

    best_dept = "diretoria_alfred"
    best_agent = "agent_alfred_01"
    best_project = "workspace"
    best_matches: tuple[str, ...] = ()
    best_score = 0

    for dept, agent_id, default_project, pattern in _DEPARTMENT_SPECS:
        hits = list(dict.fromkeys(pattern.findall(norm)))
        score = len(hits)
        project_id = default_project

        if dept == "engenharia_projetos":
            security_hits = set(_SECURITY_AUDIT_PATTERN.findall(norm))
            if security_hits:
                score += len(security_hits)
            if matched_repos:
                score += len(matched_repos) * 2
                hits = list(dict.fromkeys([*matched_repos, *hits]))
                project_id = matched_repos[0]

        if score > best_score:
            best_score = score
            best_dept = dept
            best_agent = agent_id
            best_project = project_id
            best_matches = tuple(hits)

    if best_score == 0:
        return RouteDecision(
            intent="task",
            department="diretoria_alfred",
            agent_id="agent_alfred_01",
            project_id="workspace",
            matched_keywords=(),
            reason="Fallback to general coordination (diretoria_alfred).",
        )

    return RouteDecision(
        intent="task",
        department=best_dept,
        agent_id=best_agent,
        project_id=best_project,
        matched_keywords=best_matches,
        reason=f"Matched {best_dept} keywords: {', '.join(best_matches)}.",
    )


__all__ = [
    "KNOWN_REPOS",
    "RouteDecision",
    "classify_and_route",
]
