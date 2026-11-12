"""Unit tests for agentos_core.orchestrator.router."""

from __future__ import annotations

import pytest

from agentos_core.orchestrator.router import KNOWN_REPOS, RouteDecision, classify_and_route


@pytest.mark.parametrize(
    "text",
    [
        "STATUS",
        "status",
        "/status",
        "status dos agentes",
        "Como está a situação atual dos Agentes de IA?",
        "Como os agentes estão trabalhando?",
        "o que está rodando?",
        "quais agentes estão ativos?",
        "how are the agents?",
        "what is running?",
    ],
)
def test_status_queries(text: str) -> None:
    res = classify_and_route(text)
    assert isinstance(res, RouteDecision)
    assert res.intent == "status_query"


@pytest.mark.parametrize(
    "text",
    [
        "ajuda",
        "/ajuda",
        "help",
        "/help",
        "comandos",
        "o que você faz?",
        "o que voce pode fazer?",
        "what can you do?",
    ],
)
def test_help_queries(text: str) -> None:
    res = classify_and_route(text)
    assert res.intent == "help_query"


def test_action_verb_prevents_status_false_positive() -> None:
    res = classify_and_route("Enviar email com o status da Fect")
    assert res.intent == "task"
    assert res.department == "operacoes_conteudo"
    assert res.agent_id == "agent_ops_01"
    assert res.project_id == "workspace"


@pytest.mark.parametrize(
    "text",
    [
        "Preparar envio de confirmação da Fect",
        "Organizar fotos e documentos da pasta",
        "Enviar email com a agenda da reunião",
        "Separar arquivos PDF do contrato",
    ],
)
def test_operacoes_conteudo_routing(text: str) -> None:
    res = classify_and_route(text)
    assert res.intent == "task"
    assert (res.department, res.agent_id, res.project_id) == (
        "operacoes_conteudo",
        "agent_ops_01",
        "workspace",
    )


@pytest.mark.parametrize(
    "text",
    [
        "Responder mensagens de atendimento no WhatsApp",
        "Verificar novos contatos e grupos no zap",
        "Enviar recado para cliente no chat",
    ],
)
def test_recepcao_waha_routing(text: str) -> None:
    res = classify_and_route(text)
    assert res.intent == "task"
    assert (res.department, res.agent_id, res.project_id) == (
        "recepcao_waha",
        "agent_whatsapp_01",
        "comunicacao",
    )


@pytest.mark.parametrize(
    "text",
    [
        "Checar bateria do celular e conexão do notebook",
        "Ler sensores de umidade e temperatura IoT",
        "Reiniciar o PC e verificar dispositivos wifi",
    ],
)
def test_automacao_dispositivos_routing(text: str) -> None:
    res = classify_and_route(text)
    assert res.intent == "task"
    assert (res.department, res.agent_id, res.project_id) == (
        "automacao_dispositivos",
        "agent_iot_01",
        "dispositivos",
    )


@pytest.mark.parametrize(
    "text",
    [
        "Corrigir bug no código da API",
        "Fazer deploy do backend e rodar pytest",
        "Abrir pull request no git",
    ],
)
def test_engenharia_projetos_without_repo(text: str) -> None:
    res = classify_and_route(text)
    assert res.intent == "task"
    assert (res.department, res.agent_id, res.project_id) == (
        "engenharia_projetos",
        "agent_eng_01",
        "engenharia",
    )


@pytest.mark.parametrize("repo", KNOWN_REPOS)
def test_engenharia_projetos_with_specific_repo(repo: str) -> None:
    res = classify_and_route(f"Corrigir bug no repositório {repo}")
    assert res.intent == "task"
    assert (res.department, res.agent_id, res.project_id) == (
        "engenharia_projetos",
        "agent_eng_01",
        repo,
    )


@pytest.mark.parametrize(
    ("alias", "expected_repo"),
    [
        ("ruin_runner", "ruinrunner"),
        ("ruin-runner", "ruinrunner"),
        ("ruin runner", "ruinrunner"),
        ("tupi_lingo", "tupilingo"),
        ("tupi-lingo", "tupilingo"),
        ("agro_sense", "agrosense"),
        ("agro-sense", "agrosense"),
        ("coffe_insight", "coffeinsight"),
        ("coffee-insight", "coffeinsight"),
        ("task_osaur", "taskosaur"),
        ("jogo_espanhol", "jogoespanhol"),
        ("car_game", "cargame"),
        ("flappy_bird", "flappybird"),
    ],
)
def test_engenharia_projetos_repo_aliases(alias: str, expected_repo: str) -> None:
    res = classify_and_route(f"Verificar o projeto {alias}")
    assert res.intent == "task"
    assert (res.department, res.agent_id, res.project_id) == (
        "engenharia_projetos",
        "agent_eng_01",
        expected_repo,
    )
    assert expected_repo in res.matched_keywords


@pytest.mark.parametrize(
    "text",
    [
        "Navegar para a página inicial",
        "Abrir o navegador chrome",
        "Usar o browser edge para testar",
        "Abrir site de notícias",
        "Acessar o portal do cliente",
        "Pesquisar no Google sobre Python",
        "Abrir YouTube e buscar tutorial",
        "Abrir Google Fotos",
        "Abrir Gmail",
        "Acessar http://localhost:3000",
        "Visitar https://example.com/docs",
        "Abrir https://",
    ],
)
def test_navegacao_browser_routing(text: str) -> None:
    res = classify_and_route(text)
    assert res.intent == "task"
    assert (res.department, res.agent_id, res.project_id) == (
        "navegacao_browser",
        "agent_browser_01",
        "browser",
    )


@pytest.mark.parametrize(
    "text",
    [
        "Fazer auditoria do sistema",
        "Procurar vulnerabilidade no módulo",
        "Relatório de vulnerabilidades",
        "Detectar cheat e tentativas de burlar regras",
        "Revisar segurança da aplicação",
        "Analisar código do serviço",
    ],
)
def test_engenharia_projetos_security_audit_routing(text: str) -> None:
    res = classify_and_route(text)
    assert res.intent == "task"
    assert (res.department, res.agent_id, res.project_id) == (
        "engenharia_projetos",
        "agent_eng_01",
        "engenharia",
    )


def test_security_audit_with_repo_alias() -> None:
    res = classify_and_route("Fazer auditoria de segurança e anti cheat no ruin_runner")
    assert res.intent == "task"
    assert (res.department, res.agent_id, res.project_id) == (
        "engenharia_projetos",
        "agent_eng_01",
        "ruinrunner",
    )


@pytest.mark.parametrize(
    "text",
    [
        "Planejar prioridades da semana",
        "Coordenar a diretoria para amanhã",
        "",
        "   ",
    ],
)
def test_fallback_general_coordination(text: str) -> None:
    res = classify_and_route(text)
    assert res.intent == "task"
    assert (res.department, res.agent_id, res.project_id) == (
        "diretoria_alfred",
        "agent_alfred_01",
        "workspace",
    )


def test_determinism_and_to_dict() -> None:
    msg = "Preparar envio de confirmação da Fect por email"
    first = classify_and_route(msg)
    second = classify_and_route(msg)
    assert first == second
    as_dict = first.to_dict()
    assert as_dict["intent"] == "task"
    assert as_dict["department"] == "operacoes_conteudo"
    assert as_dict["agent_id"] == "agent_ops_01"
    assert as_dict["project_id"] == "workspace"
    assert isinstance(as_dict["matched_keywords"], list)
