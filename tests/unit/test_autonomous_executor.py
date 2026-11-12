"""Unit tests for core/agentos_core/runner/autonomous_executor.py."""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

from agentos_core.browser.local_browser import BrowserResult
from agentos_core.runner.autonomous_executor import execute_autonomous_task


def test_browser_task_extracts_url_and_calls_local_browser(tmp_path: Path) -> None:
    repo_root = tmp_path / "repo"
    vault_dir = tmp_path / "vault"
    repo_root.mkdir()
    vault_dir.mkdir()

    fake_result = BrowserResult(
        url="https://example.com",
        final_url="https://example.com/",
        title="Example Domain",
        summary="This domain is for use in illustrative examples.",
        browser_used="msedge.exe",
        backend="headless-cli",
        ok=True,
    )

    with patch("agentos_core.browser.local_browser.LocalBrowserAgent") as mock_cls:
        instance = mock_cls.return_value
        instance.navigate_and_extract.return_value = fake_result

        out = execute_autonomous_task(
            prompt="Abra https://example.com e me diga o título",
            department="navegacao_browser",
            agent_id="agent_browser_01",
            project_id="browser",
            repo_root=repo_root,
            vault_dir=vault_dir,
        )

    instance.navigate_and_extract.assert_called_once()
    called_url = instance.navigate_and_extract.call_args[0][0]
    assert called_url == "https://example.com"
    assert "Example Domain" in out
    assert "illustrative examples" in out


def test_browser_task_visible_open_uses_open_in_user_browser(tmp_path: Path) -> None:
    repo_root = tmp_path / "repo"
    vault_dir = tmp_path / "vault"
    repo_root.mkdir()
    vault_dir.mkdir()

    vis_result = BrowserResult(
        url="https://github.com",
        final_url="https://github.com",
        title="Opened in user browser",
        browser_used="msedge.exe",
        backend="visible-tab",
        action="open",
        ok=True,
    )

    with patch("agentos_core.browser.local_browser.LocalBrowserAgent") as mock_cls:
        instance = mock_cls.return_value
        instance.open_in_user_browser.return_value = vis_result

        out = execute_autonomous_task(
            prompt="Abrir no navegador https://github.com",
            department="navegacao_browser",
            agent_id="agent_browser_01",
            project_id="browser",
            repo_root=repo_root,
            vault_dir=vault_dir,
        )

    instance.open_in_user_browser.assert_called_once_with("https://github.com")
    instance.navigate_and_extract.assert_not_called()
    assert "github.com" in out


def test_browser_task_builds_google_search_when_no_url(tmp_path: Path) -> None:
    repo_root = tmp_path / "repo"
    vault_dir = tmp_path / "vault"
    repo_root.mkdir()
    vault_dir.mkdir()

    fake_result = BrowserResult(
        url="https://www.google.com/search?q=cotacao+dolar",
        title="cotacao dolar - Google Search",
        summary="Resultado da busca",
        ok=True,
    )

    with patch("agentos_core.browser.local_browser.LocalBrowserAgent") as mock_cls:
        instance = mock_cls.return_value
        instance.navigate_and_extract.return_value = fake_result

        out = execute_autonomous_task(
            prompt="Pesquise no Google cotacao dolar",
            department="navegacao_browser",
            agent_id="agent_browser_01",
            project_id="browser",
            repo_root=repo_root,
            vault_dir=vault_dir,
        )

    called_url = instance.navigate_and_extract.call_args[0][0]
    assert called_url.startswith("https://www.google.com/search?q=")
    assert "cotacao" in called_url
    assert "Google Search" in out


def test_engineering_line_count_ignores_excluded_dirs_and_docs(tmp_path: Path) -> None:
    # Create a project named "RuinRunner" inside tmp_path/home/Desktop
    fake_home = tmp_path / "home"
    desktop = fake_home / "Desktop"
    proj = desktop / "RuinRunner"
    (proj / "src").mkdir(parents=True)
    (proj / "node_modules" / "pkg").mkdir(parents=True)
    (proj / "graphify-out").mkdir(parents=True)
    (proj / ".venv").mkdir(parents=True)

    # Real source files: 3 + 2 = 5 lines across 2 files
    (proj / "src" / "game.js").write_text("const a = 1;\nconst b = 2;\nconsole.log(a+b);\n", encoding="utf-8")
    (proj / "src" / "helper.py").write_text("def hi():\n    return 1\n", encoding="utf-8")

    # Excluded files/dirs
    (proj / "README.md").write_text("# Docs\nline2\nline3\n", encoding="utf-8")
    (proj / "package.json").write_text('{"name": "ruinrunner"}\n', encoding="utf-8")
    (proj / "node_modules" / "pkg" / "index.js").write_text("x\ny\nz\n", encoding="utf-8")
    (proj / "graphify-out" / "graph.js").write_text("ignored\n", encoding="utf-8")
    (proj / ".venv" / "lib.py").write_text("ignored\n", encoding="utf-8")

    repo_root = tmp_path / "agentic-os"
    repo_root.mkdir()
    vault_dir = tmp_path / "vault"
    vault_dir.mkdir()

    with patch("pathlib.Path.home", return_value=fake_home):
        out = execute_autonomous_task(
            prompt="Verifique quantas linhas tem o projeto ruin_runner",
            department="engenharia_projetos",
            agent_id="agent_eng_01",
            project_id="ruin_runner",
            repo_root=repo_root,
            vault_dir=vault_dir,
        )

    assert "RuinRunner" in out
    assert "Arquivos de código-fonte: 2" in out
    assert "Total de linhas: 5" in out


def test_no_false_positive_match_on_unrelated_folder(tmp_path: Path) -> None:
    fake_home = tmp_path / "home"
    unrelated = fake_home / "Desktop" / "Programação Competitiva"
    unrelated.mkdir(parents=True)
    (unrelated / "main.cpp").write_text("int main() { return 0; }\n", encoding="utf-8")

    repo_root = tmp_path / "agentic-os"
    repo_root.mkdir()
    vault_dir = tmp_path / "vault"
    vault_dir.mkdir()

    with patch("pathlib.Path.home", return_value=fake_home):
        out = execute_autonomous_task(
            prompt="Faça uma auditoria no projeto ruinrunner e ache vulnerabilidades que podem ser buladas por programa",
            department="engenharia_projetos",
            agent_id="agent_eng_01",
            project_id="ruinrunner",
            repo_root=repo_root,
            vault_dir=vault_dir,
        )

    assert "Programação Competitiva" not in out
    assert "não encontrado localmente" in out.lower()


def test_engineering_security_audit_reports_concrete_file_and_line(tmp_path: Path) -> None:
    fake_home = tmp_path / "home"
    proj = fake_home / "Documents" / "RuinRunner"
    (proj / "js").mkdir(parents=True)

    (proj / "js" / "economy.js").write_text(
        "const title = 'RuinRunner';\n"
        "localStorage.setItem('coins', playerCoins);\n"
        "document.getElementById('hud').innerHTML = userInput;\n"
        "const api_key = 'sk-testsecretvalue1234567890';\n",
        encoding="utf-8",
    )

    repo_root = tmp_path / "agentic-os"
    repo_root.mkdir()
    vault_dir = tmp_path / "vault"
    vault_dir.mkdir()

    with patch("pathlib.Path.home", return_value=fake_home):
        out = execute_autonomous_task(
            prompt="Faça uma auditoria de segurança e cheats no projeto ruin_runner",
            department="engenharia_projetos",
            agent_id="agent_eng_01",
            project_id="ruinrunner",
            repo_root=repo_root,
            vault_dir=vault_dir,
        )

    assert "js\\economy.js:2" in out or "js/economy.js:2" in out
    assert "js\\economy.js:3" in out or "js/economy.js:3" in out
    assert "js\\economy.js:4" in out or "js/economy.js:4" in out
    assert "Client-Side State" in out
    assert "XSS" in out
    assert "Hardcoded Secret" in out
    # Secret must be masked
    assert "sk-testsecretvalue1234567890" not in out


def test_engineering_missing_project_checks_gh_and_reports_paths(tmp_path: Path) -> None:
    fake_home = tmp_path / "home"
    fake_home.mkdir()
    repo_root = tmp_path / "agentic-os"
    repo_root.mkdir()
    vault_dir = tmp_path / "vault"
    vault_dir.mkdir()

    gh_payload = json.dumps(
        [{"name": "RuinRunner", "nameWithOwner": "Felipe/RuinRunner", "url": "https://github.com/Felipe/RuinRunner", "isPrivate": True}]
    )

    with (
        patch("pathlib.Path.home", return_value=fake_home),
        patch("shutil.which", side_effect=lambda cmd: "gh" if cmd == "gh" else None),
        patch("subprocess.run", return_value=SimpleNamespace(returncode=0, stdout=gh_payload, stderr="")),
    ):
        out = execute_autonomous_task(
            prompt="Auditoria no projeto ruin_runner",
            department="engenharia_projetos",
            agent_id="agent_eng_01",
            project_id="ruinrunner",
            repo_root=repo_root,
            vault_dir=vault_dir,
        )

    assert "Projeto não encontrado localmente" in out
    assert str(repo_root) in out
    assert "Felipe/RuinRunner" in out
    assert "gh repo clone Felipe/RuinRunner" in out


def test_general_devices_and_operations_return_real_checks(tmp_path: Path) -> None:
    repo_root = tmp_path / "agentic-os"
    repo_root.mkdir()
    vault_dir = tmp_path / "vault"
    (vault_dir / "01-Inbox").mkdir(parents=True)
    (vault_dir / "01-Inbox" / "nota.md").write_text("hi", encoding="utf-8")

    with (
        patch("shutil.which", side_effect=lambda cmd: "docker" if cmd == "docker" else None),
        patch("subprocess.run", return_value=SimpleNamespace(returncode=0, stdout="waha (Up 2 hours)\n", stderr="")),
    ):
        out_dev = execute_autonomous_task(
            prompt="Verificar status do sistema e docker",
            department="automacao_dispositivos",
            agent_id="agent_dev_01",
            project_id="infra",
            repo_root=repo_root,
            vault_dir=vault_dir,
        )

    assert "Sistema:" in out_dev
    assert "Disco:" in out_dev
    assert "waha (Up 2 hours)" in out_dev
    assert "Executado por" not in out_dev

    out_ops = execute_autonomous_task(
        prompt="Listar inbox do vault",
        department="operacoes_conteudo",
        agent_id="agent_ops_01",
        project_id="vault",
        repo_root=repo_root,
        vault_dir=vault_dir,
    )
    assert "nota.md" in out_ops
    assert "Executado por" not in out_ops


def test_finds_project_nested_in_downloads_subfolder(tmp_path: Path) -> None:
    fake_home = tmp_path / "home"
    nested = fake_home / "Downloads" / "Game" / "ruin_runner"
    nested.mkdir(parents=True)
    (nested / "game.js").write_text("let coins = 0;\nlocalStorage.setItem('coins', coins);\n", encoding="utf-8")

    repo_root = tmp_path / "agentic-os"
    repo_root.mkdir()
    vault_dir = tmp_path / "vault"
    vault_dir.mkdir()

    with patch("pathlib.Path.home", return_value=fake_home):
        out = execute_autonomous_task(
            prompt="Faça uma auditoria no projeto ruinrunner",
            department="engenharia_projetos",
            agent_id="agent_eng_01",
            project_id="ruinrunner",
            repo_root=repo_root,
            vault_dir=vault_dir,
        )

    assert "ruin_runner" in out
    assert "localStorage" in out


def test_alfred_delegates_audit_to_multiple_departments_in_parallel(tmp_path: Path) -> None:
    from agentos_core.runner import autonomous_executor as ae

    fake_home = tmp_path / "home"
    nested = fake_home / "Downloads" / "Game" / "ruin_runner"
    nested.mkdir(parents=True)
    (nested / "game.js").write_text("let coins = 0;\n", encoding="utf-8")

    repo_root = tmp_path / "agentic-os"
    repo_root.mkdir()
    vault_dir = tmp_path / "vault"
    vault_dir.mkdir()

    called_depts: list[str] = []

    def _fake_invoke(prompt: str, target_dir: Path | None, department: str, agent_id: str) -> str:
        called_depts.append(department)
        return f"Relatório real de {department} em {target_dir.name if target_dir else 'none'}"

    with (
        patch("pathlib.Path.home", return_value=fake_home),
        patch.object(ae, "_find_agy_cli", return_value="agy.EXE"),
        patch.object(ae, "_invoke_agy_agent", side_effect=_fake_invoke),
    ):
        out = execute_autonomous_task(
            prompt="Faça uma auditoria no projeto ruinrunner e ache vulnerabilidades de cheat",
            department="diretoria_alfred",
            agent_id="agent_alfred_01",
            project_id="ruinrunner",
            repo_root=repo_root,
            vault_dir=vault_dir,
        )

    assert set(called_depts) == {"seguranca_pathguard", "engenharia_projetos", "arquitetura_mcp"}
    assert "Alfred (Diretoria Central)" in out
    assert "Delegação paralela (3 departamentos)" in out


def test_find_local_project_prefers_real_codebase_over_stub_folder(tmp_path: Path) -> None:
    from agentos_core.runner.autonomous_executor import _candidate_search_roots, _find_local_project

    fake_home = tmp_path / "home"
    game_dir = fake_home / "Downloads" / "Game"

    # Stub folder alphabetically BEFORE ruin_runner (space < underscore)
    stub = game_dir / "ruin runner"
    (stub / ".agents").mkdir(parents=True)
    (stub / "AGENTS.md").write_text("# Agents\n", encoding="utf-8")

    # Real codebase with .git, graphify-out, src/ and source files
    real = game_dir / "ruin_runner"
    (real / ".git").mkdir(parents=True)
    (real / "graphify-out").mkdir(parents=True)
    (real / "src").mkdir(parents=True)
    (real / "src" / "main.py").write_text("print('ok')\n", encoding="utf-8")

    repo_root = tmp_path / "agentic-os"
    repo_root.mkdir()

    with patch("pathlib.Path.home", return_value=fake_home):
        matched = _find_local_project(["ruinrunner"], _candidate_search_roots(repo_root))

    assert matched is not None
    assert matched.resolve() == real.resolve()


def test_invoke_agy_agent_records_failure_telemetry_in_bus(tmp_path: Path) -> None:
    from agentos_core.orchestrator.agent_bus import get_default_bus, reset_default_bus
    from agentos_core.runner import autonomous_executor as ae

    reset_default_bus()
    bus = get_default_bus(vault_dir=tmp_path)

    with (
        patch.object(ae, "_find_agy_cli", return_value="agy.EXE"),
        patch(
            "subprocess.run",
            return_value=SimpleNamespace(returncode=3, stdout="", stderr="DEADLINE_EXCEEDED: context too large"),
        ),
    ):
        res = ae._invoke_agy_agent("Auditar", tmp_path, "seguranca_pathguard", "agent_seg_01")

    assert res is None
    act = bus.get_agent_activity("agent_seg_01")
    assert act is not None
    assert act["state"] == "alerta"
    assert "rc=3" in act["step"]
    assert "DEADLINE_EXCEEDED" in act["detail"]
    reset_default_bus()
