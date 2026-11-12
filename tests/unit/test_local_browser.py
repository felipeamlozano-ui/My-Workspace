"""Unit tests for LocalBrowserAgent and Windows browser discovery."""

from __future__ import annotations

from pathlib import Path
import subprocess
import sys
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

from agentos_core.browser import BrowserResult, LocalBrowserAgent, find_installed_browser


def test_find_installed_browser_detects_edge_in_program_files_x86(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    pf86 = tmp_path / "Program Files (x86)"
    edge = pf86 / "Microsoft" / "Edge" / "Application" / "msedge.exe"
    edge.parent.mkdir(parents=True)
    edge.write_text("", encoding="utf-8")

    monkeypatch.setenv("ProgramFiles(x86)", str(pf86))
    monkeypatch.setenv("ProgramFiles", str(tmp_path / "Program Files"))
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "LocalAppData"))
    monkeypatch.setattr("shutil.which", lambda _: None)

    assert find_installed_browser() == edge


def test_find_installed_browser_detects_chrome_in_program_files(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    pf = tmp_path / "Program Files"
    chrome = pf / "Google" / "Chrome" / "Application" / "chrome.exe"
    chrome.parent.mkdir(parents=True)
    chrome.write_text("", encoding="utf-8")

    monkeypatch.setenv("ProgramFiles(x86)", str(tmp_path / "Program Files (x86)"))
    monkeypatch.setenv("ProgramFiles", str(pf))
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "LocalAppData"))
    monkeypatch.setattr("shutil.which", lambda _: None)

    assert find_installed_browser() == chrome


def test_find_installed_browser_detects_brave_in_localappdata(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    local = tmp_path / "LocalAppData"
    brave = local / "BraveSoftware" / "Brave-Browser" / "Application" / "brave.exe"
    brave.parent.mkdir(parents=True)
    brave.write_text("", encoding="utf-8")

    monkeypatch.setenv("ProgramFiles(x86)", str(tmp_path / "Program Files (x86)"))
    monkeypatch.setenv("ProgramFiles", str(tmp_path / "Program Files"))
    monkeypatch.setenv("LOCALAPPDATA", str(local))
    monkeypatch.setattr("shutil.which", lambda _: None)

    assert find_installed_browser() == brave


def test_find_installed_browser_falls_back_to_shutil_which(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("ProgramFiles(x86)", str(tmp_path / "missing1"))
    monkeypatch.setenv("ProgramFiles", str(tmp_path / "missing2"))
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "missing3"))
    monkeypatch.setattr(
        "shutil.which",
        lambda cmd: r"C:\Custom\chrome.exe" if cmd == "chrome.exe" else None,
    )

    assert find_installed_browser() == Path(r"C:\Custom\chrome.exe")


def test_find_installed_browser_returns_none_when_missing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("ProgramFiles(x86)", str(tmp_path / "missing1"))
    monkeypatch.setenv("ProgramFiles", str(tmp_path / "missing2"))
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "missing3"))
    monkeypatch.setattr("shutil.which", lambda _: None)

    assert find_installed_browser() is None


@pytest.mark.parametrize(
    ("url", "action", "query"),
    [
        ("javascript:alert(1)", "inspect", ""),
        ("file:///C:/Windows/System32/drivers/etc/hosts", "inspect", ""),
        ("https://shop.example.com", "submit_payment", ""),
        ("https://shop.example.com", "inspect", "checkout credit card"),
        ("https://auth.example.com", "inspect", "enter password"),
        ("https://example.com", "bypass_captcha", ""),
        ("https://example.com", "inspect", "solve recaptcha"),
    ],
)
def test_navigate_and_extract_enforces_safety_policy(
    tmp_path: Path, url: str, action: str, query: str
) -> None:
    browser = tmp_path / "chrome.exe"
    browser.write_text("", encoding="utf-8")
    agent = LocalBrowserAgent(browser_path=browser, runs_dir=tmp_path / "runs")

    result = agent.navigate_and_extract(url=url, action=action, query=query)

    assert result.ok is False
    assert result.backend == "blocked"
    assert result.blocked_reason is not None


def test_navigate_and_extract_headless_cli_parses_dom_and_screenshot(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    browser = tmp_path / "chrome.exe"
    browser.write_text("", encoding="utf-8")
    runs_dir = tmp_path / "vault" / "04-Machine" / "runs"
    agent = LocalBrowserAgent(browser_path=browser, runs_dir=runs_dir)

    # Ensure Playwright is treated as absent so headless CLI runs
    monkeypatch.setitem(sys.modules, "playwright.sync_api", None)

    sample_html = """
    <html>
      <head>
        <title>Agentic OS Docs</title>
        <style>.hidden { display: none; }</style>
        <script>console.log("ignore me");</script>
      </head>
      <body>
        <h1>Welcome to Agentic OS</h1>
        <p>Local browser automation works with Chrome and Edge.</p>
        <a href="/guides/start">Getting Started</a>
        <a href="https://example.org/api">API Reference</a>
        <a href="#top">Top</a>
      </body>
    </html>
    """

    calls: list[list[str]] = []

    def fake_run(cmd: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        calls.append(cmd)
        if "--dump-dom" in cmd:
            return subprocess.CompletedProcess(cmd, 0, stdout=sample_html, stderr="")
        for arg in cmd:
            if arg.startswith("--screenshot="):
                shot_file = Path(arg.split("=", 1)[1])
                shot_file.write_bytes(b"PNGDATA")
        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

    monkeypatch.setattr("subprocess.run", fake_run)

    result = agent.navigate_and_extract(
        url="example.com",
        action="screenshot",
        query="Chrome",
    )

    assert result.ok is True
    assert result.backend == "headless_cli"
    assert result.browser_used == "chrome.exe"
    assert result.url == "https://example.com"
    assert result.title == "Agentic OS Docs"
    assert "ignore me" not in result.summary
    assert "Chrome and Edge" in result.summary
    assert result.links == [
        {"text": "Getting Started", "href": "https://example.com/guides/start"},
        {"text": "API Reference", "href": "https://example.org/api"},
    ]
    assert result.screenshot_path is not None
    assert result.screenshot_path.is_file()
    assert result.screenshot_path.parent == runs_dir
    assert len(calls) == 2


def test_navigate_and_extract_builds_google_search_url_from_query(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    browser = tmp_path / "msedge.exe"
    browser.write_text("", encoding="utf-8")
    agent = LocalBrowserAgent(browser_path=browser, runs_dir=tmp_path / "runs")

    monkeypatch.setitem(sys.modules, "playwright.sync_api", None)
    captured_urls: list[str] = []

    def fake_run(cmd: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        captured_urls.append(cmd[-1])
        return subprocess.CompletedProcess(
            cmd, 0, stdout="<html><title>Google</title><body>Search results</body></html>", stderr=""
        )

    monkeypatch.setattr("subprocess.run", fake_run)

    result = agent.navigate_and_extract(url="", action="search", query="python 3.14")

    assert result.ok is True
    assert captured_urls == ["https://www.google.com/search?q=python+3.14"]


def test_navigate_and_extract_detects_captcha_challenge_page(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    browser = tmp_path / "chrome.exe"
    browser.write_text("", encoding="utf-8")
    agent = LocalBrowserAgent(browser_path=browser, runs_dir=tmp_path / "runs")

    monkeypatch.setitem(sys.modules, "playwright.sync_api", None)
    monkeypatch.setattr(
        subprocess,
        "run",
        lambda cmd, **kwargs: subprocess.CompletedProcess(
            cmd,
            0,
            stdout="<html><title>Just a moment...</title><body>Verify you are human</body></html>",
            stderr="",
        ),
    )

    result = agent.navigate_and_extract(url="https://protected.example.com")

    assert result.ok is False
    assert result.blocked_reason is not None
    assert "human verification" in result.blocked_reason.lower()


def test_navigate_and_extract_playwright_backend(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    browser = tmp_path / "msedge.exe"
    browser.write_text("", encoding="utf-8")
    runs_dir = tmp_path / "runs"
    agent = LocalBrowserAgent(browser_path=browser, runs_dir=runs_dir)

    mock_page = MagicMock()
    mock_page.title.return_value = "Playwright Page"
    mock_page.url = "https://example.com/final"
    mock_page.inner_text.return_value = "Hello from local Edge via Playwright."
    mock_page.eval_on_selector_all.return_value = [
        {"text": "Docs", "href": "https://example.com/docs"}
    ]

    mock_browser = MagicMock()
    mock_browser.new_page.return_value = mock_page

    mock_playwright_ctx = MagicMock()
    mock_playwright_ctx.__enter__.return_value = SimpleNamespace(
        chromium=SimpleNamespace(launch=MagicMock(return_value=mock_browser))
    )
    mock_playwright_ctx.__exit__.return_value = False

    fake_sync_api = SimpleNamespace(sync_playwright=lambda: mock_playwright_ctx)
    monkeypatch.setitem(sys.modules, "playwright.sync_api", fake_sync_api)
    monkeypatch.setattr(agent, "_is_cdp_available", lambda: False)

    result = agent.navigate_and_extract(
        url="https://example.com",
        action="inspect",
        save_screenshot=True,
    )

    assert result.ok is True
    assert result.backend == "playwright"
    assert result.browser_used == "msedge.exe"
    assert result.final_url == "https://example.com/final"
    assert result.title == "Playwright Page"
    assert result.links == [{"text": "Docs", "href": "https://example.com/docs"}]
    assert result.screenshot_path is not None
    mock_page.screenshot.assert_called_once()
    mock_browser.close.assert_called_once()


def test_open_in_user_browser_launches_visible_tab(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    browser = tmp_path / "chrome.exe"
    browser.write_text("", encoding="utf-8")
    agent = LocalBrowserAgent(browser_path=browser, runs_dir=tmp_path / "runs")

    popen_mock = MagicMock()
    monkeypatch.setattr("subprocess.Popen", popen_mock)

    result = agent.open_in_user_browser("example.com/dashboard")

    assert result.ok is True
    assert result.backend == "user_browser"
    assert result.url == "https://example.com/dashboard"
    popen_mock.assert_called_once()
    launched_cmd = popen_mock.call_args.args[0]
    assert launched_cmd == [str(browser), "--new-tab", "https://example.com/dashboard"]


def test_browser_result_format_summary_renders_cleanly() -> None:
    ok_res = BrowserResult(
        url="https://example.com",
        final_url="https://example.com",
        title="Example Domain",
        summary="This domain is for use in illustrative examples.",
        browser_used="chrome.exe",
        backend="headless_cli",
        ok=True,
    )
    text = ok_res.format_summary()
    assert "Title: Example Domain" in text
    assert "Browser: chrome.exe (headless_cli)" in text

    err_res = BrowserResult(
        url="https://example.com",
        ok=False,
        backend="blocked",
        blocked_reason="Blocked by safety policy",
    )
    assert "Blocked by safety policy" in err_res.format_summary()


def test_cdp_probe_reads_env_and_handles_offline(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AGENTIC_BROWSER_CDP_URL", "http://127.0.0.1:9333/")
    agent = LocalBrowserAgent()
    assert agent.cdp_url == "http://127.0.0.1:9333"

    class _OkResp:
        status = 200

        def __enter__(self) -> "_OkResp":
            return self

        def __exit__(self, *args: object) -> bool:
            return False

    seen_urls: list[tuple[str, float]] = []

    def fake_urlopen(url: str, timeout: float = 0.0) -> _OkResp:
        seen_urls.append((url, timeout))
        return _OkResp()

    monkeypatch.setattr("agentos_core.browser.local_browser.urlopen", fake_urlopen)
    assert agent._is_cdp_available() is True
    assert seen_urls == [("http://127.0.0.1:9333/json/version", 0.3)]

    monkeypatch.setattr(
        "agentos_core.browser.local_browser.urlopen",
        MagicMock(side_effect=TimeoutError("timed out")),
    )
    assert agent._is_cdp_available() is False


def test_navigate_and_extract_uses_cdp_when_available_without_closing_browser(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    browser = tmp_path / "chrome.exe"
    browser.write_text("", encoding="utf-8")
    agent = LocalBrowserAgent(
        browser_path=browser,
        runs_dir=tmp_path / "runs",
        cdp_url="http://127.0.0.1:9222",
    )

    mock_page = MagicMock()
    mock_page.title.return_value = "Gmail - Inbox"
    mock_page.url = "https://mail.google.com/mail/u/0/#inbox"
    mock_page.inner_text.return_value = "Authenticated inbox content."
    mock_page.eval_on_selector_all.return_value = []

    mock_context = MagicMock()
    mock_context.new_page.return_value = mock_page

    mock_browser = MagicMock()
    mock_browser.contexts = [mock_context]

    connect_mock = MagicMock(return_value=mock_browser)
    launch_mock = MagicMock()

    mock_playwright_ctx = MagicMock()
    mock_playwright_ctx.__enter__.return_value = SimpleNamespace(
        chromium=SimpleNamespace(connect_over_cdp=connect_mock, launch=launch_mock)
    )
    mock_playwright_ctx.__exit__.return_value = False

    monkeypatch.setitem(
        sys.modules,
        "playwright.sync_api",
        SimpleNamespace(sync_playwright=lambda: mock_playwright_ctx),
    )
    monkeypatch.setattr(agent, "_is_cdp_available", lambda: True)

    result = agent.navigate_and_extract(url="https://mail.google.com", action="inspect")

    assert result.ok is True
    assert result.backend == "playwright_cdp"
    assert result.title == "Gmail - Inbox"
    connect_mock.assert_called_once_with("http://127.0.0.1:9222")
    launch_mock.assert_not_called()
    mock_page.close.assert_called_once()
    mock_browser.close.assert_not_called()


def test_get_remote_debugging_command_returns_windows_cdp_command(tmp_path: Path) -> None:
    chrome = tmp_path / "chrome.exe"
    chrome.write_text("", encoding="utf-8")
    agent = LocalBrowserAgent(browser_path=chrome)

    cmd = agent.get_remote_debugging_command()
    assert cmd == (
        f'"{chrome}" --remote-debugging-port=9222 '
        r'--user-data-dir="%LOCALAPPDATA%\Google\Chrome\User Data"'
    )

    sep_cmd = agent.get_remote_debugging_command(port=9223, separate_profile=True)
    assert sep_cmd == (
        f'"{chrome}" --remote-debugging-port=9223 '
        r'--user-data-dir="%LOCALAPPDATA%\AgenticOS\BrowserProfile"'
    )
