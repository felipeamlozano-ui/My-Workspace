"""Local browser agent using the browser installed on the user's notebook.

Supports Microsoft Edge, Google Chrome, and Brave on Windows via Playwright
(when installed) or headless Chromium CLI flags (`--headless=new --dump-dom` /
`--screenshot`), plus launching visible tabs in the user's installed browser.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from html.parser import HTMLParser
import importlib
import os
from pathlib import Path
import re
import shutil
import subprocess
from typing import Any, Optional
from urllib.error import URLError
from urllib.parse import quote_plus, urljoin, urlparse
from urllib.request import urlopen


_BROWSER_CANDIDATES: tuple[tuple[str, tuple[str, ...]], ...] = (
    (
        "msedge.exe",
        (
            "ProgramFiles(x86)",
            "ProgramFiles",
            "LOCALAPPDATA",
        ),
    ),
    (
        "chrome.exe",
        (
            "ProgramFiles",
            "ProgramFiles(x86)",
            "LOCALAPPDATA",
        ),
    ),
    (
        "brave.exe",
        (
            "ProgramFiles",
            "ProgramFiles(x86)",
            "LOCALAPPDATA",
        ),
    ),
)

_BROWSER_SUBPATHS: dict[str, str] = {
    "msedge.exe": os.path.join("Microsoft", "Edge", "Application", "msedge.exe"),
    "chrome.exe": os.path.join("Google", "Chrome", "Application", "chrome.exe"),
    "brave.exe": os.path.join("BraveSoftware", "Brave-Browser", "Application", "brave.exe"),
}

_WHICH_CANDIDATES: tuple[str, ...] = (
    "msedge.exe",
    "chrome.exe",
    "brave.exe",
    "msedge",
    "chrome",
    "google-chrome",
    "brave-browser",
    "brave",
)

_UNSAFE_ACTION_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\b(bypass|solve|click)\b.*\b(captcha|turnstile|recaptcha|hcaptcha)\b", re.I),
    re.compile(r"\b(captcha|turnstile|recaptcha|hcaptcha)\b.*\b(bypass|solve)\b", re.I),
    re.compile(r"\b(submit|pay|checkout|purchase|credit\s*card|cvv|pix)\b", re.I),
    re.compile(r"\b(enter|fill|submit|type)\b.*\b(password|senha|credential|otp|2fa)\b", re.I),
)

_CHALLENGE_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"verify you are human", re.I), "Anti-bot / human verification gate detected."),
    (re.compile(r"just a moment\.\.\.", re.I), "Cloudflare anti-bot challenge detected."),
    (re.compile(r"\b(g-recaptcha|h-captcha|cf-turnstile)\b", re.I), "CAPTCHA challenge detected on page."),
)


@dataclass
class BrowserResult:
    """Structured result returned by LocalBrowserAgent operations."""

    url: str
    final_url: str = ""
    title: str = ""
    summary: str = ""
    links: list[dict[str, str]] = field(default_factory=list)
    screenshot_path: Optional[Path] = None
    browser_used: str = ""
    backend: str = ""
    action: str = "inspect"
    ok: bool = True
    error: Optional[str] = None
    blocked_reason: Optional[str] = None

    def format_summary(self) -> str:
        """Render a concise human-readable summary of the browser result."""
        if not self.ok:
            reason = self.blocked_reason or self.error or "Unknown browser error"
            return f"Browser action blocked/failed for {self.url}: {reason}"
        lines = [f"Title: {self.title or '(no title)'}", f"URL: {self.final_url or self.url}"]
        if self.browser_used:
            lines.append(f"Browser: {self.browser_used} ({self.backend})")
        if self.summary:
            lines.append(f"Summary: {self.summary}")
        if self.links:
            top_links = ", ".join(
                f"{item['text'] or item['href']} ({item['href']})" for item in self.links[:5]
            )
            lines.append(f"Links ({len(self.links)}): {top_links}")
        if self.screenshot_path:
            lines.append(f"Screenshot: {self.screenshot_path}")
        if self.blocked_reason:
            lines.append(f"Notice: {self.blocked_reason}")
        return "\n".join(lines)


class _HtmlContentExtractor(HTMLParser):
    """Lightweight stdlib HTML parser to extract title, visible text, and links."""

    _SKIP_TAGS = frozenset({"script", "style", "noscript", "svg", "template"})
    _BLOCK_TAGS = frozenset({"p", "div", "li", "h1", "h2", "h3", "h4", "h5", "h6", "tr", "br", "section", "article"})

    def __init__(self, base_url: str) -> None:
        super().__init__(convert_charrefs=True)
        self._base_url = base_url
        self._skip_depth = 0
        self._in_title = False
        self._current_href: Optional[str] = None
        self._current_link_text: list[str] = []
        self._title_parts: list[str] = []
        self._text_parts: list[str] = []
        self._seen_hrefs: set[str] = set()
        self.links: list[dict[str, str]] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, Optional[str]]]) -> None:
        tag_l = tag.lower()
        if tag_l in self._SKIP_TAGS:
            self._skip_depth += 1
            return
        if self._skip_depth > 0:
            return
        if tag_l == "title":
            self._in_title = True
        elif tag_l == "a":
            attr_map = dict(attrs)
            href = (attr_map.get("href") or "").strip()
            if href and not href.startswith(("#", "javascript:", "mailto:", "tel:")):
                resolved = urljoin(self._base_url, href)
                parsed = urlparse(resolved)
                if parsed.scheme in ("http", "https"):
                    self._current_href = resolved
                    self._current_link_text = []
        elif tag_l in self._BLOCK_TAGS:
            self._text_parts.append(" ")

    def handle_endtag(self, tag: str) -> None:
        tag_l = tag.lower()
        if tag_l in self._SKIP_TAGS:
            if self._skip_depth > 0:
                self._skip_depth -= 1
            return
        if tag_l == "title":
            self._in_title = False
        elif tag_l == "a" and self._current_href is not None:
            link_text = re.sub(r"\s+", " ", "".join(self._current_link_text)).strip()
            if self._current_href not in self._seen_hrefs and len(self.links) < 25:
                self._seen_hrefs.add(self._current_href)
                self.links.append({"text": link_text[:120], "href": self._current_href})
            self._current_href = None
            self._current_link_text = []
        elif tag_l in self._BLOCK_TAGS and self._skip_depth == 0:
            self._text_parts.append(" ")

    def handle_data(self, data: str) -> None:
        if self._skip_depth > 0:
            return
        if self._in_title:
            self._title_parts.append(data)
            return
        if self._current_href is not None:
            self._current_link_text.append(data)
        self._text_parts.append(data)

    @property
    def title(self) -> str:
        return re.sub(r"\s+", " ", "".join(self._title_parts)).strip()

    @property
    def text(self) -> str:
        return re.sub(r"\s+", " ", "".join(self._text_parts)).strip()


def find_installed_browser() -> Optional[Path]:
    """Detect msedge.exe, chrome.exe, or brave.exe on the user's machine."""
    default_roots = {
        "ProgramFiles": r"C:\Program Files",
        "ProgramFiles(x86)": r"C:\Program Files (x86)",
        "LOCALAPPDATA": os.path.join(os.path.expanduser("~"), "AppData", "Local"),
    }

    for exe_name, env_keys in _BROWSER_CANDIDATES:
        subpath = _BROWSER_SUBPATHS[exe_name]
        for env_key in env_keys:
            base_dir = os.environ.get(env_key) or default_roots.get(env_key, "")
            if not base_dir:
                continue
            candidate = Path(base_dir) / subpath
            if candidate.is_file():
                return candidate

    for cmd in _WHICH_CANDIDATES:
        found = shutil.which(cmd)
        if found:
            return Path(found)

    return None


def _normalize_url(url: str, query: str = "") -> str:
    """Normalize target URL or build a Google search URL from query."""
    cleaned = (url or "").strip()
    if not cleaned:
        if query.strip():
            return f"https://www.google.com/search?q={quote_plus(query.strip())}"
        return ""
    if re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*:(?://|[^0-9])", cleaned):
        return cleaned
    return f"https://{cleaned}"


def _check_safety(url: str, action: str, query: str) -> Optional[str]:
    """Enforce strict safety: no unsafe schemes, payments, passwords, or CAPTCHA bypass."""
    if not url:
        return "No target URL or search query provided."
    parsed = urlparse(url)
    if parsed.scheme.lower() not in ("http", "https"):
        return f"Blocked unsupported URL scheme '{parsed.scheme}'. Only http/https are allowed."

    combined = re.sub(r"[_-]+", " ", f"{action} {query} {url}")
    for pattern in _UNSAFE_ACTION_PATTERNS:
        if pattern.search(combined):
            return (
                "Blocked by safety policy: LocalBrowserAgent never submits payments, "
                "enters passwords/credentials, or bypasses CAPTCHAs."
            )
    return None


def _detect_challenge(title: str, raw_html_or_text: str) -> Optional[str]:
    """Detect anti-bot or CAPTCHA gates without attempting to bypass them."""
    sample = f"{title}\n{raw_html_or_text[:8000]}"
    for pattern, reason in _CHALLENGE_PATTERNS:
        if pattern.search(sample):
            return reason
    return None


def _summarize_text(text: str, query: str = "", max_chars: int = 1500) -> str:
    """Return a clean, bounded summary of extracted page text."""
    collapsed = re.sub(r"\s+", " ", text or "").strip()
    if not collapsed:
        return ""
    if query.strip():
        tokens = [t.lower() for t in re.split(r"\W+", query) if len(t) >= 3]
        if tokens:
            sentences = re.split(r"(?<=[.!?])\s+", collapsed)
            matched = [s for s in sentences if any(tok in s.lower() for tok in tokens)]
            if matched:
                joined = " ".join(matched)
                return joined[:max_chars].strip()
    return collapsed[:max_chars].strip()


class LocalBrowserAgent:
    """Executes safe read-only navigation and tab opening on the notebook's browser."""

    def __init__(
        self,
        browser_path: Optional[Path | str] = None,
        runs_dir: Optional[Path] = None,
        timeout_seconds: int = 25,
        cdp_url: Optional[str] = None,
    ) -> None:
        self._explicit_browser_path = Path(browser_path) if browser_path else None
        self.runs_dir = Path(runs_dir) if runs_dir else Path("vault/04-Machine/runs")
        self.timeout_seconds = timeout_seconds
        self.cdp_url = (
            cdp_url
            if cdp_url is not None
            else os.environ.get("AGENTIC_BROWSER_CDP_URL", "http://127.0.0.1:9222")
        ).rstrip("/")

    @staticmethod
    def find_installed_browser() -> Optional[Path]:
        """Return the detected local browser executable path, if installed."""
        return find_installed_browser()

    def _resolve_browser(self) -> Optional[Path]:
        if self._explicit_browser_path is not None:
            return self._explicit_browser_path if self._explicit_browser_path.is_file() else None
        return find_installed_browser()

    def _is_cdp_available(self) -> bool:
        """Probe CDP /json/version with a 0.3s timeout."""
        if not self.cdp_url:
            return False
        probe_url = f"{self.cdp_url}/json/version"
        try:
            with urlopen(probe_url, timeout=0.3) as resp:  # noqa: S310
                return getattr(resp, "status", 200) == 200
        except (URLError, TimeoutError, OSError, ValueError):
            return False

    def get_remote_debugging_command(
        self, port: int = 9222, separate_profile: bool = False
    ) -> str:
        """Return the Windows command to launch the local browser with CDP enabled."""
        browser_path = self._resolve_browser() or Path(
            r"C:\Program Files\Google\Chrome\Application\chrome.exe"
        )
        exe_name = browser_path.name.lower()
        if separate_profile:
            user_data_dir = r"%LOCALAPPDATA%\AgenticOS\BrowserProfile"
        elif exe_name == "msedge.exe":
            user_data_dir = r"%LOCALAPPDATA%\Microsoft\Edge\User Data"
        elif exe_name == "brave.exe":
            user_data_dir = r"%LOCALAPPDATA%\BraveSoftware\Brave-Browser\User Data"
        else:
            user_data_dir = r"%LOCALAPPDATA%\Google\Chrome\User Data"
        return (
            f'"{browser_path}" --remote-debugging-port={port} '
            f'--user-data-dir="{user_data_dir}"'
        )

    def _next_screenshot_path(self) -> Path:
        self.runs_dir.mkdir(parents=True, exist_ok=True)
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        return self.runs_dir / f"browser_{stamp}.png"

    def navigate_and_extract(
        self,
        url: str,
        action: str = "inspect",
        query: str = "",
        save_screenshot: bool = False,
    ) -> BrowserResult:
        """Open URL in the installed browser, extract title/summary/links, and optionally screenshot."""
        target_url = _normalize_url(url, query=query)
        safety_issue = _check_safety(target_url, action=action, query=query)
        if safety_issue:
            return BrowserResult(
                url=target_url or url,
                action=action,
                backend="blocked",
                ok=False,
                blocked_reason=safety_issue,
            )

        browser_path = self._resolve_browser()
        if browser_path is None:
            return BrowserResult(
                url=target_url,
                action=action,
                backend="error",
                ok=False,
                error="No installed local browser (msedge.exe, chrome.exe, brave.exe) found.",
            )

        take_screenshot = save_screenshot or action.strip().lower() in ("screenshot", "inspect_screenshot")
        screenshot_path = self._next_screenshot_path() if take_screenshot else None

        playwright_result = self._try_playwright(
            browser_path=browser_path,
            url=target_url,
            action=action,
            query=query,
            screenshot_path=screenshot_path,
        )
        if playwright_result is not None:
            return playwright_result

        return self._run_headless_cli(
            browser_path=browser_path,
            url=target_url,
            action=action,
            query=query,
            screenshot_path=screenshot_path,
        )

    def _extract_from_playwright_page(
        self,
        page: Any,
        url: str,
        action: str,
        query: str,
        screenshot_path: Optional[Path],
        browser_used: str,
        backend: str,
    ) -> BrowserResult:
        """Navigate a Playwright page and extract title, summary, links, and screenshot."""
        page.goto(url, wait_until="domcontentloaded", timeout=self.timeout_seconds * 1000)
        title = page.title() or ""
        final_url = page.url or url
        body_text = page.inner_text("body") or ""
        raw_links = page.eval_on_selector_all(
            "a[href]",
            "els => els.slice(0, 25).map(e => ({text: (e.innerText || '').trim(), href: e.href}))",
        )
        links = [
            {"text": str(item.get("text", ""))[:120], "href": str(item.get("href", ""))}
            for item in (raw_links or [])
            if isinstance(item, dict) and str(item.get("href", "")).startswith(("http://", "https://"))
        ]
        saved_shot: Optional[Path] = None
        if screenshot_path is not None:
            page.screenshot(path=str(screenshot_path), full_page=False)
            saved_shot = screenshot_path

        challenge = _detect_challenge(title, body_text)
        return BrowserResult(
            url=url,
            final_url=final_url,
            title=title.strip(),
            summary=_summarize_text(body_text, query=query),
            links=links,
            screenshot_path=saved_shot,
            browser_used=browser_used,
            backend=backend,
            action=action,
            ok=challenge is None,
            blocked_reason=challenge,
        )

    def _try_playwright(
        self,
        browser_path: Path,
        url: str,
        action: str,
        query: str,
        screenshot_path: Optional[Path],
    ) -> Optional[BrowserResult]:
        """Use playwright.sync_api (CDP session if reachable, else standalone launch)."""
        try:
            sync_api = importlib.import_module("playwright.sync_api")
        except ImportError:
            return None

        sync_playwright = getattr(sync_api, "sync_playwright", None)
        if sync_playwright is None:
            return None

        use_cdp = self._is_cdp_available()
        browser: Any = None
        page: Any = None
        try:
            with sync_playwright() as p:
                if use_cdp:
                    browser = p.chromium.connect_over_cdp(self.cdp_url)
                    context = browser.contexts[0] if browser.contexts else browser.new_context()
                    page = context.new_page()
                    return self._extract_from_playwright_page(
                        page=page,
                        url=url,
                        action=action,
                        query=query,
                        screenshot_path=screenshot_path,
                        browser_used=browser_path.name,
                        backend="playwright_cdp",
                    )

                browser = p.chromium.launch(
                    executable_path=str(browser_path),
                    headless=True,
                    args=["--no-sandbox", "--disable-gpu"],
                )
                page = browser.new_page()
                return self._extract_from_playwright_page(
                    page=page,
                    url=url,
                    action=action,
                    query=query,
                    screenshot_path=screenshot_path,
                    browser_used=browser_path.name,
                    backend="playwright",
                )
        except Exception as exc:  # noqa: BLE001
            return BrowserResult(
                url=url,
                browser_used=browser_path.name,
                backend="playwright_cdp" if use_cdp else "playwright",
                action=action,
                ok=False,
                error=f"Playwright navigation failed: {exc}",
            )
        finally:
            if use_cdp:
                if page is not None:
                    try:
                        page.close()
                    except Exception:  # noqa: BLE001
                        pass
            elif browser is not None:
                try:
                    browser.close()
                except Exception:  # noqa: BLE001
                    pass

    def _run_headless_cli(
        self,
        browser_path: Path,
        url: str,
        action: str,
        query: str,
        screenshot_path: Optional[Path],
    ) -> BrowserResult:
        """Fallback to headless Chromium CLI (--headless=new --dump-dom / --screenshot)."""
        dom_cmd = [
            str(browser_path),
            "--headless=new",
            "--disable-gpu",
            "--no-sandbox",
            "--virtual-time-budget=5000",
            "--dump-dom",
            url,
        ]
        try:
            proc = subprocess.run(
                dom_cmd,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=self.timeout_seconds,
                check=False,
            )
        except subprocess.TimeoutExpired:
            return BrowserResult(
                url=url,
                browser_used=browser_path.name,
                backend="headless_cli",
                action=action,
                ok=False,
                error=f"Timed out after {self.timeout_seconds}s waiting for {browser_path.name}.",
            )
        except OSError as exc:
            return BrowserResult(
                url=url,
                browser_used=browser_path.name,
                backend="headless_cli",
                action=action,
                ok=False,
                error=f"Failed to launch {browser_path.name}: {exc}",
            )

        if proc.returncode != 0 and not proc.stdout.strip():
            err_msg = (proc.stderr or "").strip() or f"Exit code {proc.returncode}"
            return BrowserResult(
                url=url,
                browser_used=browser_path.name,
                backend="headless_cli",
                action=action,
                ok=False,
                error=f"Headless browser returned error: {err_msg}",
            )

        html = proc.stdout or ""
        parser = _HtmlContentExtractor(base_url=url)
        parser.feed(html)
        parser.close()

        saved_shot: Optional[Path] = None
        if screenshot_path is not None:
            shot_cmd = [
                str(browser_path),
                "--headless=new",
                "--disable-gpu",
                "--no-sandbox",
                "--window-size=1280,800",
                f"--screenshot={screenshot_path}",
                url,
            ]
            try:
                shot_proc = subprocess.run(
                    shot_cmd,
                    capture_output=True,
                    text=True,
                    timeout=self.timeout_seconds,
                    check=False,
                )
                if shot_proc.returncode == 0 and screenshot_path.is_file():
                    saved_shot = screenshot_path
            except (subprocess.TimeoutExpired, OSError):
                saved_shot = None

        challenge = _detect_challenge(parser.title, html)
        return BrowserResult(
            url=url,
            final_url=url,
            title=parser.title,
            summary=_summarize_text(parser.text, query=query),
            links=parser.links,
            screenshot_path=saved_shot,
            browser_used=browser_path.name,
            backend="headless_cli",
            action=action,
            ok=challenge is None,
            blocked_reason=challenge,
        )

    def open_in_user_browser(self, url: str) -> BrowserResult:
        """Launch a visible tab in the user's installed browser."""
        target_url = _normalize_url(url)
        safety_issue = _check_safety(target_url, action="open", query="")
        if safety_issue:
            return BrowserResult(
                url=target_url or url,
                action="open",
                backend="blocked",
                ok=False,
                blocked_reason=safety_issue,
            )

        browser_path = self._resolve_browser()
        if browser_path is None:
            return BrowserResult(
                url=target_url,
                action="open",
                backend="error",
                ok=False,
                error="No installed local browser (msedge.exe, chrome.exe, brave.exe) found.",
            )

        try:
            subprocess.Popen(
                [str(browser_path), "--new-tab", target_url],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
        except OSError as exc:
            return BrowserResult(
                url=target_url,
                browser_used=browser_path.name,
                backend="user_browser",
                action="open",
                ok=False,
                error=f"Failed to open visible tab in {browser_path.name}: {exc}",
            )

        return BrowserResult(
            url=target_url,
            final_url=target_url,
            browser_used=browser_path.name,
            backend="user_browser",
            action="open",
            ok=True,
            summary=f"Opened {target_url} in {browser_path.name}.",
        )
