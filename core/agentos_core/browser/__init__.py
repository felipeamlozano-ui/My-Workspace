"""Local browser automation using the user's installed Windows browser."""

from agentos_core.browser.local_browser import (
    BrowserResult,
    LocalBrowserAgent,
    find_installed_browser,
)

__all__ = [
    "BrowserResult",
    "LocalBrowserAgent",
    "find_installed_browser",
]
