"""
mcp/vault_mcp/__init__.py — Agentic OS Vault MCP Server Package.
"""

from mcp.vault_mcp.server import (
    app,
    query_project_ast,
    read_vault_contract,
    submit_finding,
)

__all__ = [
    "app",
    "query_project_ast",
    "read_vault_contract",
    "submit_finding",
]
