"""
mcp/vault_mcp/server.py — Secure FastMCP & FastAPI Server for Agentic OS Knowledge Vault.

Provides authenticated mediation to the Agentic OS Vault:
  1. query_project_ast: Read AST nodes from vault/05-Graphify-Nodes/ defensively.
  2. read_vault_contract: Read contracts from vault/02-Contracts/ defensively.
  3. submit_finding: Validate and create structured findings in vault/03-Findings/
     following vault/03-Findings/_template.md, applying secret masking via PathGuard.mask_secrets.

Endpoints exposed:
  - /mcp: Streamable HTTP / SSE and JSON-RPC 2.0 endpoint for MCP clients.
  - /openapi.json: OpenAPI schema specification for Dify integration.
  - /health and /healthz: Liveness and status probes.
  - REST endpoints for direct tool invocation: /api/tools/ast, /api/tools/contract, /api/tools/finding.

Authentication:
  - Bearer Token: Authorization header matching VAULT_AUTH_TOKEN env var (default: "agentos-dev-token").
"""

from __future__ import annotations

import datetime
import json
import os
import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import yaml
from fastapi import Depends, FastAPI, Header, HTTPException, Request, Response, status
from fastapi.responses import JSONResponse, Response
from pydantic import BaseModel, Field

# Ensure PathGuard can be imported from core or scripts fallback
try:
    from core.agentos_core.policy.path_guard import (
        PathGuard,
        PathGuardError,
        PathTraversalError,
        DisallowedRootError,
        BlockedPatternError,
        InvalidPathError,
        ReadOnlyViolationError,
        mask_secrets,
    )
except ImportError:
    from scripts.path_guard import (  # type: ignore
        PathGuard,
        PathGuardError,
        PathTraversalError,
        DisallowedRootError,
        BlockedPatternError,
        InvalidPathError,
        ReadOnlyViolationError,
        mask_secrets,
    )

# ------------------------------------------------------------------------------
# Configuration & Constants
# ------------------------------------------------------------------------------

DEFAULT_AUTH_TOKEN = "agentos-dev-token"
VALID_SEVERITIES = {"info", "baixa", "media", "alta", "critica"}
VALID_CATEGORIES = {"seguranca", "desempenho", "bug", "divida", "arquitetura", "decisao"}


def get_auth_token() -> str:
    return os.environ.get("VAULT_AUTH_TOKEN", DEFAULT_AUTH_TOKEN)


def get_repo_root() -> Path:
    # Check current or parent directories for vault/
    candidate = Path(__file__).resolve()
    for parent in [candidate] + list(candidate.parents):
        if (parent / "vault").exists() or (parent / "PROJECT.md").exists():
            return parent
    return Path("/home/antigravity")


REPO_ROOT = get_repo_root()
VAULT_DIR = (REPO_ROOT / "vault").resolve()
path_guard = PathGuard(allowed_roots=[VAULT_DIR, REPO_ROOT], base_dir=REPO_ROOT)


# ------------------------------------------------------------------------------
# Tool Core Implementations
# ------------------------------------------------------------------------------

def _slugify(text: str) -> str:
    text = text.lower().strip()
    text = re.sub(r"[^\w\s-]", "", text)
    text = re.sub(r"[\s_-]+", "-", text)
    return text.strip("-")


def query_project_ast(project_name: str, symbol: Optional[str] = None) -> Dict[str, Any]:
    """
    Defensively read AST nodes for a project from vault/05-Graphify-Nodes/.
    Verifies path containment and guards against traversal attacks.
    """
    if not project_name or not isinstance(project_name, str):
        raise ValueError("project_name must be a non-empty string")

    # Sanitize project_name to alphanumeric and underscore/hyphen
    if not re.match(r"^[A-Za-z0-9_-]+$", project_name):
        raise ValueError(f"Invalid project_name format: '{project_name}'")

    ast_dir = VAULT_DIR / "05-Graphify-Nodes"
    candidate_file = ast_dir / f"{project_name.lower()}_ast.json"
    fallback_file = ast_dir / f"{project_name.lower()}.json"
    graph_data_file = ast_dir / "graph_data.json"

    target_path = None
    if candidate_file.exists():
        target_path = candidate_file
    elif fallback_file.exists():
        target_path = fallback_file

    if target_path:
        # Validate defensive read with PathGuard
        validated = path_guard.validate_path(target_path, mode="r", check_exists=True)
        try:
            with open(validated, "r", encoding="utf-8") as f:
                ast_data = json.load(f)
        except Exception as e:
            raise RuntimeError(f"Failed to parse AST JSON: {e}")

        if symbol:
            filtered_nodes = [
                node for node in ast_data.get("nodes", [])
                if symbol.lower() in str(node.get("name", "")).lower()
                or symbol.lower() in str(node.get("id", "")).lower()
            ]
            return {
                "project": project_name,
                "symbol": symbol,
                "found": True,
                "source_file": target_path.name,
                "node_count": len(filtered_nodes),
                "nodes": filtered_nodes,
            }
        return {
            "project": project_name,
            "found": True,
            "source_file": target_path.name,
            "node_count": len(ast_data.get("nodes", [])),
            "ast": ast_data,
        }

    # If project-specific AST file is not present, search in canonical graph_data.json
    if graph_data_file.exists():
        validated_graph = path_guard.validate_path(graph_data_file, mode="r", check_exists=True)
        with open(validated_graph, "r", encoding="utf-8") as f:
            graph_data = json.load(f)

        project_lower = project_name.lower()
        matched_nodes = []
        for node in graph_data.get("nodes", []):
            nid = str(node.get("id", "")).lower()
            npath = str(node.get("path", "")).lower()
            nname = str(node.get("name", "")).lower()
            if project_lower in nid or project_lower in npath or project_lower in nname:
                if not symbol or (symbol.lower() in nid or symbol.lower() in nname):
                    matched_nodes.append(node)

        if matched_nodes:
            return {
                "project": project_name,
                "symbol": symbol,
                "found": True,
                "source_file": "graph_data.json",
                "node_count": len(matched_nodes),
                "nodes": matched_nodes,
            }

    return {
        "project": project_name,
        "symbol": symbol,
        "found": False,
        "message": f"No AST data found for project '{project_name}' in vault/05-Graphify-Nodes/",
    }


def read_vault_contract(contract_path: str) -> Dict[str, Any]:
    """
    Defensively read a contract specification from vault/02-Contracts/.
    Blocks any attempt to escape vault/02-Contracts/ via '..', symlinks, or absolute paths.
    """
    if not contract_path or not isinstance(contract_path, str):
        raise ValueError("contract_path must be a non-empty string")

    # Reject null bytes or traversal characters before path resolution
    if "\x00" in contract_path or ".." in contract_path:
        raise PathTraversalError(f"Directory traversal sequence detected: '{contract_path}'")

    contracts_root = (VAULT_DIR / "02-Contracts").resolve()
    clean_subpath = contract_path.strip().lstrip("/\\")
    full_target = (contracts_root / clean_subpath).resolve()

    # Validate that target is strictly contained within vault/02-Contracts/
    try:
        full_target.relative_to(contracts_root)
    except ValueError:
        raise DisallowedRootError(f"Contract path '{contract_path}' escapes vault/02-Contracts/")

    # Validate using PathGuard with contracts_root as custom root
    validated = path_guard.validate_path(full_target, mode="r", check_exists=True, custom_roots=[contracts_root])

    content = validated.read_text(encoding="utf-8")

    # Parse frontmatter if present
    frontmatter = {}
    body = content
    if content.startswith("---"):
        parts = content.split("---", 2)
        if len(parts) >= 3:
            try:
                frontmatter = yaml.safe_load(parts[1]) or {}
                body = parts[2].strip()
            except Exception:
                frontmatter = {}

    return {
        "path": str(validated.relative_to(VAULT_DIR)),
        "filename": validated.name,
        "frontmatter": frontmatter,
        "content": body,
        "raw": content,
    }


def submit_finding(
    project: str,
    title: str,
    severity: str,
    category: str,
    affected_nodes: List[str],
    summary: str,
    evidence: str,
    impact: str,
    recommendation: str,
    task_id: str,
    author_agent: str = "agy",
) -> Dict[str, Any]:
    """
    Submit a structured finding conforming to vault/03-Findings/_template.md.
    Generates canonical ID F-YYYYMMDD-<slug>, masks secrets, and writes securely.
    """
    if not project or not title or not summary or not task_id:
        raise ValueError("Missing required fields for finding submission")

    severity_norm = severity.lower().strip()
    if severity_norm not in VALID_SEVERITIES:
        raise ValueError(f"Invalid severity '{severity}'. Must be one of: {sorted(VALID_SEVERITIES)}")

    category_norm = category.lower().strip()
    if category_norm not in VALID_CATEGORIES:
        raise ValueError(f"Invalid category '{category}'. Must be one of: {sorted(VALID_CATEGORIES)}")

    project_slug = _slugify(project)
    title_slug = _slugify(title)
    if not title_slug:
        title_slug = "finding"

    today_str = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%d")
    timestamp_utc = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    finding_id = f"F-{today_str}-{title_slug[:30]}"

    # Prepare markdown content following vault/03-Findings/_template.md
    nodes_yaml = "\n".join([f'  - "{node}"' for node in affected_nodes]) if affected_nodes else '  - "unknown"'

    frontmatter_dict = {
        "schema_version": 1,
        "id": finding_id,
        "project": project_slug,
        "severity": severity_norm,
        "category": category_norm,
        "affected_nodes": affected_nodes or ["unknown"],
        "author_agent": author_agent,
        "task_id": task_id,
        "status": "aberto",
        "created_at": timestamp_utc,
        "tags": [
            "#finding",
            f"#project/{project_slug}",
            f"#severity/{severity_norm}",
        ],
    }

    yaml_block = yaml.dump(frontmatter_dict, sort_keys=False, allow_unicode=True)

    markdown_doc = f"""---
{yaml_block.strip()}
---

# {title}

## 1. Resumo
{summary.strip()}

## 2. Evidência
```text
{evidence.strip()}
```

## 3. Impacto
{impact.strip()}

## 4. Recomendação
{recommendation.strip()}

## 5. Referências
- Ficha do Projeto: [[01-Projects/{project_slug}]]
- Contratos Relacionados: [[02-Contracts/{project_slug}/contrato]]
- Nós no Grafo: {", ".join(affected_nodes) if affected_nodes else "N/A"}
"""

    # Apply PathGuard secret masking to prevent token leaks
    sanitized_markdown = PathGuard.mask_secrets(markdown_doc)

    findings_dir = (VAULT_DIR / "03-Findings").resolve()
    target_file = (findings_dir / f"{finding_id}.md").resolve()

    # Verify that target_file stays strictly inside vault/03-Findings
    try:
        target_file.relative_to(findings_dir)
    except ValueError:
        raise DisallowedRootError(f"Finding path escapes vault/03-Findings: {target_file}")

    # Write file securely with mode 0644
    target_file.write_text(sanitized_markdown, encoding="utf-8")
    os.chmod(target_file, 0o644)

    return {
        "id": finding_id,
        "status": "created",
        "path": str(target_file.relative_to(VAULT_DIR)),
        "file_name": target_file.name,
        "frontmatter": frontmatter_dict,
        "masked_secrets": sanitized_markdown != markdown_doc,
    }


# ------------------------------------------------------------------------------
# Pydantic Request Models for API Endpoints
# ------------------------------------------------------------------------------

class ASTQueryRequest(BaseModel):
    project_name: str = Field(..., description="Project name/slug, e.g. 'AgroSense', 'TupiLingo'")
    symbol: Optional[str] = Field(None, description="Optional symbol name to filter")


class ContractReadRequest(BaseModel):
    contract_path: str = Field(..., description="Relative contract path inside vault/02-Contracts/")


class FindingSubmitRequest(BaseModel):
    project: str = Field(..., description="Project slug or name")
    title: str = Field(..., description="Finding title")
    severity: str = Field(..., description="Severity: info | baixa | media | alta | critica")
    category: str = Field(..., description="Category: seguranca | desempenho | bug | divida | arquitetura | decisao")
    affected_nodes: List[str] = Field(default_factory=list, description="List of affected AST node URIs")
    summary: str = Field(..., description="Executive summary of the finding")
    evidence: str = Field("", description="Code snippet or log evidence")
    impact: str = Field("", description="Risk impact description")
    recommendation: str = Field("", description="Actionable remediation steps")
    task_id: str = Field(..., description="Associated Task ID")
    author_agent: str = Field("agy", description="Author agent identifier")


# ------------------------------------------------------------------------------
# Authentication Dependency
# ------------------------------------------------------------------------------

def verify_bearer_token(authorization: Optional[str] = Header(None)) -> str:
    expected_token = get_auth_token()
    if not authorization:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing Authorization header",
            headers={"WWW-Authenticate": "Bearer"},
        )
    parts = authorization.split()
    if len(parts) != 2 or parts[0].lower() != "bearer":
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid Authorization header format. Expected 'Bearer <token>'",
            headers={"WWW-Authenticate": "Bearer"},
        )
    token = parts[1]
    if token != expected_token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or unauthorized token",
            headers={"WWW-Authenticate": "Bearer"},
        )
    return token


# ------------------------------------------------------------------------------
# FastAPI Application & FastMCP Integration
# ------------------------------------------------------------------------------

app = FastAPI(
    title="Agentic OS Vault MCP Server",
    description="Secure mediation and FastMCP tool provider for Agentic OS knowledge vault",
    version="1.0.0",
)


# Attempt FastMCP integration if library is installed
fastmcp_instance = None
try:
    from fastmcp import FastMCP  # type: ignore
    fastmcp_instance = FastMCP("vault-mcp", stateless_http=True)
except ImportError:
    try:
        from mcp.server.fastmcp import FastMCP  # type: ignore
        fastmcp_instance = FastMCP("vault-mcp", stateless_http=True)
    except ImportError:
        fastmcp_instance = None

if fastmcp_instance is not None:
    @fastmcp_instance.tool()
    def mcp_query_project_ast(project_name: str, symbol: Optional[str] = None) -> dict:
        """Query project AST nodes safely from vault/05-Graphify-Nodes/."""
        return query_project_ast(project_name, symbol)

    @fastmcp_instance.tool()
    def mcp_read_vault_contract(contract_path: str) -> dict:
        """Read contract specification safely from vault/02-Contracts/."""
        return read_vault_contract(contract_path)

    @fastmcp_instance.tool()
    def mcp_submit_finding(
        project: str,
        title: str,
        severity: str,
        category: str,
        affected_nodes: list[str],
        summary: str,
        evidence: str,
        impact: str,
        recommendation: str,
        task_id: str,
    ) -> dict:
        """Submit a structured finding to vault/03-Findings/."""
        return submit_finding(
            project, title, severity, category, affected_nodes,
            summary, evidence, impact, recommendation, task_id
        )


# ------------------------------------------------------------------------------
# HTTP Endpoints (Health, OpenAPI, MCP JSON-RPC 2.0, REST)
# ------------------------------------------------------------------------------

@app.get("/health", tags=["System"])
@app.get("/healthz", tags=["System"])
def health_check() -> Dict[str, Any]:
    return {
        "status": "healthy",
        "service": "vault-mcp",
        "fastmcp_native": fastmcp_instance is not None,
        "vault_path": str(VAULT_DIR),
    }


@app.post("/api/tools/ast", tags=["Tools"])
def api_query_ast(payload: ASTQueryRequest, token: str = Depends(verify_bearer_token)) -> Dict[str, Any]:
    try:
        return query_project_ast(payload.project_name, payload.symbol)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    except (PathGuardError, FileNotFoundError) as e:
        raise HTTPException(status_code=404, detail=str(e))


@app.post("/api/tools/contract", tags=["Tools"])
def api_read_contract(payload: ContractReadRequest, token: str = Depends(verify_bearer_token)) -> Dict[str, Any]:
    try:
        return read_vault_contract(payload.contract_path)
    except (PathTraversalError, DisallowedRootError) as e:
        raise HTTPException(status_code=403, detail=f"Access forbidden: {e}")
    except (FileNotFoundError, PathGuardError) as e:
        raise HTTPException(status_code=404, detail=str(e))
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))


@app.post("/api/tools/finding", tags=["Tools"])
def api_submit_finding(payload: FindingSubmitRequest, token: str = Depends(verify_bearer_token)) -> Dict[str, Any]:
    try:
        return submit_finding(
            project=payload.project,
            title=payload.title,
            severity=payload.severity,
            category=payload.category,
            affected_nodes=payload.affected_nodes,
            summary=payload.summary,
            evidence=payload.evidence,
            impact=payload.impact,
            recommendation=payload.recommendation,
            task_id=payload.task_id,
            author_agent=payload.author_agent,
        )
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    except (DisallowedRootError, PathGuardError) as e:
        raise HTTPException(status_code=403, detail=str(e))


# ------------------------------------------------------------------------------
# MCP Streamable HTTP / SSE / JSON-RPC 2.0 Handler
# ------------------------------------------------------------------------------

AVAILABLE_TOOLS_SPEC = [
    {
        "name": "query_project_ast",
        "description": "Defensively read AST nodes for a project from vault/05-Graphify-Nodes/",
        "inputSchema": {
            "type": "object",
            "properties": {
                "project_name": {"type": "string", "description": "Project identifier"},
                "symbol": {"type": "string", "description": "Optional symbol to search"},
            },
            "required": ["project_name"],
        },
    },
    {
        "name": "read_vault_contract",
        "description": "Defensively read contract markdown specification from vault/02-Contracts/",
        "inputSchema": {
            "type": "object",
            "properties": {
                "contract_path": {"type": "string", "description": "Relative path to contract"},
            },
            "required": ["contract_path"],
        },
    },
    {
        "name": "submit_finding",
        "description": "Submit a structured finding to vault/03-Findings/ conforming to canonical template",
        "inputSchema": {
            "type": "object",
            "properties": {
                "project": {"type": "string"},
                "title": {"type": "string"},
                "severity": {"type": "string", "enum": list(VALID_SEVERITIES)},
                "category": {"type": "string", "enum": list(VALID_CATEGORIES)},
                "affected_nodes": {"type": "array", "items": {"type": "string"}},
                "summary": {"type": "string"},
                "evidence": {"type": "string"},
                "impact": {"type": "string"},
                "recommendation": {"type": "string"},
                "task_id": {"type": "string"},
            },
            "required": ["project", "title", "severity", "category", "summary", "task_id"],
        },
    },
]


def _process_jsonrpc(req: Dict[str, Any]) -> Dict[str, Any]:
    msg_id = req.get("id")
    method = req.get("method")
    params = req.get("params", {}) or {}

    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": msg_id,
            "result": {
                "protocolVersion": "2024-11-05",
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": {"name": "vault-mcp", "version": "1.0.0"},
            },
        }

    if method == "ping":
        return {"jsonrpc": "2.0", "id": msg_id, "result": {}}

    if method in ("tools/list", "tools.list"):
        return {
            "jsonrpc": "2.0",
            "id": msg_id,
            "result": {"tools": AVAILABLE_TOOLS_SPEC},
        }

    if method in ("tools/call", "tools.call"):
        tool_name = params.get("name")
        arguments = params.get("arguments", {}) or {}

        try:
            if tool_name == "query_project_ast":
                res = query_project_ast(
                    project_name=arguments.get("project_name", ""),
                    symbol=arguments.get("symbol"),
                )
            elif tool_name == "read_vault_contract":
                res = read_vault_contract(
                    contract_path=arguments.get("contract_path", "")
                )
            elif tool_name == "submit_finding":
                res = submit_finding(
                    project=arguments.get("project", ""),
                    title=arguments.get("title", ""),
                    severity=arguments.get("severity", "info"),
                    category=arguments.get("category", "arquitetura"),
                    affected_nodes=arguments.get("affected_nodes", []),
                    summary=arguments.get("summary", ""),
                    evidence=arguments.get("evidence", ""),
                    impact=arguments.get("impact", ""),
                    recommendation=arguments.get("recommendation", ""),
                    task_id=arguments.get("task_id", ""),
                )
            else:
                return {
                    "jsonrpc": "2.0",
                    "id": msg_id,
                    "error": {"code": -32601, "message": f"Method or tool not found: {tool_name}"},
                }

            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "result": {
                    "content": [{"type": "text", "text": json.dumps(res, indent=2, ensure_ascii=False)}],
                    "isError": False,
                },
            }
        except (PathGuardError, ValueError, FileNotFoundError) as e:
            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "result": {
                    "content": [{"type": "text", "text": f"Tool Execution Error: {str(e)}"}],
                    "isError": True,
                },
            }
        except Exception as e:
            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "error": {"code": -32000, "message": f"Internal Tool Error: {str(e)}"},
            }

    return {
        "jsonrpc": "2.0",
        "id": msg_id,
        "error": {"code": -32601, "message": f"Method not found: {method}"},
    }


@app.get("/mcp", tags=["MCP"])
async def mcp_stream_get(token: str = Depends(verify_bearer_token)) -> Response:
    """Streamable HTTP / SSE handshake endpoint."""
    return Response(
        content="event: endpoint\ndata: /mcp\n\n",
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "Connection": "keep-alive"},
    )


@app.post("/mcp", tags=["MCP"])
async def mcp_stream_post(request: Request, token: str = Depends(verify_bearer_token)) -> JSONResponse:
    """Streamable HTTP MCP JSON-RPC 2.0 dispatch endpoint."""
    try:
        body = await request.json()
    except Exception:
        return JSONResponse(
            status_code=400,
            content={"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}},
        )

    if isinstance(body, list):
        results = [_process_jsonrpc(item) for item in body]
        return JSONResponse(content=results)
    else:
        result = _process_jsonrpc(body)
        return JSONResponse(content=result)
