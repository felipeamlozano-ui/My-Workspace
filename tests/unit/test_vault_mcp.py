"""
tests/unit/test_vault_mcp.py — Comprehensive Unit Test Suite for Vault MCP Server.

Validates:
  1. Health & Healthz endpoints without authentication.
  2. OpenAPI specification generation at /openapi.json.
  3. Bearer Token Authentication (missing, invalid token, valid token).
  4. MCP JSON-RPC 2.0 initialize method.
  5. MCP JSON-RPC 2.0 tools/list method.
  6. query_project_ast with valid project and symbol search.
  7. query_project_ast defensive handling for unknown projects.
  8. query_project_ast parameter validation and traversal injection defense.
  9. read_vault_contract reading canonical contracts.
  10. read_vault_contract defense against directory traversal (../, escapes, absolute paths).
  11. submit_finding creating structured findings with canonical ID and frontmatter.
  12. submit_finding secret masking via PathGuard.mask_secrets.
  13. submit_finding parameter validation (invalid severity, invalid category).
  14. REST endpoints /api/tools/ast, /api/tools/contract, /api/tools/finding.
  15. Streamable HTTP /mcp GET SSE handshake.
"""

from __future__ import annotations

import asyncio
import json
import os
import unittest
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import yaml

from mcp.vault_mcp.server import (
    app,
    query_project_ast,
    read_vault_contract,
    submit_finding,
    DEFAULT_AUTH_TOKEN,
    VAULT_DIR,
)
from core.agentos_core.policy.path_guard import PathGuardError


async def run_asgi(
    asgi_app,
    method: str,
    path: str,
    headers: Optional[Dict[str, str]] = None,
    body: bytes = b"",
) -> Tuple[int, Dict[str, str], bytes]:
    """In-process asynchronous ASGI 3.0 test runner without httpx dependency."""
    raw_headers = []
    if headers:
        for k, v in headers.items():
            raw_headers.append((k.lower().encode("latin1"), v.encode("latin1")))

    response_headers = {}
    response_body = []
    status_code = 500

    scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": method.upper(),
        "path": path,
        "raw_path": path.encode("latin1"),
        "query_string": b"",
        "headers": raw_headers,
    }

    async def receive():
        return {"type": "http.request", "body": body, "more_body": False}

    async def send(message):
        nonlocal status_code
        if message["type"] == "http.response.start":
            status_code = message["status"]
            for hk, hv in message.get("headers", []):
                response_headers[hk.decode("latin1")] = hv.decode("latin1")
        elif message["type"] == "http.response.body":
            response_body.append(message.get("body", b""))

    await asgi_app(scope, receive, send)
    return status_code, response_headers, b"".join(response_body)


def request_sync(
    method: str,
    path: str,
    headers: Optional[Dict[str, str]] = None,
    json_data: Any = None,
) -> Tuple[int, Dict[str, str], bytes]:
    body = b""
    req_headers = dict(headers or {})
    if json_data is not None:
        body = json.dumps(json_data).encode("utf-8")
        req_headers["content-type"] = "application/json"

    return asyncio.run(run_asgi(app, method, path, req_headers, body))


class TestVaultMCPServer(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.auth_headers = {"Authorization": f"Bearer {DEFAULT_AUTH_TOKEN}"}
        cls.created_findings: List[Path] = []

    @classmethod
    def tearDownClass(cls):
        # Clean up any test findings generated during testing
        findings_dir = VAULT_DIR / "03-Findings"
        for finding_file in cls.created_findings:
            if finding_file.exists():
                try:
                    finding_file.unlink()
                except OSError:
                    pass

    # 1. Health and OpenAPI
    def test_health_endpoints(self):
        """Test /health and /healthz endpoints return healthy status without auth."""
        for endpoint in ("/health", "/healthz"):
            status_code, _, body = request_sync("GET", endpoint)
            self.assertEqual(status_code, 200)
            data = json.loads(body.decode())
            self.assertEqual(data["status"], "healthy")
            self.assertEqual(data["service"], "vault-mcp")

    def test_openapi_schema_endpoint(self):
        """Test /openapi.json generates valid OpenAPI documentation for tools."""
        status_code, _, body = request_sync("GET", "/openapi.json")
        self.assertEqual(status_code, 200)
        schema = json.loads(body.decode())
        self.assertIn("openapi", schema)
        self.assertIn("/api/tools/ast", schema["paths"])
        self.assertIn("/api/tools/contract", schema["paths"])
        self.assertIn("/api/tools/finding", schema["paths"])

    # 2. Authentication Enforcement
    def test_auth_missing_header(self):
        """Test endpoints reject requests without Authorization header with 401."""
        status_code, _, body = request_sync("POST", "/mcp", json_data={"method": "ping"})
        self.assertEqual(status_code, 401)

    def test_auth_invalid_token(self):
        """Test endpoints reject requests with wrong Bearer token with 401."""
        bad_headers = {"Authorization": "Bearer wrong-token-xyz"}
        status_code, _, body = request_sync("POST", "/mcp", headers=bad_headers, json_data={"method": "ping"})
        self.assertEqual(status_code, 401)

    def test_auth_valid_token(self):
        """Test endpoints accept valid Bearer token."""
        status_code, _, body = request_sync(
            "POST",
            "/mcp",
            headers=self.auth_headers,
            json_data={"jsonrpc": "2.0", "id": 1, "method": "ping"},
        )
        self.assertEqual(status_code, 200)
        data = json.loads(body.decode())
        self.assertEqual(data["jsonrpc"], "2.0")
        self.assertEqual(data["result"], {})

    # 3. MCP Handshake and Tool Discovery
    def test_mcp_initialize(self):
        """Test JSON-RPC 2.0 initialize handshake."""
        payload = {"jsonrpc": "2.0", "id": "init-1", "method": "initialize"}
        status_code, _, body = request_sync("POST", "/mcp", headers=self.auth_headers, json_data=payload)
        self.assertEqual(status_code, 200)
        res = json.loads(body.decode())
        self.assertEqual(res["result"]["serverInfo"]["name"], "vault-mcp")
        self.assertIn("tools", res["result"]["capabilities"])

    def test_mcp_tools_list(self):
        """Test JSON-RPC 2.0 tools/list exposes all 3 required tools."""
        payload = {"jsonrpc": "2.0", "id": 2, "method": "tools/list"}
        status_code, _, body = request_sync("POST", "/mcp", headers=self.auth_headers, json_data=payload)
        self.assertEqual(status_code, 200)
        res = json.loads(body.decode())
        tool_names = [t["name"] for t in res["result"]["tools"]]
        self.assertIn("query_project_ast", tool_names)
        self.assertIn("read_vault_contract", tool_names)
        self.assertIn("submit_finding", tool_names)

    def test_mcp_stream_sse_get(self):
        """Test GET /mcp provides SSE endpoint handshake."""
        status_code, headers, body = request_sync("GET", "/mcp", headers=self.auth_headers)
        self.assertEqual(status_code, 200)
        self.assertIn("text/event-stream", headers.get("content-type", ""))
        self.assertIn(b"event: endpoint", body)

    # 4. AST Query Tool Tests
    def test_query_project_ast_existing(self):
        """Test querying AST for existing project returns node data."""
        res = query_project_ast("agrosense")
        self.assertEqual(res["project"], "agrosense")
        self.assertTrue(res["found"])
        self.assertGreater(res["node_count"], 0)

    def test_query_project_ast_with_symbol(self):
        """Test querying AST with symbol filter."""
        res = query_project_ast("agrosense", symbol="agrosense")
        self.assertTrue(res["found"])
        self.assertGreaterEqual(res["node_count"], 1)

    def test_query_project_ast_non_existent(self):
        """Test querying AST for non-existent project returns found=False cleanly."""
        res = query_project_ast("non_existent_proj")
        self.assertFalse(res["found"])
        self.assertIn("message", res)

    def test_query_project_ast_traversal_defense(self):
        """Test directory traversal attempts in project_name are strictly rejected."""
        with self.assertRaises(ValueError):
            query_project_ast("../00-Meta/hub")
        with self.assertRaises(ValueError):
            query_project_ast("project/../../etc/passwd")

    # 5. Contract Reading Tool Tests
    def test_read_vault_contract_template(self):
        """Test reading canonical contract template from vault/02-Contracts/."""
        res = read_vault_contract("_template.md")
        self.assertEqual(res["filename"], "_template.md")
        self.assertIn("frontmatter", res)
        self.assertEqual(res["frontmatter"].get("schema_version"), 1)
        self.assertIn("Finalidade e Escopo", res["content"])

    def test_read_vault_contract_traversal_defense(self):
        """Test reading contracts blocks directory traversal (.. and absolute paths)."""
        with self.assertRaises(Exception):
            read_vault_contract("../../agent.md")
        with self.assertRaises(Exception):
            read_vault_contract("/etc/passwd")
        with self.assertRaises(Exception):
            read_vault_contract("..\\..\\agent.md")

    # 6. Finding Submission Tool Tests
    def test_submit_finding_valid(self):
        """Test submitting a valid finding generates file with canonical frontmatter."""
        res = submit_finding(
            project="AgroSense",
            title="SQL Injection Risk in Sensor Ingest",
            severity="alta",
            category="seguranca",
            affected_nodes=["AgroSense:sensor_api.py:ingest_reading"],
            summary="Endpoint de ingestão de sensores executa concatenação direta de SQL.",
            evidence="cursor.execute('SELECT * FROM sensors WHERE id = ' + req_id)",
            impact="Possibilidade de leitura arbitrária do banco operacional.",
            recommendation="Utilizar queries parametrizadas com bind variables.",
            task_id="TSK-20261112-001",
        )
        self.assertEqual(res["status"], "created")
        self.assertTrue(res["id"].startswith("F-"))
        self.assertIn("sql-injection-risk", res["id"])

        created_path = VAULT_DIR / "03-Findings" / res["file_name"]
        self.created_findings.append(created_path)
        self.assertTrue(created_path.exists())

        # Verify frontmatter in created file
        content = created_path.read_text(encoding="utf-8")
        self.assertIn("schema_version: 1", content)
        self.assertIn("id: F-", content)
        self.assertIn("severity: alta", content)
        self.assertIn("category: seguranca", content)
        self.assertIn("AgroSense:sensor_api.py:ingest_reading", content)

    def test_submit_finding_secret_masking(self):
        """Test submitting finding with sensitive secrets applies PathGuard.mask_secrets."""
        secret_evidence = "Found secret token: sk-proj-1234567890abcdef1234567890 in config"
        res = submit_finding(
            project="TupiLingo",
            title="Exposed API Key in Client Config",
            severity="critica",
            category="seguranca",
            affected_nodes=["TupiLingo:config.py:API_KEY"],
            summary="API key do OpenAI encontrada em arquivo de configuração.",
            evidence=secret_evidence,
            impact="Uso indevido da quota e custos financeiros.",
            recommendation="Revogar a chave e mover para cofre de segredos.",
            task_id="TSK-20261112-002",
        )
        created_path = VAULT_DIR / "03-Findings" / res["file_name"]
        self.created_findings.append(created_path)

        content = created_path.read_text(encoding="utf-8")
        self.assertNotIn("sk-proj-1234567890abcdef1234567890", content)
        self.assertIn("[REDACTED]", content)

    def test_submit_finding_invalid_parameters(self):
        """Test submitting finding with invalid severity or category fails validation."""
        with self.assertRaises(ValueError):
            submit_finding(
                project="Test",
                title="Invalid Sev",
                severity="unknown_severity",
                category="bug",
                affected_nodes=[],
                summary="summary",
                evidence="",
                impact="",
                recommendation="",
                task_id="TSK-1",
            )

        with self.assertRaises(ValueError):
            submit_finding(
                project="Test",
                title="Invalid Cat",
                severity="baixa",
                category="unknown_category",
                affected_nodes=[],
                summary="summary",
                evidence="",
                impact="",
                recommendation="",
                task_id="TSK-1",
            )

    # 7. MCP Tool Call via JSON-RPC 2.0
    def test_mcp_tool_call_query_ast(self):
        """Test executing query_project_ast via POST /mcp."""
        payload = {
            "jsonrpc": "2.0",
            "id": 10,
            "method": "tools/call",
            "params": {
                "name": "query_project_ast",
                "arguments": {"project_name": "agrosense"},
            },
        }
        status_code, _, body = request_sync("POST", "/mcp", headers=self.auth_headers, json_data=payload)
        self.assertEqual(status_code, 200)
        res = json.loads(body.decode())
        self.assertFalse(res["result"]["isError"])
        self.assertIn("agrosense", res["result"]["content"][0]["text"])

    def test_mcp_tool_call_read_contract(self):
        """Test executing read_vault_contract via POST /mcp."""
        payload = {
            "jsonrpc": "2.0",
            "id": 11,
            "method": "tools/call",
            "params": {
                "name": "read_vault_contract",
                "arguments": {"contract_path": "_template.md"},
            },
        }
        status_code, _, body = request_sync("POST", "/mcp", headers=self.auth_headers, json_data=payload)
        self.assertEqual(status_code, 200)
        res = json.loads(body.decode())
        self.assertFalse(res["result"]["isError"])
        self.assertIn("Finalidade e Escopo", res["result"]["content"][0]["text"])

    def test_mcp_tool_call_submit_finding(self):
        """Test executing submit_finding via POST /mcp."""
        payload = {
            "jsonrpc": "2.0",
            "id": 12,
            "method": "tools/call",
            "params": {
                "name": "submit_finding",
                "arguments": {
                    "project": "RuinRunner",
                    "title": "Buffer Overflow in Physics Loop",
                    "severity": "media",
                    "category": "desempenho",
                    "affected_nodes": ["RuinRunner:physics.c:step"],
                    "summary": "Loop de física ultrapassa limite de partículas.",
                    "evidence": "for(int i=0; i<MAX_PARTICLES*2; i++)",
                    "impact": "Queda de FPS e encerramento abrupto.",
                    "recommendation": "Restringir laço a MAX_PARTICLES.",
                    "task_id": "TSK-20261112-003",
                },
            },
        }
        status_code, _, body = request_sync("POST", "/mcp", headers=self.auth_headers, json_data=payload)
        self.assertEqual(status_code, 200)
        res = json.loads(body.decode())
        self.assertFalse(res["result"]["isError"])
        finding_info = json.loads(res["result"]["content"][0]["text"])
        self.assertEqual(finding_info["status"], "created")
        created_path = VAULT_DIR / "03-Findings" / finding_info["file_name"]
        self.created_findings.append(created_path)
        self.assertTrue(created_path.exists())

    # 8. REST Tools Endpoints
    def test_rest_api_endpoints(self):
        """Test REST endpoints /api/tools/* direct invocation with authentication."""
        # AST endpoint
        status_code, _, body = request_sync(
            "POST",
            "/api/tools/ast",
            headers=self.auth_headers,
            json_data={"project_name": "agrosense"},
        )
        self.assertEqual(status_code, 200)

        # Contract endpoint
        status_code, _, body = request_sync(
            "POST",
            "/api/tools/contract",
            headers=self.auth_headers,
            json_data={"contract_path": "_template.md"},
        )
        self.assertEqual(status_code, 200)

        # Forbidden traversal on contract endpoint
        status_code, _, body = request_sync(
            "POST",
            "/api/tools/contract",
            headers=self.auth_headers,
            json_data={"contract_path": "../../agent.md"},
        )
        self.assertEqual(status_code, 403)


if __name__ == "__main__":
    unittest.main()
