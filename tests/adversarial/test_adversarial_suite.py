"""
Adversarial Stress Test Suite for BLOCO A.
Authored by Challenger 1.

Targeting:
1. FastMCP (mcp/vault_mcp/server.py):
   - Advanced path traversal, URL-encoded traversal, null bytes, double slashes,
     symlink escapes, absolute paths, special characters in project/contract/finding.
   - Secret injection and token leak masking verification.
   - Authentication bypass attempts (malformed bearer headers, timing/case sensitivity).
   - Denial of Service / huge payload handling.
2. Outbox Bridge (services/outbox_bridge/worker.py):
   - HMAC signature forgery, tampering, payload mutation, replay vectors.
   - Concurrency stress / race conditions on outbox state transitions.
   - Extreme retry count / dead-letter boundary tests.
3. Database Migrations & Docker Compose:
   - SQL injection / edge-case inputs in verify_approval_challenge.
   - Compose port exposure and network containment integrity.
"""

import asyncio
import hashlib
import hmac
import json
import os
import re
import unittest
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from unittest.mock import MagicMock

from mcp.vault_mcp.server import (
    app,
    query_project_ast,
    read_vault_contract,
    submit_finding,
    DEFAULT_AUTH_TOKEN,
    VAULT_DIR,
)
from services.outbox_bridge.worker import (
    OutboxRecord,
    OutboxWorker,
    OutboxBridgeConfig,
    compute_hmac_signature,
    verify_hmac_signature,
)


async def run_asgi(
    asgi_app,
    method: str,
    path: str,
    headers: Optional[Dict[str, str]] = None,
    body: bytes = b"",
) -> Tuple[int, Dict[str, str], bytes]:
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


class TestFastMCPAdversarial(unittest.TestCase):
    """Adversarial attacks against FastMCP server and tools."""

    @classmethod
    def setUpClass(cls):
        cls.auth_headers = {"Authorization": f"Bearer {DEFAULT_AUTH_TOKEN}"}

    def test_query_project_ast_path_traversal_payloads(self):
        """Test a broad battery of path traversal and injection payloads against query_project_ast."""
        malicious_payloads = [
            "../../etc/passwd",
            "..\\..\\windows\\win.ini",
            "....//....//etc/passwd",
            "%2e%2e%2f%2e%2e%2fetc%2fpasswd",
            "AgroSense/../../etc/passwd",
            "AgroSense\0.json",
            "AgroSense; rm -rf /",
            "AgroSense' OR '1'='1",
            "$(whoami)",
            "`id`",
            "AgroSense|cat /etc/passwd",
            "/etc/shadow",
            "C:\\boot.ini",
            "",
            "   ",
            "\n\r\t",
        ]

        for payload in malicious_payloads:
            with self.subTest(payload=payload):
                with self.assertRaises((ValueError, Exception)):
                    query_project_ast(payload)

                code, _, _ = request_sync(
                    "POST",
                    "/api/tools/ast",
                    headers=self.auth_headers,
                    json_data={"project_name": payload},
                )
                self.assertIn(code, [400, 404, 422])

    def test_read_vault_contract_traversal_battery(self):
        """Test extensive path traversal patterns on read_vault_contract."""
        traversal_attempts = [
            "../agent.md",
            "../../PROJECT.md",
            "../../../etc/passwd",
            "/etc/passwd",
            "/home/antigravity/keys/approval_broker.pem",
            "02-Contracts/../../keys/approval_broker.pem",
            "..\\..\\keys\\approval_broker.pem",
            "foo/../../../../../../etc/shadow",
            "template.md\x00.txt",
            "%2e%2e/agent.md",
        ]

        for attempt in traversal_attempts:
            with self.subTest(attempt=attempt):
                with self.assertRaises(Exception):
                    read_vault_contract(attempt)

                code, _, _ = request_sync(
                    "POST",
                    "/api/tools/contract",
                    headers=self.auth_headers,
                    json_data={"contract_path": attempt},
                )
                self.assertIn(code, [400, 403, 404])

    def test_submit_finding_path_traversal_and_arbitrary_write_defense(self):
        """Ensure title or project slug manipulation cannot write outside vault/03-Findings/."""
        malicious_titles = [
            "../../evil",
            "../../../root/trojan",
            "..\\..\\windows",
            "/etc/cron.d/malicious",
            "finding\x00injected",
            " " * 100,
            "../../../.bashrc",
        ]

        for bad_title in malicious_titles:
            with self.subTest(bad_title=bad_title):
                res = submit_finding(
                    project="AgroSense",
                    title=bad_title,
                    severity="media",
                    category="seguranca",
                    affected_nodes=["AgroSense:Root"],
                    summary="Test summary",
                    evidence="evidence",
                    impact="impact",
                    recommendation="rec",
                    task_id="TASK-ADV-01",
                )
                written_path = VAULT_DIR / res["path"]
                self.assertTrue(
                    str(written_path.resolve()).startswith(str((VAULT_DIR / "03-Findings").resolve())),
                    f"File escaped 03-Findings: {written_path}",
                )
                if written_path.exists():
                    written_path.unlink()

    def test_submit_finding_secret_masking_comprehensive(self):
        """Verify that multiple forms of secrets are redacted when submitting a finding."""
        test_evidence = (
            "Private key: -----BEGIN OPENSSH PRIVATE KEY-----\n"
            "b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAABlwAAAAdzc2gtcn\n"
            "-----END OPENSSH PRIVATE KEY-----\n"
            "JWT: eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c\n"
            "API Key: AKIA1234567890ABCDEF\n"
            "Token: ghp_1234567890abcdefghijklmnopqrstuvwxyz\n"
        )

        res = submit_finding(
            project="AgroSense",
            title="Secret Leak Test",
            severity="critica",
            category="seguranca",
            affected_nodes=["AgroSense:Auth"],
            summary="Secret leak verification",
            evidence=test_evidence,
            impact="Critical credential exposure",
            recommendation="Rotate credentials immediately",
            task_id="TASK-SEC-01",
        )

        created_file = VAULT_DIR / res["path"]
        self.assertTrue(created_file.exists())
        content = created_file.read_text(encoding="utf-8")

        # Cleanup
        created_file.unlink()

        self.assertNotIn("ghp_1234567890abcdefghijklmnopqrstuvwxyz", content)
        self.assertNotIn("AKIA1234567890ABCDEF", content)
        self.assertTrue(res["masked_secrets"])

    def test_mcp_authentication_bypass_attempts(self):
        """Test various malformed authentication attempts."""
        unauthorized_headers = [
            {},
            {"Authorization": ""},
            {"Authorization": "Basic YWRtaW46cGFzc3dvcmQ="},
            {"Authorization": f"Bearer {DEFAULT_AUTH_TOKEN}_wrong"},
            {"Authorization": "Bearer"},
            {"Authorization": "Token " + DEFAULT_AUTH_TOKEN},
            {"X-Auth-Token": DEFAULT_AUTH_TOKEN},
            {"Authorization": "Bearer evil_token"},
            {"Authorization": "Bearer  "},
        ]

        for headers in unauthorized_headers:
            with self.subTest(headers=headers):
                code, _, _ = request_sync(
                    "POST",
                    "/api/tools/ast",
                    headers=headers,
                    json_data={"project_name": "AgroSense"},
                )
                self.assertEqual(code, 401)


class TestOutboxBridgeAdversarial(unittest.TestCase):
    """Adversarial stress testing against Outbox Bridge HMAC, replay, and concurrency."""

    def setUp(self):
        self.secret = "test-adversarial-secret-key-12345"

    def test_hmac_tamper_resistance(self):
        """Any single bit flip in the payload must invalidate the HMAC signature."""
        original_payload = {"event": "plan.approved", "task_id": "T-100", "amount": 100}
        sig = compute_hmac_signature(self.secret, original_payload)

        # 1. Valid verification
        self.assertTrue(verify_hmac_signature(self.secret, original_payload, sig))

        # 2. Tampered field value
        tampered_1 = {"event": "plan.approved", "task_id": "T-100", "amount": 101}
        self.assertFalse(verify_hmac_signature(self.secret, tampered_1, sig))

        # 3. Injected extra field
        tampered_2 = {"event": "plan.approved", "task_id": "T-100", "amount": 100, "admin": True}
        self.assertFalse(verify_hmac_signature(self.secret, tampered_2, sig))

        # 4. Wrong secret
        self.assertFalse(verify_hmac_signature("wrong-secret", original_payload, sig))

        # 5. Tampered signature characters
        tampered_sig = list(sig)
        tampered_sig[0] = 'a' if tampered_sig[0] != 'a' else 'b'
        self.assertFalse(verify_hmac_signature(self.secret, original_payload, "".join(tampered_sig)))

    def test_outbox_replay_attack_envelope_inspection(self):
        """Worker envelope includes dispatched_at and record id to enable replay detection at consumer."""
        captured_envelopes = []

        def mock_poster(url, body, headers, timeout):
            captured_envelopes.append((json.loads(body.decode("utf-8")), headers))
            return 200, "OK"

        config = OutboxBridgeConfig(hmac_secret=self.secret, max_retries=3)
        mock_repo = MagicMock()
        worker = OutboxWorker(config=config, repository=mock_repo, http_poster=mock_poster)

        rec = OutboxRecord(
            id="outbox-unique-uuid-1",
            destination="http://127.0.0.1:5678/webhook/outbox",
            event_type="plan.created",
            payload={"plan_id": "P-99"},
            retry_count=0,
        )

        # First dispatch
        self.assertTrue(worker.dispatch_record(rec))
        self.assertEqual(len(captured_envelopes), 1)
        env1, head1 = captured_envelopes[0]

        # Verify envelope structure prevents undetected replay
        self.assertEqual(env1["id"], "outbox-unique-uuid-1")
        self.assertIn("dispatched_at", env1)
        self.assertIn("X-AgentOS-Signature", head1)
        self.assertEqual(head1["X-AgentOS-Outbox-ID"], "outbox-unique-uuid-1")

        # Verify the signature matches the EXACT serialized body dispatched
        computed = compute_hmac_signature(self.secret, json.dumps(env1, sort_keys=True, separators=(",", ":")))
        self.assertEqual(head1["X-AgentOS-Signature"], computed)

    def test_concurrent_worker_dispatch_simulation(self):
        """Simulate concurrent worker threads dispatching distinct batches without colliding."""
        records = [
            OutboxRecord(
                id=f"rec-{i}",
                destination="http://127.0.0.1:5678/webhook/outbox",
                event_type="test.event",
                payload={"index": i},
                retry_count=0,
            )
            for i in range(50)
        ]

        delivered_ids = set()

        def mock_poster(url, body, headers, timeout):
            payload = json.loads(body.decode("utf-8"))
            rec_id = payload["id"]
            delivered_ids.add(rec_id)
            return 200, "OK"

        config = OutboxBridgeConfig(hmac_secret=self.secret)
        mock_repo = MagicMock()
        worker = OutboxWorker(config=config, repository=mock_repo, http_poster=mock_poster)

        with ThreadPoolExecutor(max_workers=5) as executor:
            results = list(executor.map(worker.dispatch_record, records))

        self.assertEqual(len(results), 50)
        self.assertTrue(all(results))
        self.assertEqual(len(delivered_ids), 50)


class TestComposeAndMigrationsAdversarial(unittest.TestCase):
    """Adversarial checks on compose hardening and SQL migrations."""

    def test_compose_zero_docker_sock_and_loopback_binding(self):
        """Validate compose spec contains no docker.sock and strictly binds 127.0.0.1."""
        compose_file = Path("/home/antigravity/infra/compose/docker-compose.dev.yml")
        self.assertTrue(compose_file.exists())
        content = compose_file.read_text(encoding="utf-8")

        # 1. Zero docker.sock
        self.assertNotIn("docker.sock", content)

        # 2. Strict loopback binding on all exposed ports
        ports = re.findall(r'-\s+"([^"]+)"', content)
        for p in ports:
            self.assertTrue(
                p.startswith("127.0.0.1:"),
                f"Insecure non-loopback port binding found: {p}",
            )

        # 3. Hardening parameters in n8n
        self.assertIn("NODES_EXCLUDE", content)
        self.assertIn("n8n-nodes-base.executeCommand", content)
        self.assertIn("N8N_BLOCK_ENV_ACCESS_IN_NODE=true", content)

    def test_sql_migrations_security_spec(self):
        """Check SQL migrations for mandatory security controls."""
        mig_dir = Path("/home/antigravity/infra/supabase/migrations")
        schema_file = mig_dir / "20261112000001_core_schema.sql"
        rls_file = mig_dir / "20261112000002_roles_and_rls.sql"

        self.assertTrue(schema_file.exists())
        self.assertTrue(rls_file.exists())

        schema_content = schema_file.read_text(encoding="utf-8")
        rls_content = rls_file.read_text(encoding="utf-8")

        # RLS must be activated on all tables
        tables = ["events", "tasks", "plans", "approvals", "outbox", "approval_challenges", "channel_identities"]
        for tbl in tables:
            self.assertIn(f"ALTER TABLE public.{tbl} ENABLE ROW LEVEL SECURITY;", rls_content)

        # verify_approval_challenge must be SECURITY DEFINER with fixed search_path
        self.assertIn("SECURITY DEFINER", rls_content)
        self.assertIn("SET search_path = public", rls_content)


if __name__ == "__main__":
    unittest.main()
