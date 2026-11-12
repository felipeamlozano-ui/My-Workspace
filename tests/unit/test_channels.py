"""
tests/unit/test_channels.py — Unit Tests for Channel Ingestion & Adapters.

Covers:
1. Base ChannelAdapter, NormalizedEvent, data minimization, and 24KB quarantine (GOV-013).
2. WahaChannelAdapter (ADR-004): session states, QR code handling, webhook parsing, short codes, and notifications.
3. WebhookChannelAdapter: GitHub signatures, Bearer tokens, event normalization, and CI payloads.
"""

import hashlib
import hmac
import json
import unittest
from datetime import datetime, timezone

from agentos_core.channels.base import (
    MAX_PAYLOAD_BYTES,
    ChannelAdapter,
    NormalizedEvent,
    minimize_payload,
    sanitize_and_quarantine,
)
from agentos_core.channels.waha import (
    WahaChannelAdapter,
    WahaSessionStatus,
)
from agentos_core.channels.webhook import (
    WebhookChannelAdapter,
    verify_github_signature,
)


class TestChannelBaseUtilities(unittest.TestCase):
    """Test data minimization and GOV-013 quarantine sanitization."""

    def test_sanitize_and_quarantine_normal(self):
        content = "Hello from external user"
        sanitized = sanitize_and_quarantine(content)
        self.assertIn("<untrusted_input>", sanitized)
        self.assertIn("Hello from external user", sanitized)
        self.assertIn("</untrusted_input>", sanitized)

    def test_sanitize_and_quarantine_strips_null_bytes(self):
        content = "user\x00input\x00test"
        sanitized = sanitize_and_quarantine(content)
        self.assertNotIn("\x00", sanitized)
        self.assertIn("userinputtest", sanitized)

    def test_sanitize_and_quarantine_24kb_truncation(self):
        # Create a payload larger than 24 KB
        large_content = "A" * (MAX_PAYLOAD_BYTES + 500)
        sanitized = sanitize_and_quarantine(large_content)
        self.assertIn("[TRUNCATED_GOV_013]", sanitized)
        # Ensure raw byte count of inner content respects limit
        self.assertLessEqual(len(sanitized.encode("utf-8")), MAX_PAYLOAD_BYTES + 200)

    def test_minimize_payload_drops_sensitive_keys(self):
        raw = {
            "user": "alice",
            "access_token": "secret_token_123",
            "api_key": "key_xyz",
            "message": "hello world",
            "media_base64": "A" * 50000,
        }
        minimized = minimize_payload(raw)
        self.assertIn("user", minimized)
        self.assertIn("message", minimized)
        self.assertNotIn("access_token", minimized)
        self.assertNotIn("api_key", minimized)
        self.assertNotIn("media_base64", minimized)


class TestWahaChannelAdapter(unittest.TestCase):
    """Test WahaChannelAdapter per ADR-004 and GOV-009."""

    def setUp(self):
        self.mock_http_calls = []

        def mock_client(method, url, body):
            self.mock_http_calls.append({"method": method, "url": url, "body": body})
            if "/api/sessions/default/auth/qr" in url:
                return {"qr": "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAA..."}
            if "/api/sessions/default/start" in url:
                return {"name": "default", "status": "STARTING"}
            if "/api/sessions/default/stop" in url:
                return {"name": "default", "status": "STOPPED"}
            if "/api/sessions/default" in url:
                return {"name": "default", "status": "WORKING"}
            if "/api/sendText" in url:
                return {"id": "msg_12345", "status": "success"}
            return {}

        self.adapter = WahaChannelAdapter(
            base_url="http://127.0.0.1:3000",
            session_name="default",
            http_client=mock_client,
        )

    def test_session_status_and_qr_retrieval(self):
        status = self.adapter.get_session_status()
        self.assertEqual(status, WahaSessionStatus.WORKING)

        qr_data = self.adapter.get_qr_code()
        self.assertIsNotNone(qr_data)
        self.assertIn("qr", qr_data)

        start_ok = self.adapter.start_session()
        self.assertTrue(start_ok)

        stop_ok = self.adapter.stop_session()
        self.assertTrue(stop_ok)

    def test_normalize_user_message(self):
        payload = {
            "event": "message",
            "payload": {
                "id": "true_5511999999999@c.us_3EB012345678",
                "from": "5511999999999@c.us",
                "fromMe": False,
                "body": "Por favor, verificar o pipeline do AgroSense",
            },
        }
        event = self.adapter.normalize(payload)
        self.assertIsNotNone(event)
        self.assertEqual(event.channel, "whatsapp")
        self.assertEqual(event.event_type, "user_message")
        self.assertEqual(event.content, "Por favor, verificar o pipeline do AgroSense")
        self.assertTrue(event.is_untrusted)
        self.assertIn("<untrusted_whatsapp_message>", event.sanitized_content)
        self.assertTrue(event.idempotency_key.startswith("waha:default:"))

    def test_normalize_hitl_short_code_approval(self):
        test_cases = [
            ("APPROVE A1B2C3D4", "APPROVE", "A1B2C3D4"),
            ("APROVAR tok_987654", "APPROVE", "tok_987654"),
            ("SIM tok-uuid-code", "APPROVE", "tok-uuid-code"),
            ("REJECT A1B2C3D4", "REJECT", "A1B2C3D4"),
            ("RECUSAR tok_123", "REJECT", "tok_123"),
            ("NAO bad_code", "REJECT", "bad_code"),
            ("STATUS task-uuid-001", "STATUS", "task-uuid-001"),
        ]

        for text, expected_cmd, expected_arg in test_cases:
            payload = {
                "event": "message",
                "payload": {
                    "id": f"msg_{expected_arg}",
                    "from": "5511999999999@c.us",
                    "fromMe": False,
                    "body": text,
                },
            }
            event = self.adapter.normalize(payload)
            self.assertIsNotNone(event)
            self.assertEqual(event.command, expected_cmd)
            self.assertEqual(event.command_args[0], expected_arg)
            if expected_cmd in ("APPROVE", "REJECT"):
                self.assertEqual(event.event_type, "approval_decision")
            elif expected_cmd == "STATUS":
                self.assertEqual(event.event_type, "status_query")

    def test_ignore_own_messages_from_me(self):
        payload = {
            "event": "message",
            "payload": {
                "id": "outbound_123",
                "fromMe": True,
                "body": "Outgoing message from system",
            },
        }
        self.assertIsNone(self.adapter.normalize(payload))

    def test_format_approval_request(self):
        text = self.adapter.format_approval_request(
            task_id="t-100",
            short_code="CH-7788",
            summary="Refatorar telemetria no AgroSense",
            expires_minutes=15,
            project="AgroSense",
        )
        self.assertIn("AUTORIZAÇÃO HITL NECESSÁRIA", text)
        self.assertIn("CH-7788", text)
        self.assertIn("t-100", text)
        self.assertIn("APPROVE CH-7788", text)
        self.assertIn("REJECT CH-7788", text)

    def test_send_message_via_http(self):
        ok = self.adapter.send_message("5511999999999", "Test alert")
        self.assertTrue(ok)
        self.assertEqual(len(self.mock_http_calls), 1)
        call = self.mock_http_calls[0]
        self.assertEqual(call["url"], "http://127.0.0.1:3000/api/sendText")
        self.assertEqual(call["body"]["chatId"], "5511999999999@c.us")
        self.assertEqual(call["body"]["text"], "Test alert")


class TestWebhookChannelAdapter(unittest.TestCase):
    """Test WebhookChannelAdapter for CI and manual dispatch."""

    def setUp(self):
        self.secret = "webhook_secret_key_123"
        self.bearer = "bearer_auth_token_456"
        self.adapter = WebhookChannelAdapter(secret=self.secret, bearer_token=self.bearer)

    def test_verify_github_signature_valid(self):
        body = b'{"action": "test"}'
        sig = "sha256=" + hmac.new(self.secret.encode("utf-8"), body, hashlib.sha256).hexdigest()
        self.assertTrue(verify_github_signature(self.secret, body, sig))

        # Check adapter verify_request
        headers = {"x-hub-signature-256": sig}
        self.assertTrue(self.adapter.verify_request(headers, body))

    def test_verify_github_signature_tampered(self):
        body = b'{"action": "test"}'
        bad_sig = "sha256=0000000000000000000000000000000000000000000000000000000000000000"
        self.assertFalse(self.adapter.verify_request({"x-hub-signature-256": bad_sig}, body))

    def test_verify_bearer_token(self):
        headers = {"Authorization": f"Bearer {self.bearer}"}
        self.assertTrue(self.adapter.verify_request(headers, b""))

        bad_headers = {"Authorization": "Bearer wrong_token"}
        self.assertFalse(self.adapter.verify_request(bad_headers, b""))

    def test_normalize_github_push_event(self):
        payload = {
            "repository": {"name": "AgroSense"},
            "ref": "refs/heads/main",
            "sender": {"login": "dev_operator"},
            "commits": [
                {"id": "abc1234567", "message": "feat: add sensor reading validation"}
            ],
            "__headers__": {"x-github-delivery": "deliv-uuid-1"},
        }
        event = self.adapter.normalize(payload)
        self.assertIsNotNone(event)
        self.assertEqual(event.channel, "webhook")
        self.assertEqual(event.event_type, "ci_push")
        self.assertEqual(event.project_id, "agrosense")
        self.assertEqual(event.source_identity, "github:dev_operator")
        self.assertEqual(event.idempotency_key, "webhook:deliv-uuid-1")
        self.assertIn("feat: add sensor reading validation", event.content)
        self.assertIn("<untrusted_webhook_payload>", event.sanitized_content)

    def test_normalize_manual_trigger(self):
        payload = {
            "project_id": "ruinrunner",
            "title": "Fix collision bug in level 2",
            "prompt": "Investigate player clipping through walls at coordinate (10, 40)",
            "sender": "qa_lead",
        }
        event = self.adapter.normalize(payload)
        self.assertIsNotNone(event)
        self.assertEqual(event.project_id, "ruinrunner")
        self.assertEqual(event.source_identity, "qa_lead")
        self.assertIn("Fix collision bug in level 2", event.content)
        self.assertTrue(event.idempotency_key.startswith("webhook:"))


if __name__ == "__main__":
    unittest.main()
