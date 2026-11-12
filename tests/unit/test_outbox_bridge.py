"""Comprehensive unit tests for Agentic OS Outbox Bridge Worker.

Covers:
- HMAC-SHA256 signature calculation and verification (`X-AgentOS-Signature`).
- Polling logic adhering to `SELECT ... FOR UPDATE SKIP LOCKED` semantics.
- Successful HTTP 200/202 responses with `delivered_at` timestamp updates and 'delivered' status.
- HTTP error and timeout scenarios with retry count increment, exponential backoff, and dead-letter classification (`dead = true` after max retries).
- Batch polling behavior and multi-record processing.
- Configurable URL overrides via environment variables (`N8N_URL`, `N8N_OUTBOX_WEBHOOK_URL`, `DATABASE_URL`, `OUTBOX_HMAC_SECRET`).
- Single-run mode (`run_once()`) determinism.
"""

import hmac
import hashlib
import json
import os
import unittest
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple
from unittest.mock import MagicMock, patch

from services.outbox_bridge.worker import (
    OutboxBridgeConfig,
    OutboxRecord,
    OutboxRepository,
    OutboxWorker,
    compute_hmac_signature,
    verify_hmac_signature,
)


class MockDatabaseAdapter:
    """In-memory database adapter simulating transactional outbox behavior and SKIP LOCKED."""

    def __init__(self, initial_records: Optional[List[Dict[str, Any]]] = None):
        self.rows: Dict[str, Dict[str, Any]] = {}
        self.locked_rows: set = set()
        self.executed_queries: List[str] = []

        if initial_records:
            for rec in initial_records:
                self.rows[rec["id"]] = dict(rec)

    def cursor(self):
        return MockCursor(self)

    def commit(self):
        # In mock, commit unlocks rows
        self.locked_rows.clear()

    def rollback(self):
        self.locked_rows.clear()


class MockCursor:
    """Mock cursor recording queries and simulating SKIP LOCKED."""

    def __init__(self, adapter: MockDatabaseAdapter):
        self.adapter = adapter
        self._last_result: List[Tuple] = []

    def execute(self, query: str, params: Optional[Tuple] = None):
        self.adapter.executed_queries.append(query)
        q_upper = query.upper()

        if "SELECT" in q_upper and "FROM PUBLIC.OUTBOX" in q_upper:
            # Check for SKIP LOCKED
            has_skip_locked = "SKIP LOCKED" in q_upper
            limit = params[0] if params else 20

            results = []
            for row_id, row in sorted(self.adapter.rows.items(), key=lambda x: str(x[1].get("created_at", ""))):
                # Filter pending or retrying, not delivered
                if row.get("status") in ("pending", "retrying") and row.get("delivered_at") is None:
                    if has_skip_locked and row_id in self.adapter.locked_rows:
                        # Row locked by another concurrent worker, skip it!
                        continue
                    # Lock row
                    self.adapter.locked_rows.add(row_id)
                    results.append((
                        row["id"],
                        row["destination"],
                        row["event_type"],
                        json.dumps(row["payload"]) if isinstance(row["payload"], dict) else row["payload"],
                        row.get("status", "pending"),
                        row.get("retry_count", 0),
                        row.get("created_at", datetime.now(timezone.utc)),
                        row.get("delivered_at"),
                    ))
                    if len(results) >= limit:
                        break
            self._last_result = results

        elif "UPDATE PUBLIC.OUTBOX" in q_upper and "SET STATUS = 'DELIVERED'" in q_upper:
            delivered_at, row_id = params[0], str(params[1])
            if row_id in self.adapter.rows:
                self.adapter.rows[row_id]["status"] = "delivered"
                self.adapter.rows[row_id]["delivered_at"] = delivered_at

        elif "UPDATE PUBLIC.OUTBOX" in q_upper and "STATUS = %S" in q_upper:
            status, retry_count, row_id = str(params[0]), int(params[1]), str(params[2])
            if row_id in self.adapter.rows:
                self.adapter.rows[row_id]["status"] = status
                self.adapter.rows[row_id]["retry_count"] = retry_count
                if status == "failed":
                    self.adapter.rows[row_id]["dead"] = True

    def fetchall(self):
        return self._last_result

    def close(self):
        pass


class TestOutboxHMACSigning(unittest.TestCase):
    """Test HMAC-SHA256 signature creation and verification."""

    def test_compute_hmac_signature_deterministic(self):
        secret = "test-secret-123"
        payload = {"task_id": "T-100", "status": "approved", "timestamp": "2026-11-12T14:00:00Z"}

        sig1 = compute_hmac_signature(secret, payload)
        sig2 = compute_hmac_signature(secret, payload)

        self.assertEqual(sig1, sig2)
        self.assertEqual(len(sig1), 64)  # 64 hex characters for SHA-256

    def test_compute_hmac_signature_different_secrets(self):
        payload = {"event": "task.created"}
        sig1 = compute_hmac_signature("secret-A", payload)
        sig2 = compute_hmac_signature("secret-B", payload)
        self.assertNotEqual(sig1, sig2)

    def test_verify_hmac_signature_valid_and_invalid(self):
        secret = "super-secret"
        payload = {"data": [1, 2, 3]}
        signature = compute_hmac_signature(secret, payload)

        self.assertTrue(verify_hmac_signature(secret, payload, signature))
        self.assertFalse(verify_hmac_signature("wrong-secret", payload, signature))
        self.assertFalse(verify_hmac_signature(secret, {"data": [1, 2, 4]}, signature))
        self.assertFalse(verify_hmac_signature(secret, payload, "tampered-signature"))


class TestOutboxBridgeConfig(unittest.TestCase):
    """Test configuration resolving from environment variables."""

    def test_default_config(self):
        config = OutboxBridgeConfig()
        self.assertIn("ops_db", config.database_url)
        self.assertIn("webhook/outbox", config.n8n_webhook_url)
        self.assertEqual(config.batch_size, 20)
        self.assertEqual(config.max_retries, 5)

    def test_custom_env_overrides(self):
        env_vars = {
            "DATABASE_URL": "postgresql://test_user:pass@127.0.0.1:5432/test_db",
            "N8N_OUTBOX_WEBHOOK_URL": "http://127.0.0.1:5678/webhook/custom_outbox",
            "OUTBOX_HMAC_SECRET": "custom-hmac-secret-xyz",
            "OUTBOX_BATCH_SIZE": "50",
            "OUTBOX_MAX_RETRIES": "3",
            "OUTBOX_BACKOFF_BASE_SECONDS": "1.5",
        }
        with patch.dict(os.environ, env_vars):
            config = OutboxBridgeConfig()
            self.assertEqual(config.database_url, "postgresql://test_user:pass@127.0.0.1:5432/test_db")
            self.assertEqual(config.n8n_webhook_url, "http://127.0.0.1:5678/webhook/custom_outbox")
            self.assertEqual(config.hmac_secret, "custom-hmac-secret-xyz")
            self.assertEqual(config.batch_size, 50)
            self.assertEqual(config.max_retries, 3)
            self.assertEqual(config.backoff_base_seconds, 1.5)

    def test_n8n_url_fallback(self):
        with patch.dict(os.environ, {"N8N_URL": "http://n8n.internal:5678"}, clear=True):
            config = OutboxBridgeConfig()
            self.assertEqual(config.n8n_webhook_url, "http://n8n.internal:5678/webhook/outbox")


class TestOutboxRepositoryAndSkipLocked(unittest.TestCase):
    """Test SQL query formulation and SKIP LOCKED concurrency handling."""

    def test_repository_query_contains_skip_locked(self):
        repo = OutboxRepository()
        self.assertIn("FOR UPDATE SKIP LOCKED", repo.SELECT_PENDING_QUERY)
        self.assertIn("public.outbox", repo.SELECT_PENDING_QUERY)

    def test_mock_adapter_simulates_skip_locked_concurrent_exclusion(self):
        """Simulate two workers querying concurrently; second worker skips locked rows."""
        adapter = MockDatabaseAdapter([
            {"id": "rec-1", "destination": "default", "event_type": "task.created", "payload": {"foo": "bar"}, "status": "pending"},
            {"id": "rec-2", "destination": "default", "event_type": "task.updated", "payload": {"bar": "baz"}, "status": "pending"},
        ])
        repo1 = OutboxRepository(adapter)
        repo2 = OutboxRepository(adapter)

        # Worker 1 fetches batch of 1
        batch1 = repo1.fetch_pending_batch(1)
        self.assertEqual(len(batch1), 1)
        self.assertEqual(batch1[0].id, "rec-1")

        # Worker 2 fetches pending batch while rec-1 is locked; should skip rec-1 and get rec-2
        batch2 = repo2.fetch_pending_batch(1)
        self.assertEqual(len(batch2), 1)
        self.assertEqual(batch2[0].id, "rec-2")


class TestOutboxWorkerDispatchScenarios(unittest.TestCase):
    """Test dispatching with various HTTP response codes, retries, and dead-letter."""

    def setUp(self):
        self.config = OutboxBridgeConfig(
            hmac_secret="test-secret",
            max_retries=3,
            backoff_base_seconds=1.0,
            n8n_webhook_url="http://127.0.0.1:5678/webhook/outbox",
        )

    def test_successful_dispatch_http_200(self):
        """HTTP 200 should mark status = delivered and set delivered_at."""
        adapter = MockDatabaseAdapter([
            {"id": "11111111-1111-1111-1111-111111111111", "destination": "http://127.0.0.1:5678/webhook/outbox",
             "event_type": "task.completed", "payload": {"status": "success"}, "status": "pending", "retry_count": 0}
        ])
        repo = OutboxRepository(adapter)

        posted_requests = []

        def mock_poster(url, body, headers, timeout):
            posted_requests.append((url, body, headers))
            return 200, json.dumps({"status": "received"})

        worker = OutboxWorker(config=self.config, repository=repo, http_poster=mock_poster)
        processed = worker.run_once()

        self.assertEqual(processed, 1)
        # Check database updated
        row = adapter.rows["11111111-1111-1111-1111-111111111111"]
        self.assertEqual(row["status"], "delivered")
        self.assertIsNotNone(row["delivered_at"])

        # Check HTTP request attributes
        self.assertEqual(len(posted_requests), 1)
        url, body, headers = posted_requests[0]
        self.assertEqual(url, "http://127.0.0.1:5678/webhook/outbox")
        self.assertIn("X-AgentOS-Signature", headers)
        self.assertEqual(headers["X-AgentOS-Event-Type"], "task.completed")

        # Verify HMAC signature received matches payload
        received_sig = headers["X-AgentOS-Signature"]
        self.assertTrue(verify_hmac_signature(self.config.hmac_secret, body, received_sig))

    def test_successful_dispatch_http_202(self):
        """HTTP 202 Accepted is also a successful delivery."""
        adapter = MockDatabaseAdapter([
            {"id": "22222222-2222-2222-2222-222222222222", "destination": "default",
             "event_type": "plan.approved", "payload": {"plan_id": "P-1"}, "status": "pending", "retry_count": 0}
        ])
        repo = OutboxRepository(adapter)

        def mock_poster(url, body, headers, timeout):
            return 202, "Accepted"

        worker = OutboxWorker(config=self.config, repository=repo, http_poster=mock_poster)
        processed = worker.run_once()

        self.assertEqual(processed, 1)
        row = adapter.rows["22222222-2222-2222-2222-222222222222"]
        self.assertEqual(row["status"], "delivered")

    def test_failed_dispatch_http_500_increments_retry(self):
        """HTTP 500 should increment retry_count and mark status = retrying when under max_retries."""
        adapter = MockDatabaseAdapter([
            {"id": "33333333-3333-3333-3333-333333333333", "destination": "default",
             "event_type": "event.trigger", "payload": {}, "status": "pending", "retry_count": 0}
        ])
        repo = OutboxRepository(adapter)

        def mock_poster(url, body, headers, timeout):
            return 500, "Internal Server Error"

        worker = OutboxWorker(config=self.config, repository=repo, http_poster=mock_poster)
        processed = worker.run_once()

        self.assertEqual(processed, 0)
        row = adapter.rows["33333333-3333-3333-3333-333333333333"]
        self.assertEqual(row["status"], "retrying")
        self.assertEqual(row["retry_count"], 1)
        self.assertIsNone(row.get("delivered_at"))
        self.assertFalse(row.get("dead", False))

    def test_failed_dispatch_reaches_max_retries_marks_dead_letter(self):
        """When retry_count reaches max_retries (3), mark status = failed and dead = true."""
        adapter = MockDatabaseAdapter([
            {"id": "44444444-4444-4444-4444-444444444444", "destination": "default",
             "event_type": "event.trigger", "payload": {}, "status": "retrying", "retry_count": 2}
        ])
        repo = OutboxRepository(adapter)

        def mock_poster(url, body, headers, timeout):
            return 503, "Service Unavailable"

        worker = OutboxWorker(config=self.config, repository=repo, http_poster=mock_poster)
        processed = worker.run_once()

        self.assertEqual(processed, 0)
        row = adapter.rows["44444444-4444-4444-4444-444444444444"]
        self.assertEqual(row["status"], "failed")
        self.assertEqual(row["retry_count"], 3)
        self.assertTrue(row.get("dead"))

    def test_network_timeout_triggers_retry(self):
        """Network connection exception or timeout is safely caught and retried."""
        adapter = MockDatabaseAdapter([
            {"id": "55555555-5555-5555-5555-555555555555", "destination": "default",
             "event_type": "event.trigger", "payload": {}, "status": "pending", "retry_count": 0}
        ])
        repo = OutboxRepository(adapter)

        def mock_poster(url, body, headers, timeout):
            raise TimeoutError("Connection timed out after 10s")

        worker = OutboxWorker(config=self.config, repository=repo, http_poster=mock_poster)
        processed = worker.run_once()

        self.assertEqual(processed, 0)
        row = adapter.rows["55555555-5555-5555-5555-555555555555"]
        self.assertEqual(row["status"], "retrying")
        self.assertEqual(row["retry_count"], 1)

    def test_exponential_backoff_calculation(self):
        """Verify backoff exponential formula."""
        worker = OutboxWorker(config=OutboxBridgeConfig(backoff_base_seconds=2.0, backoff_max_seconds=60.0))
        # retry 1: 2 * (2^0) = 2.0
        self.assertEqual(worker.calculate_backoff(1), 2.0)
        # retry 2: 2 * (2^1) = 4.0
        self.assertEqual(worker.calculate_backoff(2), 4.0)
        # retry 3: 2 * (2^2) = 8.0
        self.assertEqual(worker.calculate_backoff(3), 8.0)
        # retry 4: 2 * (2^3) = 16.0
        self.assertEqual(worker.calculate_backoff(4), 16.0)
        # max limit capped at 60.0
        self.assertEqual(worker.calculate_backoff(10), 60.0)

    def test_batch_processing_multiple_records(self):
        """Verify processing a batch of records in a single run_once pass."""
        records = [
            {"id": f"batch-{i}", "destination": "default", "event_type": "test",
             "payload": {"idx": i}, "status": "pending", "retry_count": 0}
            for i in range(5)
        ]
        adapter = MockDatabaseAdapter(records)
        repo = OutboxRepository(adapter)

        call_count = [0]

        def mock_poster(url, body, headers, timeout):
            call_count[0] += 1
            return 200, "OK"

        worker = OutboxWorker(
            config=OutboxBridgeConfig(batch_size=10),
            repository=repo,
            http_poster=mock_poster,
        )
        processed = worker.run_once()

        self.assertEqual(processed, 5)
        self.assertEqual(call_count[0], 5)
        for i in range(5):
            self.assertEqual(adapter.rows[f"batch-{i}"]["status"], "delivered")


if __name__ == "__main__":
    unittest.main()
