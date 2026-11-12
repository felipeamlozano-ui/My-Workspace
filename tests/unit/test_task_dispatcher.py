"""
tests/unit/test_task_dispatcher.py — Unit Tests for Task Dispatcher & Outbox Integration.

Covers:
1. Event ingestion and conversion to Task (TRIGGERED status).
2. Deduplication and idempotency key enforcement.
3. Approval decision event routing.
4. Outbox item creation with [agentos:<dispatch_id>] idempotency tag (GOV-014).
5. Exponential backoff calculation with jitter.
6. Outbox batch processing, retries, and delivery confirmation.
"""

import unittest
from datetime import datetime, timezone
from unittest.mock import MagicMock

from agentos_core.channels.base import NormalizedEvent
from agentos_core.tasks.dispatcher import (
    DispatchResult,
    EventRecord,
    OutboxItem,
    TaskDispatcher,
    TaskDispatcherRepository,
    TaskRecord,
    TaskStatus,
)


class TestTaskDispatcher(unittest.TestCase):
    """Test TaskDispatcher lifecycle, deduplication, and outbox emission."""

    def setUp(self):
        self.repo = TaskDispatcherRepository()
        self.mock_approval_handler = MagicMock()
        self.dispatcher = TaskDispatcher(
            repository=self.repo,
            approval_handler=self.mock_approval_handler,
        )

    def test_dispatch_new_event_creates_task_in_triggered_state(self):
        event = NormalizedEvent(
            channel="webhook",
            source_identity="github:operator",
            event_type="ci_push",
            content="Refactor core sensor reading loop",
            project_id="agrosense",
            idempotency_key="webhook:event_001",
        )

        res = self.dispatcher.dispatch_event(event)
        self.assertFalse(res.is_duplicate)
        self.assertIsNotNone(res.task_id)
        self.assertEqual(res.task_status, TaskStatus.TRIGGERED.value)

        # Check repository persistence
        task = self.repo.get_task(res.task_id)
        self.assertIsNotNone(task)
        self.assertEqual(task.project_id, "agrosense")
        self.assertEqual(task.title, "Refactor core sensor reading loop")
        self.assertEqual(task.status, TaskStatus.TRIGGERED.value)

        # Check outbox item emission
        self.assertIsNotNone(res.outbox_item_id)
        pending = self.repo.get_pending_outbox()
        self.assertEqual(len(pending), 1)
        self.assertEqual(pending[0].event_type, "task_triggered")
        self.assertIn("idempotency_key", pending[0].payload)
        self.assertTrue(pending[0].payload["idempotency_key"].startswith("[agentos:"))

    def test_idempotent_event_replay_deduplication(self):
        event = NormalizedEvent(
            channel="whatsapp",
            source_identity="5511999999999",
            event_type="user_message",
            content="Run health check on TupiLingo",
            project_id="tupilingo",
            idempotency_key="waha:msg_unique_123",
        )

        # First dispatch
        res1 = self.dispatcher.dispatch_event(event)
        self.assertFalse(res1.is_duplicate)
        task_id = res1.task_id

        # Second dispatch with identical idempotency_key (Replay)
        res2 = self.dispatcher.dispatch_event(event)
        self.assertTrue(res2.is_duplicate)
        self.assertEqual(res2.task_id, task_id)
        self.assertIn("Idempotent replay", res2.message)

        # Ensure only 1 task and 1 outbox item were created
        self.assertEqual(len(self.repo._tasks), 1)
        self.assertEqual(len(self.repo.get_pending_outbox()), 1)

    def test_dispatch_approval_decision_routing(self):
        event = NormalizedEvent(
            channel="whatsapp",
            source_identity="5511999999999",
            event_type="approval_decision",
            content="APPROVE CH-9900",
            command="APPROVE",
            command_args=["CH-9900"],
            idempotency_key="waha:approve_9900",
        )

        res = self.dispatcher.dispatch_event(event)
        self.assertFalse(res.is_duplicate)
        self.assertIsNone(res.task_id)  # Does not create a new task
        self.assertIsNotNone(res.outbox_item_id)
        self.assertIn("CH-9900", res.message)

        # Verifies callback was triggered
        self.mock_approval_handler.assert_called_once_with("CH-9900", "approve")

    def test_outbox_exponential_backoff_calculation(self):
        # Base: 2.0s
        b0 = TaskDispatcher.calculate_backoff(retry_count=0, base_seconds=2.0, with_jitter=False)
        self.assertEqual(b0, 2.0)

        b1 = TaskDispatcher.calculate_backoff(retry_count=1, base_seconds=2.0, with_jitter=False)
        self.assertEqual(b1, 4.0)

        b2 = TaskDispatcher.calculate_backoff(retry_count=2, base_seconds=2.0, with_jitter=False)
        self.assertEqual(b2, 8.0)

        # Cap at max_seconds (300s)
        b10 = TaskDispatcher.calculate_backoff(retry_count=10, base_seconds=2.0, max_seconds=300.0, with_jitter=False)
        self.assertEqual(b10, 300.0)

        # Jitter produces value >= deterministic base
        b_jitter = TaskDispatcher.calculate_backoff(retry_count=1, base_seconds=2.0, with_jitter=True)
        self.assertGreaterEqual(b_jitter, 4.0)
        self.assertLessEqual(b_jitter, 4.0 + 4.0 * 0.1)

    def test_outbox_batch_processing_and_retries(self):
        # Enqueue 3 items
        item1 = self.dispatcher.enqueue_outbox("waha", "notification", {"msg": "1"})
        item2 = self.dispatcher.enqueue_outbox("waha", "notification", {"msg": "2"})
        item3 = self.dispatcher.enqueue_outbox("waha", "notification", {"msg": "3"})

        # Custom sender callback: item2 fails, item1 and item3 succeed
        def mock_sender(item: OutboxItem) -> bool:
            return item.id != item2.id

        results = self.dispatcher.process_outbox_batch(limit=10, sender_callback=mock_sender)
        self.assertEqual(len(results), 3)

        # Check item1: delivered
        self.assertEqual(self.repo._outbox[item1.id].status, "delivered")
        self.assertIsNotNone(self.repo._outbox[item1.id].delivered_at)

        # Check item2: pending, retry_count incremented to 1
        self.assertEqual(self.repo._outbox[item2.id].status, "pending")
        self.assertEqual(self.repo._outbox[item2.id].retry_count, 1)

        # Check item3: delivered
        self.assertEqual(self.repo._outbox[item3.id].status, "delivered")

        # Retry item2 up to max_retries (mark as failed)
        for _ in range(4):
            self.dispatcher.process_outbox_batch(limit=10, sender_callback=mock_sender, max_retries=5)

        self.assertEqual(self.repo._outbox[item2.id].status, "failed")
        self.assertEqual(self.repo._outbox[item2.id].retry_count, 5)


if __name__ == "__main__":
    unittest.main()
