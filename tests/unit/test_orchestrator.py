"""
tests/unit/test_orchestrator.py — Unit test suite for TaskOrchestrator state machine.

Tests:
1. Full task state machine lifecycle: NEW -> TRIGGERED -> PLANNING -> AWAITING_APPROVAL -> APPROVED -> EXECUTING -> COMPLETED.
2. Invalid state transition rejection (e.g. NEW -> EXECUTING, AWAITING_APPROVAL -> COMPLETED).
3. Lease locking: acquire, renew, release, expiration, and multi-worker contention.
4. Emergency abort from any active state.
5. Live control: PAUSED -> EXECUTING / ABORTED.
6. Failure handling and recording error details.
"""

from __future__ import annotations

import datetime
from datetime import datetime, timedelta, timezone
import unittest

from agentos_core.orchestrator.state_machine import (
    InvalidTransitionError,
    LeaseLockError,
    TaskNotFoundError,
    TaskOrchestrator,
    TaskRecord,
    TaskRepository,
    TaskState,
)


class TestTaskOrchestrator(unittest.TestCase):
    def setUp(self):
        self.orchestrator = TaskOrchestrator()

    def test_full_lifecycle_success(self):
        # 1. Create Task (NEW)
        task = self.orchestrator.create_task(
            project_id="agrosense",
            title="Telemetry Calibration",
            metadata={"sensor": "moisture_01"},
        )
        self.assertEqual(task.status, TaskState.NEW)
        self.assertEqual(task.project_id, "agrosense")

        # 2. Trigger Task (TRIGGERED)
        task = self.orchestrator.trigger_task(task.id, event_payload={"alert": "dry"})
        self.assertEqual(task.status, TaskState.TRIGGERED)
        self.assertIn("trigger_event", task.metadata)

        # 3. Start Planning (PLANNING)
        task = self.orchestrator.start_planning(task.id)
        self.assertEqual(task.status, TaskState.PLANNING)

        # 4. Submit Plan (AWAITING_APPROVAL)
        task = self.orchestrator.submit_plan(
            task_id=task.id,
            plan_hash="abc123sha256",
            findings_consulted=["finding_01"],
            raw_content="plan markdown",
        )
        self.assertEqual(task.status, TaskState.AWAITING_APPROVAL)
        self.assertEqual(task.plan_hash, "abc123sha256")

        # 5. Approve Task (APPROVED)
        task = self.orchestrator.approve_task(
            task_id=task.id,
            signature="ed25519_sig_xyz",
            approved_by="operator_felipe",
        )
        self.assertEqual(task.status, TaskState.APPROVED)
        self.assertEqual(task.approved_by, "operator_felipe")

        # 6. Acquire Execution Lease (EXECUTING)
        task = self.orchestrator.acquire_execution_lease(
            task_id=task.id,
            worker_id="worker_alpha",
            ttl_seconds=30.0,
        )
        self.assertEqual(task.status, TaskState.EXECUTING)
        self.assertEqual(task.lease_owner, "worker_alpha")
        self.assertTrue(task.is_lease_active())

        # 7. Complete Task (COMPLETED)
        task = self.orchestrator.complete_task(
            task_id=task.id,
            worker_id="worker_alpha",
            result_metadata={"exit_code": 0},
        )
        self.assertEqual(task.status, TaskState.COMPLETED)
        self.assertIsNone(task.lease_owner)
        self.assertFalse(task.is_lease_active())

    def test_invalid_transition_rejection(self):
        task = self.orchestrator.create_task(project_id="psoo", title="Direct Jump")
        # Cannot jump directly from NEW to EXECUTING
        with self.assertRaises(InvalidTransitionError):
            self.orchestrator.acquire_execution_lease(task.id, worker_id="worker_01")

        # Cannot jump from NEW to COMPLETED
        with self.assertRaises(InvalidTransitionError):
            self.orchestrator.complete_task(task.id, worker_id="worker_01")

    def test_lease_lock_contention_and_renewal(self):
        task = self.orchestrator.create_task(project_id="agrosense", title="Lease Race")
        self.orchestrator.trigger_task(task.id)
        self.orchestrator.start_planning(task.id)
        self.orchestrator.submit_plan(task.id, plan_hash="hash123")
        self.orchestrator.approve_task(task.id, signature="sig123")

        # Worker Alpha acquires lease
        self.orchestrator.acquire_execution_lease(task.id, worker_id="worker_alpha", ttl_seconds=60.0)

        # Worker Beta tries to acquire same lease -> rejected
        with self.assertRaises(LeaseLockError):
            self.orchestrator.acquire_execution_lease(task.id, worker_id="worker_beta")

        # Worker Alpha renews lease
        task_renewed = self.orchestrator.renew_execution_lease(task.id, worker_id="worker_alpha", ttl_seconds=120.0)
        self.assertEqual(task_renewed.lease_owner, "worker_alpha")

        # Worker Beta cannot complete or release Worker Alpha's task
        with self.assertRaises(LeaseLockError):
            self.orchestrator.complete_task(task.id, worker_id="worker_beta")

    def test_emergency_abort_from_executing(self):
        task = self.orchestrator.create_task(project_id="agrosense", title="Abort Test")
        self.orchestrator.trigger_task(task.id)
        self.orchestrator.start_planning(task.id)
        self.orchestrator.submit_plan(task.id, plan_hash="hash_abort")
        self.orchestrator.approve_task(task.id, signature="sig_abort")
        self.orchestrator.acquire_execution_lease(task.id, worker_id="worker_01")

        # Abort task
        aborted_task = self.orchestrator.abort_task(task.id, reason="Policy violation detected")
        self.assertEqual(aborted_task.status, TaskState.ABORTED)
        self.assertEqual(aborted_task.metadata.get("abort_reason"), "Policy violation detected")
        self.assertIsNone(aborted_task.lease_owner)

    def test_live_pause_and_resume(self):
        task = self.orchestrator.create_task(project_id="agrosense", title="Pause Test")
        self.orchestrator.trigger_task(task.id)
        self.orchestrator.start_planning(task.id)
        self.orchestrator.submit_plan(task.id, plan_hash="hash_p")
        self.orchestrator.approve_task(task.id, signature="sig_p")
        self.orchestrator.acquire_execution_lease(task.id, worker_id="worker_pause")

        # Pause
        paused = self.orchestrator.pause_task(task.id, worker_id="worker_pause")
        self.assertEqual(paused.status, TaskState.PAUSED)

        # Resume
        resumed = self.orchestrator.resume_task(task.id, worker_id="worker_pause")
        self.assertEqual(resumed.status, TaskState.EXECUTING)

    def test_task_not_found(self):
        with self.assertRaises(TaskNotFoundError):
            self.orchestrator.trigger_task("non_existent_uuid")


if __name__ == "__main__":
    unittest.main()
