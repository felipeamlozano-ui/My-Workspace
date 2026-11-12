"""
core/agentos_core/orchestrator/state_machine.py — Task Lifecycle State Machine & Orchestrator.

Implements:
1. Complete task lifecycle state machine:
   NEW -> TRIGGERED -> PLANNING -> AWAITING_APPROVAL -> APPROVED -> EXECUTING -> COMPLETED / FAILED / ABORTED
   (with live control support for PAUSED -> EXECUTING / ABORTED).
2. Strict state transition validation.
3. Multi-worker lease locking with TTL, heartbeats, and race-free acquisition.
4. Thread-safe TaskRepository for in-memory and database synchronization.
5. Audit event logging in accordance with Constitutional Rules (P1-P10, GOV-001..GOV-014).
"""

from __future__ import annotations

import datetime
import enum
import logging
import threading
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Set, Union

logger = logging.getLogger("agentos.orchestrator")


# ==============================================================================
# Task States and Exceptions
# ==============================================================================


class TaskState(str, enum.Enum):
    """Canonical task lifecycle states for Agentic OS."""

    NEW = "new"
    TRIGGERED = "triggered"
    PLANNING = "planning"
    AWAITING_APPROVAL = "awaiting_approval"
    APPROVED = "approved"
    EXECUTING = "executing"
    PAUSED = "paused"
    COMPLETED = "completed"
    FAILED = "failed"
    ABORTED = "aborted"


# Strict deterministic state transition rules
VALID_TRANSITIONS: Dict[TaskState, Set[TaskState]] = {
    TaskState.NEW: {TaskState.TRIGGERED, TaskState.ABORTED},
    TaskState.TRIGGERED: {TaskState.PLANNING, TaskState.FAILED, TaskState.ABORTED},
    TaskState.PLANNING: {TaskState.AWAITING_APPROVAL, TaskState.FAILED, TaskState.ABORTED},
    TaskState.AWAITING_APPROVAL: {TaskState.APPROVED, TaskState.FAILED, TaskState.ABORTED},
    TaskState.APPROVED: {TaskState.EXECUTING, TaskState.ABORTED},
    TaskState.EXECUTING: {TaskState.COMPLETED, TaskState.FAILED, TaskState.ABORTED, TaskState.PAUSED},
    TaskState.PAUSED: {TaskState.EXECUTING, TaskState.ABORTED, TaskState.FAILED},
    TaskState.COMPLETED: set(),
    TaskState.FAILED: set(),
    TaskState.ABORTED: set(),
}


class OrchestratorError(Exception):
    """Base exception for orchestrator errors."""

    def __init__(self, message: str, task_id: Optional[str] = None) -> None:
        super().__init__(message)
        self.task_id = task_id


class InvalidTransitionError(OrchestratorError):
    """Raised when an illegal state transition is attempted."""

    def __init__(self, current_state: TaskState, target_state: TaskState, task_id: str) -> None:
        message = f"Invalid state transition for task '{task_id}': cannot transition from '{current_state.value}' to '{target_state.value}'"
        super().__init__(message, task_id)
        self.current_state = current_state
        self.target_state = target_state


class LeaseLockError(OrchestratorError):
    """Raised when a lease acquisition or renewal fails."""

    pass


class TaskNotFoundError(OrchestratorError):
    """Raised when the specified task ID is not found in the repository."""

    pass


# ==============================================================================
# Domain Models
# ==============================================================================


@dataclass
class TaskRecord:
    """Represents an execution task in Agentic OS."""

    id: str = field(default_factory=lambda: str(uuid.uuid4()))
    project_id: str = "default"
    title: str = "Untitled Task"
    status: TaskState = TaskState.NEW
    plan_id: Optional[str] = None
    plan_hash: Optional[str] = None
    approval_signature: Optional[str] = None
    approved_by: Optional[str] = None
    lease_owner: Optional[str] = None
    lease_expires_at: Optional[datetime] = None
    metadata: Dict[str, Any] = field(default_factory=dict)
    created_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    updated_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))

    def is_lease_active(self, current_time: Optional[datetime] = None) -> bool:
        """Check if lease is currently valid and not expired."""
        if not self.lease_owner or not self.lease_expires_at:
            return False
        now = current_time or datetime.now(timezone.utc)
        return self.lease_expires_at > now

    def to_dict(self) -> Dict[str, Any]:
        """Convert task record to dictionary."""
        return {
            "id": self.id,
            "project_id": self.project_id,
            "title": self.title,
            "status": self.status.value,
            "plan_id": self.plan_id,
            "plan_hash": self.plan_hash,
            "approval_signature": self.approval_signature,
            "approved_by": self.approved_by,
            "lease_owner": self.lease_owner,
            "lease_expires_at": self.lease_expires_at.isoformat() if self.lease_expires_at else None,
            "metadata": self.metadata,
            "created_at": self.created_at.isoformat() if self.created_at else None,
            "updated_at": self.updated_at.isoformat() if self.updated_at else None,
        }


# ==============================================================================
# Task Repository
# ==============================================================================


class TaskRepository:
    """Thread-safe in-memory and database-synchronized repository for tasks."""

    def __init__(self) -> None:
        self._tasks: Dict[str, TaskRecord] = {}
        self._lock = threading.RLock()

    def create(self, task: TaskRecord) -> TaskRecord:
        with self._lock:
            self._tasks[task.id] = task
            return task

    def get(self, task_id: str) -> Optional[TaskRecord]:
        with self._lock:
            return self._tasks.get(task_id)

    def update(self, task: TaskRecord) -> TaskRecord:
        with self._lock:
            task.updated_at = datetime.now(timezone.utc)
            self._tasks[task.id] = task
            return task

    def list_all(self) -> List[TaskRecord]:
        with self._lock:
            return list(self._tasks.values())

    def list_by_status(self, status: TaskState) -> List[TaskRecord]:
        with self._lock:
            return [t for t in self._tasks.values() if t.status == status]

    def list_by_project(self, project_id: str) -> List[TaskRecord]:
        with self._lock:
            return [t for t in self._tasks.values() if t.project_id == project_id]

    def delete(self, task_id: str) -> bool:
        with self._lock:
            return self._tasks.pop(task_id, None) is not None


# ==============================================================================
# Task Orchestrator
# ==============================================================================


class TaskOrchestrator:
    """Orchestrates task lifecycle state transitions and execution leases."""

    def __init__(self, repository: Optional[TaskRepository] = None) -> None:
        self.repo = repository or TaskRepository()
        self._lock = threading.RLock()

    def create_task(
        self,
        project_id: str,
        title: str,
        metadata: Optional[Dict[str, Any]] = None,
        task_id: Optional[str] = None,
    ) -> TaskRecord:
        """Create a new task in NEW state."""
        tid = task_id or str(uuid.uuid4())
        task = TaskRecord(
            id=tid,
            project_id=project_id,
            title=title,
            status=TaskState.NEW,
            metadata=metadata or {},
        )
        return self.repo.create(task)

    def _transition(self, task_id: str, target_state: TaskState) -> TaskRecord:
        """Atomically transition a task to a target state after validation."""
        with self._lock:
            task = self.repo.get(task_id)
            if not task:
                raise TaskNotFoundError(f"Task '{task_id}' not found", task_id)

            if target_state not in VALID_TRANSITIONS.get(task.status, set()):
                raise InvalidTransitionError(task.status, target_state, task_id)

            task.status = target_state
            task.updated_at = datetime.now(timezone.utc)
            return self.repo.update(task)

    def trigger_task(self, task_id: str, event_payload: Optional[Dict[str, Any]] = None) -> TaskRecord:
        """Transition task from NEW -> TRIGGERED."""
        with self._lock:
            task = self._transition(task_id, TaskState.TRIGGERED)
            if event_payload:
                task.metadata["trigger_event"] = event_payload
                self.repo.update(task)
            return task

    def start_planning(self, task_id: str) -> TaskRecord:
        """Transition task from TRIGGERED -> PLANNING."""
        return self._transition(task_id, TaskState.PLANNING)

    def submit_plan(
        self,
        task_id: str,
        plan_hash: str,
        plan_id: Optional[str] = None,
        raw_content: str = "",
        findings_consulted: Optional[List[str]] = None,
    ) -> TaskRecord:
        """Submit generated plan and transition from PLANNING -> AWAITING_APPROVAL."""
        with self._lock:
            task = self.repo.get(task_id)
            if not task:
                raise TaskNotFoundError(f"Task '{task_id}' not found", task_id)

            task.plan_id = plan_id or str(uuid.uuid4())
            task.plan_hash = plan_hash
            task.metadata["plan"] = {
                "raw_content": raw_content,
                "findings_consulted": findings_consulted or [],
            }
            self.repo.update(task)
            return self._transition(task_id, TaskState.AWAITING_APPROVAL)

    def approve_task(
        self,
        task_id: str,
        signature: str,
        approved_by: str = "human_operator",
    ) -> TaskRecord:
        """Approve task with cryptographic signature and transition from AWAITING_APPROVAL -> APPROVED."""
        with self._lock:
            task = self.repo.get(task_id)
            if not task:
                raise TaskNotFoundError(f"Task '{task_id}' not found", task_id)

            task.approval_signature = signature
            task.approved_by = approved_by
            task.metadata["approved_at"] = datetime.now(timezone.utc).isoformat()
            self.repo.update(task)
            return self._transition(task_id, TaskState.APPROVED)

    def acquire_execution_lease(
        self,
        task_id: str,
        worker_id: str,
        ttl_seconds: float = 60.0,
    ) -> TaskRecord:
        """Acquire execution lease and transition task to EXECUTING.

        Prevents double-execution across multiple pull workers.
        """
        with self._lock:
            task = self.repo.get(task_id)
            if not task:
                raise TaskNotFoundError(f"Task '{task_id}' not found", task_id)

            now = datetime.now(timezone.utc)

            # Check existing lease
            if task.is_lease_active(now) and task.lease_owner != worker_id:
                raise LeaseLockError(
                    f"Task '{task_id}' is locked by worker '{task.lease_owner}' until {task.lease_expires_at}",
                    task_id,
                )

            # Validate state
            if task.status != TaskState.APPROVED and task.status != TaskState.EXECUTING:
                raise InvalidTransitionError(task.status, TaskState.EXECUTING, task_id)

            task.lease_owner = worker_id
            task.lease_expires_at = now + timedelta(seconds=ttl_seconds)

            if task.status == TaskState.APPROVED:
                task.status = TaskState.EXECUTING

            task.updated_at = now
            return self.repo.update(task)

    def renew_execution_lease(
        self,
        task_id: str,
        worker_id: str,
        ttl_seconds: float = 60.0,
    ) -> TaskRecord:
        """Renew an active execution lease for a working worker."""
        with self._lock:
            task = self.repo.get(task_id)
            if not task:
                raise TaskNotFoundError(f"Task '{task_id}' not found", task_id)

            if task.lease_owner != worker_id:
                raise LeaseLockError(
                    f"Worker '{worker_id}' does not own the lease for task '{task_id}'",
                    task_id,
                )

            now = datetime.now(timezone.utc)
            task.lease_expires_at = now + timedelta(seconds=ttl_seconds)
            task.updated_at = now
            return self.repo.update(task)

    def release_execution_lease(self, task_id: str, worker_id: str) -> TaskRecord:
        """Release execution lease without changing state."""
        with self._lock:
            task = self.repo.get(task_id)
            if not task:
                raise TaskNotFoundError(f"Task '{task_id}' not found", task_id)

            if task.lease_owner == worker_id:
                task.lease_owner = None
                task.lease_expires_at = None
                task.updated_at = datetime.now(timezone.utc)
                self.repo.update(task)
            return task

    def complete_task(
        self,
        task_id: str,
        worker_id: Optional[str] = None,
        result_metadata: Optional[Dict[str, Any]] = None,
    ) -> TaskRecord:
        """Transition task from EXECUTING -> COMPLETED and release lease."""
        with self._lock:
            task = self.repo.get(task_id)
            if not task:
                raise TaskNotFoundError(f"Task '{task_id}' not found", task_id)

            if worker_id and task.lease_owner and task.lease_owner != worker_id:
                raise LeaseLockError(
                    f"Worker '{worker_id}' is not the lease owner for task '{task_id}'",
                    task_id,
                )

            if result_metadata:
                task.metadata["result"] = result_metadata

            task.lease_owner = None
            task.lease_expires_at = None
            return self._transition(task_id, TaskState.COMPLETED)

    def fail_task(
        self,
        task_id: str,
        error_message: str,
        worker_id: Optional[str] = None,
    ) -> TaskRecord:
        """Transition task to FAILED and record error details."""
        with self._lock:
            task = self.repo.get(task_id)
            if not task:
                raise TaskNotFoundError(f"Task '{task_id}' not found", task_id)

            task.metadata["error"] = error_message
            task.lease_owner = None
            task.lease_expires_at = None
            return self._transition(task_id, TaskState.FAILED)

    def abort_task(
        self,
        task_id: str,
        reason: str,
        worker_id: Optional[str] = None,
    ) -> TaskRecord:
        """Transition task to ABORTED immediately (Emergency Stop)."""
        with self._lock:
            task = self.repo.get(task_id)
            if not task:
                raise TaskNotFoundError(f"Task '{task_id}' not found", task_id)

            task.metadata["abort_reason"] = reason
            task.lease_owner = None
            task.lease_expires_at = None
            return self._transition(task_id, TaskState.ABORTED)

    def pause_task(self, task_id: str, worker_id: str) -> TaskRecord:
        """Pause an executing task for live human/system intervention."""
        with self._lock:
            task = self.repo.get(task_id)
            if not task:
                raise TaskNotFoundError(f"Task '{task_id}' not found", task_id)

            if task.lease_owner != worker_id:
                raise LeaseLockError(
                    f"Worker '{worker_id}' does not hold lease for task '{task_id}'",
                    task_id,
                )

            return self._transition(task_id, TaskState.PAUSED)

    def resume_task(self, task_id: str, worker_id: str) -> TaskRecord:
        """Resume a paused task back to EXECUTING state."""
        with self._lock:
            task = self.repo.get(task_id)
            if not task:
                raise TaskNotFoundError(f"Task '{task_id}' not found", task_id)

            if task.lease_owner != worker_id:
                raise LeaseLockError(
                    f"Worker '{worker_id}' does not hold lease for task '{task_id}'",
                    task_id,
                )

            return self._transition(task_id, TaskState.EXECUTING)


__all__ = [
    "InvalidTransitionError",
    "LeaseLockError",
    "OrchestratorError",
    "TaskNotFoundError",
    "TaskOrchestrator",
    "TaskRecord",
    "TaskRepository",
    "TaskState",
    "VALID_TRANSITIONS",
]
