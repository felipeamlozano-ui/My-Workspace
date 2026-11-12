"""
core/agentos_core/tasks/dispatcher.py — Event Ingestion, Deduplication, and Task Dispatcher.

Conforms to:
- P1-P10 Constitutional Guidelines (vault/agent.md)
- GOV-014: Idempotência Financeira e de Eventos ([agentos:<dispatch_id>])
- Etapa 22: Task Dispatcher & Outbox Integration
"""

from __future__ import annotations

import enum
import hashlib
import json
import logging
import random
import time
import uuid
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple, Union

from agentos_core.channels.base import NormalizedEvent

logger = logging.getLogger("agentos.tasks.dispatcher")


# ==============================================================================
# Domain Models (Supabase Relational Mapping)
# ==============================================================================

class TaskStatus(str, enum.Enum):
    """Canonical lifecycle states of a task."""
    NEW = "new"
    TRIGGERED = "triggered"
    PENDING = "pending"
    PLANNING = "planning"
    AWAITING_APPROVAL = "awaiting_approval"
    APPROVED = "approved"
    EXECUTING = "executing"
    COMPLETED = "completed"
    FAILED = "failed"
    ABORTED = "aborted"


@dataclass
class TaskRecord:
    """Represents a row in public.tasks table."""
    id: str = field(default_factory=lambda: str(uuid.uuid4()))
    project_id: str = "agrosense"
    title: str = "Automated Task"
    status: str = TaskStatus.PENDING.value
    trigger_event_id: Optional[str] = None
    created_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    updated_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "project_id": self.project_id,
            "title": self.title,
            "status": self.status,
            "trigger_event_id": self.trigger_event_id,
            "created_at": self.created_at.isoformat(),
            "updated_at": self.updated_at.isoformat(),
        }


@dataclass
class EventRecord:
    """Represents a row in public.events table."""
    id: str = field(default_factory=lambda: str(uuid.uuid4()))
    event_type: str = "generic"
    payload: Dict[str, Any] = field(default_factory=dict)
    idempotency_key: Optional[str] = None
    created_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "event_type": self.event_type,
            "payload": self.payload,
            "idempotency_key": self.idempotency_key,
            "created_at": self.created_at.isoformat(),
        }


@dataclass
class OutboxItem:
    """Represents a row in public.outbox table."""
    id: str = field(default_factory=lambda: str(uuid.uuid4()))
    destination: str = "webhook"
    event_type: str = "notification"
    payload: Dict[str, Any] = field(default_factory=dict)
    status: str = "pending"  # 'pending', 'delivered', 'failed'
    retry_count: int = 0
    created_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    delivered_at: Optional[datetime] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "destination": self.destination,
            "event_type": self.event_type,
            "payload": self.payload,
            "status": self.status,
            "retry_count": self.retry_count,
            "created_at": self.created_at.isoformat(),
            "delivered_at": self.delivered_at.isoformat() if self.delivered_at else None,
        }


@dataclass
class DispatchResult:
    """Result payload of a dispatched event."""
    event_id: str
    is_duplicate: bool
    task_id: Optional[str] = None
    task_status: Optional[str] = None
    outbox_item_id: Optional[str] = None
    message: str = "Success"


# ==============================================================================
# Database Repository Abstraction (Supabase Tables)
# ==============================================================================

class TaskDispatcherRepository:
    """In-memory and SQL-backed repository for events, tasks, and outbox."""

    def __init__(self, db_connection: Optional[Any] = None) -> None:
        self.db_connection = db_connection
        self._events: Dict[str, EventRecord] = {}
        self._events_by_idempotency: Dict[str, EventRecord] = {}
        self._tasks: Dict[str, TaskRecord] = {}
        self._tasks_by_event: Dict[str, TaskRecord] = {}
        self._outbox: Dict[str, OutboxItem] = {}

    def get_event_by_idempotency(self, key: str) -> Optional[EventRecord]:
        if not key:
            return None
        if self.db_connection and hasattr(self.db_connection, "cursor"):
            cur = self.db_connection.cursor()
            cur.execute(
                "SELECT id, event_type, payload, idempotency_key, created_at FROM public.events WHERE idempotency_key = %s;",
                (key,),
            )
            row = cur.fetchone()
            if row:
                payload = row[2] if isinstance(row[2], dict) else json.loads(row[2])
                return EventRecord(
                    id=str(row[0]),
                    event_type=str(row[1]),
                    payload=payload,
                    idempotency_key=str(row[3]),
                    created_at=row[4],
                )
        return self._events_by_idempotency.get(key)

    def insert_event(self, event: EventRecord) -> EventRecord:
        if self.db_connection and hasattr(self.db_connection, "cursor"):
            cur = self.db_connection.cursor()
            query = """
            INSERT INTO public.events (id, event_type, payload, idempotency_key, created_at)
            VALUES (%s, %s, %s, %s, %s)
            ON CONFLICT (idempotency_key) DO NOTHING;
            """
            cur.execute(
                query,
                (
                    event.id,
                    event.event_type,
                    json.dumps(event.payload),
                    event.idempotency_key,
                    event.created_at,
                ),
            )
            self.db_connection.commit()

        self._events[event.id] = event
        if event.idempotency_key:
            self._events_by_idempotency[event.idempotency_key] = event
        return event

    def insert_task(self, task: TaskRecord) -> TaskRecord:
        if self.db_connection and hasattr(self.db_connection, "cursor"):
            cur = self.db_connection.cursor()
            query = """
            INSERT INTO public.tasks (id, project_id, title, status, created_at, updated_at)
            VALUES (%s, %s, %s, %s, %s, %s)
            ON CONFLICT (id) DO NOTHING;
            """
            cur.execute(
                query,
                (
                    task.id,
                    task.project_id,
                    task.title,
                    task.status,
                    task.created_at,
                    task.updated_at,
                ),
            )
            self.db_connection.commit()

        self._tasks[task.id] = task
        if task.trigger_event_id:
            self._tasks_by_event[task.trigger_event_id] = task
        return task

    def get_task(self, task_id: str) -> Optional[TaskRecord]:
        if self.db_connection and hasattr(self.db_connection, "cursor"):
            cur = self.db_connection.cursor()
            cur.execute(
                "SELECT id, project_id, title, status, created_at, updated_at FROM public.tasks WHERE id = %s;",
                (task_id,),
            )
            row = cur.fetchone()
            if row:
                return TaskRecord(
                    id=str(row[0]),
                    project_id=str(row[1]),
                    title=str(row[2]),
                    status=str(row[3]),
                    created_at=row[4],
                    updated_at=row[5],
                )
        return self._tasks.get(task_id)

    def get_task_by_event(self, event_id: str) -> Optional[TaskRecord]:
        return self._tasks_by_event.get(event_id)

    def update_task_status(self, task_id: str, new_status: str) -> Optional[TaskRecord]:
        task = self.get_task(task_id)
        if not task:
            return None
        task.status = new_status
        task.updated_at = datetime.now(timezone.utc)

        if self.db_connection and hasattr(self.db_connection, "cursor"):
            cur = self.db_connection.cursor()
            cur.execute(
                "UPDATE public.tasks SET status = %s, updated_at = %s WHERE id = %s;",
                (task.status, task.updated_at, task.id),
            )
            self.db_connection.commit()

        self._tasks[task.id] = task
        return task

    def insert_outbox(self, item: OutboxItem) -> OutboxItem:
        if self.db_connection and hasattr(self.db_connection, "cursor"):
            cur = self.db_connection.cursor()
            query = """
            INSERT INTO public.outbox (id, destination, event_type, payload, status, retry_count, created_at)
            VALUES (%s, %s, %s, %s, %s, %s, %s)
            ON CONFLICT (id) DO NOTHING;
            """
            cur.execute(
                query,
                (
                    item.id,
                    item.destination,
                    item.event_type,
                    json.dumps(item.payload),
                    item.status,
                    item.retry_count,
                    item.created_at,
                ),
            )
            self.db_connection.commit()

        self._outbox[item.id] = item
        return item

    def get_pending_outbox(self, limit: int = 10) -> List[OutboxItem]:
        if self.db_connection and hasattr(self.db_connection, "cursor"):
            cur = self.db_connection.cursor()
            cur.execute(
                "SELECT id, destination, event_type, payload, status, retry_count, created_at, delivered_at "
                "FROM public.outbox WHERE status = 'pending' ORDER BY created_at ASC LIMIT %s;",
                (limit,),
            )
            rows = cur.fetchall()
            items = []
            for row in rows:
                p = row[3] if isinstance(row[3], dict) else json.loads(row[3])
                items.append(
                    OutboxItem(
                        id=str(row[0]),
                        destination=str(row[1]),
                        event_type=str(row[2]),
                        payload=p,
                        status=str(row[4]),
                        retry_count=int(row[5]),
                        created_at=row[6],
                        delivered_at=row[7],
                    )
                )
            return items

        return [
            item for item in self._outbox.values()
            if item.status == "pending"
        ][:limit]

    def update_outbox_status(
        self,
        item_id: str,
        status: str,
        retry_count: int,
        delivered_at: Optional[datetime] = None,
    ) -> None:
        item = self._outbox.get(item_id)
        if item:
            item.status = status
            item.retry_count = retry_count
            item.delivered_at = delivered_at

        if self.db_connection and hasattr(self.db_connection, "cursor"):
            cur = self.db_connection.cursor()
            cur.execute(
                "UPDATE public.outbox SET status = %s, retry_count = %s, delivered_at = %s WHERE id = %s;",
                (status, retry_count, delivered_at, item_id),
            )
            self.db_connection.commit()


# ==============================================================================
# Task Dispatcher Engine
# ==============================================================================

class TaskDispatcher:
    """Dispatches normalized events to tasks, handles deduplication and outbox emission."""

    def __init__(
        self,
        repository: Optional[TaskDispatcherRepository] = None,
        approval_handler: Optional[Callable[[str, str], Any]] = None,
    ) -> None:
        self.repo = repository or TaskDispatcherRepository()
        self.approval_handler = approval_handler

    # --------------------------------------------------------------------------
    # 1. Event Ingestion & Deduplication
    # --------------------------------------------------------------------------

    def dispatch_event(self, event: NormalizedEvent) -> DispatchResult:
        """Process an incoming NormalizedEvent with deduplication and task creation."""
        # Check idempotency
        if event.idempotency_key:
            existing_event = self.repo.get_event_by_idempotency(event.idempotency_key)
            if existing_event:
                existing_task = self.repo.get_task_by_event(existing_event.id)
                return DispatchResult(
                    event_id=existing_event.id,
                    is_duplicate=True,
                    task_id=existing_task.id if existing_task else None,
                    task_status=existing_task.status if existing_task else None,
                    message="Event already processed (Idempotent replay detected).",
                )

        # Persist event in public.events
        event_record = EventRecord(
            id=event.event_id,
            event_type=event.event_type,
            payload=event.to_dict(),
            idempotency_key=event.idempotency_key,
            created_at=event.timestamp,
        )
        self.repo.insert_event(event_record)

        # ----------------------------------------------------------------------
        # 2. Approval Routing
        # ----------------------------------------------------------------------
        if event.event_type == "approval_decision":
            short_code = event.command_args[0] if event.command_args else ""
            decision = event.command.lower() if event.command else "approved"
            if self.approval_handler and short_code:
                try:
                    self.approval_handler(short_code, decision)
                except Exception as e:
                    logger.warning("Approval handler failed: %s", e)

            # Enqueue outbox notification acknowledging decision
            outbox_item = self.enqueue_outbox(
                destination=event.channel,
                event_type="approval_ack",
                payload={
                    "short_code": short_code,
                    "decision": decision,
                    "event_id": event.event_id,
                },
            )
            return DispatchResult(
                event_id=event.event_id,
                is_duplicate=False,
                outbox_item_id=outbox_item.id,
                message=f"Approval decision '{decision}' received for code '{short_code}'.",
            )

        # ----------------------------------------------------------------------
        # 3. Task Creation (TRIGGERED / PENDING)
        # ----------------------------------------------------------------------
        project = event.project_id or "agrosense"
        title = self._derive_task_title(event)

        task_record = TaskRecord(
            project_id=project,
            title=title,
            status=TaskStatus.TRIGGERED.value,  # Transitions to TRIGGERED
            trigger_event_id=event.event_id,
        )
        self.repo.insert_task(task_record)

        # Enqueue outbox notification for downstream workers
        outbox_item = self.enqueue_outbox(
            destination="n8n",
            event_type="task_triggered",
            payload={
                "task_id": task_record.id,
                "project_id": task_record.project_id,
                "title": task_record.title,
                "status": task_record.status,
                "trigger_event_id": event.event_id,
                "sanitized_content": event.sanitized_content,
            },
        )

        return DispatchResult(
            event_id=event.event_id,
            is_duplicate=False,
            task_id=task_record.id,
            task_status=task_record.status,
            outbox_item_id=outbox_item.id,
            message=f"Task {task_record.id} created in state {task_record.status}.",
        )

    # --------------------------------------------------------------------------
    # 4. Outbox Dispatching with Exponential Backoff & Jitter (GOV-014)
    # --------------------------------------------------------------------------

    def enqueue_outbox(
        self,
        destination: str,
        event_type: str,
        payload: Dict[str, Any],
        dispatch_id: Optional[str] = None,
    ) -> OutboxItem:
        """Enqueue message to public.outbox with GOV-014 idempotency tag."""
        disp_id = dispatch_id or str(uuid.uuid4())
        # GOV-014: Ensure idempotency key format [agentos:<dispatch_id>]
        augmented_payload = dict(payload)
        augmented_payload["idempotency_key"] = f"[agentos:{disp_id}]"

        item = OutboxItem(
            id=disp_id,
            destination=destination,
            event_type=event_type,
            payload=augmented_payload,
            status="pending",
            retry_count=0,
        )
        return self.repo.insert_outbox(item)

    @staticmethod
    def calculate_backoff(
        retry_count: int,
        base_seconds: float = 2.0,
        max_seconds: float = 300.0,
        with_jitter: bool = True,
    ) -> float:
        """Calculate exponential backoff delay with optional random jitter."""
        exponential = min(max_seconds, base_seconds * (2 ** retry_count))
        if with_jitter:
            jitter = random.uniform(0.0, exponential * 0.1)
            return exponential + jitter
        return exponential

    def process_outbox_batch(
        self,
        limit: int = 10,
        sender_callback: Optional[Callable[[OutboxItem], bool]] = None,
        max_retries: int = 5,
    ) -> List[Tuple[str, bool]]:
        """Process a batch of pending outbox items, executing delivery and handling retries."""
        items = self.repo.get_pending_outbox(limit=limit)
        results: List[Tuple[str, bool]] = []

        for item in items:
            success = False
            try:
                if sender_callback:
                    success = sender_callback(item)
                else:
                    # Default mock delivery succeeds
                    success = True
            except Exception as e:
                logger.warning("Outbox dispatch failed for item %s: %s", item.id, e)
                success = False

            if success:
                self.repo.update_outbox_status(
                    item.id,
                    status="delivered",
                    retry_count=item.retry_count,
                    delivered_at=datetime.now(timezone.utc),
                )
                results.append((item.id, True))
            else:
                new_retry = item.retry_count + 1
                new_status = "failed" if new_retry >= max_retries else "pending"
                self.repo.update_outbox_status(item.id, status=new_status, retry_count=new_retry)
                results.append((item.id, False))

        return results

    # --------------------------------------------------------------------------
    # Internal Helpers
    # --------------------------------------------------------------------------

    def _derive_task_title(self, event: NormalizedEvent) -> str:
        """Derive meaningful task title from normalized event content."""
        if event.content:
            first_line = event.content.strip().split("\n")[0].strip()
            # Truncate title
            if len(first_line) > 80:
                first_line = first_line[:77] + "..."
            return first_line
        return f"{event.event_type.replace('_', ' ').capitalize()} Task"
