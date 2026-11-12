"""Outbox Bridge service package for Agentic OS.

Reliable transactional outbox dispatcher reading from public.outbox
with SELECT ... FOR UPDATE SKIP LOCKED and delivering HMAC-SHA256 signed events.
"""

from services.outbox_bridge.worker import (
    OutboxBridgeConfig,
    OutboxRecord,
    OutboxRepository,
    OutboxWorker,
    compute_hmac_signature,
    verify_hmac_signature,
)

__all__ = [
    "OutboxBridgeConfig",
    "OutboxRecord",
    "OutboxRepository",
    "OutboxWorker",
    "compute_hmac_signature",
    "verify_hmac_signature",
]
