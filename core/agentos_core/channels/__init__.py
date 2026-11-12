"""
core/agentos_core/channels package.

Provides ChannelAdapter base protocol, WahaChannelAdapter (ADR-004),
and WebhookChannelAdapter for event ingestion and notification dispatch.
"""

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

__all__ = [
    "MAX_PAYLOAD_BYTES",
    "ChannelAdapter",
    "NormalizedEvent",
    "WahaChannelAdapter",
    "WahaSessionStatus",
    "WebhookChannelAdapter",
    "minimize_payload",
    "sanitize_and_quarantine",
    "verify_github_signature",
]
