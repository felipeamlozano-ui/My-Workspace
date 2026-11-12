"""
core/agentos_core/channels/base.py — Base Channel Ingestion Protocol & Normalization.

Conforms to:
- P1-P10 Constitutional Guidelines (vault/agent.md)
- GOV-013: Sanitização e Quarentena de Conteúdo Web e Mensagens Externas (<untrusted_input>, 24KB limit)
- Etapa 21: Channel Ingestion Architecture
"""

from __future__ import annotations

import abc
import datetime
import hashlib
import json
import logging
import re
import uuid
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Sequence, Union

logger = logging.getLogger("agentos.channels.base")

# GOV-013: 24 KB maximum payload limit
MAX_PAYLOAD_BYTES = 24 * 1024


# ==============================================================================
# Data Minimization & Sanitization Utilities (GOV-013)
# ==============================================================================

def sanitize_and_quarantine(
    text: str,
    max_bytes: int = MAX_PAYLOAD_BYTES,
    tag: str = "untrusted_input",
) -> str:
    """Sanitize external input, truncate to 24 KB limit, and wrap in quarantine tag.
    
    Enforces GOV-013:
    - Any textual content from open channels/web is wrapped in <untrusted_input>
    - Truncated at 24 KB (24,576 bytes) limit before prompt injection.
    """
    if text is None:
        return f"<{tag}></{tag}>"

    # Normalize newlines and strip null bytes
    sanitized = text.replace("\x00", "").replace("\r\n", "\n").replace("\r", "\n")

    # Byte-level truncation
    text_bytes = sanitized.encode("utf-8")
    if len(text_bytes) > max_bytes:
        # Truncate at valid utf-8 boundary
        truncated_bytes = text_bytes[:max_bytes]
        sanitized = truncated_bytes.decode("utf-8", errors="ignore") + "\n[TRUNCATED_GOV_013]"

    return f"<{tag}>\n{sanitized}\n</{tag}>"


def minimize_payload(
    payload: Dict[str, Any],
    allowed_keys: Optional[Sequence[str]] = None,
    drop_keys: Optional[Sequence[str]] = None,
) -> Dict[str, Any]:
    """Data minimization filter: strips unnecessary fields, sensitive tokens, and huge binaries."""
    default_drop = {
        "access_token",
        "secret",
        "api_key",
        "password",
        "authorization",
        "client_secret",
        "media_base64",
        "raw_stream",
    }
    drop_set = set(drop_keys or default_drop)

    result: Dict[str, Any] = {}
    for k, v in payload.items():
        if k.lower() in drop_set:
            continue
        if allowed_keys is not None and k not in allowed_keys:
            continue
        # Truncate large string values to prevent buffer bloat
        if isinstance(v, str) and len(v) > MAX_PAYLOAD_BYTES:
            result[k] = v[:MAX_PAYLOAD_BYTES] + "...[TRUNCATED]"
        elif isinstance(v, dict):
            result[k] = minimize_payload(v, drop_keys=list(drop_set))
        else:
            result[k] = v

    return result


# ==============================================================================
# Normalized Event Model
# ==============================================================================

@dataclass
class NormalizedEvent:
    """Normalized canonical event representation for Agentic OS channel ingestion."""
    event_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    channel: str = "generic"  # 'whatsapp', 'webhook', 'cli', 'mobile_app'
    source_identity: str = ""  # e.g. "+5511999999999", "github:user", "cli:operator"
    event_type: str = "user_message"  # 'user_message', 'approval_decision', 'ci_trigger', etc.
    raw_payload: Dict[str, Any] = field(default_factory=dict)
    content: str = ""
    project_id: Optional[str] = None
    task_id: Optional[str] = None
    command: Optional[str] = None  # e.g. 'APPROVE', 'REJECT', 'STATUS', 'TRIGGER'
    command_args: List[str] = field(default_factory=list)
    is_untrusted: bool = True  # GOV-013 marker
    sanitized_content: str = ""
    idempotency_key: str = ""
    timestamp: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    metadata: Dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        # Enforce sanitization & quarantine on creation
        if not self.sanitized_content and self.content:
            self.sanitized_content = sanitize_and_quarantine(self.content)

        # Generate deterministic idempotency key if empty
        if not self.idempotency_key:
            hasher = hashlib.sha256()
            hasher.update(f"{self.channel}:{self.source_identity}:{self.content}:{self.timestamp.isoformat()}".encode("utf-8"))
            self.idempotency_key = f"{self.channel}:{hasher.hexdigest()[:24]}"

    def to_dict(self) -> Dict[str, Any]:
        return {
            "event_id": self.event_id,
            "channel": self.channel,
            "source_identity": self.source_identity,
            "event_type": self.event_type,
            "raw_payload": self.raw_payload,
            "content": self.content,
            "project_id": self.project_id,
            "task_id": self.task_id,
            "command": self.command,
            "command_args": self.command_args,
            "is_untrusted": self.is_untrusted,
            "sanitized_content": self.sanitized_content,
            "idempotency_key": self.idempotency_key,
            "timestamp": self.timestamp.isoformat(),
            "metadata": self.metadata,
        }


# ==============================================================================
# Base Channel Adapter Protocol
# ==============================================================================

class ChannelAdapter(abc.ABC):
    """Abstract base class for all communication channel adapters."""

    def __init__(self, name: str, channel_type: str) -> None:
        self.name = name
        self.channel_type = channel_type

    @abc.abstractmethod
    def normalize(self, raw_payload: Any) -> Optional[NormalizedEvent]:
        """Convert a channel-specific raw payload into a canonical NormalizedEvent."""
        pass

    @abc.abstractmethod
    def ack(self, event_id: str) -> bool:
        """Acknowledge receipt and successful processing of an incoming event."""
        pass

    @abc.abstractmethod
    def poll(self) -> List[NormalizedEvent]:
        """Poll channel for pending events (if pull-based). Default empty for push webhooks."""
        return []

    @abc.abstractmethod
    def send_notification(
        self,
        destination: str,
        message: str,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> bool:
        """Deliver a notification or HITL request to the target destination."""
        pass
