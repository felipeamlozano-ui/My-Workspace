"""
core/agentos_core/channels/waha.py — WhatsApp HTTP API (WAHA NOWEB Engine) Channel Adapter.

Conforms to:
- ADR-004: Emulação de WhatsApp via WAHA (Engine NOWEB/Baileys)
- GOV-009: Anti-Replay e Códigos Curtos de Aprovação Humana (HITL)
- GOV-013: Tratamento de Entrada Não Confiável (<untrusted_input>, 24KB limit)
"""

from __future__ import annotations

import enum
import json
import logging
import re
import urllib.error
import urllib.request
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Optional, Tuple, Union

from agentos_core.channels.base import (
    MAX_PAYLOAD_BYTES,
    ChannelAdapter,
    NormalizedEvent,
    minimize_payload,
    sanitize_and_quarantine,
)

logger = logging.getLogger("agentos.channels.waha")


class WahaSessionStatus(str, enum.Enum):
    """WAHA session status states per ADR-004."""
    STOPPED = "STOPPED"
    STARTING = "STARTING"
    SCAN_QR_CODE = "SCAN_QR_CODE"
    WORKING = "WORKING"
    FAILED = "FAILED"


# Regex for parsing HITL Short Codes in WhatsApp responses
RE_APPROVE = re.compile(
    r"^\s*(?:APPROVE|APROVAR|SIM|CONFIRMAR|OK)\s+([A-Za-z0-9_\-]{4,64})\b",
    re.IGNORECASE,
)
RE_REJECT = re.compile(
    r"^\s*(?:REJECT|RECUSAR|NAO|NÃO|CANCELAR)\s+([A-Za-z0-9_\-]{4,64})\b",
    re.IGNORECASE,
)
RE_STATUS = re.compile(
    r"^\s*(?:STATUS|TAREFA|TASK)\s+([A-Za-z0-9_\-]{4,64})\b",
    re.IGNORECASE,
)
RE_HELP = re.compile(
    r"^\s*(?:HELP|AJUDA|INFO|\?)\s*$",
    re.IGNORECASE,
)


class WahaChannelAdapter(ChannelAdapter):
    """WhatsApp Channel Adapter communicating via WAHA (NOWEB engine) local HTTP API."""

    def __init__(
        self,
        base_url: str = "http://127.0.0.1:3000",
        session_name: str = "default",
        api_key: Optional[str] = None,
        http_client: Optional[Callable[..., Any]] = None,
    ) -> None:
        super().__init__(name="waha_whatsapp", channel_type="whatsapp")
        self.base_url = base_url.rstrip("/")
        self.session_name = session_name
        self.api_key = api_key
        self._http_client = http_client
        self._acked_events: set = set()
        self._session_cache: Dict[str, Any] = {"status": WahaSessionStatus.WORKING.value}

    # --------------------------------------------------------------------------
    # 1. Session & QR-Code Management (ADR-004)
    # --------------------------------------------------------------------------

    def get_session_status(self, session_name: Optional[str] = None) -> WahaSessionStatus:
        """Query current session status from WAHA HTTP API."""
        sname = session_name or self.session_name
        endpoint = f"{self.base_url}/api/sessions/{sname}"

        resp = self._request("GET", endpoint)
        if resp and isinstance(resp, dict):
            status_str = resp.get("status", "STOPPED").upper()
            try:
                status = WahaSessionStatus(status_str)
            except ValueError:
                status = WahaSessionStatus.FAILED
            self._session_cache["status"] = status.value
            return status

        # Fallback to cached or STOPPED if network error
        return WahaSessionStatus(self._session_cache.get("status", WahaSessionStatus.STOPPED.value))

    def get_qr_code(self, session_name: Optional[str] = None) -> Optional[Dict[str, Any]]:
        """Retrieve QR code data when session is in SCAN_QR_CODE state."""
        sname = session_name or self.session_name
        endpoint = f"{self.base_url}/api/sessions/{sname}/auth/qr"
        resp = self._request("GET", endpoint)
        if resp and isinstance(resp, dict):
            return resp
        return None

    def start_session(self, session_name: Optional[str] = None) -> bool:
        """Start or restart a WAHA session."""
        sname = session_name or self.session_name
        endpoint = f"{self.base_url}/api/sessions/{sname}/start"
        resp = self._request("POST", endpoint, body={})
        return bool(resp and resp.get("name") == sname)

    def stop_session(self, session_name: Optional[str] = None) -> bool:
        """Stop a WAHA session."""
        sname = session_name or self.session_name
        endpoint = f"{self.base_url}/api/sessions/{sname}/stop"
        resp = self._request("POST", endpoint, body={})
        return bool(resp)

    # --------------------------------------------------------------------------
    # 2. Webhook Normalization & Short Code Parsing (GOV-009 & GOV-013)
    # --------------------------------------------------------------------------

    def normalize(self, raw_payload: Any) -> Optional[NormalizedEvent]:
        """Normalize incoming WAHA webhook into canonical NormalizedEvent."""
        if not isinstance(raw_payload, dict):
            return None

        event_name = raw_payload.get("event", "message")
        payload = raw_payload.get("payload", raw_payload)

        # Handle session.status change events
        if event_name in ("session.status", "session.update"):
            new_status = payload.get("status", "").upper()
            if new_status:
                self._session_cache["status"] = new_status
            return None

        # Ignore outgoing messages sent by the bot itself
        if payload.get("fromMe") is True:
            return None

        # Extract message metadata
        message_id = str(payload.get("id") or payload.get("messageId") or "")
        from_id = str(payload.get("from") or payload.get("participant") or payload.get("chatId") or "")
        body_text = str(payload.get("body") or payload.get("text") or "").strip()

        if not body_text:
            return None

        # Apply data minimization
        minimized = minimize_payload(
            payload,
            drop_keys=["media", "rawStream", "vCards", "tokens", "sessionTokens"],
        )

        # Parse HITL Short Codes and Commands
        command: Optional[str] = None
        command_args: List[str] = []
        event_type = "user_message"
        task_id: Optional[str] = None

        approve_match = RE_APPROVE.match(body_text)
        reject_match = RE_REJECT.match(body_text)
        status_match = RE_STATUS.match(body_text)
        help_match = RE_HELP.match(body_text)

        if approve_match:
            command = "APPROVE"
            short_code = approve_match.group(1).strip()
            command_args = [short_code]
            event_type = "approval_decision"
        elif reject_match:
            command = "REJECT"
            short_code = reject_match.group(1).strip()
            command_args = [short_code]
            event_type = "approval_decision"
        elif status_match:
            command = "STATUS"
            task_id = status_match.group(1).strip()
            command_args = [task_id]
            event_type = "status_query"
        elif help_match:
            command = "HELP"
            event_type = "help_query"

        # Unique deterministic idempotency key for this message
        idempotency_key = f"waha:{self.session_name}:{message_id}" if message_id else ""

        # Construct sanitized content with quarantine tag (GOV-013)
        sanitized = sanitize_and_quarantine(body_text, tag="untrusted_whatsapp_message")

        return NormalizedEvent(
            channel="whatsapp",
            source_identity=from_id,
            event_type=event_type,
            raw_payload=minimized,
            content=body_text,
            task_id=task_id,
            command=command,
            command_args=command_args,
            is_untrusted=True,
            sanitized_content=sanitized,
            idempotency_key=idempotency_key,
            metadata={
                "session": self.session_name,
                "message_id": message_id,
                "waha_event": event_name,
            },
        )

    def ack(self, event_id: str) -> bool:
        """Mark event as acknowledged."""
        self._acked_events.add(event_id)
        return True

    def poll(self) -> List[NormalizedEvent]:
        """WAHA is primarily a push webhook channel. Returns empty on poll."""
        return []

    # --------------------------------------------------------------------------
    # 3. Notification & Approval Request Formatting
    # --------------------------------------------------------------------------

    def format_approval_request(
        self,
        task_id: str,
        short_code: str,
        summary: str,
        expires_minutes: int = 15,
        project: Optional[str] = None,
    ) -> str:
        """Format a structured HITL authorization request for WhatsApp."""
        project_line = f"📁 *Projeto:* `{project}`\n" if project else ""
        return (
            f"🚨 *AGENTIC OS — AUTORIZAÇÃO HITL NECESSÁRIA*\n"
            f"────────────────────────────\n"
            f"{project_line}"
            f"🆔 *Tarefa:* `{task_id}`\n"
            f"📝 *Resumo:* {summary}\n\n"
            f"🔑 *Código de Aprovação:* `{short_code}`\n"
            f"⏰ *Validade:* {expires_minutes} minutos (Uso único)\n"
            f"────────────────────────────\n"
            f"Para aprovar a execução, responda com:\n"
            f"👉 *APPROVE {short_code}*\n\n"
            f"Para rejeitar:\n"
            f"👉 *REJECT {short_code}*"
        )

    def format_task_status_notification(
        self,
        task_id: str,
        status: str,
        title: Optional[str] = None,
        details: Optional[str] = None,
        project: Optional[str] = None,
    ) -> str:
        """Format a task execution status notification for WhatsApp."""
        icons = {
            "completed": "✅",
            "failed": "❌",
            "executing": "⚙️",
            "awaiting_approval": "⏳",
            "approved": "🛡️",
        }
        icon = icons.get(status.lower(), "ℹ️")
        project_header = f"[{project}] " if project else ""
        title_str = f"*{title}*\n" if title else ""
        details_str = f"\n📌 *Detalhes:* {details}" if details else ""

        return (
            f"{icon} *AGENTIC OS* | {project_header}Status da Tarefa\n"
            f"────────────────────────────\n"
            f"{title_str}"
            f"🆔 *ID:* `{task_id}`\n"
            f"📊 *Estado:* `{status.upper()}`"
            f"{details_str}"
        )

    def send_notification(
        self,
        destination: str,
        message: str,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> bool:
        """Send a WhatsApp text message via WAHA API."""
        return self.send_message(chat_id=destination, text=message)

    def send_message(
        self,
        chat_id: str,
        text: str,
        session_name: Optional[str] = None,
    ) -> bool:
        """Deliver text message to target WhatsApp phone number / chatId."""
        sname = session_name or self.session_name
        endpoint = f"{self.base_url}/api/sendText"
        body = {
            "session": sname,
            "chatId": chat_id if "@" in chat_id else f"{chat_id}@c.us",
            "text": text,
        }

        resp = self._request("POST", endpoint, body=body)
        return bool(resp and (resp.get("id") or resp.get("status") == "success"))

    # --------------------------------------------------------------------------
    # 4. HTTP Transport Helper
    # --------------------------------------------------------------------------

    def _request(
        self,
        method: str,
        url: str,
        body: Optional[Dict[str, Any]] = None,
        timeout: float = 5.0,
    ) -> Optional[Dict[str, Any]]:
        """Execute HTTP request with custom client or urllib fallback."""
        if self._http_client is not None:
            return self._http_client(method, url, body)

        headers = {
            "Content-Type": "application/json",
            "User-Agent": "AgenticOS-WahaAdapter/1.0",
        }
        if self.api_key:
            headers["X-Api-Key"] = self.api_key

        data = json.dumps(body).encode("utf-8") if body is not None else None
        req = urllib.request.Request(url, data=data, headers=headers, method=method)

        try:
            with urllib.request.urlopen(req, timeout=timeout) as response:
                content = response.read().decode("utf-8")
                return json.loads(content) if content else {}
        except Exception as e:
            logger.warning("WAHA request failed to %s: %s", url, e)
            return None
