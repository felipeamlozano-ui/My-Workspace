"""
core/agentos_core/channels/webhook.py — Generic & CI Webhook Channel Adapter.

Conforms to:
- P1-P10 Constitutional Guidelines (vault/agent.md)
- GOV-013: Tratamento de Entrada Não Confiável (<untrusted_input>, 24KB limit)
- Etapa 21: Channel Ingestion Architecture
"""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Optional, Tuple, Union

from agentos_core.channels.base import (
    ChannelAdapter,
    NormalizedEvent,
    minimize_payload,
    sanitize_and_quarantine,
)

logger = logging.getLogger("agentos.channels.webhook")


def verify_github_signature(secret: str, raw_body: bytes, signature_header: str) -> bool:
    """Verify GitHub HMAC-SHA256 signature in X-Hub-Signature-256 header."""
    if not signature_header or not secret:
        return False
    parts = signature_header.split("sha256=", 1)
    if len(parts) != 2:
        return False
    expected_hex = parts[1].strip()
    mac = hmac.new(secret.encode("utf-8"), raw_body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(mac, expected_hex)


class WebhookChannelAdapter(ChannelAdapter):
    """Channel Adapter for manual dispatches, GitHub/GitLab webhooks, and CI events."""

    def __init__(
        self,
        secret: Optional[str] = None,
        bearer_token: Optional[str] = None,
    ) -> None:
        super().__init__(name="ci_webhook", channel_type="webhook")
        self.secret = secret
        self.bearer_token = bearer_token
        self._acked_events: set = set()

    def verify_request(
        self,
        headers: Dict[str, str],
        body: bytes,
    ) -> bool:
        """Verify webhook authenticity via GitHub signature or Bearer token."""
        # Case-insensitive header dictionary
        norm_headers = {k.lower(): v for k, v in headers.items()}

        # 1. Bearer Token Check
        auth_header = norm_headers.get("authorization", "")
        if self.bearer_token and auth_header.startswith("Bearer "):
            token = auth_header.split("Bearer ", 1)[1].strip()
            if hmac.compare_digest(token, self.bearer_token):
                return True

        # 2. GitHub HMAC-SHA256 Signature
        gh_sig = norm_headers.get("x-hub-signature-256", "")
        if self.secret and gh_sig:
            return verify_github_signature(self.secret, body, gh_sig)

        # 3. Custom X-AgentOS-Secret Header
        custom_secret = norm_headers.get("x-agentos-secret", "")
        if self.secret and custom_secret:
            return hmac.compare_digest(custom_secret, self.secret)

        # If no secret configured, open/testing mode
        if not self.secret and not self.bearer_token:
            return True

        return False

    def normalize(self, raw_payload: Any) -> Optional[NormalizedEvent]:
        """Convert raw webhook payload (dict or parsed JSON) into NormalizedEvent."""
        if not isinstance(raw_payload, dict):
            return None

        # Check for GitHub-style webhook payload
        is_github = "repository" in raw_payload or "head_commit" in raw_payload
        headers: Dict[str, Any] = raw_payload.get("__headers__", {})
        payload = raw_payload.get("__body__", raw_payload)
        if not isinstance(payload, dict):
            return None

        event_type = "webhook_trigger"
        project_id: Optional[str] = None
        task_id: Optional[str] = None
        source_identity = "webhook:anonymous"
        content_lines: List[str] = []

        if is_github:
            repo_data = payload.get("repository", {})
            repo_name = repo_data.get("name", "unknown")
            project_id = repo_name.lower()
            sender = payload.get("sender", {}).get("login", "github_actor")
            source_identity = f"github:{sender}"

            if "ref" in payload and "commits" in payload:
                # Push event
                event_type = "ci_push"
                ref = payload.get("ref", "")
                commits = payload.get("commits", [])
                content_lines.append(f"GitHub Push to {ref} by {sender}")
                for c in commits[:5]:
                    content_lines.append(f"- {c.get('message', '')} ({c.get('id', '')[:7]})")
            elif "pull_request" in payload:
                # PR event
                event_type = "ci_pull_request"
                pr = payload.get("pull_request", {})
                action = payload.get("action", "")
                pr_title = pr.get("title", "")
                pr_num = pr.get("number", "")
                content_lines.append(f"GitHub PR #{pr_num} {action}: {pr_title}")
            elif "workflow_dispatch" in payload or "inputs" in payload:
                # Manual workflow dispatch
                event_type = "ci_dispatch"
                inputs = payload.get("inputs", {})
                content_lines.append(f"GitHub Workflow Dispatch: {json.dumps(inputs)}")
        else:
            # Manual / generic webhook format
            project_id = payload.get("project_id") or payload.get("project")
            task_id = payload.get("task_id")
            source_identity = payload.get("sender") or payload.get("source") or "webhook:api"
            title = payload.get("title") or payload.get("action") or "Manual Webhook Trigger"
            prompt = payload.get("prompt") or payload.get("description") or ""
            content_lines.append(f"{title}\n{prompt}".strip())

        content = "\n".join(content_lines).strip()
        if not content:
            content = json.dumps(payload, ensure_ascii=False)

        # Idempotency key from delivery ID or payload hash
        delivery_id = headers.get("x-github-delivery") or payload.get("idempotency_key")
        if not delivery_id:
            h = hashlib.sha256(json.dumps(payload, sort_keys=True).encode("utf-8")).hexdigest()
            idempotency_key = f"webhook:{h[:24]}"
        else:
            idempotency_key = f"webhook:{delivery_id}"

        # Minimize payload
        minimized = minimize_payload(payload)

        # Sanitize and quarantine content (GOV-013)
        sanitized = sanitize_and_quarantine(content, tag="untrusted_webhook_payload")

        return NormalizedEvent(
            channel="webhook",
            source_identity=source_identity,
            event_type=event_type,
            raw_payload=minimized,
            content=content,
            project_id=project_id,
            task_id=task_id,
            is_untrusted=True,
            sanitized_content=sanitized,
            idempotency_key=idempotency_key,
            metadata={"headers": headers, "is_github": is_github},
        )

    def ack(self, event_id: str) -> bool:
        self._acked_events.add(event_id)
        return True

    def poll(self) -> List[NormalizedEvent]:
        return []

    def send_notification(
        self,
        destination: str,
        message: str,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> bool:
        """Webhooks are primarily ingress; outbound notifications can be dispatched to callback URLs."""
        logger.info("Webhook outbound notification to %s: %s", destination, message[:60])
        return True
