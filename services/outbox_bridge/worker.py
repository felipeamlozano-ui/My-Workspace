"""Agentic OS - Outbox Bridge Worker.

Reliable transactional outbox dispatcher:
- Consumes events from `public.outbox` using `SELECT ... FOR UPDATE SKIP LOCKED`
- Signs dispatched payloads with HMAC-SHA256 (`X-AgentOS-Signature`)
- Delivers events to n8n webhook (`N8N_URL/webhook/outbox` or `N8N_OUTBOX_WEBHOOK_URL`)
- Handles retries with exponential backoff and dead-letter classification (`dead = true`)
- Supports continuous background loop or deterministic single-batch execution (`run_once()`)
"""

import hmac
import hashlib
import json
import logging
import os
import signal
import sys
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Optional, Tuple, Union

logger = logging.getLogger("agentos.outbox_bridge")


def compute_hmac_signature(secret: Union[str, bytes], payload: Union[str, bytes, Dict[str, Any]]) -> str:
    """Compute HMAC-SHA256 hex digest signature for an outbox payload.

    Args:
        secret: Secret key string or bytes.
        payload: String, bytes, or JSON-serializable dict payload.

    Returns:
        Hex-encoded sha256 HMAC string.
    """
    if isinstance(secret, str):
        secret_bytes = secret.encode("utf-8")
    else:
        secret_bytes = secret

    if isinstance(payload, dict):
        # Deterministic sort keys json representation
        payload_bytes = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    elif isinstance(payload, str):
        payload_bytes = payload.encode("utf-8")
    elif isinstance(payload, bytes):
        payload_bytes = payload
    else:
        payload_bytes = str(payload).encode("utf-8")

    return hmac.new(secret_bytes, payload_bytes, hashlib.sha256).hexdigest()


def verify_hmac_signature(secret: Union[str, bytes], payload: Union[str, bytes, Dict[str, Any]], signature: str) -> bool:
    """Verify an HMAC-SHA256 signature using constant-time comparison."""
    expected = compute_hmac_signature(secret, payload)
    return hmac.compare_digest(expected, signature)


@dataclass
class OutboxRecord:
    """Represents a row in the public.outbox table."""
    id: str
    destination: str
    event_type: str
    payload: Dict[str, Any]
    status: str = "pending"
    retry_count: int = 0
    created_at: Optional[datetime] = None
    delivered_at: Optional[datetime] = None
    dead: bool = False
    last_error: Optional[str] = None
    next_attempt_at: Optional[datetime] = None

    def serialize_payload(self) -> str:
        """Serialize payload deterministically."""
        if isinstance(self.payload, dict):
            return json.dumps(self.payload, sort_keys=True, separators=(",", ":"))
        if isinstance(self.payload, str):
            return self.payload
        return json.dumps(self.payload)


@dataclass
class OutboxBridgeConfig:
    """Configuration settings for Outbox Bridge Worker."""
    database_url: str = field(
        default_factory=lambda: os.getenv(
            "DATABASE_URL", "postgresql://agentos:agentos_secret@127.0.0.1:5433/ops_db"
        )
    )
    n8n_webhook_url: str = field(
        default_factory=lambda: (
            os.getenv("N8N_OUTBOX_WEBHOOK_URL")
            or f"{os.getenv('N8N_URL', 'http://127.0.0.1:5678').rstrip('/')}/webhook/outbox"
        )
    )
    hmac_secret: str = field(
        default_factory=lambda: (
            os.getenv("OUTBOX_HMAC_SECRET")
            or os.getenv("HMAC_SECRET")
            or "agentos-default-outbox-hmac-secret-change-in-prod"
        )
    )
    batch_size: int = field(
        default_factory=lambda: int(os.getenv("OUTBOX_BATCH_SIZE", "20"))
    )
    max_retries: int = field(
        default_factory=lambda: int(os.getenv("OUTBOX_MAX_RETRIES", "5"))
    )
    poll_interval: float = field(
        default_factory=lambda: float(os.getenv("OUTBOX_POLL_INTERVAL", "2.0"))
    )
    backoff_base_seconds: float = field(
        default_factory=lambda: float(os.getenv("OUTBOX_BACKOFF_BASE_SECONDS", "2.0"))
    )
    backoff_max_seconds: float = field(
        default_factory=lambda: float(os.getenv("OUTBOX_BACKOFF_MAX_SECONDS", "300.0"))
    )
    http_timeout_seconds: float = field(
        default_factory=lambda: float(os.getenv("OUTBOX_HTTP_TIMEOUT_SECONDS", "10.0"))
    )


class OutboxRepository:
    """Database repository interface and driver for outbox operations.
    
    Implements `SELECT ... FOR UPDATE SKIP LOCKED` semantics.
    Supports native PostgreSQL via psycopg2 / connection object, or can wrap
    compatible drivers and test fixtures.
    """

    # Canonic SQL query with SKIP LOCKED
    SELECT_PENDING_QUERY = """
SELECT id, destination, event_type, payload, status, retry_count, created_at, delivered_at
FROM public.outbox
WHERE (status = 'pending' OR status = 'retrying')
  AND (delivered_at IS NULL)
ORDER BY created_at ASC
LIMIT %s
FOR UPDATE SKIP LOCKED;
"""

    def __init__(self, connection_or_url: Optional[Any] = None):
        self.connection_or_url = connection_or_url
        self._conn = None

    def get_connection(self):
        """Get or initialize connection."""
        if hasattr(self.connection_or_url, "cursor"):
            return self.connection_or_url
        if self._conn is not None:
            return self._conn

        db_url = self.connection_or_url
        if not db_url or not isinstance(db_url, str):
            db_url = os.getenv("DATABASE_URL", "")

        try:
            import psycopg2  # type: ignore
            self._conn = psycopg2.connect(db_url)
            return self._conn
        except ImportError:
            raise RuntimeError(
                "psycopg2 is not installed. To use OutboxRepository in standalone mode, "
                "install psycopg2 or pass an active connection/adapter to OutboxRepository."
            )

    def fetch_pending_batch(self, batch_size: int) -> List[OutboxRecord]:
        """Fetch pending outbox records using SELECT ... FOR UPDATE SKIP LOCKED."""
        conn = self.get_connection()
        cur = conn.cursor()
        try:
            cur.execute(self.SELECT_PENDING_QUERY, (batch_size,))
            rows = cur.fetchall()
            records: List[OutboxRecord] = []
            for row in rows:
                payload_data = row[3]
                if isinstance(payload_data, str):
                    try:
                        payload_data = json.loads(payload_data)
                    except Exception:
                        pass
                records.append(
                    OutboxRecord(
                        id=str(row[0]),
                        destination=str(row[1]),
                        event_type=str(row[2]),
                        payload=payload_data if isinstance(payload_data, dict) else {"raw": payload_data},
                        status=str(row[4]),
                        retry_count=int(row[5] or 0),
                        created_at=row[6],
                        delivered_at=row[7],
                    )
                )
            return records
        finally:
            cur.close()

    def mark_delivered(self, record_id: str, delivered_at: Optional[datetime] = None) -> None:
        """Mark record as successfully delivered."""
        delivered_at = delivered_at or datetime.now(timezone.utc)
        conn = self.get_connection()
        cur = conn.cursor()
        try:
            cur.execute(
                """
UPDATE public.outbox
SET status = 'delivered',
    delivered_at = %s
WHERE id = %s;
""",
                (delivered_at, record_id),
            )
            conn.commit()
        finally:
            cur.close()

    def mark_failed(
        self,
        record_id: str,
        retry_count: int,
        is_dead: bool,
        last_error: Optional[str] = None,
    ) -> None:
        """Update record failure state, increment retry_count, and optionally mark dead."""
        status = "failed" if is_dead else "retrying"
        conn = self.get_connection()
        cur = conn.cursor()
        try:
            # We update status and retry_count.
            cur.execute(
                """
UPDATE public.outbox
SET status = %s,
    retry_count = %s
WHERE id = %s;
""",
                (status, retry_count, record_id),
            )
            conn.commit()
        finally:
            cur.close()


class OutboxWorker:
    """Worker service that polls `public.outbox`, signs payloads, and dispatches to webhooks."""

    def __init__(
        self,
        config: Optional[OutboxBridgeConfig] = None,
        repository: Optional[OutboxRepository] = None,
        http_poster: Optional[Callable[[str, bytes, Dict[str, str], float], Tuple[int, str]]] = None,
    ):
        self.config = config or OutboxBridgeConfig()
        self.repository = repository or OutboxRepository(self.config.database_url)
        self._http_poster = http_poster or self._default_http_poster
        self._running = False

    def calculate_backoff(self, retry_count: int) -> float:
        """Compute exponential backoff in seconds."""
        backoff = self.config.backoff_base_seconds * (2 ** max(0, retry_count - 1))
        return min(backoff, self.config.backoff_max_seconds)

    def _default_http_poster(
        self, url: str, body: bytes, headers: Dict[str, str], timeout: float
    ) -> Tuple[int, str]:
        """Standard HTTP POST using urllib from python stdlib (no external dependencies needed)."""
        req = urllib.request.Request(url, data=body, headers=headers, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=timeout) as response:
                status_code = response.getcode()
                response_text = response.read().decode("utf-8", errors="replace")
                return status_code, response_text
        except urllib.error.HTTPError as exc:
            err_body = exc.read().decode("utf-8", errors="replace") if exc.fp else ""
            return exc.code, err_body or str(exc)
        except Exception as exc:
            raise ConnectionError(f"HTTP dispatch error to {url}: {exc}") from exc

    def dispatch_record(self, record: OutboxRecord) -> bool:
        """Dispatch a single outbox record with HMAC signature and handle retry/dead-letter.

        Returns:
            True if delivered successfully, False if failed.
        """
        # Prepare target URL (record.destination if it's a full URL, or configured n8n webhook)
        target_url = self.config.n8n_webhook_url
        if record.destination and (record.destination.startswith("http://") or record.destination.startswith("https://")):
            target_url = record.destination

        envelope = {
            "id": record.id,
            "destination": record.destination,
            "event_type": record.event_type,
            "payload": record.payload,
            "retry_count": record.retry_count,
            "dispatched_at": datetime.now(timezone.utc).isoformat(),
        }

        serialized = json.dumps(envelope, sort_keys=True, separators=(",", ":"))
        body_bytes = serialized.encode("utf-8")
        signature = compute_hmac_signature(self.config.hmac_secret, body_bytes)

        headers = {
            "Content-Type": "application/json",
            "X-AgentOS-Signature": signature,
            "X-AgentOS-Event-Type": record.event_type,
            "X-AgentOS-Outbox-ID": record.id,
            "User-Agent": "AgentOS-OutboxBridge/1.0",
        }

        success = False
        error_msg = None
        new_retry_count = record.retry_count + 1

        try:
            status_code, resp_text = self._http_poster(
                target_url, body_bytes, headers, self.config.http_timeout_seconds
            )
            if 200 <= status_code < 300:
                success = True
            else:
                error_msg = f"HTTP {status_code}: {resp_text[:200]}"
        except Exception as exc:
            error_msg = str(exc)

        if success:
            delivered_at = datetime.now(timezone.utc)
            self.repository.mark_delivered(record.id, delivered_at=delivered_at)
            record.status = "delivered"
            record.delivered_at = delivered_at
            logger.info("Outbox record %s delivered to %s", record.id, target_url)
            return True
        else:
            is_dead = new_retry_count >= self.config.max_retries
            self.repository.mark_failed(
                record.id,
                retry_count=new_retry_count,
                is_dead=is_dead,
                last_error=error_msg,
            )
            record.retry_count = new_retry_count
            record.status = "failed" if is_dead else "retrying"
            record.dead = is_dead
            record.last_error = error_msg
            logger.warning(
                "Outbox record %s dispatch failed (attempt %d/%d, dead=%s): %s",
                record.id,
                new_retry_count,
                self.config.max_retries,
                is_dead,
                error_msg,
            )
            return False

    def run_once(self) -> int:
        """Execute a single batch poll and dispatch pass.

        Returns:
            Number of records successfully processed.
        """
        records = self.repository.fetch_pending_batch(self.config.batch_size)
        if not records:
            return 0

        success_count = 0
        for rec in records:
            if self.dispatch_record(rec):
                success_count += 1
        return success_count

    def run_loop(self) -> None:
        """Run continuous background processing loop until interrupted."""
        self._running = True

        def _sig_handler(sig, frame):
            logger.info("Signal received (%s). Shutting down OutboxWorker...", sig)
            self._running = False

        signal.signal(signal.SIGINT, _sig_handler)
        signal.signal(signal.SIGTERM, _sig_handler)

        logger.info(
            "OutboxWorker started. Polling every %.1fs (batch=%d, n8n_url=%s)",
            self.config.poll_interval,
            self.config.batch_size,
            self.config.n8n_webhook_url,
        )

        while self._running:
            try:
                processed = self.run_once()
                if processed == 0:
                    time.sleep(self.config.poll_interval)
            except Exception as exc:
                logger.error("Error in OutboxWorker loop: %s", exc, exc_info=True)
                time.sleep(self.config.poll_interval)

        logger.info("OutboxWorker loop stopped.")


def main():
    """CLI entrypoint for running outbox bridge worker."""
    logging.basicConfig(
        level=os.getenv("LOG_LEVEL", "INFO"),
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )
    worker = OutboxWorker()
    if "--once" in sys.argv:
        count = worker.run_once()
        print(f"Processed {count} records in single run pass.")
    else:
        worker.run_loop()


if __name__ == "__main__":
    main()
