"""
core/agentos_core/approvals/broker.py — HITL Approval Broker for Agentic OS.

Conforms to:
- P1-P10 Constitutional Guidelines (vault/agent.md)
- ADR-006: Portão de Aprovação Humana (HITL) Criptografado com Ed25519
- GOV-006: Trava HITL de Escrita em Repositórios (plan_hash + Ed25519 signature)
- GOV-009: Anti-Replay e Expiração de Desafios HITL (15-min TTL, 3 strikes, single use)
- Integration with Supabase tables: public.plans, public.approval_challenges, public.approvals
"""

from __future__ import annotations

import base64
import datetime
import json
import logging
import os
import secrets
import threading
import uuid
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple, Union

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from agentos_core.approvals.plan_hash import compute_plan_hash, verify_plan_hash

logger = logging.getLogger("agentos.approvals.broker")

REPO_ROOT = Path(__file__).resolve().parent.parent.parent.parent
DEFAULT_PUBLIC_KEY_PATH = REPO_ROOT / "keys" / "approval_broker.pub"
DEFAULT_PRIVATE_KEY_PATH = REPO_ROOT / "keys" / "approval_broker.pem"


# ==============================================================================
# Domain Models (Supabase Relational Mapping)
# ==============================================================================

@dataclass
class PlanRecord:
    """Represents a row in public.plans table."""
    id: str = field(default_factory=lambda: str(uuid.uuid4()))
    task_id: str = ""
    plan_hash: str = ""
    findings_consulted: List[str] = field(default_factory=list)
    raw_content: str = ""
    created_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "task_id": self.task_id,
            "plan_hash": self.plan_hash,
            "findings_consulted": self.findings_consulted,
            "raw_content": self.raw_content,
            "created_at": self.created_at.isoformat() if self.created_at else None,
        }


@dataclass
class ChallengeRecord:
    """Represents a row in public.approval_challenges table."""
    id: str = field(default_factory=lambda: str(uuid.uuid4()))
    plan_id: str = ""
    challenge_token: str = field(default_factory=lambda: secrets.token_hex(16))  # 128-bit hex token
    attempts: int = 0
    max_attempts: int = 3
    expires_at: datetime = field(
        default_factory=lambda: datetime.now(timezone.utc) + timedelta(minutes=15)
    )
    status: str = "active"  # 'active', 'verified', 'expired', 'locked'
    created_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))

    def is_expired(self, current_time: Optional[datetime] = None) -> bool:
        now = current_time or datetime.now(timezone.utc)
        return self.expires_at <= now

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "plan_id": self.plan_id,
            "challenge_token": self.challenge_token,
            "attempts": self.attempts,
            "max_attempts": self.max_attempts,
            "expires_at": self.expires_at.isoformat() if self.expires_at else None,
            "status": self.status,
            "created_at": self.created_at.isoformat() if self.created_at else None,
        }


@dataclass
class ApprovalRecord:
    """Represents a row in public.approvals table."""
    id: str = field(default_factory=lambda: str(uuid.uuid4()))
    plan_id: str = ""
    approved_by: str = "hitl_verifier"
    signature: str = ""
    status: str = "approved"  # 'pending', 'approved', 'rejected', 'expired'
    approved_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "plan_id": self.plan_id,
            "approved_by": self.approved_by,
            "signature": self.signature,
            "status": self.status,
            "approved_at": self.approved_at.isoformat() if self.approved_at else None,
        }


@dataclass
class VerificationResult:
    """Result payload of an approval verification request."""
    success: bool
    code: str
    message: str
    plan_id: Optional[str] = None
    task_id: Optional[str] = None
    plan_hash: Optional[str] = None
    attempts: int = 0
    max_attempts: int = 3
    approval_id: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "success": self.success,
            "code": self.code,
            "message": self.message,
            "plan_id": self.plan_id,
            "task_id": self.task_id,
            "plan_hash": self.plan_hash,
            "attempts": self.attempts,
            "max_attempts": self.max_attempts,
            "approval_id": self.approval_id,
        }


# ==============================================================================
# ADR-006 Message Format & Cryptographic Utilities
# ==============================================================================

def format_approval_message(
    task_id: str,
    plan_hash: str,
    challenge_token: str,
    decision: str = "approved",
) -> bytes:
    """Construct canonical Ed25519 approval binding payload according to ADR-006.
    
    Format: "agentos.approval.v2\\n" + task_id + plan_hash + short_code + decision
    """
    message_str = f"agentos.approval.v2\n{task_id}{plan_hash}{challenge_token}{decision}"
    return message_str.encode("utf-8")


def load_public_key(
    key_source: Optional[Union[str, bytes, Path, Ed25519PublicKey]] = None,
) -> Ed25519PublicKey:
    """Load an Ed25519 public key from a file path, PEM string, PEM bytes, or return direct instance."""
    if isinstance(key_source, Ed25519PublicKey):
        return key_source

    if key_source is None:
        env_pub = os.getenv("APPROVAL_BROKER_PUBLIC_KEY")
        if env_pub:
            key_source = env_pub
        elif DEFAULT_PUBLIC_KEY_PATH.is_file():
            key_source = DEFAULT_PUBLIC_KEY_PATH
        else:
            raise FileNotFoundError(
                f"Public key not found at {DEFAULT_PUBLIC_KEY_PATH} and APPROVAL_BROKER_PUBLIC_KEY not set"
            )

    if isinstance(key_source, (str, Path)) and os.path.exists(str(key_source)):
        with open(str(key_source), "rb") as f:
            raw_bytes = f.read()
    elif isinstance(key_source, str):
        raw_bytes = key_source.encode("utf-8")
    elif isinstance(key_source, bytes):
        raw_bytes = key_source
    else:
        raise ValueError(f"Invalid public key source: {type(key_source)}")

    return serialization.load_pem_public_key(raw_bytes)


def load_private_key(
    key_source: Optional[Union[str, bytes, Path, Ed25519PrivateKey]] = None,
) -> Ed25519PrivateKey:
    """Load an Ed25519 private key from a file path, PEM string, PEM bytes, or return direct instance."""
    if isinstance(key_source, Ed25519PrivateKey):
        return key_source

    if key_source is None:
        env_priv = os.getenv("APPROVAL_BROKER_PRIVATE_KEY") or os.getenv("APPROVAL_KEY_PEM")
        if env_priv:
            key_source = env_priv
        elif DEFAULT_PRIVATE_KEY_PATH.is_file():
            key_source = DEFAULT_PRIVATE_KEY_PATH
        else:
            raise FileNotFoundError(
                f"Private key not found at {DEFAULT_PRIVATE_KEY_PATH} and APPROVAL_BROKER_PRIVATE_KEY not set"
            )

    if isinstance(key_source, (str, Path)) and os.path.exists(str(key_source)):
        with open(str(key_source), "rb") as f:
            raw_bytes = f.read()
    elif isinstance(key_source, str):
        raw_bytes = key_source.encode("utf-8")
    elif isinstance(key_source, bytes):
        raw_bytes = key_source
    else:
        raise ValueError(f"Invalid private key source: {type(key_source)}")

    return serialization.load_pem_private_key(raw_bytes, password=None)


def generate_key_pair() -> Tuple[Ed25519PrivateKey, Ed25519PublicKey]:
    """Generate a fresh Ed25519 private and public key pair."""
    priv = Ed25519PrivateKey.generate()
    pub = priv.public_key()
    return priv, pub


def sign_message(
    message: Union[bytes, str],
    private_key: Ed25519PrivateKey,
    encoding: str = "hex",
) -> str:
    """Sign a message using an Ed25519 private key and return encoded signature."""
    msg_bytes = message.encode("utf-8") if isinstance(message, str) else message
    sig_bytes = private_key.sign(msg_bytes)
    if encoding == "hex":
        return sig_bytes.hex()
    elif encoding == "base64":
        return base64.b64encode(sig_bytes).decode("ascii")
    elif encoding == "raw":
        return sig_bytes.hex()
    raise ValueError(f"Unsupported signature encoding: {encoding}")


def verify_signature(
    signature: Union[str, bytes],
    message: Union[bytes, str],
    public_key: Ed25519PublicKey,
) -> bool:
    """Verify an Ed25519 signature in constant time.
    
    Accepts signature as 128-char hex string, base64 string, or raw 64 bytes.
    Returns True if valid, False otherwise.
    """
    msg_bytes = message.encode("utf-8") if isinstance(message, str) else message
    sig_bytes: Optional[bytes] = None

    if isinstance(signature, bytes):
        if len(signature) == 64:
            sig_bytes = signature
        else:
            # Try decoding hex bytes or base64 bytes
            try:
                sig_bytes = bytes.fromhex(signature.decode("ascii"))
            except Exception:
                try:
                    sig_bytes = base64.b64decode(signature)
                except Exception:
                    return False
    elif isinstance(signature, str):
        sig_str = signature.strip()
        # 1. Hex representation (64 bytes = 128 hex chars)
        if len(sig_str) == 128:
            try:
                sig_bytes = bytes.fromhex(sig_str)
            except ValueError:
                pass

        # 2. Base64 representation (usually 86-88 chars)
        if sig_bytes is None:
            try:
                decoded = base64.b64decode(sig_str)
                if len(decoded) == 64:
                    sig_bytes = decoded
            except Exception:
                pass

    if sig_bytes is None or len(sig_bytes) != 64:
        return False

    try:
        public_key.verify(sig_bytes, msg_bytes)
        return True
    except InvalidSignature:
        return False
    except Exception as e:
        logger.warning("Unexpected error during signature verification: %s", e)
        return False


# ==============================================================================
# Database Repository Interfaces (Supabase Tables)
# ==============================================================================

class ApprovalRepository:
    """In-memory and SQL-backed repository for plans, approval_challenges, and approvals."""

    def __init__(self, db_connection: Optional[Any] = None) -> None:
        self.db_connection = db_connection
        # In-memory storage structures for offline / zero-cost operation
        self._plans: Dict[str, PlanRecord] = {}
        self._plans_by_task: Dict[str, PlanRecord] = {}
        self._challenges: Dict[str, ChallengeRecord] = {}  # token -> ChallengeRecord
        self._approvals: Dict[str, ApprovalRecord] = {}    # plan_id -> ApprovalRecord

    def insert_plan(self, plan: PlanRecord) -> PlanRecord:
        """Insert plan record into storage."""
        if self.db_connection and hasattr(self.db_connection, "cursor"):
            cur = self.db_connection.cursor()
            query = """
            INSERT INTO public.plans (id, task_id, plan_hash, findings_consulted, raw_content, created_at)
            VALUES (%s, %s, %s, %s, %s, %s)
            ON CONFLICT (id) DO NOTHING;
            """
            cur.execute(
                query,
                (
                    plan.id,
                    plan.task_id,
                    plan.plan_hash,
                    json.dumps(plan.findings_consulted),
                    plan.raw_content,
                    plan.created_at,
                ),
            )
            self.db_connection.commit()

        self._plans[plan.id] = plan
        self._plans_by_task[plan.task_id] = plan
        return plan

    def get_plan(self, plan_id: str) -> Optional[PlanRecord]:
        """Retrieve plan by primary key ID."""
        if self.db_connection and hasattr(self.db_connection, "cursor"):
            cur = self.db_connection.cursor()
            cur.execute(
                "SELECT id, task_id, plan_hash, findings_consulted, raw_content, created_at FROM public.plans WHERE id = %s;",
                (plan_id,),
            )
            row = cur.fetchone()
            if row:
                findings = row[3] if isinstance(row[3], list) else json.loads(row[3])
                return PlanRecord(
                    id=str(row[0]),
                    task_id=str(row[1]),
                    plan_hash=str(row[2]),
                    findings_consulted=findings,
                    raw_content=str(row[4]),
                    created_at=row[5],
                )
        return self._plans.get(plan_id)

    def get_plan_by_task(self, task_id: str) -> Optional[PlanRecord]:
        """Retrieve most recent plan by task ID."""
        if self.db_connection and hasattr(self.db_connection, "cursor"):
            cur = self.db_connection.cursor()
            cur.execute(
                "SELECT id, task_id, plan_hash, findings_consulted, raw_content, created_at FROM public.plans WHERE task_id = %s ORDER BY created_at DESC LIMIT 1;",
                (task_id,),
            )
            row = cur.fetchone()
            if row:
                findings = row[3] if isinstance(row[3], list) else json.loads(row[3])
                return PlanRecord(
                    id=str(row[0]),
                    task_id=str(row[1]),
                    plan_hash=str(row[2]),
                    findings_consulted=findings,
                    raw_content=str(row[4]),
                    created_at=row[5],
                )
        return self._plans_by_task.get(task_id)

    def insert_challenge(self, challenge: ChallengeRecord) -> ChallengeRecord:
        """Insert challenge record into storage."""
        if self.db_connection and hasattr(self.db_connection, "cursor"):
            cur = self.db_connection.cursor()
            query = """
            INSERT INTO public.approval_challenges (id, plan_id, challenge_token, attempts, max_attempts, expires_at, status, created_at)
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
            ON CONFLICT (challenge_token) DO NOTHING;
            """
            cur.execute(
                query,
                (
                    challenge.id,
                    challenge.plan_id,
                    challenge.challenge_token,
                    challenge.attempts,
                    challenge.max_attempts,
                    challenge.expires_at,
                    challenge.status,
                    challenge.created_at,
                ),
            )
            self.db_connection.commit()

        self._challenges[challenge.challenge_token] = challenge
        return challenge

    def get_challenge(self, token: str) -> Optional[ChallengeRecord]:
        """Retrieve challenge by unique token."""
        if self.db_connection and hasattr(self.db_connection, "cursor"):
            cur = self.db_connection.cursor()
            cur.execute(
                "SELECT id, plan_id, challenge_token, attempts, max_attempts, expires_at, status, created_at FROM public.approval_challenges WHERE challenge_token = %s;",
                (token,),
            )
            row = cur.fetchone()
            if row:
                return ChallengeRecord(
                    id=str(row[0]),
                    plan_id=str(row[1]),
                    challenge_token=str(row[2]),
                    attempts=int(row[3]),
                    max_attempts=int(row[4]),
                    expires_at=row[5],
                    status=str(row[6]),
                    created_at=row[7],
                )
        return self._challenges.get(token)

    def update_challenge(self, challenge: ChallengeRecord) -> None:
        """Update status and attempts of a challenge."""
        if self.db_connection and hasattr(self.db_connection, "cursor"):
            cur = self.db_connection.cursor()
            query = """
            UPDATE public.approval_challenges
            SET attempts = %s, status = %s
            WHERE id = %s;
            """
            cur.execute(query, (challenge.attempts, challenge.status, challenge.id))
            self.db_connection.commit()

        self._challenges[challenge.challenge_token] = challenge

    def insert_approval(self, approval: ApprovalRecord) -> ApprovalRecord:
        """Insert verified approval record into storage."""
        if self.db_connection and hasattr(self.db_connection, "cursor"):
            cur = self.db_connection.cursor()
            query = """
            INSERT INTO public.approvals (id, plan_id, approved_by, signature, status, approved_at)
            VALUES (%s, %s, %s, %s, %s, %s)
            ON CONFLICT (id) DO NOTHING;
            """
            cur.execute(
                query,
                (
                    approval.id,
                    approval.plan_id,
                    approval.approved_by,
                    approval.signature,
                    approval.status,
                    approval.approved_at,
                ),
            )
            self.db_connection.commit()

        self._approvals[approval.plan_id] = approval
        return approval

    def get_approval(self, plan_id: str) -> Optional[ApprovalRecord]:
        """Retrieve approval record by plan ID."""
        if self.db_connection and hasattr(self.db_connection, "cursor"):
            cur = self.db_connection.cursor()
            cur.execute(
                "SELECT id, plan_id, approved_by, signature, status, approved_at FROM public.approvals WHERE plan_id = %s;",
                (plan_id,),
            )
            row = cur.fetchone()
            if row:
                return ApprovalRecord(
                    id=str(row[0]),
                    plan_id=str(row[1]),
                    approved_by=str(row[2]),
                    signature=str(row[3]),
                    status=str(row[4]),
                    approved_at=row[5],
                )
        return self._approvals.get(plan_id)


# ==============================================================================
# Approval Broker Core Engine
# ==============================================================================

class ApprovalBroker:
    """Approval Broker governing cryptographic plan hashing and Ed25519 authorization."""

    def __init__(
        self,
        repository: Optional[ApprovalRepository] = None,
        public_key: Optional[Union[str, bytes, Path, Ed25519PublicKey]] = None,
        private_key: Optional[Union[str, bytes, Path, Ed25519PrivateKey]] = None,
        vault_dir: Optional[Union[str, Path]] = None,
        public_key_path: Optional[Union[str, Path]] = None,
        private_key_path: Optional[Union[str, Path]] = None,
        **kwargs: Any,
    ) -> None:
        self.repo = repository or ApprovalRepository()
        self.vault_dir = Path(vault_dir) if vault_dir else None
        self._public_key_source = public_key or public_key_path
        self._private_key_source = private_key or private_key_path
        self._public_key: Optional[Ed25519PublicKey] = None
        self._private_key: Optional[Ed25519PrivateKey] = None
        self._lock = threading.Lock()

    @property
    def public_key(self) -> Ed25519PublicKey:
        if self._public_key is None:
            self._public_key = load_public_key(self._public_key_source)
        return self._public_key

    @property
    def private_key(self) -> Ed25519PrivateKey:
        if self._private_key is None:
            self._private_key = load_private_key(self._private_key_source)
        return self._private_key

    # --------------------------------------------------------------------------
    # 1. Plan Submission & Hash Generation
    # --------------------------------------------------------------------------

    def submit_plan(
        self,
        task_id: str,
        plan_data: Union[dict, list, str, Path],
        findings_consulted: Optional[List[str]] = None,
        raw_content: Optional[str] = None,
    ) -> PlanRecord:
        """Register an execution plan, computing deterministic RFC 8785 plan_hash.
        
        Args:
            task_id: UUID of the parent task.
            plan_data: Structured plan dict/list, path to plan.json, or raw content.
            findings_consulted: List of findings node IDs consulted (GOV-003).
            raw_content: Optional raw markdown or textual representation.
        """
        if not task_id or not str(task_id).strip():
            raise ValueError("task_id is required to submit a plan")

        # Determine findings_consulted
        consulted = findings_consulted
        if consulted is None and isinstance(plan_data, dict):
            consulted = plan_data.get("findings_consulted", [])
        if consulted is None:
            consulted = []

        # Determine raw_content
        raw = raw_content
        if raw is None:
            if isinstance(plan_data, (str, Path)) and os.path.isfile(str(plan_data)):
                with open(str(plan_data), "r", encoding="utf-8") as f:
                    raw = f.read()
            elif isinstance(plan_data, (dict, list)):
                raw = json.dumps(plan_data, indent=2, ensure_ascii=False)
            else:
                raw = str(plan_data)

        # Compute deterministic RFC 8785 SHA-256 hash
        computed_hash = compute_plan_hash(plan_data)

        record = PlanRecord(
            task_id=str(task_id),
            plan_hash=computed_hash,
            findings_consulted=consulted,
            raw_content=raw,
        )

        return self.repo.insert_plan(record)

    # --------------------------------------------------------------------------
    # 2. 128-bit Challenge Generation (GOV-009)
    # --------------------------------------------------------------------------

    def create_challenge(
        self,
        plan_id: str,
        ttl_minutes: int = 15,
        max_attempts: int = 3,
    ) -> ChallengeRecord:
        """Create a 128-bit single-use approval challenge with 15-minute TTL.
        
        Args:
            plan_id: ID of the plan to be approved.
            ttl_minutes: Expiration window in minutes (default 15 per GOV-009).
            max_attempts: Number of invalid attempts before lockout (default 3 per GOV-009).
        """
        plan = self.repo.get_plan(plan_id)
        if not plan:
            raise ValueError(f"Plan with id {plan_id} does not exist")

        token = secrets.token_hex(16)  # Exactly 16 bytes = 128 bits of entropy
        expires_at = datetime.now(timezone.utc) + timedelta(minutes=ttl_minutes)

        challenge = ChallengeRecord(
            plan_id=plan_id,
            challenge_token=token,
            attempts=0,
            max_attempts=max_attempts,
            expires_at=expires_at,
            status="active",
        )

        return self.repo.insert_challenge(challenge)

    # --------------------------------------------------------------------------
    # 3. Cryptographic Signature Generation (Host / Operator side)
    # --------------------------------------------------------------------------

    def sign_approval(
        self,
        task_id: str,
        plan_hash: str,
        challenge_token: str,
        decision: str = "approved",
        private_key: Optional[Union[str, bytes, Path, Ed25519PrivateKey]] = None,
        encoding: str = "hex",
    ) -> str:
        """Sign an approval challenge using the operator's Ed25519 private key.
        
        Format: "agentos.approval.v2\\n" + task_id + plan_hash + short_code + decision
        """
        priv_key = load_private_key(private_key) if private_key else self.private_key
        payload = format_approval_message(task_id, plan_hash, challenge_token, decision)
        return sign_message(payload, priv_key, encoding=encoding)

    # --------------------------------------------------------------------------
    # 4. Challenge Verification & Approval Recording (GOV-006 & GOV-009)
    # --------------------------------------------------------------------------

    def verify_approval(
        self,
        challenge_token: str,
        signature: str,
        approved_by: str = "hitl_verifier",
        decision: str = "approved",
        public_key: Optional[Union[str, bytes, Path, Ed25519PublicKey]] = None,
        current_time: Optional[datetime] = None,
    ) -> VerificationResult:
        """Verify an approval challenge and record approval atomically.
        
        Enforces GOV-009:
        - 15-minute expiration
        - 3 strikes lockout
        - Single use (anti-replay)
        - Ed25519 signature validity over canonical payload
        """
        with self._lock:
            now = current_time or datetime.now(timezone.utc)

            # 1. Parameter validation
            if not challenge_token or not challenge_token.strip():
                return VerificationResult(
                    success=False,
                    code="INVALID_TOKEN",
                    message="Challenge token cannot be empty.",
                )

            if not signature or not signature.strip():
                return VerificationResult(
                    success=False,
                    code="MISSING_SIGNATURE",
                    message="Cryptographic signature is required for approval.",
                )

            # 2. Retrieve challenge
            challenge = self.repo.get_challenge(challenge_token.strip())
            if not challenge:
                return VerificationResult(
                    success=False,
                    code="NOT_FOUND",
                    message="Challenge token not found.",
                )

            # 3. Check lockout and max attempts
            if challenge.status == "locked" or challenge.attempts >= challenge.max_attempts:
                if challenge.status != "locked":
                    challenge.status = "locked"
                    self.repo.update_challenge(challenge)
                return VerificationResult(
                    success=False,
                    code="MAX_ATTEMPTS_EXCEEDED",
                    message="Maximum verification attempts exceeded. Challenge is permanently locked.",
                    plan_id=challenge.plan_id,
                    attempts=challenge.attempts,
                    max_attempts=challenge.max_attempts,
                )

            # 4. Check already expired status or expiration time
            if challenge.status == "expired" or challenge.is_expired(now):
                if challenge.status != "expired":
                    challenge.status = "expired"
                    self.repo.update_challenge(challenge)
                return VerificationResult(
                    success=False,
                    code="CHALLENGE_EXPIRED",
                    message="Challenge expired (15-minute validity window elapsed).",
                    plan_id=challenge.plan_id,
                    attempts=challenge.attempts,
                    max_attempts=challenge.max_attempts,
                )

            # 5. Check already used (anti-replay single use)
            if challenge.status == "verified":
                return VerificationResult(
                    success=False,
                    code="ALREADY_USED",
                    message="Single-use challenge has already been verified.",
                    plan_id=challenge.plan_id,
                    attempts=challenge.attempts,
                    max_attempts=challenge.max_attempts,
                )

            # 6. Retrieve associated plan
            plan = self.repo.get_plan(challenge.plan_id)
            if not plan:
                return VerificationResult(
                    success=False,
                    code="PLAN_NOT_FOUND",
                    message=f"Associated plan {challenge.plan_id} not found.",
                )

            # 7. Increment attempts counter atomically
            challenge.attempts += 1

            # 8. Verify Ed25519 signature
            pub_key = load_public_key(public_key) if public_key else self.public_key
            expected_msg = format_approval_message(
                task_id=plan.task_id,
                plan_hash=plan.plan_hash,
                challenge_token=challenge.challenge_token,
                decision=decision,
            )

            sig_valid = verify_signature(signature, expected_msg, pub_key)

            if not sig_valid:
                if challenge.attempts >= challenge.max_attempts:
                    challenge.status = "locked"
                self.repo.update_challenge(challenge)
                return VerificationResult(
                    success=False,
                    code="INVALID_SIGNATURE",
                    message="Provided signature failed cryptographic verification check.",
                    plan_id=plan.id,
                    task_id=plan.task_id,
                    plan_hash=plan.plan_hash,
                    attempts=challenge.attempts,
                    max_attempts=challenge.max_attempts,
                )

            # 9. Successful verification: transition challenge to verified
            challenge.status = "verified"
            self.repo.update_challenge(challenge)

            # 10. Record immutable approval
            approval = ApprovalRecord(
                plan_id=plan.id,
                approved_by=approved_by,
                signature=signature.strip(),
                status="approved",
                approved_at=now,
            )
            self.repo.insert_approval(approval)

            return VerificationResult(
                success=True,
                code="VERIFIED",
                message="Challenge verified successfully.",
                plan_id=plan.id,
                task_id=plan.task_id,
                plan_hash=plan.plan_hash,
                attempts=challenge.attempts,
                max_attempts=challenge.max_attempts,
                approval_id=approval.id,
            )

    # --------------------------------------------------------------------------
    # 5. Plan Execution Authorization Gate (GOV-006)
    # --------------------------------------------------------------------------

    def is_plan_approved(self, plan_id: str) -> bool:
        """Check whether a plan has a valid recorded approval."""
        approval = self.repo.get_approval(plan_id)
        return bool(approval and approval.status == "approved")

    def verify_plan_execution_authorization(
        self,
        task_id: str,
        plan_data: Any,
    ) -> Tuple[bool, str]:
        """Validate GOV-006: verify plan hash matches approved record before execution.
        
        Returns:
            Tuple of (is_authorized: bool, reason_or_error: str)
        """
        plan = self.repo.get_plan_by_task(task_id)
        if not plan:
            return False, f"No registered plan found for task_id {task_id}"

        # Verify plan hash integrity
        current_hash = compute_plan_hash(plan_data)
        if not verify_plan_hash(plan_data, plan.plan_hash):
            return (
                False,
                f"Plan hash mismatch: computed {current_hash} != registered {plan.plan_hash}",
            )

        # Check recorded approval
        approval = self.repo.get_approval(plan.id)
        if not approval or approval.status != "approved":
            return False, f"Plan {plan.id} has not been approved by HITL gate (GOV-006)"

        return True, "Authorized"
