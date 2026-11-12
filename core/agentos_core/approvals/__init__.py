"""
core/agentos_core/approvals package.

Provides deterministic RFC 8785 Plan Hash engine, 128-bit challenge tokens,
and Ed25519 HITL Approval Broker conforming to P1-P10, GOV-006, and GOV-009.
"""

from agentos_core.approvals.broker import (
    ApprovalBroker,
    ApprovalRecord,
    ApprovalRepository,
    ChallengeRecord,
    PlanRecord,
    VerificationResult,
    format_approval_message,
    generate_key_pair,
    load_private_key,
    load_public_key,
    sign_message,
    verify_signature,
)
from agentos_core.approvals.plan_hash import (
    canonicalize_jcs,
    canonicalize_jcs_bytes,
    compute_plan_hash,
    format_ecma_number,
    verify_plan_hash,
)

__all__ = [
    "ApprovalBroker",
    "ApprovalRecord",
    "ApprovalRepository",
    "ChallengeRecord",
    "PlanRecord",
    "VerificationResult",
    "canonicalize_jcs",
    "canonicalize_jcs_bytes",
    "compute_plan_hash",
    "format_approval_message",
    "format_ecma_number",
    "generate_key_pair",
    "load_private_key",
    "load_public_key",
    "sign_message",
    "verify_plan_hash",
    "verify_signature",
]
