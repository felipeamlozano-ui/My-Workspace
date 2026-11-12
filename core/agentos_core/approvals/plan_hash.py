"""
core/agentos_core/approvals/plan_hash.py — RFC 8785 JSON Canonicalization Scheme (JCS)
and SHA-256 Plan Hash Engine for Agentic OS.

Conforms to:
- RFC 8785 (JSON Canonicalization Scheme - JCS)
- P1 (Determinismo antes de IA): Deterministic canonical serialization and hashing.
- GOV-006: Cryptographic plan_hash generation for Human-in-the-Loop (HITL) gate.
"""

from __future__ import annotations

import decimal
import hashlib
import hmac
import json
import math
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Union


# ==============================================================================
# RFC 8785 Number Formatting (ECMAScript 6 Section 7.1.12.1 ToString)
# ==============================================================================

def format_ecma_number(val: int | float) -> str:
    """Format a number according to RFC 8785 / ECMAScript 6 specification.
    
    Rules (RFC 8785 §3.2.2.3):
    - NaN and Infinity are not permitted.
    - 0 and -0 are serialized as "0".
    - Integers are serialized as standard decimal without decimal point.
    - Floating point values:
      - If integer-valued (e.g. 1.0), output as integer string ("1").
      - If 1e-6 <= |val| < 1e21, output in standard decimal notation without
        trailing zeros after the decimal point.
      - If |val| < 1e-6 or |val| >= 1e21, output in exponential notation
        ("e-7", "e+21") without leading zeros in the exponent.
    """
    if isinstance(val, bool):
        raise TypeError("Booleans are not valid numbers for JCS number formatting.")

    if math.isnan(val) or math.isinf(val):
        raise ValueError(f"RFC 8785 does not permit NaN or Infinity: {val}")

    if val == 0:
        return "0"

    sign = "-" if val < 0 else ""
    abs_val = abs(val)

    if isinstance(val, int):
        return sign + str(abs_val)

    # If float represents an exact integer within safe precision
    if abs_val.is_integer() and abs_val < 1e21:
        return sign + str(int(abs_val))

    # Python repr produces the shortest representation that round-trips
    r = repr(abs_val)
    if "e" in r:
        mantissa, exp_str = r.split("e")
        exp_int = int(exp_str)
        if -6 <= exp_int < 21:
            # Format as fixed decimal
            d = decimal.Decimal(str(abs_val))
            s = f"{d:f}"
            if "." in s:
                s = s.rstrip("0").rstrip(".")
        else:
            exp_sign = "+" if exp_int >= 0 else "-"
            s = f"{mantissa}e{exp_sign}{abs(exp_int)}"
    else:
        s = r

    return sign + s


# ==============================================================================
# RFC 8785 JSON Canonicalization Scheme (JCS) Serializer
# ==============================================================================

def canonicalize_jcs(obj: Any) -> str:
    """Serialize a Python object into canonical JSON according to RFC 8785 (JCS).
    
    Rules:
    - Whitespace: No whitespace outside of string literals.
    - Object keys: Sorted lexicographically by UTF-16 code units (ascending).
    - Strings:
      - Escaped: \\" and \\\\
      - Control characters U+0000..U+001F escaped as \\b, \\t, \\n, \\f, \\r or \\u00xx.
      - Forward slash / is NOT escaped.
      - Unicode characters U+0020 and above (except " and \\) output as unescaped UTF-8.
    - Numbers: Formatted per ECMAScript 6 standard via format_ecma_number.
    - Booleans: 'true' and 'false'.
    - Null: 'null'.
    """
    if obj is None:
        return "null"

    if isinstance(obj, bool):
        return "true" if obj else "false"

    if isinstance(obj, (int, float)):
        return format_ecma_number(obj)

    if isinstance(obj, str):
        # json.dumps with ensure_ascii=False adheres to RFC 8785 string escaping
        return json.dumps(obj, ensure_ascii=False, separators=(",", ":"))

    if isinstance(obj, (list, tuple)):
        items = [canonicalize_jcs(item) for item in obj]
        return "[" + ",".join(items) + "]"

    if isinstance(obj, dict):
        items: List[str] = []
        # RFC 8785 §3.2.3: Keys sorted by UTF-16 code units (byte representation)
        sorted_keys = sorted(obj.keys(), key=lambda k: str(k).encode("utf-16-be"))
        for k in sorted_keys:
            if not isinstance(k, str):
                raise TypeError(f"Dictionary keys must be strings for JCS, got {type(k).__name__}")
            k_json = json.dumps(k, ensure_ascii=False, separators=(",", ":"))
            v_json = canonicalize_jcs(obj[k])
            items.append(f"{k_json}:{v_json}")
        return "{" + ",".join(items) + "}"

    raise TypeError(f"Type {type(obj).__name__} is not JSON serializable under RFC 8785")


def canonicalize_jcs_bytes(obj: Any) -> bytes:
    """Serialize a Python object into UTF-8 encoded canonical JSON bytes per RFC 8785."""
    return canonicalize_jcs(obj).encode("utf-8")


# ==============================================================================
# Plan Hash Engine (SHA-256 over RFC 8785 JCS)
# ==============================================================================

def compute_plan_hash(plan: Union[dict, list, str, bytes, Path, Any]) -> str:
    """Compute the deterministic SHA-256 hash of a plan using RFC 8785 JCS.
    
    Args:
        plan: A plan dictionary/list, JSON string, JSON bytes, or a Path pointing
              to a .json plan file.
              
    Returns:
        64-character lowercase hexadecimal SHA-256 hash string.
    """
    # If path to existing JSON file
    if isinstance(plan, (Path, str)):
        path_candidate = Path(plan) if isinstance(plan, str) else plan
        if str(path_candidate).endswith(".json") and path_candidate.is_file():
            with open(path_candidate, "r", encoding="utf-8") as f:
                parsed_data = json.load(f)
            return compute_plan_hash(parsed_data)

    # If bytes, decode to string or parse JSON
    if isinstance(plan, bytes):
        try:
            parsed_data = json.loads(plan.decode("utf-8"))
            return compute_plan_hash(parsed_data)
        except (json.JSONDecodeError, UnicodeDecodeError):
            # Fallback to direct sha256 if raw binary content
            return hashlib.sha256(plan).hexdigest()

    # If string, attempt JSON parse first
    if isinstance(plan, str):
        trimmed = plan.strip()
        if (trimmed.startswith("{") and trimmed.endswith("}")) or (trimmed.startswith("[") and trimmed.endswith("]")):
            try:
                parsed_data = json.loads(plan)
                return compute_plan_hash(parsed_data)
            except json.JSONDecodeError:
                pass
        # If plain string or unparseable raw content, canonicalize the string literal
        canonical_bytes = canonicalize_jcs_bytes(plan)
        return hashlib.sha256(canonical_bytes).hexdigest()

    # Dictionary, list, or primitive object
    canonical_bytes = canonicalize_jcs_bytes(plan)
    return hashlib.sha256(canonical_bytes).hexdigest()


def verify_plan_hash(plan: Any, expected_hash: str) -> bool:
    """Verify in constant time whether a plan matches an expected SHA-256 hash.
    
    Args:
        plan: The plan object, JSON string, or file path.
        expected_hash: The expected 64-character SHA-256 hex digest.
        
    Returns:
        True if the computed hash matches expected_hash, False otherwise.
    """
    if not expected_hash or not isinstance(expected_hash, str):
        return False

    computed = compute_plan_hash(plan)
    # Timing-safe constant-time comparison
    return hmac.compare_digest(computed.lower(), expected_hash.strip().lower())
