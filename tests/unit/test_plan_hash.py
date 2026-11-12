"""
tests/unit/test_plan_hash.py — Unit Tests for RFC 8785 JCS & Plan Hash Engine.
"""

import hashlib
import json
import math
import unittest
from pathlib import Path

from agentos_core.approvals.plan_hash import (
    canonicalize_jcs,
    canonicalize_jcs_bytes,
    compute_plan_hash,
    format_ecma_number,
    verify_plan_hash,
)


class TestRFC8785NumberFormatting(unittest.TestCase):
    """Test ECMAScript 6 number formatting per RFC 8785 §3.2.2.3."""

    def test_zero_and_negative_zero(self):
        self.assertEqual(format_ecma_number(0), "0")
        self.assertEqual(format_ecma_number(-0.0), "0")
        self.assertEqual(format_ecma_number(0.0), "0")

    def test_integers(self):
        self.assertEqual(format_ecma_number(42), "42")
        self.assertEqual(format_ecma_number(-100), "-100")
        self.assertEqual(format_ecma_number(1000000), "1000000")

    def test_float_representing_integer(self):
        self.assertEqual(format_ecma_number(1.0), "1")
        self.assertEqual(format_ecma_number(-5.0), "-5")
        self.assertEqual(format_ecma_number(100.0), "100")

    def test_standard_decimals(self):
        self.assertEqual(format_ecma_number(123.456), "123.456")
        self.assertEqual(format_ecma_number(-0.5), "-0.5")

    def test_small_decimals_boundary(self):
        # 1e-5 and 1e-6 format as decimal in ECMAScript (unlike Python repr default)
        self.assertEqual(format_ecma_number(1e-5), "0.00001")
        self.assertEqual(format_ecma_number(1e-6), "0.000001")
        # 1e-7 switches to scientific
        self.assertEqual(format_ecma_number(1e-7), "1e-7")

    def test_large_numbers_boundary(self):
        # 1e20 is 21 digits in ECMAScript (standard decimal)
        self.assertEqual(format_ecma_number(1e20), "100000000000000000000")
        # 1e21 switches to scientific
        self.assertEqual(format_ecma_number(1e21), "1e+21")

    def test_disallowed_numbers(self):
        with self.assertRaises(ValueError):
            format_ecma_number(float("nan"))
        with self.assertRaises(ValueError):
            format_ecma_number(float("inf"))
        with self.assertRaises(ValueError):
            format_ecma_number(float("-inf"))
        with self.assertRaises(TypeError):
            format_ecma_number(True)  # type: ignore


class TestRFC8785JCSCanonicalization(unittest.TestCase):
    """Test RFC 8785 JSON Canonicalization Scheme (JCS) serializer."""

    def test_primitives(self):
        self.assertEqual(canonicalize_jcs(None), "null")
        self.assertEqual(canonicalize_jcs(True), "true")
        self.assertEqual(canonicalize_jcs(False), "false")
        self.assertEqual(canonicalize_jcs(123), "123")
        self.assertEqual(canonicalize_jcs("hello"), '"hello"')

    def test_string_escaping(self):
        # Quotation mark and backslash must be escaped
        self.assertEqual(canonicalize_jcs('quote " test'), '"quote \\" test"')
        self.assertEqual(canonicalize_jcs("back \\ slash"), '"back \\\\ slash"')

        # Solidus / must NOT be escaped
        self.assertEqual(canonicalize_jcs("http://example.com/path"), '"http://example.com/path"')

        # Control characters
        self.assertEqual(canonicalize_jcs("line1\nline2"), '"line1\\nline2"')
        self.assertEqual(canonicalize_jcs("col1\tcol2"), '"col1\\tcol2"')
        self.assertEqual(canonicalize_jcs("\x00\x1f"), '"\\u0000\\u001f"')

        # Unicode characters (U+0020+) must NOT be escaped
        self.assertEqual(canonicalize_jcs("café & água ☕"), '"café & água ☕"')

    def test_key_sorting_utf16_code_units(self):
        # RFC 8785 Section 3.2.3 requires sorting by UTF-16 code units
        # Astral character U+1F600 has surrogate D83D, which is < FFFF
        data = {
            "\uffff": "high-bmp",
            "\U0001F600": "astral-emoji",
            "z": 1,
            "a": 2,
            "1": 3,
        }
        res = canonicalize_jcs(data)
        # Expected order: '1', 'a', 'z', '\U0001F600', '\uffff'
        expected = '{"1":3,"a":2,"z":1,"\\ud83d\\ude00":"astral-emoji","\\uffff":"high-bmp"}'
        # Note: in Python json.dumps, emoji is unescaped UTF-8 code point, but in UTF-16 byte order
        # astral comes before \uffff
        keys_in_res = list(json.loads(res).keys())
        self.assertEqual(keys_in_res, ["1", "a", "z", "\U0001F600", "\uffff"])

    def test_nested_objects_and_arrays(self):
        data = {
            "task_id": "t-1",
            "steps": [
                {"order": 2, "action": "test"},
                {"order": 1, "action": "build"},
            ],
            "config": {"z": 10, "a": 20},
        }
        res = canonicalize_jcs(data)
        self.assertEqual(
            res,
            '{"config":{"a":20,"z":10},"steps":[{"action":"test","order":2},{"action":"build","order":1}],"task_id":"t-1"}',
        )

    def test_type_error_on_invalid_keys(self):
        with self.assertRaises(TypeError):
            canonicalize_jcs({123: "invalid key type"})  # type: ignore

    def test_type_error_on_unsupported_types(self):
        with self.assertRaises(TypeError):
            canonicalize_jcs({set([1, 2, 3])})  # type: ignore


class TestPlanHashEngine(unittest.TestCase):
    """Test Plan Hash calculation, determinism, and tamper resistance."""

    def test_hash_determinism_across_different_key_orders(self):
        # Two dictionaries with identical semantics but different key order and spacing
        plan1 = {
            "task_id": "task-uuid-1234",
            "findings_consulted": ["FIND-001", "FIND-002"],
            "target": "core/agentos_core/approvals/broker.py",
            "budget": 500,
        }
        plan2 = {
            "budget": 500,
            "target": "core/agentos_core/approvals/broker.py",
            "task_id": "task-uuid-1234",
            "findings_consulted": ["FIND-001", "FIND-002"],
        }
        h1 = compute_plan_hash(plan1)
        h2 = compute_plan_hash(plan2)
        self.assertEqual(h1, h2)
        self.assertEqual(len(h1), 64)

    def test_hash_determinism_from_json_string(self):
        plan_dict = {"z": 1, "a": 2}
        json_str1 = '{"z": 1,   "a":   2}'
        json_str2 = '{"a": 2, "z": 1}'
        h_dict = compute_plan_hash(plan_dict)
        h_str1 = compute_plan_hash(json_str1)
        h_str2 = compute_plan_hash(json_str2)
        self.assertEqual(h_dict, h_str1)
        self.assertEqual(h_str1, h_str2)

    def test_tamper_detection(self):
        base_plan = {
            "task_id": "task-1",
            "action": "merge",
            "branch": "main",
        }
        tampered_plan = {
            "task_id": "task-1",
            "action": "delete",
            "branch": "main",
        }
        h_base = compute_plan_hash(base_plan)
        h_tampered = compute_plan_hash(tampered_plan)
        self.assertNotEqual(h_base, h_tampered)
        self.assertTrue(verify_plan_hash(base_plan, h_base))
        self.assertFalse(verify_plan_hash(tampered_plan, h_base))

    def test_verify_plan_hash_constant_time(self):
        plan = {"test": 123}
        h = compute_plan_hash(plan)
        self.assertTrue(verify_plan_hash(plan, h))
        self.assertTrue(verify_plan_hash(plan, h.upper()))
        self.assertFalse(verify_plan_hash(plan, "0" * 64))
        self.assertFalse(verify_plan_hash(plan, ""))
        self.assertFalse(verify_plan_hash(plan, None))  # type: ignore


if __name__ == "__main__":
    unittest.main()
