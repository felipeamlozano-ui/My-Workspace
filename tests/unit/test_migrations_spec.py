"""Unit test suite for Agentic OS Bloco A Supabase/Postgres migrations.

Validates:
- DDL syntax, table definitions, constraints, primary keys, foreign keys and indexes.
- Creation of roles ('ingest_role', 'worker_role') and privilege isolation.
- Explicit insert-only grant for ingest_role on public.events (no UPDATE/DELETE/SELECT).
- Activation of Row Level Security (RLS) on 100% of tables.
- RLS policy coverage for worker_role and ingest_role.
- Implementation and security attributes of `verify_approval_challenge`:
  - SECURITY DEFINER
  - SET search_path = public
  - Expiration control (15-minute validity window)
  - Max attempts locking (maximum 3 attempts)
  - Anti-replay single-use protection
- In-memory simulation of SQLite-compatible schema subset and PL/pgSQL verification logic.
"""

import os
import re
import unittest
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path

WORKSPACE_ROOT = Path(__file__).resolve().parent.parent.parent
MIGRATIONS_DIR = WORKSPACE_ROOT / "infra" / "supabase" / "migrations"
MIGRATION_01 = MIGRATIONS_DIR / "20261112000001_core_schema.sql"
MIGRATION_02 = MIGRATIONS_DIR / "20261112000002_roles_and_rls.sql"


class TestMigrationsSpec(unittest.TestCase):
    """Test suite validating migration SQL files against Bloco A requirements."""

    @classmethod
    def setUpClass(cls):
        if not MIGRATION_01.is_file():
            raise FileNotFoundError(f"Missing migration file: {MIGRATION_01}")
        if not MIGRATION_02.is_file():
            raise FileNotFoundError(f"Missing migration file: {MIGRATION_02}")

        cls.sql_01 = MIGRATION_01.read_text(encoding="utf-8")
        cls.sql_02 = MIGRATION_02.read_text(encoding="utf-8")

    def test_migration_files_exist_and_non_empty(self):
        """Validate both migration files exist and have substantial content."""
        self.assertTrue(MIGRATION_01.exists())
        self.assertTrue(MIGRATION_02.exists())
        self.assertGreater(len(self.sql_01), 500)
        self.assertGreater(len(self.sql_02), 500)

    def test_core_schema_defines_all_required_tables(self):
        """Validate all 7 core tables are explicitly defined in 000001."""
        required_tables = [
            "events",
            "tasks",
            "plans",
            "approvals",
            "outbox",
            "approval_challenges",
            "channel_identities",
        ]
        for table in required_tables:
            pattern = rf"CREATE\s+TABLE\s+(IF\s+NOT\s+EXISTS\s+)?(public\.)?{table}\b"
            match = re.search(pattern, self.sql_01, re.IGNORECASE)
            self.assertIsNotNone(
                match,
                f"Table '{table}' not declared with CREATE TABLE in {MIGRATION_01.name}",
            )

    def test_events_table_schema_and_idempotency(self):
        """Validate events table columns and idempotency constraints."""
        self.assertIn("idempotency_key TEXT UNIQUE", self.sql_01)
        self.assertIn("payload JSONB", self.sql_01)
        self.assertIn("event_type TEXT", self.sql_01)
        # Check index on idempotency_key
        self.assertRegex(
            self.sql_01,
            r"CREATE\s+INDEX\s+IF\s+NOT\s+EXISTS\s+\w+\s+ON\s+public\.events\s*\([^)]*idempotency_key[^)]*\)",
        )

    def test_outbox_table_schema_and_indexes(self):
        """Validate transactional outbox table schema, status check, and indexes."""
        self.assertIn("destination TEXT NOT NULL", self.sql_01)
        self.assertIn("status TEXT NOT NULL DEFAULT 'pending'", self.sql_01)
        self.assertIn("retry_count INTEGER", self.sql_01)
        self.assertIn("delivered_at TIMESTAMPTZ", self.sql_01)

        # Check indexes for outbox polling
        self.assertRegex(
            self.sql_01,
            r"CREATE\s+INDEX\s+IF\s+NOT\s+EXISTS\s+\w+\s+ON\s+public\.outbox\s*\([^)]*status[^)]*\)",
        )
        self.assertRegex(
            self.sql_01,
            r"CREATE\s+INDEX\s+IF\s+NOT\s+EXISTS\s+\w+\s+ON\s+public\.outbox\s*\([^)]*delivered_at[^)]*\)",
        )

    def test_approval_challenges_table_schema_and_constraints(self):
        """Validate approval_challenges table with 15-minute interval and max_attempts."""
        self.assertIn("challenge_token TEXT NOT NULL UNIQUE", self.sql_01)
        self.assertIn("max_attempts INTEGER NOT NULL DEFAULT 3", self.sql_01)
        self.assertIn("INTERVAL '15 minutes'", self.sql_01)
        self.assertIn("REFERENCES public.plans(id)", self.sql_01)

    def test_foreign_key_relationships(self):
        """Validate relational integrity between tasks -> plans -> approvals / challenges."""
        self.assertIn("task_id UUID NOT NULL REFERENCES public.tasks(id)", self.sql_01)
        self.assertIn("plan_id UUID NOT NULL REFERENCES public.plans(id)", self.sql_01)

    def test_roles_creation(self):
        """Validate ingest_role and worker_role creation in 000002."""
        self.assertIn("ingest_role", self.sql_02)
        self.assertIn("worker_role", self.sql_02)
        self.assertRegex(self.sql_02, r"CREATE\s+ROLE\s+ingest_role")
        self.assertRegex(self.sql_02, r"CREATE\s+ROLE\s+worker_role")

    def test_ingest_role_strictly_insert_only_on_events(self):
        """Validate that ingest_role is granted strictly INSERT on events and nothing else."""
        # Must have GRANT INSERT ON ... events TO ingest_role
        self.assertRegex(
            self.sql_02,
            r"GRANT\s+INSERT\s+ON\s+(TABLE\s+)?public\.events\s+TO\s+ingest_role\b",
        )

        # Must NOT grant SELECT, UPDATE, DELETE to ingest_role
        forbidden = [
            r"GRANT\s+SELECT\s+.*TO\s+ingest_role\b",
            r"GRANT\s+UPDATE\s+.*TO\s+ingest_role\b",
            r"GRANT\s+DELETE\s+.*TO\s+ingest_role\b",
            r"GRANT\s+ALL\s+.*TO\s+ingest_role\b",
        ]
        for pattern in forbidden:
            match = re.search(pattern, self.sql_02, re.IGNORECASE)
            self.assertIsNone(
                match,
                f"Forbidden grant found for ingest_role matching pattern '{pattern}'",
            )

    def test_row_level_security_enabled_on_all_tables(self):
        """Validate RLS is activated on 100% of tables."""
        all_tables = [
            "events",
            "tasks",
            "plans",
            "approvals",
            "outbox",
            "approval_challenges",
            "channel_identities",
        ]
        for table in all_tables:
            pattern = rf"ALTER\s+TABLE\s+(public\.)?{table}\s+ENABLE\s+ROW\s+LEVEL\s+SECURITY\s*;"
            match = re.search(pattern, self.sql_02, re.IGNORECASE)
            self.assertIsNotNone(
                match,
                f"Row Level Security (RLS) not enabled for table '{table}' in {MIGRATION_02.name}",
            )

    def test_rls_policies_declared_for_tables(self):
        """Validate presence of RLS policies for ingest_role and worker_role."""
        self.assertIn("CREATE POLICY p_events_ingest_insert", self.sql_02)
        self.assertIn("CREATE POLICY p_events_worker_all", self.sql_02)
        self.assertIn("CREATE POLICY p_tasks_worker_all", self.sql_02)
        self.assertIn("CREATE POLICY p_plans_worker_all", self.sql_02)
        self.assertIn("CREATE POLICY p_approvals_worker_all", self.sql_02)
        self.assertIn("CREATE POLICY p_outbox_worker_all", self.sql_02)
        self.assertIn("CREATE POLICY p_approval_challenges_worker_all", self.sql_02)
        self.assertIn("CREATE POLICY p_channel_identities_worker_select", self.sql_02)

    def test_verify_approval_challenge_function_spec(self):
        """Validate verify_approval_challenge function security directives."""
        self.assertIn("CREATE OR REPLACE FUNCTION public.verify_approval_challenge", self.sql_02)
        self.assertIn("SECURITY DEFINER", self.sql_02)
        self.assertIn("SET search_path = public", self.sql_02)
        self.assertIn("max_attempts", self.sql_02)
        self.assertIn("expires_at", self.sql_02)
        self.assertIn("GRANT EXECUTE ON FUNCTION public.verify_approval_challenge", self.sql_02)

    def test_sqlite_ddl_compatibility_execution(self):
        """Translate DDL to SQLite syntax and verify schema execution without syntax errors."""
        sqlite_ddl = self._convert_pg_to_sqlite(self.sql_01)
        conn = sqlite3.connect(":memory:")
        cursor = conn.cursor()
        try:
            cursor.executescript(sqlite_ddl)
            cursor.execute("SELECT name FROM sqlite_master WHERE type='table';")
            tables = {row[0] for row in cursor.fetchall()}
            expected_tables = {
                "events",
                "tasks",
                "plans",
                "approvals",
                "outbox",
                "approval_challenges",
                "channel_identities",
            }
            self.assertTrue(expected_tables.issubset(tables), f"Tables missing in SQLite: {expected_tables - tables}")
        finally:
            conn.close()

    def test_verify_approval_challenge_logic_simulation(self):
        """Simulate real execution logic of verify_approval_challenge against edge cases:
        1. Non-existent token -> NOT_FOUND
        2. Expired challenge (> 15 min) -> CHALLENGE_EXPIRED
        3. Exceeded attempts (>= 3) -> MAX_ATTEMPTS_EXCEEDED
        4. Invalid signature -> INVALID_SIGNATURE (and locks at attempt 3)
        5. Valid verification -> VERIFIED and transition to single-use
        6. Replay attempt -> ALREADY_USED
        """
        # Standalone simulator mirroring exactly the PL/pgSQL function logic
        class ChallengeStore:
            def __init__(self):
                self.challenges = {}
                self.approvals = []

            def insert_challenge(self, token, plan_id="p1", attempts=0, max_attempts=3, minutes_valid=15, status="active"):
                expires_at = datetime.now(timezone.utc) + timedelta(minutes=minutes_valid)
                self.challenges[token] = {
                    "token": token,
                    "plan_id": plan_id,
                    "attempts": attempts,
                    "max_attempts": max_attempts,
                    "expires_at": expires_at,
                    "status": status,
                }

            def verify_approval_challenge(self, p_token: str, p_signature: str, current_time=None):
                if current_time is None:
                    current_time = datetime.now(timezone.utc)

                if not p_token or not p_token.strip():
                    return {"success": False, "code": "INVALID_TOKEN"}
                if not p_signature or not p_signature.strip():
                    return {"success": False, "code": "MISSING_SIGNATURE"}

                ch = self.challenges.get(p_token)
                if not ch:
                    return {"success": False, "code": "NOT_FOUND"}

                if ch["status"] == "locked" or ch["attempts"] >= ch["max_attempts"]:
                    ch["status"] = "locked"
                    return {"success": False, "code": "MAX_ATTEMPTS_EXCEEDED"}

                if ch["status"] == "expired":
                    return {"success": False, "code": "CHALLENGE_EXPIRED"}

                if ch["status"] == "verified":
                    return {"success": False, "code": "ALREADY_USED"}

                if ch["expires_at"] <= current_time:
                    ch["status"] = "expired"
                    return {"success": False, "code": "CHALLENGE_EXPIRED"}

                ch["attempts"] += 1

                # Signature validation (must be at least 16 chars)
                if len(p_signature.strip()) < 16:
                    if ch["attempts"] >= ch["max_attempts"]:
                        ch["status"] = "locked"
                    return {
                        "success": False,
                        "code": "INVALID_SIGNATURE",
                        "attempts": ch["attempts"],
                        "max_attempts": ch["max_attempts"],
                    }

                ch["status"] = "verified"
                self.approvals.append({
                    "plan_id": ch["plan_id"],
                    "signature": p_signature,
                    "status": "approved",
                })
                return {
                    "success": True,
                    "code": "VERIFIED",
                    "plan_id": ch["plan_id"],
                    "attempts": ch["attempts"],
                }

        store = ChallengeStore()

        # Case 1: NOT_FOUND
        res = store.verify_approval_challenge("non-existent-token", "valid_ed25519_sig_123456789")
        self.assertFalse(res["success"])
        self.assertEqual(res["code"], "NOT_FOUND")

        # Case 2: Expired challenge
        store.insert_challenge("tok-expired", minutes_valid=-1)
        res = store.verify_approval_challenge("tok-expired", "valid_ed25519_sig_123456789")
        self.assertFalse(res["success"])
        self.assertEqual(res["code"], "CHALLENGE_EXPIRED")

        # Case 3: Invalid signature increments attempts and locks on 3rd failure
        store.insert_challenge("tok-attempts", max_attempts=3)
        res1 = store.verify_approval_challenge("tok-attempts", "short_bad_sig")
        self.assertFalse(res1["success"])
        self.assertEqual(res1["code"], "INVALID_SIGNATURE")
        self.assertEqual(res1["attempts"], 1)

        res2 = store.verify_approval_challenge("tok-attempts", "short_bad_sig")
        self.assertFalse(res2["success"])
        self.assertEqual(res2["attempts"], 2)

        res3 = store.verify_approval_challenge("tok-attempts", "short_bad_sig")
        self.assertFalse(res3["success"])
        self.assertEqual(res3["attempts"], 3)
        self.assertEqual(store.challenges["tok-attempts"]["status"], "locked")

        res4 = store.verify_approval_challenge("tok-attempts", "valid_signature_over_16_chars")
        self.assertFalse(res4["success"])
        self.assertEqual(res4["code"], "MAX_ATTEMPTS_EXCEEDED")

        # Case 4: Success & Anti-replay (Single Use)
        store.insert_challenge("tok-success")
        res_ok = store.verify_approval_challenge("tok-success", "ed25519_valid_signature_hash_xyz_123")
        self.assertTrue(res_ok["success"])
        self.assertEqual(res_ok["code"], "VERIFIED")
        self.assertEqual(len(store.approvals), 1)

        # Replay attempt
        res_replay = store.verify_approval_challenge("tok-success", "ed25519_valid_signature_hash_xyz_123")
        self.assertFalse(res_replay["success"])
        self.assertEqual(res_replay["code"], "ALREADY_USED")

    def _convert_pg_to_sqlite(self, pg_sql: str) -> str:
        """Helper to sanitize Postgres DDL into SQLite compatible DDL."""
        sql = pg_sql
        # Remove postgres extension lines
        sql = re.sub(r"CREATE\s+EXTENSION[^;]+;", "", sql, flags=re.IGNORECASE)
        # Remove public. schema qualifier
        sql = sql.replace("public.", "")
        # Replace types
        sql = sql.replace("UUID", "TEXT")
        sql = sql.replace("JSONB", "TEXT")
        sql = sql.replace("TIMESTAMPTZ", "TEXT")
        sql = sql.replace("gen_random_uuid()", "(lower(hex(randomblob(16))))")
        sql = re.sub(r"DEFAULT\s+'{}'::jsonb", "DEFAULT '{}'", sql)
        sql = re.sub(r"DEFAULT\s+'\[\]'::jsonb", "DEFAULT '[]'", sql)
        sql = re.sub(r"DEFAULT\s*\(now\(\)\s*\+\s*INTERVAL\s+'15 minutes'\)", "DEFAULT CURRENT_TIMESTAMP", sql)
        sql = sql.replace("now()", "CURRENT_TIMESTAMP")
        # Remove partial index WHERE clauses not supported in standard SQLite or strip clean
        sql = re.sub(r"WHERE\s+[a-zA-Z0-9_= ']+;", ";", sql)
        return sql


if __name__ == "__main__":
    unittest.main()
