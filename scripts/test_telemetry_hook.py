#!/usr/bin/env python3
"""
scripts/test_telemetry_hook.py — Testes unitários para o hook de telemetria agy.
"""

import json
import os
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from scripts import telemetry_hook


class TestTelemetryHook(unittest.TestCase):
    def setUp(self):
        self.test_dir = tempfile.mkdtemp(prefix="test_telemetry_")
        self.vault_dir = Path(self.test_dir) / "vault"
        self.vault_dir.mkdir(parents=True, exist_ok=True)

    def tearDown(self):
        shutil.rmtree(self.test_dir, ignore_errors=True)

    def test_resolve_task_id_from_cli(self):
        tid = telemetry_hook.resolve_task_id("custom_task_123")
        self.assertEqual(tid, "custom_task_123")

    def test_resolve_task_id_from_env(self):
        with patch.dict(os.environ, {"AGY_TASK_ID": "env_task_456"}):
            tid = telemetry_hook.resolve_task_id(None)
            self.assertEqual(tid, "env_task_456")

    def test_resolve_task_id_fallback(self):
        with patch.dict(os.environ, {}, clear=True):
            tid = telemetry_hook.resolve_task_id(None)
            self.assertTrue(tid.startswith("session_"))
            self.assertTrue(tid.endswith("_default"))

    def test_parse_stdin_empty(self):
        # Em terminal/isatty ou sem entrada
        with patch("sys.stdin.isatty", return_value=True):
            payload = telemetry_hook.parse_stdin_payload()
            self.assertEqual(payload, {})

    def test_telemetry_hook_execution_creates_event_file(self):
        test_task = "task_unit_test"
        cli_args = [
            "telemetry_hook.py",
            "--event",
            "pre_tool",
            "--task-id",
            test_task,
            "--vault-dir",
            str(self.vault_dir),
        ]

        with patch("sys.argv", cli_args), patch("sys.stdin.isatty", return_value=True):
            exit_code = telemetry_hook.main()
            self.assertEqual(exit_code, 0)

        events_file = self.vault_dir / "04-Machine" / "runs" / test_task / "events.jsonl"
        self.assertTrue(events_file.exists())

        lines = events_file.read_text(encoding="utf-8").strip().splitlines()
        self.assertEqual(len(lines), 1)

        record = json.loads(lines[0])
        self.assertEqual(record["event"], "pre_tool")
        self.assertEqual(record["task_id"], test_task)
        self.assertEqual(record["payload"], {})


if __name__ == "__main__":
    unittest.main()
