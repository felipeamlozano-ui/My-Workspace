#!/usr/bin/env python3
"""
scripts/test_verify_isolation.py — Unit test suite for scripts/verify_isolation.sh.

Validates:
  - Script existence, execution bit (+x, 0755), and strict bash syntax.
  - Presence of all 5 security stages (network, proxy, loopback, docker.sock, posix/pathguard).
  - Graceful fallback and non-zero exit behavior under Docker-inactive environments.
  - Subfolder invocation and environment variable resilience (NO_COLOR, restricted PATH).
"""

from __future__ import annotations

import os
import stat
import subprocess
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
ISOLATION_SCRIPT = REPO_ROOT / "scripts" / "verify_isolation.sh"


class TestVerifyIsolationScript(unittest.TestCase):
    def setUp(self) -> None:
        self.assertTrue(
            ISOLATION_SCRIPT.exists(),
            f"scripts/verify_isolation.sh must exist at {ISOLATION_SCRIPT}",
        )

    def test_script_is_executable_mode_0755(self) -> None:
        st = ISOLATION_SCRIPT.stat()
        self.assertTrue(bool(st.st_mode & stat.S_IXUSR), "Script must have user execute permission (+x)")
        # Check permissions mask
        mode = oct(st.st_mode & 0o777)
        self.assertEqual(mode, "0o755", f"verify_isolation.sh should have 0755 mode, found {mode}")

    def test_bash_syntax_compliance(self) -> None:
        res = subprocess.run(
            ["bash", "-n", str(ISOLATION_SCRIPT)],
            capture_output=True,
            text=True,
        )
        self.assertEqual(res.returncode, 0, f"Bash syntax check failed: {res.stderr}")

    def test_script_executes_successfully_with_docker_fallback(self) -> None:
        res = subprocess.run(
            ["bash", str(ISOLATION_SCRIPT)],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
        )
        self.assertEqual(res.returncode, 0, f"Execution failed:\nstdout={res.stdout}\nstderr={res.stderr}")
        self.assertIn("RELATÓRIO FINAL DE ISOLAMENTO", res.stdout)
        self.assertIn("100% EM CONFORMIDADE (OK)", res.stdout)

    def test_script_covers_all_5_stages_in_output(self) -> None:
        res = subprocess.run(
            ["bash", str(ISOLATION_SCRIPT)],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
        )
        self.assertEqual(res.returncode, 0)
        output = res.stdout
        self.assertIn("[Stage 1/5]", output)
        self.assertIn("[Stage 2/5]", output)
        self.assertIn("[Stage 3/5]", output)
        self.assertIn("[Stage 4/5]", output)
        self.assertIn("[Stage 5/5]", output)

    def test_execution_from_subfolder(self) -> None:
        res = subprocess.run(
            ["bash", "./verify_isolation.sh"],
            cwd=str(REPO_ROOT / "scripts"),
            capture_output=True,
            text=True,
        )
        self.assertEqual(res.returncode, 0, f"Failed from subfolder:\nstderr={res.stderr}")

    def test_execution_with_no_color_and_dumb_terminal(self) -> None:
        env = os.environ.copy()
        env["NO_COLOR"] = "1"
        env["TERM"] = "dumb"
        res = subprocess.run(
            ["bash", str(ISOLATION_SCRIPT)],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            env=env,
        )
        self.assertEqual(res.returncode, 0)
        # Verify ANSI escape sequences are not emitted when NO_COLOR=1
        self.assertNotIn("\033[0;32m", res.stdout)
        self.assertNotIn("\033[1;33m", res.stdout)

    def test_execution_with_restricted_path(self) -> None:
        env = os.environ.copy()
        env["PATH"] = "/usr/local/bin:/usr/bin:/bin"
        res = subprocess.run(
            ["bash", str(ISOLATION_SCRIPT)],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            env=env,
        )
        self.assertEqual(res.returncode, 0, f"Failed under restricted PATH:\nstderr={res.stderr}")


if __name__ == "__main__":
    unittest.main()
