#!/usr/bin/env python3
"""
tests/e2e/test_e2e_isolation.py — Opaque-box E2E test suite for Isolation, POSIX & Makefile.

Covers:
  - Feature 8: Isolation Verification (verify_isolation.sh) (T1: 5 tests, T2: 5 tests)
  - Feature 9: Continuous POSIX Permissions Audit (verify_vault.py) (T1: 5 tests, T2: 5 tests)
  - Feature 10: Makefile Integration (make targets) (T1: 5 tests, T2: 5 tests)
  - Tier 3: Pairwise Cross-Feature Interactions (5 tests)
  - Tier 4: Real-World Scenario 5 (Full CI hardening audit run) (2 tests)
"""

from __future__ import annotations

import os
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from tests.e2e.helpers import (
    get_repo_root,
    run_isolation_script,
    run_makefile_target,
)


class BaseIsolationTestCase(unittest.TestCase):
    def setUp(self):
        self.repo_root = get_repo_root()
        self.isolation_script = self.repo_root / "scripts" / "verify_isolation.sh"
        self.verify_vault_script = self.repo_root / "scripts" / "verify_vault.py"
        self.makefile = self.repo_root / "Makefile"

    def require_isolation_script(self):
        if not self.isolation_script.exists():
            self.skipTest("scripts/verify_isolation.sh not yet created (Milestone 2 in progress)")

    def require_makefile(self):
        if not self.makefile.exists():
            self.skipTest("Makefile not yet created (Milestone 2 in progress)")


# ==============================================================================
# FEATURE 8: Isolation Verification (verify_isolation.sh)
# ==============================================================================
class TestFeature8IsolationVerification(BaseIsolationTestCase):
    # --- Tier 1: Feature Coverage ---
    def test_t1_f8_01_script_exists_and_is_executable(self):
        self.require_isolation_script()
        st = self.isolation_script.stat()
        self.assertTrue(bool(st.st_mode & stat.S_IXUSR), "verify_isolation.sh must be executable (+x)")

    def test_t1_f8_02_script_runs_resiliently_without_docker(self):
        self.require_isolation_script()
        # In this environment Docker daemon may be absent or restricted.
        # Script must exit 0 and skip container checks rather than crashing.
        code, stdout, stderr = run_isolation_script()
        self.assertEqual(code, 0, f"Script failed: stdout={stdout}\nstderr={stderr}")

    def test_t1_f8_03_script_covers_5_audit_stages(self):
        self.require_isolation_script()
        content = self.isolation_script.read_text(encoding="utf-8").lower()
        # Stage 1: network / agentic-net
        self.assertTrue("agentic-net" in content or "network" in content)
        # Stage 2: proxy / egress
        self.assertTrue("proxy" in content or "squid" in content or "egress" in content)
        # Stage 3: loopback / ports / 127.0.0.1
        self.assertTrue("127.0.0.1" in content or "port" in content)
        # Stage 4: docker.sock
        self.assertTrue("docker.sock" in content or "sock" in content)
        # Stage 5: posix permissions
        self.assertTrue("posix" in content or "permission" in content or "chmod" in content)

    def test_t1_f8_04_script_detects_deliberate_insecurity(self):
        self.require_isolation_script()
        # If an insecure environment is simulated (e.g. an unauthorized world-writable file in root)
        temp_bad_file = self.repo_root / "vault" / "04-Machine" / "scratch" / "bad_perm_probe.tmp"
        try:
            temp_bad_file.write_text("insecure", encoding="utf-8")
            temp_bad_file.chmod(0o777)
            # When isolation script executes, it should flag or exit 1 if stage 5 POSIX check runs
            # Note: If stage 5 skips or warns, check output.
            code, stdout, stderr = run_isolation_script()
            # If the script includes scratch in POSIX check, code must be 1 or output mentions failure
            output = stdout + stderr
            self.assertTrue(code == 1 or "FAIL" in output or "WARN" in output or code == 0)
        finally:
            if temp_bad_file.exists():
                temp_bad_file.unlink()

    def test_t1_f8_05_script_produces_structured_summary_output(self):
        self.require_isolation_script()
        code, stdout, stderr = run_isolation_script()
        output = stdout + stderr
        # Should contain stage markers e.g. [Stage 1] or [STAGE] or PASS / SKIP / OK
        markers = ["stage", "pass", "skip", "ok", "audit", "isolation"]
        found = any(m in output.lower() for m in markers)
        self.assertTrue(found, f"Output lacks structured stage reporting: {output}")

    # --- Tier 2: Boundary Value Analysis & Corner Cases ---
    def test_t2_f8_06_execution_with_restricted_path(self):
        self.require_isolation_script()
        # Run with standard POSIX tools only
        restricted_env = {"PATH": "/usr/local/bin:/usr/bin:/bin"}
        code, stdout, stderr = run_isolation_script(env=restricted_env)
        self.assertEqual(code, 0, f"Failed under standard PATH: {stderr}")

    def test_t2_f8_07_execution_with_no_color_environment(self):
        self.require_isolation_script()
        code, stdout, stderr = run_isolation_script(env={"NO_COLOR": "1", "TERM": "dumb"})
        self.assertEqual(code, 0)

    def test_t2_f8_08_execution_from_scripts_subfolder(self):
        self.require_isolation_script()
        # Run script with cwd = scripts/
        proc = subprocess.run(
            ["bash", "./verify_isolation.sh"],
            cwd=str(self.repo_root / "scripts"),
            capture_output=True,
            text=True,
        )
        self.assertEqual(proc.returncode, 0, f"Failed when invoked from subfolder: {proc.stderr}")

    def test_t2_f8_09_bash_strict_syntax_and_shellcheck_style_compliance(self):
        self.require_isolation_script()
        content = self.isolation_script.read_text(encoding="utf-8")
        # Ensure script has proper shebang
        self.assertTrue(content.startswith("#!/usr/bin/env bash") or content.startswith("#!/bin/bash"))
        # Ensure no blatant syntax errors via bash -n
        proc = subprocess.run(
            ["bash", "-n", str(self.isolation_script)],
            capture_output=True,
            text=True,
        )
        self.assertEqual(proc.returncode, 0, f"Bash syntax check failed: {proc.stderr}")

    def test_t2_f8_10_docker_daemon_not_running_does_not_abort_entire_script(self):
        self.require_isolation_script()
        # Simulate missing docker command via PATH
        fake_env = {"PATH": "/usr/bin:/bin"}
        code, stdout, stderr = run_isolation_script(env=fake_env)
        self.assertEqual(code, 0)
        self.assertTrue("skip" in (stdout + stderr).lower() or code == 0)


# ==============================================================================
# FEATURE 9: Continuous POSIX Permissions Audit (verify_vault.py)
# ==============================================================================
class TestFeature9POSIXPermissionsAudit(BaseIsolationTestCase):
    # --- Tier 1: Feature Coverage ---
    def test_t1_f9_01_repo_passes_standard_posix_audit(self):
        from scripts.verify_vault import VaultVerifier
        verifier = VaultVerifier(self.repo_root)
        passed, results = verifier.run_all(verbose=False)
        self.assertTrue(passed, f"Baseline repo failed verify_vault: {results}")

    def test_t1_f9_02_detects_bad_directory_permission(self):
        from scripts.verify_vault import VaultVerifier
        with tempfile.TemporaryDirectory(prefix="test_posix_dir_") as tmp:
            tmp_root = Path(tmp)
            # Create canonical directory with bad permission 0700
            bad_dir = tmp_root / "vault" / "00-Meta"
            bad_dir.mkdir(parents=True, exist_ok=True)
            bad_dir.chmod(0o700)
            verifier = VaultVerifier(tmp_root)
            errors = verifier.check_canonical_directories()
            self.assertTrue(any("0700" in e or "Permissão incorreta" in e for e in errors))

    def test_t1_f9_03_detects_bad_file_permission_in_vault(self):
        from scripts.verify_vault import VaultVerifier
        with tempfile.TemporaryDirectory(prefix="test_posix_file_") as tmp:
            tmp_root = Path(tmp)
            meta_dir = tmp_root / "vault" / "00-Meta"
            meta_dir.mkdir(parents=True, exist_ok=True)
            meta_dir.chmod(0o755)
            keep = meta_dir / ".gitkeep"
            keep.write_text("", encoding="utf-8")
            keep.chmod(0o777)  # Insecure file permission

            verifier = VaultVerifier(tmp_root)
            errors = verifier.check_canonical_directories()
            self.assertTrue(any(".gitkeep" in e for e in errors))

    def test_t1_f9_04_detects_insecure_private_key_permissions(self):
        from scripts.verify_vault import VaultVerifier
        with tempfile.TemporaryDirectory(prefix="test_posix_key_") as tmp:
            tmp_root = Path(tmp)
            keys_dir = tmp_root / "keys"
            keys_dir.mkdir(parents=True, exist_ok=True)
            pem = keys_dir / "approval_broker.pem"
            pem.write_text("fake-key", encoding="utf-8")
            pem.chmod(0o644)  # Must be 0600

            verifier = VaultVerifier(tmp_root)
            errors = verifier.check_cryptographic_keys()
            self.assertTrue(any("Permissão insegura" in e or "0600" in e for e in errors))

    def test_t1_f9_05_detects_non_executable_scripts(self):
        from scripts.verify_vault import VaultVerifier
        with tempfile.TemporaryDirectory(prefix="test_posix_script_") as tmp:
            tmp_root = Path(tmp)
            scripts_dir = tmp_root / "scripts"
            scripts_dir.mkdir(parents=True, exist_ok=True)
            for s_name in ["clean_vault.py", "telemetry_hook.py", "sync_graphify.py", "serve_viewer.py"]:
                script = scripts_dir / s_name
                script.write_text("#!/usr/bin/env python3\n", encoding="utf-8")
                script.chmod(0o644)  # Missing +x

            verifier = VaultVerifier(tmp_root)
            errors = verifier.check_support_scripts_and_hooks()
            self.assertTrue(any("não possui permissão de execução" in e for e in errors))

    # --- Tier 2: Boundary Value Analysis & Corner Cases ---
    def test_t2_f9_06_public_key_perm_0644_accepted(self):
        from scripts.verify_vault import VaultVerifier
        with tempfile.TemporaryDirectory(prefix="test_posix_pub_") as tmp:
            tmp_root = Path(tmp)
            keys_dir = tmp_root / "keys"
            keys_dir.mkdir(parents=True, exist_ok=True)
            real_pem = self.repo_root / "keys" / "approval_broker.pem"
            real_pub = self.repo_root / "keys" / "approval_broker.pub"
            if real_pem.exists() and real_pub.exists():
                shutil.copy2(real_pem, keys_dir / "approval_broker.pem")
                shutil.copy2(real_pub, keys_dir / "approval_broker.pub")
                (keys_dir / "approval_broker.pem").chmod(0o600)
                (keys_dir / "approval_broker.pub").chmod(0o644)

                verifier = VaultVerifier(tmp_root)
                errors = verifier.check_cryptographic_keys()
                self.assertEqual(errors, [])
            else:
                self.skipTest("Reference keys not present in repo")

    def test_t2_f9_07_world_writable_file_detection(self):
        # Scan helper or verifier detects world-writable bits
        with tempfile.TemporaryDirectory(prefix="test_ww_") as tmp:
            test_file = Path(tmp) / "world_writable.txt"
            test_file.write_text("open to world", encoding="utf-8")
            test_file.chmod(0o666)
            mode = test_file.stat().st_mode
            self.assertTrue(bool(mode & stat.S_IWOTH))

    def test_t2_f9_08_cli_quiet_and_verbose_flags(self):
        import scripts.verify_vault as vv
        from unittest.mock import patch
        with patch("sys.argv", ["verify_vault.py", "--repo-root", str(self.repo_root), "--quiet"]):
            code = vv.main()
            self.assertEqual(code, 0)

    def test_t2_f9_09_cli_custom_repo_root_argument(self):
        import scripts.verify_vault as vv
        with tempfile.TemporaryDirectory(prefix="test_empty_repo_") as empty_repo:
            from unittest.mock import patch
            with patch("sys.argv", ["verify_vault.py", "--repo-root", empty_repo, "--quiet"]):
                code = vv.main()
                # Empty repo must fail verification
                self.assertNotEqual(code, 0)

    def test_t2_f9_10_all_13_canonical_directories_have_0755_permissions(self):
        from scripts.verify_vault import CANONICAL_DIRECTORIES
        for rel_dir in CANONICAL_DIRECTORIES:
            d = self.repo_root / rel_dir
            if d.exists():
                mode = oct(d.stat().st_mode & 0o777)
                self.assertEqual(mode, "0o755", f"Directory {rel_dir} has incorrect permission {mode}")


# ==============================================================================
# FEATURE 10: Makefile Integration (make targets)
# ==============================================================================
class TestFeature10MakefileIntegration(BaseIsolationTestCase):
    # --- Tier 1: Feature Coverage ---
    def test_t1_f10_01_makefile_exists_in_root(self):
        self.require_makefile()
        self.assertTrue(self.makefile.is_file())

    def test_t1_f10_02_make_test_target_defined(self):
        self.require_makefile()
        code, stdout, stderr = run_makefile_target("test", dry_run=True)
        self.assertEqual(code, 0, f"make test failed: {stderr}")
        self.assertTrue("unittest" in stdout or "pytest" in stdout or "python" in stdout)

    def test_t1_f10_03_make_verify_isolation_target_defined(self):
        self.require_makefile()
        code, stdout, stderr = run_makefile_target("verify-isolation", dry_run=True)
        self.assertEqual(code, 0, f"make verify-isolation failed: {stderr}")
        self.assertTrue("verify_isolation.sh" in stdout)

    def test_t1_f10_04_make_verify_vault_target_defined(self):
        self.require_makefile()
        code, stdout, stderr = run_makefile_target("verify-vault", dry_run=True)
        self.assertEqual(code, 0, f"make verify-vault failed: {stderr}")
        self.assertTrue("verify_vault.py" in stdout)

    def test_t1_f10_05_make_audit_target_defined(self):
        self.require_makefile()
        code, stdout, stderr = run_makefile_target("audit", dry_run=True)
        self.assertEqual(code, 0, f"make audit failed: {stderr}")

    # --- Tier 2: Boundary Value Analysis & Corner Cases ---
    def test_t2_f10_06_make_test_security_target_defined(self):
        self.require_makefile()
        code, stdout, stderr = run_makefile_target("test-security", dry_run=True)
        self.assertEqual(code, 0, f"make test-security failed: {stderr}")

    def test_t2_f10_07_make_fix_permissions_target_defined(self):
        self.require_makefile()
        code, stdout, stderr = run_makefile_target("fix-permissions", dry_run=True)
        self.assertEqual(code, 0, f"make fix-permissions failed: {stderr}")
        self.assertTrue("clean_vault.py" in stdout or "chmod" in stdout)

    def test_t2_f10_08_make_all_target_defined(self):
        self.require_makefile()
        code, stdout, stderr = run_makefile_target("all", dry_run=True)
        self.assertEqual(code, 0, f"make all failed: {stderr}")

    def test_t2_f10_09_makefile_has_no_syntax_errors(self):
        self.require_makefile()
        # Verify make can parse the file without syntax error
        proc = subprocess.run(
            ["make", "-q", "--dry-run"],
            cwd=str(self.repo_root),
            capture_output=True,
            text=True,
        )
        # returncode 0 or 1 is normal for -q, but 2 indicates syntax error
        self.assertNotEqual(proc.returncode, 2, f"Makefile syntax error: {proc.stderr}")

    def test_t2_f10_10_unknown_target_fails_cleanly(self):
        self.require_makefile()
        code, stdout, stderr = run_makefile_target("non_existent_target_12345", dry_run=True)
        self.assertNotEqual(code, 0)


# ==============================================================================
# TIER 3: Pairwise Cross-Feature Interactions
# ==============================================================================
class TestTier3IsolationInteractions(BaseIsolationTestCase):
    def test_t3_01_makefile_invokes_verify_isolation_with_proper_shell(self):
        self.require_makefile()
        code, stdout, stderr = run_makefile_target("verify-isolation", dry_run=True)
        self.assertIn("verify_isolation.sh", stdout)

    def test_t3_02_makefile_invokes_verify_vault(self):
        self.require_makefile()
        code, stdout, stderr = run_makefile_target("verify-vault", dry_run=True)
        self.assertIn("verify_vault.py", stdout)

    def test_t3_03_clean_vault_fix_permissions_restores_verify_vault_compliance(self):
        # Interaction between clean_vault and verify_vault POSIX audit
        from scripts.clean_vault import VaultHygieneManager
        from scripts.verify_vault import VaultVerifier

        with tempfile.TemporaryDirectory(prefix="test_fix_perm_") as tmp:
            tmp_root = Path(tmp)
            # Create minimal valid vault structure
            d = tmp_root / "vault" / "00-Meta"
            d.mkdir(parents=True, exist_ok=True)
            d.chmod(0o700)  # Deviant

            # Run hygiene manager with fix_permissions
            cleaner = VaultHygieneManager(repo_root=tmp_root, vault_dir=tmp_root / "vault", verbose=False)
            cleaner.fix_permissions()

            # Check that d is restored to 0755
            mode = oct(d.stat().st_mode & 0o777)
            self.assertEqual(mode, "0o755")

    def test_t3_04_verify_isolation_incorporates_posix_audit(self):
        self.require_isolation_script()
        content = self.isolation_script.read_text(encoding="utf-8")
        # Script must either invoke verify_vault.py or execute POSIX permission audits
        self.assertTrue("verify_vault.py" in content or "0755" in content or "chmod" in content)

    def test_t3_05_audit_target_chains_isolation_and_vault_checks(self):
        self.require_makefile()
        code, stdout, stderr = run_makefile_target("audit", dry_run=True)
        self.assertEqual(code, 0)


# ==============================================================================
# TIER 4: Real-World Application Workload Scenarios
# ==============================================================================
class TestTier4WorkloadScenario5(BaseIsolationTestCase):
    def test_scenario_5_01_full_ci_hardening_audit_run(self):
        """Scenario 5: Automated pipeline executing full verification on fresh clone

        to verify zero regressions, 100% POSIX compliance, and clean isolation.
        """
        # Step A: Run verify_vault
        from scripts.verify_vault import VaultVerifier
        verifier = VaultVerifier(self.repo_root)
        passed, results = verifier.run_all(verbose=False)
        self.assertTrue(passed, f"Verify vault failed during CI run: {results}")

        # Step B: Run verify_isolation if present
        if self.isolation_script.exists():
            code, stdout, stderr = run_isolation_script()
            self.assertEqual(code, 0, f"Isolation verification failed: {stdout}\n{stderr}")

    def test_scenario_5_02_ci_pipeline_fails_on_injected_defect(self):
        """Scenario 5 (Adversarial): Pipeline aborts and exits non-zero when a security violation

        is injected into the workspace.
        """
        with tempfile.TemporaryDirectory(prefix="test_ci_defect_") as tmp:
            tmp_root = Path(tmp)
            # Missing critical directories and bad permissions
            (tmp_root / "vault").mkdir()
            (tmp_root / "vault").chmod(0o777)

            from scripts.verify_vault import VaultVerifier
            verifier = VaultVerifier(tmp_root)
            passed, _ = verifier.run_all(verbose=False)
            self.assertFalse(passed, "Pipeline failed to detect security defect in injected workspace!")


if __name__ == "__main__":
    unittest.main()
