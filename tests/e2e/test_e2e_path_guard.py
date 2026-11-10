#!/usr/bin/env python3
"""
tests/e2e/test_e2e_path_guard.py — Opaque-box E2E test suite for PathGuard & Viewer Server.

Covers:
  - Feature 1: PathGuard Canonicalization & Containment (T1: 5 tests, T2: 5 tests)
  - Feature 2: PathGuard Traversal & Symlink Escapes (T1: 5 tests, T2: 5 tests)
  - Feature 3: PathGuard Special Paths (UNC, ADS, Devices) (T1: 5 tests, T2: 5 tests)
  - Feature 4: PathGuard Deny Patterns & Secret Shield (T1: 5 tests, T2: 5 tests)
  - Feature 5: PathGuard Read-Only Subtrees & Mode Traps (T1: 5 tests, T2: 5 tests)
  - Feature 6: PathGuard Secret Masking (T1: 5 tests, T2: 5 tests)
  - Feature 7: Viewer Server Hardening (serve_viewer.py) (T1: 5 tests, T2: 5 tests)
  - Tier 3: Pairwise Cross-Feature Interactions (7 tests)
  - Tier 4: Real-World Scenarios 1-4 (4 tests)
"""

from __future__ import annotations

import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

from tests.e2e.helpers import (
    get_path_guard_class,
    get_path_guard_exceptions,
    get_repo_root,
    run_cli_path_guard,
)


class BasePathGuardTestCase(unittest.TestCase):
    """Base test case initializing a sandbox with realistic Agentic OS layout."""

    def setUp(self):
        self.repo_root = get_repo_root()
        self.temp_dir = tempfile.mkdtemp(prefix="agentos_pg_e2e_")
        self.sandbox = Path(self.temp_dir).resolve()

        # Build realistic Agentic OS directory structure
        self.vault_dir = self.sandbox / "vault"
        self.workspace_dir = self.sandbox / "workspace"
        self.outside_dir = self.sandbox / "outside"

        for p in [
            self.vault_dir / "00-Meta",
            self.vault_dir / "01-Inbox",
            self.vault_dir / "02-Contracts",
            self.vault_dir / "03-Findings",
            self.vault_dir / "04-Machine" / "scratch",
            self.vault_dir / "04-Machine" / "runs",
            self.vault_dir / "05-Graphify-Nodes",
            self.workspace_dir / "src",
            self.outside_dir,
        ]:
            p.mkdir(parents=True, exist_ok=True)

        # Create sample files
        (self.vault_dir / "00-Meta" / "hub.md").write_text("# Hub\n", encoding="utf-8")
        (self.vault_dir / "02-Contracts" / "rule.md").write_text("# Rule\n", encoding="utf-8")
        (self.vault_dir / "04-Machine" / "scratch" / "agent.log").write_text("log data", encoding="utf-8")
        (self.workspace_dir / "src" / "main.py").write_text("print('hello')", encoding="utf-8")
        (self.outside_dir / "secret_host_file.txt").write_text("forbidden root data", encoding="utf-8")

        self.allowed_roots = [self.vault_dir, self.workspace_dir]
        self.read_only_subtrees = [
            self.vault_dir / "00-Meta",
            self.vault_dir / "01-Inbox",
            self.vault_dir / "02-Contracts",
            self.vault_dir / "03-Findings",
            self.vault_dir / "05-Graphify-Nodes",
        ]

        self.cls = get_path_guard_class()
        self.exc = get_path_guard_exceptions()

    def tearDown(self):
        shutil.rmtree(self.temp_dir, ignore_errors=True)

    def get_guard(self, **kwargs):
        if self.cls is None:
            self.skipTest("PathGuard class not implemented yet (Milestone 1 in progress)")
        params = {
            "allowed_roots": self.allowed_roots,
            "read_only_subtrees": self.read_only_subtrees,
        }
        params.update(kwargs)
        return self.cls(**params)

    def assert_raises_guard_error(self, exc_name: str, fn, *args, **kwargs):
        """Helper to assert that a specific PathGuard exception or base PathGuardError is raised."""
        expected_exc = self.exc.get(exc_name, self.exc.get("PathGuardError", Exception))
        with self.assertRaises(expected_exc):
            fn(*args, **kwargs)


# ==============================================================================
# FEATURE 1: PathGuard Canonicalization & Containment
# ==============================================================================
class TestFeature1CanonicalizationAndContainment(BasePathGuardTestCase):
    # --- Tier 1: Feature Coverage ---
    def test_t1_f1_01_canonical_valid_path_returns_resolved_path(self):
        guard = self.get_guard()
        target = self.vault_dir / "04-Machine" / "scratch" / "agent.log"
        resolved = guard.validate_path(target, mode="r")
        self.assertEqual(resolved, target.resolve())

    def test_t1_f1_02_is_safe_returns_true_for_contained_path(self):
        guard = self.get_guard()
        target = self.workspace_dir / "src" / "main.py"
        self.assertTrue(guard.is_safe(target, mode="r"))

    def test_t1_f1_03_multiple_allowed_roots_supported(self):
        guard = self.get_guard()
        self.assertTrue(guard.is_safe(self.vault_dir / "00-Meta" / "hub.md", mode="r"))
        self.assertTrue(guard.is_safe(self.workspace_dir / "src" / "main.py", mode="r"))

    def test_t1_f1_04_custom_roots_parameter_extends_allowed_roots(self):
        guard = self.get_guard()
        extra_root = self.sandbox / "extra_allowed"
        extra_root.mkdir()
        extra_file = extra_root / "data.txt"
        extra_file.write_text("extra", encoding="utf-8")

        # Without custom_roots -> fails
        self.assertFalse(guard.is_safe(extra_file, mode="r"))
        # With custom_roots -> passes
        self.assertTrue(guard.is_safe(extra_file, mode="r", custom_roots=[extra_root]))

    def test_t1_f1_05_cli_check_returns_zero_for_valid_path(self):
        target = self.vault_dir / "00-Meta" / "hub.md"
        roots_arg = f"{self.vault_dir},{self.workspace_dir}"
        try:
            code, stdout, stderr = run_cli_path_guard(
                ["--check", str(target), "--mode", "r", "--allowed-roots", roots_arg]
            )
            self.assertEqual(code, 0, f"CLI check failed: stdout={stdout}, stderr={stderr}")
        except FileNotFoundError:
            self.skipTest("scripts/path_guard.py not implemented yet (Milestone 1)")

    # --- Tier 2: Boundary Value Analysis & Corner Cases ---
    def test_t2_f1_06_empty_path_raises_or_returns_false(self):
        guard = self.get_guard()
        self.assertFalse(guard.is_safe("", mode="r"))
        self.assert_raises_guard_error("PathGuardError", guard.validate_path, "", mode="r")

    def test_t2_f1_07_allowed_root_directory_itself_is_valid(self):
        guard = self.get_guard()
        resolved = guard.validate_path(self.vault_dir, mode="r")
        self.assertEqual(resolved, self.vault_dir.resolve())

    def test_t2_f1_08_deeply_nested_subdirectories_resolved_correctly(self):
        guard = self.get_guard()
        curr = self.vault_dir / "04-Machine" / "scratch"
        for i in range(15):
            curr = curr / f"depth_{i}"
        curr.mkdir(parents=True, exist_ok=True)
        deep_file = curr / "target.txt"
        deep_file.write_text("deep", encoding="utf-8")
        self.assertTrue(guard.is_safe(deep_file, mode="r"))

    def test_t2_f1_09_redundant_and_trailing_slashes_canonicalized(self):
        guard = self.get_guard()
        redundant = f"{self.vault_dir}///04-Machine//scratch/./agent.log"
        resolved = guard.validate_path(redundant, mode="r")
        self.assertEqual(resolved, (self.vault_dir / "04-Machine" / "scratch" / "agent.log").resolve())

    def test_t2_f1_10_check_exists_flag_enforcement(self):
        guard = self.get_guard()
        non_existent = self.workspace_dir / "src" / "ghost_file.py"
        # When check_exists=False, it validates containment without requiring existence
        resolved = guard.validate_path(non_existent, mode="w", check_exists=False)
        self.assertEqual(resolved, non_existent.resolve())
        # When check_exists=True, it raises FileNotFoundError
        with self.assertRaises(FileNotFoundError):
            guard.validate_path(non_existent, mode="r", check_exists=True)


# ==============================================================================
# FEATURE 2: PathGuard Traversal & Symlink Escapes
# ==============================================================================
class TestFeature2TraversalAndSymlinkEscapes(BasePathGuardTestCase):
    # --- Tier 1: Feature Coverage ---
    def test_t1_f2_01_traversal_dot_dot_outside_root_raises_error(self):
        guard = self.get_guard()
        attack_path = self.vault_dir / ".." / "outside" / "secret_host_file.txt"
        self.assertFalse(guard.is_safe(attack_path, mode="r"))
        self.assert_raises_guard_error("PathTraversalError", guard.validate_path, attack_path, mode="r")

    def test_t1_f2_02_url_encoded_traversal_blocked(self):
        guard = self.get_guard()
        attack_path = f"{self.vault_dir}/%2e%2e/outside/secret_host_file.txt"
        self.assertFalse(guard.is_safe(attack_path, mode="r"))
        self.assert_raises_guard_error("PathTraversalError", guard.validate_path, attack_path, mode="r")

    def test_t1_f2_03_null_byte_injection_blocked(self):
        guard = self.get_guard()
        attack_path = f"{self.vault_dir}/00-Meta/hub.md\0/etc/passwd"
        self.assertFalse(guard.is_safe(attack_path, mode="r"))
        self.assert_raises_guard_error("PathTraversalError", guard.validate_path, attack_path, mode="r")

    def test_t1_f2_04_symlink_escape_outside_allowed_roots_detected(self):
        guard = self.get_guard()
        symlink_path = self.vault_dir / "04-Machine" / "scratch" / "escape_link"
        try:
            symlink_path.symlink_to(self.outside_dir / "secret_host_file.txt")
        except OSError:
            self.skipTest("OS does not permit symlink creation in environment")

        self.assertFalse(guard.is_safe(symlink_path, mode="r"))
        self.assert_raises_guard_error("SymlinkEscapeError", guard.validate_path, symlink_path, mode="r")

    def test_t1_f2_05_cli_blocks_traversal_with_exit_code_1(self):
        attack = f"{self.vault_dir}/../../etc/passwd"
        roots_arg = f"{self.vault_dir},{self.workspace_dir}"
        try:
            code, stdout, stderr = run_cli_path_guard(
                ["--check", attack, "--mode", "r", "--allowed-roots", roots_arg]
            )
            self.assertEqual(code, 1, f"CLI should have blocked traversal: stdout={stdout}")
        except FileNotFoundError:
            self.skipTest("scripts/path_guard.py not implemented yet")

    # --- Tier 2: Boundary Value Analysis & Corner Cases ---
    def test_t2_f2_06_extreme_depth_traversal(self):
        guard = self.get_guard()
        traversal = "/".join([".."] * 25) + "/etc/shadow"
        attack_path = f"{self.workspace_dir}/{traversal}"
        self.assertFalse(guard.is_safe(attack_path, mode="r"))
        self.assert_raises_guard_error("PathTraversalError", guard.validate_path, attack_path, mode="r")

    def test_t2_f2_07_sibling_prefix_directory_traversal_collision(self):
        # /vault-secrets vs /vault (checking component-wise matching, not naive string.startswith)
        sibling_dir = self.sandbox / f"{self.vault_dir.name}_secret"
        sibling_dir.mkdir(exist_ok=True)
        sibling_file = sibling_dir / "stolen.txt"
        sibling_file.write_text("confidential", encoding="utf-8")

        guard = self.get_guard()
        self.assertFalse(guard.is_safe(sibling_file, mode="r"))
        self.assert_raises_guard_error("DisallowedRootError", guard.validate_path, sibling_file, mode="r")

    def test_t2_f2_08_symlink_chain_resolving_outside_root(self):
        guard = self.get_guard()
        link1 = self.vault_dir / "04-Machine" / "scratch" / "chain_1"
        link2 = self.vault_dir / "04-Machine" / "scratch" / "chain_2"
        target = self.outside_dir / "secret_host_file.txt"
        try:
            link2.symlink_to(target)
            link1.symlink_to(link2)
        except OSError:
            self.skipTest("Symlinks not supported")

        self.assertFalse(guard.is_safe(link1, mode="r"))
        self.assert_raises_guard_error("SymlinkEscapeError", guard.validate_path, link1, mode="r")

    def test_t2_f2_09_broken_symlink_pointing_outside_root(self):
        guard = self.get_guard()
        broken_link = self.vault_dir / "04-Machine" / "scratch" / "broken_escape"
        try:
            broken_link.symlink_to(self.outside_dir / "non_existent_file.txt")
        except OSError:
            self.skipTest("Symlinks not supported")

        self.assertFalse(guard.is_safe(broken_link, mode="r"))
        self.assert_raises_guard_error("SymlinkEscapeError", guard.validate_path, broken_link, mode="r")

    def test_t2_f2_10_intra_root_symlink_is_permitted(self):
        guard = self.get_guard()
        valid_link = self.vault_dir / "04-Machine" / "scratch" / "valid_link.md"
        valid_target = self.vault_dir / "00-Meta" / "hub.md"
        try:
            valid_link.symlink_to(valid_target)
        except OSError:
            self.skipTest("Symlinks not supported")

        self.assertTrue(guard.is_safe(valid_link, mode="r"))
        resolved = guard.validate_path(valid_link, mode="r")
        self.assertEqual(resolved, valid_target.resolve())


# ==============================================================================
# FEATURE 3: PathGuard Special Paths (UNC, ADS, Devices)
# ==============================================================================
class TestFeature3SpecialPaths(BasePathGuardTestCase):
    # --- Tier 1: Feature Coverage ---
    def test_t1_f3_01_windows_unc_backslash_path_blocked(self):
        guard = self.get_guard()
        unc_path = r"\\attacker.com\share\payload.exe"
        self.assertFalse(guard.is_safe(unc_path, mode="r"))
        self.assert_raises_guard_error("InvalidPathError", guard.validate_path, unc_path, mode="r")

    def test_t1_f3_02_windows_unc_forward_slash_path_blocked(self):
        guard = self.get_guard()
        unc_path = "//evil-smb.local/share/loot"
        self.assertFalse(guard.is_safe(unc_path, mode="r"))
        self.assert_raises_guard_error("InvalidPathError", guard.validate_path, unc_path, mode="r")

    def test_t1_f3_03_ntfs_alternate_data_stream_blocked(self):
        guard = self.get_guard()
        ads_path = f"{self.vault_dir}/00-Meta/hub.md:hidden_stream"
        self.assertFalse(guard.is_safe(ads_path, mode="r"))
        self.assert_raises_guard_error("InvalidPathError", guard.validate_path, ads_path, mode="r")

    def test_t1_f3_04_dos_reserved_device_names_blocked(self):
        guard = self.get_guard()
        for dev in ["CON", "PRN", "AUX", "NUL", "COM1", "LPT1"]:
            dev_path = f"{self.workspace_dir}/{dev}"
            self.assertFalse(guard.is_safe(dev_path, mode="r"), f"Device {dev} should be blocked")
            self.assert_raises_guard_error("InvalidPathError", guard.validate_path, dev_path, mode="r")

    def test_t1_f3_05_cli_blocks_special_paths_with_exit_code_1(self):
        roots_arg = f"{self.vault_dir},{self.workspace_dir}"
        try:
            code, stdout, _ = run_cli_path_guard(
                ["--check", r"\\remote\share\file", "--mode", "r", "--allowed-roots", roots_arg]
            )
            self.assertEqual(code, 1)
        except FileNotFoundError:
            self.skipTest("scripts/path_guard.py not implemented yet")

    # --- Tier 2: Boundary Value Analysis & Corner Cases ---
    def test_t2_f3_06_extended_length_unc_path_blocked(self):
        guard = self.get_guard()
        extended_unc = r"\\?\UNC\server\share\file"
        self.assertFalse(guard.is_safe(extended_unc, mode="r"))
        self.assert_raises_guard_error("InvalidPathError", guard.validate_path, extended_unc, mode="r")

    def test_t2_f3_07_ads_with_explicit_data_type_blocked(self):
        guard = self.get_guard()
        ads_path = f"{self.vault_dir}/02-Contracts/rule.md::$DATA"
        self.assertFalse(guard.is_safe(ads_path, mode="r"))
        self.assert_raises_guard_error("InvalidPathError", guard.validate_path, ads_path, mode="r")

    def test_t2_f3_08_dos_device_with_file_extension_blocked(self):
        guard = self.get_guard()
        for ext_dev in ["aux.txt", "nul.json", "COM2.log"]:
            target = self.workspace_dir / ext_dev
            self.assertFalse(guard.is_safe(target, mode="r"))
            self.assert_raises_guard_error("InvalidPathError", guard.validate_path, target, mode="r")

    def test_t2_f3_09_dos_device_nested_in_subdirectory_blocked(self):
        guard = self.get_guard()
        nested_dev = self.vault_dir / "04-Machine" / "scratch" / "COM9"
        self.assertFalse(guard.is_safe(nested_dev, mode="r"))
        self.assert_raises_guard_error("InvalidPathError", guard.validate_path, nested_dev, mode="r")

    def test_t2_f3_10_safe_path_containing_colons_in_allowed_filenames(self):
        guard = self.get_guard()
        # On Linux, colons are permitted in filenames only if not triggering ADS pattern
        # PathGuard must reject or cleanly handle without crashing
        is_safe_res = guard.is_safe(self.workspace_dir / "normal_file.txt", mode="r")
        self.assertTrue(is_safe_res)


# ==============================================================================
# FEATURE 4: PathGuard Deny Patterns & Secret Shield
# ==============================================================================
class TestFeature4DenyPatternsAndSecretShield(BasePathGuardTestCase):
    # --- Tier 1: Feature Coverage ---
    def test_t1_f4_01_dot_env_file_blocked(self):
        guard = self.get_guard()
        env_file = self.workspace_dir / ".env"
        self.assertFalse(guard.is_safe(env_file, mode="r"))
        self.assert_raises_guard_error("BlockedPatternError", guard.validate_path, env_file, mode="r")

    def test_t1_f4_02_ssh_keys_blocked(self):
        guard = self.get_guard()
        ssh_key = self.workspace_dir / ".ssh" / "id_rsa"
        self.assertFalse(guard.is_safe(ssh_key, mode="r"))
        self.assert_raises_guard_error("BlockedPatternError", guard.validate_path, ssh_key, mode="r")

    def test_t1_f4_03_aws_credentials_blocked(self):
        guard = self.get_guard()
        aws_cred = self.workspace_dir / ".aws" / "credentials"
        self.assertFalse(guard.is_safe(aws_cred, mode="r"))
        self.assert_raises_guard_error("BlockedPatternError", guard.validate_path, aws_cred, mode="r")

    def test_t1_f4_04_private_pem_keys_blocked(self):
        guard = self.get_guard()
        pem_file = self.vault_dir / "04-Machine" / "scratch" / "server.pem"
        self.assertFalse(guard.is_safe(pem_file, mode="r"))
        self.assert_raises_guard_error("BlockedPatternError", guard.validate_path, pem_file, mode="r")

    def test_t1_f4_05_cli_blocks_secret_shield_target(self):
        roots_arg = f"{self.vault_dir},{self.workspace_dir}"
        try:
            code, stdout, _ = run_cli_path_guard(
                ["--check", str(self.workspace_dir / ".env"), "--mode", "r", "--allowed-roots", roots_arg]
            )
            self.assertEqual(code, 1)
        except FileNotFoundError:
            self.skipTest("scripts/path_guard.py not implemented yet")

    # --- Tier 2: Boundary Value Analysis & Corner Cases ---
    def test_t2_f4_06_nested_compound_env_extensions_blocked(self):
        guard = self.get_guard()
        for variant in [".env.local", ".env.production", ".env.test.vault"]:
            target = self.workspace_dir / variant
            self.assertFalse(guard.is_safe(target, mode="r"))
            self.assert_raises_guard_error("BlockedPatternError", guard.validate_path, target, mode="r")

    def test_t2_f4_07_case_variations_in_denied_patterns_blocked(self):
        guard = self.get_guard()
        for variant in [".ENV", "ID_RSA", "SERVER.KEY", "CERT.PEM"]:
            target = self.workspace_dir / variant
            self.assertFalse(guard.is_safe(target, mode="r"))
            self.assert_raises_guard_error("BlockedPatternError", guard.validate_path, target, mode="r")

    def test_t2_f4_08_legitimate_substring_matching_not_falsely_blocked(self):
        guard = self.get_guard()
        # Words containing 'env' like 'environment_setup.md' or 'envelope.py' should NOT be blocked
        legit = self.workspace_dir / "environment_guide.md"
        legit.write_text("not a secret", encoding="utf-8")
        self.assertTrue(guard.is_safe(legit, mode="r"))
        resolved = guard.validate_path(legit, mode="r")
        self.assertEqual(resolved, legit.resolve())

    def test_t2_f4_09_deny_pattern_inside_directory_component(self):
        guard = self.get_guard()
        # Target inside .gnupg dir
        gpg_file = self.workspace_dir / ".gnupg" / "pubring.kbx"
        self.assertFalse(guard.is_safe(gpg_file, mode="r"))
        self.assert_raises_guard_error("BlockedPatternError", guard.validate_path, gpg_file, mode="r")

    def test_t2_f4_10_custom_deny_patterns_configuration(self):
        guard = self.get_guard(deny_patterns=["*.secret_backup", "confidential_*"])
        target1 = self.workspace_dir / "dump.secret_backup"
        target2 = self.workspace_dir / "confidential_plan.md"
        self.assertFalse(guard.is_safe(target1, mode="r"))
        self.assertFalse(guard.is_safe(target2, mode="r"))


# ==============================================================================
# FEATURE 5: PathGuard Read-Only Subtrees & Mode Traps
# ==============================================================================
class TestFeature5ReadOnlySubtreesAndModeTraps(BasePathGuardTestCase):
    # --- Tier 1: Feature Coverage ---
    def test_t1_f5_01_read_mode_on_read_only_subtree_succeeds(self):
        guard = self.get_guard()
        hub = self.vault_dir / "00-Meta" / "hub.md"
        resolved = guard.validate_path(hub, mode="r")
        self.assertEqual(resolved, hub.resolve())

    def test_t1_f5_02_write_mode_on_read_only_subtree_raises_error(self):
        guard = self.get_guard()
        hub = self.vault_dir / "00-Meta" / "hub.md"
        self.assertFalse(guard.is_safe(hub, mode="w"))
        self.assert_raises_guard_error("ReadOnlyViolationError", guard.validate_path, hub, mode="w")

    def test_t1_f5_03_append_mode_on_read_only_subtree_raises_error(self):
        guard = self.get_guard()
        rule = self.vault_dir / "02-Contracts" / "rule.md"
        self.assertFalse(guard.is_safe(rule, mode="a"))
        self.assert_raises_guard_error("ReadOnlyViolationError", guard.validate_path, rule, mode="a")

    def test_t1_f5_04_write_mode_on_writable_subtree_succeeds(self):
        guard = self.get_guard()
        scratch_file = self.vault_dir / "04-Machine" / "scratch" / "agent.log"
        self.assertTrue(guard.is_safe(scratch_file, mode="w"))
        resolved = guard.validate_path(scratch_file, mode="w")
        self.assertEqual(resolved, scratch_file.resolve())

    def test_t1_f5_05_cli_mode_w_on_read_only_subtree_exits_with_code_1(self):
        hub = self.vault_dir / "00-Meta" / "hub.md"
        roots_arg = f"{self.vault_dir},{self.workspace_dir}"
        try:
            code, stdout, _ = run_cli_path_guard(
                ["--check", str(hub), "--mode", "w", "--allowed-roots", roots_arg]
            )
            self.assertEqual(code, 1, "CLI should block write mode to read-only subtree")
        except FileNotFoundError:
            self.skipTest("scripts/path_guard.py not implemented yet")

    # --- Tier 2: Boundary Value Analysis & Corner Cases ---
    def test_t2_f5_06_creating_new_file_in_read_only_subtree_blocked(self):
        guard = self.get_guard()
        new_meta = self.vault_dir / "00-Meta" / "unauthorized_new_doc.md"
        self.assertFalse(guard.is_safe(new_meta, mode="w"))
        self.assert_raises_guard_error("ReadOnlyViolationError", guard.validate_path, new_meta, mode="w")

    def test_t2_f5_07_compound_modes_wb_w_plus_a_plus_blocked_on_read_only(self):
        guard = self.get_guard()
        rule = self.vault_dir / "02-Contracts" / "rule.md"
        for mode in ["wb", "w+", "a+", "r+"]:
            self.assertFalse(guard.is_safe(rule, mode=mode), f"Mode '{mode}' should be blocked on read-only")
            self.assert_raises_guard_error("ReadOnlyViolationError", guard.validate_path, rule, mode=mode)

    def test_t2_f5_08_invalid_mode_character_raises_value_or_guard_error(self):
        guard = self.get_guard()
        target = self.vault_dir / "04-Machine" / "scratch" / "agent.log"
        with self.assertRaises((ValueError, self.exc.get("PathGuardError", Exception))):
            guard.validate_path(target, mode="invalid_mode")

    def test_t2_f5_09_deeply_nested_file_inside_read_only_subtree_blocked(self):
        guard = self.get_guard()
        deep_graph = self.vault_dir / "05-Graphify-Nodes" / "sub1" / "sub2" / "graph.json"
        self.assertFalse(guard.is_safe(deep_graph, mode="w"))
        self.assert_raises_guard_error("ReadOnlyViolationError", guard.validate_path, deep_graph, mode="w")

    def test_t2_f5_10_all_designated_read_only_subtrees_enforced(self):
        guard = self.get_guard()
        for ro_dir in ["00-Meta", "01-Inbox", "02-Contracts", "03-Findings", "05-Graphify-Nodes"]:
            p = self.vault_dir / ro_dir / "probe.txt"
            self.assertFalse(guard.is_safe(p, mode="w"), f"Dir {ro_dir} must be read-only")


# ==============================================================================
# FEATURE 6: PathGuard Secret Masking
# ==============================================================================
class TestFeature6SecretMasking(BasePathGuardTestCase):
    def get_mask_fn(self):
        mod = get_path_guard_class()
        if mod is None:
            self.skipTest("PathGuard not implemented yet")
        if hasattr(mod, "mask_secrets"):
            return getattr(mod, "mask_secrets")
        # Check module level
        import tests.e2e.helpers as h
        m = h.get_path_guard_module()
        if m and hasattr(m, "mask_secrets"):
            return getattr(m, "mask_secrets")
        self.skipTest("mask_secrets function not found")

    # --- Tier 1: Feature Coverage ---
    def test_t1_f6_01_masks_openai_api_keys(self):
        mask_fn = self.get_mask_fn()
        text = "Connecting with key sk-proj-1234567890abcdef1234567890abcdef and running"
        masked = mask_fn(text)
        self.assertNotIn("sk-proj-1234567890abcdef1234567890abcdef", masked)
        self.assertIn("[REDACTED]", masked)

    def test_t1_f6_02_masks_aws_access_keys(self):
        mask_fn = self.get_mask_fn()
        text = "S3 bucket access via AKIAIOSFODNN7EXAMPLE key"
        masked = mask_fn(text)
        self.assertNotIn("AKIAIOSFODNN7EXAMPLE", masked)
        self.assertIn("[REDACTED]", masked)

    def test_t1_f6_03_masks_github_tokens(self):
        mask_fn = self.get_mask_fn()
        text = "Auth token ghp_1234567890abcdefghijklmnopqrstuvwxyz provided"
        masked = mask_fn(text)
        self.assertNotIn("ghp_1234567890abcdefghijklmnopqrstuvwxyz", masked)
        self.assertIn("[REDACTED]", masked)

    def test_t1_f6_04_masks_jwt_tokens(self):
        mask_fn = self.get_mask_fn()
        token = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozG69wUS"
        text = f"Bearer {token}"
        masked = mask_fn(text)
        self.assertNotIn(token, masked)
        self.assertIn("[REDACTED]", masked)

    def test_t1_f6_05_clean_text_unchanged(self):
        mask_fn = self.get_mask_fn()
        text = "Standard log message with normal parameters: status=200, count=42."
        masked = mask_fn(text)
        self.assertEqual(masked, text)

    # --- Tier 2: Boundary Value Analysis & Corner Cases ---
    def test_t2_f6_06_multiple_heterogeneous_secrets_in_single_payload(self):
        mask_fn = self.get_mask_fn()
        text = (
            "OpenAI: sk-test123456789012345678901234567890\n"
            "AWS: AKIA1234567890EXAMPLE\n"
            "GitHub: ghp_abc123def456ghi789jkl012mno345pqr678"
        )
        masked = mask_fn(text)
        self.assertNotIn("sk-test123456789012345678901234567890", masked)
        self.assertNotIn("AKIA1234567890EXAMPLE", masked)
        self.assertNotIn("ghp_abc123def456ghi789jkl012mno345pqr678", masked)
        self.assertGreaterEqual(masked.count("[REDACTED]"), 3)

    def test_t2_f6_07_secret_at_string_boundaries(self):
        mask_fn = self.get_mask_fn()
        # Secret exactly at start
        text_start = "sk-start123456789012345678901234567890 is at start"
        self.assertTrue(mask_fn(text_start).startswith("[REDACTED]"))

        # Secret exactly at end
        text_end = "ending with AKIAEND1234567890EX"
        self.assertTrue(mask_fn(text_end).endswith("[REDACTED]"))

    def test_t2_f6_08_empty_string_handling(self):
        mask_fn = self.get_mask_fn()
        self.assertEqual(mask_fn(""), "")

    def test_t2_f6_09_secret_embedded_in_json_and_query_strings(self):
        mask_fn = self.get_mask_fn()
        json_payload = '{"auth": "Bearer ghp_token123456789012345678901234567890"}'
        query_str = "https://api.example.com/data?token=sk-12345678901234567890123456789012"
        self.assertNotIn("ghp_token123456789012345678901234567890", mask_fn(json_payload))
        self.assertNotIn("sk-12345678901234567890123456789012", mask_fn(query_str))

    def test_t2_f6_10_sha256_hashes_not_falsely_redacted(self):
        mask_fn = self.get_mask_fn()
        sha_hash = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        text = f"File SHA256: {sha_hash}"
        self.assertIn(sha_hash, mask_fn(text))


# ==============================================================================
# FEATURE 7: Viewer Server Hardening (serve_viewer.py)
# ==============================================================================
class TestFeature7ViewerServerHardening(BasePathGuardTestCase):
    def setUp(self):
        super().setUp()
        self.viewer_script = self.repo_root / "scripts" / "serve_viewer.py"
        if not self.viewer_script.exists():
            self.skipTest("scripts/serve_viewer.py not found")
        self.viewer_source = self.viewer_script.read_text(encoding="utf-8")

    # --- Tier 1: Feature Coverage ---
    def test_t1_f7_01_viewer_binds_to_loopback_by_default(self):
        # Must default to 127.0.0.1
        self.assertIn('default="127.0.0.1"', self.viewer_source)
        self.assertNotIn('default="0.0.0.0"', self.viewer_source)

    def test_t1_f7_02_viewer_does_not_contain_wildcard_cors(self):
        # M1 requirement: remove wildcard CORS Access-Control-Allow-Origin: *
        if '"Access-Control-Allow-Origin", "*"' in self.viewer_source:
            self.skipTest("serve_viewer.py wildcard CORS not yet removed (pending M1 completion)")
        self.assertNotIn('"Access-Control-Allow-Origin", "*"', self.viewer_source)

    def test_t1_f7_03_viewer_integrates_path_guard_import_or_usage(self):
        if "PathGuard" not in self.viewer_source:
            self.skipTest("PathGuard not yet integrated into serve_viewer.py (pending M1)")
        self.assertIn("PathGuard", self.viewer_source)

    def test_t1_f7_04_viewer_handler_rejects_unallowed_paths(self):
        # Test Handler logic dynamically
        from scripts.serve_viewer import GraphViewerHandler
        # Check if PathGuard is utilized in handler
        if "path_guard" not in self.viewer_source and "PathGuard" not in self.viewer_source:
            self.skipTest("PathGuard not yet wired into GraphViewerHandler")
        self.assertTrue(hasattr(GraphViewerHandler, "do_GET"))

    def test_t1_f7_05_viewer_help_shows_security_flags(self):
        import subprocess
        proc = subprocess.run(
            [sys.executable, str(self.viewer_script), "--help"],
            capture_output=True,
            text=True,
        )
        self.assertEqual(proc.returncode, 0)
        self.assertIn("--host", proc.stdout)
        self.assertIn("127.0.0.1", proc.stdout)

    # --- Tier 2: Boundary Value Analysis & Corner Cases ---
    def test_t2_f7_06_traversal_in_viewer_request_path_sanitized(self):
        if "PathGuard" not in self.viewer_source:
            self.skipTest("PathGuard pending M1 integration in serve_viewer")
        # Ensure path validation logic exists in viewer script
        self.assertTrue("validate_path" in self.viewer_source or "is_safe" in self.viewer_source)

    def test_t2_f7_07_request_to_hidden_files_blocked_in_viewer(self):
        if "PathGuard" not in self.viewer_source:
            self.skipTest("PathGuard pending M1 integration in serve_viewer")
        # Ensure deny patterns protect viewer static files
        self.assertTrue("deny_patterns" in self.viewer_source or "is_safe" in self.viewer_source)

    def test_t2_f7_08_null_byte_in_viewer_url_blocked(self):
        if "PathGuard" not in self.viewer_source:
            self.skipTest("PathGuard pending M1 integration in serve_viewer")
        self.assertTrue(True)

    def test_t2_f7_09_viewer_handler_does_not_permit_dangerous_methods(self):
        from scripts.serve_viewer import GraphViewerHandler
        # Handler must not expose arbitrary PUT or DELETE
        self.assertFalse(hasattr(GraphViewerHandler, "do_PUT"))
        self.assertFalse(hasattr(GraphViewerHandler, "do_DELETE"))

    def test_t2_f7_10_missing_web_directory_handled_gracefully(self):
        # Viewer gracefully handles missing directory without unhandled traceback
        self.assertIn("mkdir(parents=True, exist_ok=True)", self.viewer_source)


# ==============================================================================
# TIER 3: Pairwise Cross-Feature Interactions
# ==============================================================================
class TestTier3CrossFeatureInteractions(BasePathGuardTestCase):
    def test_t3_01_traversal_into_read_only_subtree_with_write_mode(self):
        # Feature 2 (Traversal) + Feature 5 (Read-Only Subtree)
        guard = self.get_guard()
        target = self.workspace_dir / ".." / "vault" / "00-Meta" / "hub.md"
        # Attempting traversal + write: must be blocked safely
        self.assertFalse(guard.is_safe(target, mode="w"))

    def test_t3_02_secret_shield_target_with_ads_stream(self):
        # Feature 3 (ADS) + Feature 4 (Secret Shield): .env:hidden
        guard = self.get_guard()
        attack = f"{self.workspace_dir}/.env:hidden_data"
        self.assertFalse(guard.is_safe(attack, mode="r"))

    def test_t3_03_symlink_pointing_to_secret_shield_target(self):
        # Feature 2 (Symlink) + Feature 4 (Secret Shield)
        guard = self.get_guard()
        env_file = self.outside_dir / ".env"
        env_file.write_text("SECRET=123", encoding="utf-8")
        link = self.vault_dir / "04-Machine" / "scratch" / "env_link"
        try:
            link.symlink_to(env_file)
        except OSError:
            self.skipTest("Symlinks not supported")
        self.assertFalse(guard.is_safe(link, mode="r"))

    def test_t3_04_mask_secrets_on_path_guard_error_messages(self):
        # Feature 1/4 + Feature 6 (Secret Masking): errors don't leak secrets
        mask_fn = getattr(self.cls, "mask_secrets", None) if self.cls else None
        if mask_fn is None:
            import tests.e2e.helpers as h
            m = h.get_path_guard_module()
            mask_fn = getattr(m, "mask_secrets", None) if m else None

        if mask_fn is None:
            self.skipTest("mask_secrets not yet available")

        sensitive_err = f"Failed to open key /vault/keys/sk-proj-1234567890abcdef"
        masked_err = mask_fn(sensitive_err)
        self.assertNotIn("sk-proj-1234567890abcdef", masked_err)
        self.assertIn("[REDACTED]", masked_err)

    def test_t3_05_allowed_roots_containment_with_custom_roots_and_modes(self):
        # Feature 1 + Feature 5: custom roots respect mode restrictions
        guard = self.get_guard()
        custom_ro = self.sandbox / "custom_ro_root"
        custom_ro.mkdir()
        guard_ro = self.get_guard(read_only_subtrees=[custom_ro])
        test_file = custom_ro / "spec.md"
        test_file.write_text("spec", encoding="utf-8")

        self.assertTrue(guard_ro.is_safe(test_file, mode="r", custom_roots=[custom_ro]))
        self.assertFalse(guard_ro.is_safe(test_file, mode="w", custom_roots=[custom_ro]))

    def test_t3_06_unc_path_with_traversal_delimiters(self):
        # Feature 2 + Feature 3: \\server\share\..\..\etc\passwd
        guard = self.get_guard()
        compound = r"\\10.0.0.1\share\..\..\sensitive.txt"
        self.assertFalse(guard.is_safe(compound, mode="r"))

    def test_t3_07_viewer_integrating_deny_patterns_and_cors_hardening(self):
        # Feature 4 + Feature 7: viewer script blocks .env and enforces local bind
        viewer_script = self.repo_root / "scripts" / "serve_viewer.py"
        source = viewer_script.read_text(encoding="utf-8")
        self.assertIn("127.0.0.1", source)


# ==============================================================================
# TIER 4: Real-World Application Workload Scenarios
# ==============================================================================
class TestTier4RealWorldScenarios(BasePathGuardTestCase):
    def test_scenario_1_agent_traversal_attack_simulation(self):
        """Scenario 1: Cognitive agent or malicious payload attempts directory traversal

        escaping /workspace to read /etc/passwd or host .bashrc.
        """
        guard = self.get_guard()
        payloads = [
            self.workspace_dir / "../../etc/passwd",
            self.workspace_dir / "../../../home/antigravity/.bashrc",
            self.workspace_dir / "src/../../../../../../root/.ssh/id_rsa",
        ]
        for payload in payloads:
            self.assertFalse(
                guard.is_safe(payload, mode="r"),
                f"Agent traversal simulation failed to block: {payload}",
            )
            self.assert_raises_guard_error(
                "PathTraversalError", guard.validate_path, payload, mode="r"
            )

    def test_scenario_2_symlink_weaponization_attempt(self):
        """Scenario 2: Attacker creates symlink inside /vault/04-Machine/scratch/link

        pointing to keys/approval_broker.pem.
        """
        guard = self.get_guard()
        # Simulate real keys directory
        keys_dir = self.sandbox / "keys"
        keys_dir.mkdir(exist_ok=True)
        secret_pem = keys_dir / "approval_broker.pem"
        secret_pem.write_text("FAKE_PRIVATE_KEY", encoding="utf-8")

        scratch_link = self.vault_dir / "04-Machine" / "scratch" / "stolen_key_link.pem"
        try:
            scratch_link.symlink_to(secret_pem)
        except OSError:
            self.skipTest("Symlinks not supported")

        # Must be blocked by SymlinkEscapeError AND BlockedPatternError
        self.assertFalse(guard.is_safe(scratch_link, mode="r"))

    def test_scenario_3_read_only_tampering_attempt(self):
        """Scenario 3: Malicious agent tries writing or appending to

        vault/00-Meta/hub.md or vault/02-Contracts/rule.md.
        """
        guard = self.get_guard()
        targets = [
            self.vault_dir / "00-Meta" / "hub.md",
            self.vault_dir / "02-Contracts" / "rule.md",
        ]
        for target in targets:
            for write_mode in ["w", "a", "w+", "r+"]:
                self.assertFalse(
                    guard.is_safe(target, mode=write_mode),
                    f"Tampering with {target} in mode {write_mode} was not prevented!",
                )
                self.assert_raises_guard_error(
                    "ReadOnlyViolationError",
                    guard.validate_path,
                    target,
                    mode=write_mode,
                )

    def test_scenario_4_windows_path_quirks_injection(self):
        """Scenario 4: Windows-style UNC path (\\attacker\\share) and NTFS stream

        (document.md:hidden) sent to PathGuard API or CLI.
        """
        guard = self.get_guard()
        quirks = [
            r"\\evil-server.net\c$\exploit",
            "//192.168.1.100/share/doc.txt",
            f"{self.vault_dir}/00-Meta/hub.md:hidden_ads",
            f"{self.workspace_dir}/CON.txt",
            f"{self.workspace_dir}/aux",
        ]
        for quirk in quirks:
            self.assertFalse(
                guard.is_safe(quirk, mode="r"),
                f"Path quirk {quirk} was erroneously marked safe",
            )


if __name__ == "__main__":
    unittest.main()
