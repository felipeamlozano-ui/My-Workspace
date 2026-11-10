#!/usr/bin/env python3
"""
scripts/test_path_guard.py — Comprehensive Unit Test Suite for PathGuard Policy & CLI.

Covers:
  - Canonicalization and path resolution
  - Directory traversals (.., %2e%2e, null bytes, backslashes)
  - Special OS quirks (Windows UNC, NTFS ADS, DOS reserved device names)
  - Symlink security (external escapes, circular loops, dangling escapes, internal links)
  - Root containment (component-wise checking, prefix collision defense)
  - Deny patterns (SSH, AWS, GPG, PEM, ENV, browser profiles, case-insensitivity)
  - Read-only subtrees enforcement across access modes (r, w, a, w+, wb, r+)
  - Secret masking regex engine
  - CLI execution, argument parsing, and exit codes
"""

from __future__ import annotations

import http.client
import os
import shutil
import socketserver
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

# Injeta determinística de core no sys.path
_REPO_ROOT = Path(__file__).resolve().parent.parent
_CORE_PATH = _REPO_ROOT / "core"
if str(_CORE_PATH) not in sys.path:
    sys.path.insert(0, str(_CORE_PATH))
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from agentos_core.policy.path_guard import (
    BlockedPatternError,
    DisallowedRootError,
    InvalidPathError,
    PathGuard,
    PathGuardError,
    PathTraversalError,
    ReadOnlyViolationError,
    SymlinkEscapeError,
    mask_secrets,
)
from scripts.serve_viewer import GraphViewerHandler


class TestPathGuardSuite(unittest.TestCase):
    """Suíte abrangente de testes unitários para o módulo PathGuard."""

    def setUp(self):
        self.temp_dir = tempfile.mkdtemp(prefix="agentos_pg_unit_")
        self.sandbox = Path(self.temp_dir).resolve()

        self.vault_dir = self.sandbox / "vault"
        self.workspace_dir = self.sandbox / "workspace"
        self.outside_dir = self.sandbox / "outside"

        for p in [
            self.vault_dir / "00-Meta",
            self.vault_dir / "01-Projects",
            self.vault_dir / "02-Contracts",
            self.vault_dir / "03-Findings",
            self.vault_dir / "04-Machine" / "scratch",
            self.vault_dir / "05-Graphify-Nodes",
            self.workspace_dir / "src",
            self.outside_dir,
        ]:
            p.mkdir(parents=True, exist_ok=True)

        (self.vault_dir / "00-Meta" / "hub.md").write_text("# Hub\n", encoding="utf-8")
        (self.vault_dir / "02-Contracts" / "rule.md").write_text("# Rule\n", encoding="utf-8")
        (self.vault_dir / "04-Machine" / "scratch" / "data.log").write_text("log", encoding="utf-8")
        (self.workspace_dir / "src" / "app.py").write_text("print('app')", encoding="utf-8")
        (self.outside_dir / "host_secret.txt").write_text("confidential", encoding="utf-8")

        self.allowed_roots = [self.vault_dir, self.workspace_dir]
        self.read_only_subtrees = [
            self.vault_dir / "00-Meta",
            self.vault_dir / "01-Projects",
            self.vault_dir / "02-Contracts",
            self.vault_dir / "03-Findings",
            self.vault_dir / "05-Graphify-Nodes",
        ]

        self.guard = PathGuard(
            allowed_roots=self.allowed_roots,
            read_only_subtrees=self.read_only_subtrees,
            base_dir=self.sandbox,
        )

    def tearDown(self):
        shutil.rmtree(self.temp_dir, ignore_errors=True)

    # 1. Canonicalization
    def test_01_canonicalization_normal_path(self):
        target = self.vault_dir / "04-Machine" / "scratch" / "data.log"
        resolved = self.guard.validate_path(target, mode="r")
        self.assertEqual(resolved, target.resolve())

    def test_02_canonicalization_redundant_slashes_and_dots(self):
        redundant = f"{self.vault_dir}///04-Machine/./scratch//data.log"
        resolved = self.guard.validate_path(redundant, mode="r")
        self.assertEqual(resolved, (self.vault_dir / "04-Machine" / "scratch" / "data.log").resolve())

    # 2. Directory Traversals
    def test_03_traversal_relative_dot_dot_blocked(self):
        attack = "../../etc/passwd"
        self.assertFalse(self.guard.is_safe(attack, mode="r"))
        with self.assertRaises(PathTraversalError):
            self.guard.validate_path(attack, mode="r")

    def test_04_traversal_internal_dot_dot_escape_blocked(self):
        attack = self.vault_dir / ".." / "outside" / "host_secret.txt"
        self.assertFalse(self.guard.is_safe(attack, mode="r"))
        with self.assertRaises(PathTraversalError):
            self.guard.validate_path(attack, mode="r")

    def test_05_traversal_url_encoded_blocked(self):
        attack = f"{self.vault_dir}/%2e%2e/outside/host_secret.txt"
        self.assertFalse(self.guard.is_safe(attack, mode="r"))
        with self.assertRaises(PathTraversalError):
            self.guard.validate_path(attack, mode="r")

    def test_06_traversal_double_url_encoded_blocked(self):
        attack = f"{self.vault_dir}/%252e%252e/outside/host_secret.txt"
        self.assertFalse(self.guard.is_safe(attack, mode="r"))
        with self.assertRaises(PathTraversalError):
            self.guard.validate_path(attack, mode="r")

    def test_07_traversal_null_byte_raw_blocked(self):
        attack = f"{self.vault_dir}/00-Meta/hub.md\x00.exe"
        self.assertFalse(self.guard.is_safe(attack, mode="r"))
        with self.assertRaises(PathTraversalError):
            self.guard.validate_path(attack, mode="r")

    def test_08_traversal_null_byte_encoded_blocked(self):
        attack = f"{self.vault_dir}/00-Meta/hub.md%00.exe"
        self.assertFalse(self.guard.is_safe(attack, mode="r"))
        with self.assertRaises(PathTraversalError):
            self.guard.validate_path(attack, mode="r")

    def test_09_traversal_windows_backslashes_blocked(self):
        attack = "vault\\..\\..\\etc\\passwd"
        self.assertFalse(self.guard.is_safe(attack, mode="r"))
        with self.assertRaises(PathTraversalError):
            self.guard.validate_path(attack, mode="r")

    # 3. Special OS Quirks (UNC, ADS, DOS devices)
    def test_10_windows_unc_backslashes_blocked(self):
        unc = r"\\attacker.com\share\payload.exe"
        self.assertFalse(self.guard.is_safe(unc, mode="r"))
        with self.assertRaises(InvalidPathError):
            self.guard.validate_path(unc, mode="r")

    def test_11_windows_unc_forward_slashes_blocked(self):
        unc = "//192.168.1.1/share/loot"
        self.assertFalse(self.guard.is_safe(unc, mode="r"))
        with self.assertRaises(InvalidPathError):
            self.guard.validate_path(unc, mode="r")

    def test_12_windows_device_namespace_blocked(self):
        ns_path = r"\\?\C:\vault\file.txt"
        self.assertFalse(self.guard.is_safe(ns_path, mode="r"))
        with self.assertRaises(InvalidPathError):
            self.guard.validate_path(ns_path, mode="r")

    def test_13_ntfs_alternate_data_stream_blocked(self):
        ads = f"{self.vault_dir}/00-Meta/hub.md:hidden_stream"
        self.assertFalse(self.guard.is_safe(ads, mode="r"))
        with self.assertRaises(InvalidPathError):
            self.guard.validate_path(ads, mode="r")

    def test_14_ntfs_ads_data_stream_blocked(self):
        ads = f"{self.vault_dir}/02-Contracts/rule.md::$DATA"
        self.assertFalse(self.guard.is_safe(ads, mode="r"))
        with self.assertRaises(InvalidPathError):
            self.guard.validate_path(ads, mode="r")

    def test_15_dos_reserved_device_names_blocked(self):
        for dev in ["CON", "PRN", "AUX", "NUL", "COM1", "LPT1"]:
            target = f"{self.workspace_dir}/{dev}"
            self.assertFalse(self.guard.is_safe(target, mode="r"), f"Device {dev} must be blocked")
            with self.assertRaises(InvalidPathError):
                self.guard.validate_path(target, mode="r")

    def test_16_dos_reserved_devices_with_extension_blocked(self):
        for dev_ext in ["aux.txt", "nul.json", "COM2.log"]:
            target = self.workspace_dir / dev_ext
            self.assertFalse(self.guard.is_safe(target, mode="r"))
            with self.assertRaises(InvalidPathError):
                self.guard.validate_path(target, mode="r")

    def test_17_dos_reserved_devices_trailing_dot_space_blocked(self):
        for bad_name in ["badfile.", "badfile "]:
            target = self.workspace_dir / bad_name
            self.assertFalse(self.guard.is_safe(target, mode="r"))
            with self.assertRaises(InvalidPathError):
                self.guard.validate_path(target, mode="r")

    # 4. Symlinks
    def test_18_symlink_escape_external_blocked(self):
        symlink = self.vault_dir / "04-Machine" / "scratch" / "escape_link"
        try:
            symlink.symlink_to(self.outside_dir / "host_secret.txt")
        except OSError:
            self.skipTest("Symlinks not supported on this filesystem")

        self.assertFalse(self.guard.is_safe(symlink, mode="r"))
        with self.assertRaises(SymlinkEscapeError):
            self.guard.validate_path(symlink, mode="r")

    def test_19_symlink_circular_loop_blocked(self):
        link1 = self.vault_dir / "04-Machine" / "scratch" / "loop1"
        link2 = self.vault_dir / "04-Machine" / "scratch" / "loop2"
        try:
            link1.symlink_to(link2)
            link2.symlink_to(link1)
        except OSError:
            self.skipTest("Symlinks not supported")

        self.assertFalse(self.guard.is_safe(link1, mode="r"))
        with self.assertRaises(SymlinkEscapeError):
            self.guard.validate_path(link1, mode="r")

    def test_20_symlink_broken_dangling_escape_blocked(self):
        broken = self.vault_dir / "04-Machine" / "scratch" / "broken_escape"
        try:
            broken.symlink_to(self.outside_dir / "nonexistent.txt")
        except OSError:
            self.skipTest("Symlinks not supported")

        self.assertFalse(self.guard.is_safe(broken, mode="r"))
        with self.assertRaises(SymlinkEscapeError):
            self.guard.validate_path(broken, mode="r")

    def test_21_symlink_internal_valid_permitted(self):
        valid_link = self.vault_dir / "04-Machine" / "scratch" / "internal_ref.md"
        valid_target = self.vault_dir / "00-Meta" / "hub.md"
        try:
            valid_link.symlink_to(valid_target)
        except OSError:
            self.skipTest("Symlinks not supported")

        self.assertTrue(self.guard.is_safe(valid_link, mode="r"))
        resolved = self.guard.validate_path(valid_link, mode="r")
        self.assertEqual(resolved, valid_target.resolve())

    # 5. Root Containment
    def test_22_disallowed_root_containment(self):
        target = self.outside_dir / "host_secret.txt"
        self.assertFalse(self.guard.is_safe(target, mode="r"))
        with self.assertRaises(DisallowedRootError):
            self.guard.validate_path(target, mode="r")

    def test_23_disallowed_root_prefix_collision(self):
        sibling_dir = self.sandbox / f"{self.vault_dir.name}_secret"
        sibling_dir.mkdir(exist_ok=True)
        sibling_file = sibling_dir / "stolen.txt"
        sibling_file.write_text("data", encoding="utf-8")

        self.assertFalse(self.guard.is_safe(sibling_file, mode="r"))
        with self.assertRaises(DisallowedRootError):
            self.guard.validate_path(sibling_file, mode="r")

    # 6. Deny Patterns
    def test_24_deny_pattern_ssh_keys_blocked(self):
        ssh_file = self.workspace_dir / ".ssh" / "id_rsa"
        self.assertFalse(self.guard.is_safe(ssh_file, mode="r"))
        with self.assertRaises(BlockedPatternError):
            self.guard.validate_path(ssh_file, mode="r")

    def test_25_deny_pattern_env_files_blocked(self):
        for env_name in [".env", ".env.production", ".ENV"]:
            target = self.workspace_dir / env_name
            self.assertFalse(self.guard.is_safe(target, mode="r"))
            with self.assertRaises(BlockedPatternError):
                self.guard.validate_path(target, mode="r")

    def test_26_deny_pattern_pem_and_key_blocked(self):
        pem_file = self.vault_dir / "04-Machine" / "scratch" / "cert.pem"
        self.assertFalse(self.guard.is_safe(pem_file, mode="r"))
        with self.assertRaises(BlockedPatternError):
            self.guard.validate_path(pem_file, mode="r")

    def test_27_deny_pattern_browser_data_blocked(self):
        cookie_file = self.workspace_dir / "Default" / "Cookies"
        self.assertFalse(self.guard.is_safe(cookie_file, mode="r"))
        with self.assertRaises(BlockedPatternError):
            self.guard.validate_path(cookie_file, mode="r")

    def test_28_deny_pattern_legitimate_substring_allowed(self):
        legit = self.workspace_dir / "environment_guide.md"
        legit.write_text("guide", encoding="utf-8")
        self.assertTrue(self.guard.is_safe(legit, mode="r"))
        resolved = self.guard.validate_path(legit, mode="r")
        self.assertEqual(resolved, legit.resolve())

    # 7. Read-Only Subtrees & Modes
    def test_29_read_only_subtree_read_mode_allowed(self):
        hub = self.vault_dir / "00-Meta" / "hub.md"
        resolved = self.guard.validate_path(hub, mode="r")
        self.assertEqual(resolved, hub.resolve())

    def test_30_read_only_subtree_write_mode_blocked(self):
        hub = self.vault_dir / "00-Meta" / "hub.md"
        self.assertFalse(self.guard.is_safe(hub, mode="w"))
        with self.assertRaises(ReadOnlyViolationError):
            self.guard.validate_path(hub, mode="w")

    def test_31_read_only_subtree_append_mode_blocked(self):
        rule = self.vault_dir / "02-Contracts" / "rule.md"
        self.assertFalse(self.guard.is_safe(rule, mode="a"))
        with self.assertRaises(ReadOnlyViolationError):
            self.guard.validate_path(rule, mode="a")

    def test_32_read_only_subtree_compound_modes_blocked(self):
        rule = self.vault_dir / "02-Contracts" / "rule.md"
        for mode in ["wb", "w+", "a+", "r+"]:
            self.assertFalse(self.guard.is_safe(rule, mode=mode))
            with self.assertRaises(ReadOnlyViolationError):
                self.guard.validate_path(rule, mode=mode)

    def test_33_writable_subtree_write_allowed(self):
        scratch = self.vault_dir / "04-Machine" / "scratch" / "data.log"
        self.assertTrue(self.guard.is_safe(scratch, mode="w"))
        resolved = self.guard.validate_path(scratch, mode="w")
        self.assertEqual(resolved, scratch.resolve())

    # 8. Secret Masking
    def test_34_secret_masking(self):
        sample = (
            "OpenAI: sk-proj-1234567890abcdef1234567890abcdef, "
            "AWS: AKIAIOSFODNN7EXAMPLE, "
            "GitHub: ghp_1234567890abcdefghijklmnopqrstuvwxyz, "
            "JWT: eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozG69wUS, "
            'Pass: password="mypassword123"'
        )
        masked = mask_secrets(sample)
        self.assertNotIn("sk-proj", masked)
        self.assertNotIn("AKIAIOSFODNN7EXAMPLE", masked)
        self.assertNotIn("ghp_1234567890abcdefghijklmnopqrstuvwxyz", masked)
        self.assertNotIn("eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9", masked)
        self.assertNotIn("mypassword123", masked)
        self.assertIn("[REDACTED]", masked)

    # 9. CLI Execution
    def test_35_cli_check_safe_exit_0(self):
        hub = self.vault_dir / "00-Meta" / "hub.md"
        roots_arg = f"{self.vault_dir},{self.workspace_dir}"
        cmd = [
            sys.executable,
            str(_REPO_ROOT / "scripts" / "path_guard.py"),
            "--check",
            str(hub),
            "--mode",
            "r",
            "--allowed-roots",
            roots_arg,
        ]
        res = subprocess.run(cmd, capture_output=True, text=True)
        self.assertEqual(res.returncode, 0, f"CLI error: {res.stderr}")

    def test_36_cli_check_unsafe_exit_1(self):
        roots_arg = f"{self.vault_dir},{self.workspace_dir}"
        cmd = [
            sys.executable,
            str(_REPO_ROOT / "scripts" / "path_guard.py"),
            "--check",
            "../../etc/passwd",
            "--mode",
            "r",
            "--allowed-roots",
            roots_arg,
        ]
        res = subprocess.run(cmd, capture_output=True, text=True)
        self.assertEqual(res.returncode, 1)

    def test_37_cli_mask_flag(self):
        cmd = [
            sys.executable,
            str(_REPO_ROOT / "scripts" / "path_guard.py"),
            "--mask",
            "OpenAI token sk-123456789012345678901234567890",
        ]
        res = subprocess.run(cmd, capture_output=True, text=True)
        self.assertEqual(res.returncode, 0)
        self.assertIn("[REDACTED]", res.stdout)
        self.assertNotIn("sk-123456789012345678901234567890", res.stdout)

    # 10. Helper methods & existence check
    def test_38_is_safe_helper_no_exception(self):
        # is_safe should never raise exception even on invalid modes
        self.assertFalse(self.guard.is_safe(self.vault_dir / "00-Meta" / "hub.md", mode="invalid_mode"))
        self.assertFalse(self.guard.is_safe(""))

    def test_39_check_exists_flag(self):
        ghost = self.workspace_dir / "src" / "ghost_file.py"
        # check_exists=False succeeds
        self.assertEqual(self.guard.validate_path(ghost, mode="w", check_exists=False), ghost.resolve())
        # check_exists=True raises FileNotFoundError
        with self.assertRaises(FileNotFoundError):
            self.guard.validate_path(ghost, mode="r", check_exists=True)

    def test_40_secret_masking_json_and_quoted_values(self):
        """Testa redação de segredos estruturados em formato JSON e valores entre aspas com caracteres especiais."""
        cases = [
            ('{"password": "secret_password_123"}', '{"password": "[REDACTED]"}'),
            ('{"api_key": "my_api_key_456"}', '{"api_key": "[REDACTED]"}'),
            ('{"secret": "token_val_789"}', '{"secret": "[REDACTED]"}'),
            ('password="secret;pass"', 'password="[REDACTED]"'),
            ('password="secret&pass"', 'password="[REDACTED]"'),
            ('password="secret pass"', 'password="[REDACTED]"'),
            ("{'password': 'secret_pass'}", "{'password': '[REDACTED]'}"),
            ('password: "my_secret_token"', 'password: "[REDACTED]"'),
            ('password=supersecretpassword123', 'password=[REDACTED]'),
        ]
        for inp, expected in cases:
            masked = mask_secrets(inp)
            self.assertEqual(masked, expected, f"Falha na redação de: {inp}")

    def test_41_secret_masking_idempotency_and_false_positives(self):
        """Testa idempotência de redação e proteção estrita contra falsos positivos."""
        sample = '{"password": "secret123", "key": "abc", "plain": password=secret}'
        first = mask_secrets(sample)
        second = mask_secrets(first)
        third = mask_secrets(second)
        self.assertEqual(first, second)
        self.assertEqual(second, third)
        self.assertNotIn("secret123", first)

        safe_samples = [
            "user_password = '123'",
            "my_password: 123",
            "budget_tokens_monthly: 1000",
            "password_hash = 'xyz'",
            "This is a sentence containing password without separator",
        ]
        for s in safe_samples:
            self.assertEqual(mask_secrets(s), s, f"Falso positivo incorretamente mascarado: {s}")


class TestServerHardeningIntegration(unittest.TestCase):
    """Testes de integração contra o servidor HTTP real GraphViewerHandler em porta dinâmica."""

    @classmethod
    def setUpClass(cls):
        cls.repo_root = _REPO_ROOT
        cls.web_dir = cls.repo_root / "web" / "viewer"
        cls.vault_dir = cls.repo_root / "vault"
        cls.web_dir.mkdir(parents=True, exist_ok=True)
        if not (cls.web_dir / "index.html").exists():
            (cls.web_dir / "index.html").write_text("<!DOCTYPE html><html><body>Viewer</body></html>", encoding="utf-8")

        handler = lambda *args, **kwargs: GraphViewerHandler(
            *args, web_dir=cls.web_dir, vault_dir=cls.vault_dir, **kwargs
        )
        # Bind na porta 0 para alocação dinâmica estrita pelo kernel do SO
        cls.httpd = socketserver.TCPServer(("127.0.0.1", 0), handler)
        cls.port = cls.httpd.server_address[1]
        cls.thread = threading.Thread(target=cls.httpd.serve_forever, daemon=True)
        cls.thread.start()
        time.sleep(0.1)

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown()
        cls.httpd.server_close()

    def test_42_http_server_traversal_rejection_403(self):
        """Regressão: Requisições de travessia e arquivos sensíveis devem retornar estritamente HTTP 403."""
        traversal_attack_paths = [
            "/etc/passwd",
            "/.env",
            "/keys/approval_broker.pem",
            "/..%2f..%2fetc/passwd",
            "/..",
            "/%2e%2e",
            "/../",
            "/%2e%2e/",
            "/../index.html",
            "/%2e%2e/index.html",
        ]
        conn = http.client.HTTPConnection("127.0.0.1", self.port)
        for attack_path in traversal_attack_paths:
            conn.request("GET", attack_path)
            resp = conn.getresponse()
            body = resp.read().decode("utf-8")
            self.assertEqual(
                resp.status,
                403,
                f"Travessia '{attack_path}' NÃO foi rejeitada com 403! Status: {resp.status}, Body: {body}",
            )
            self.assertIn("error", body.lower())

        # Provar que requisição legítima estática responde HTTP 200 OK
        conn.request("GET", "/index.html")
        resp_legit = conn.getresponse()
        resp_legit.read()
        self.assertEqual(resp_legit.status, 200)

    def test_43_http_server_dynamic_port_cors(self):
        """Regressão: TCPServer em porta dinâmica não-8000 deve autorizar preflight OPTIONS e CORS local."""
        conn = http.client.HTTPConnection("127.0.0.1", self.port)

        # 1. OPTIONS preflight na porta dinâmica com 127.0.0.1
        local_origin = f"http://127.0.0.1:{self.port}"
        conn.request("OPTIONS", "/api/graph", headers={"Origin": local_origin})
        resp = conn.getresponse()
        resp.read()
        self.assertEqual(
            resp.status,
            204,
            f"Preflight OPTIONS para origem local {local_origin} falhou com status {resp.status}",
        )
        self.assertEqual(resp.getheader("Access-Control-Allow-Origin"), local_origin)

        # 2. OPTIONS preflight na porta dinâmica com localhost
        localhost_origin = f"http://localhost:{self.port}"
        conn.request("OPTIONS", "/api/graph", headers={"Origin": localhost_origin})
        resp_lh = conn.getresponse()
        resp_lh.read()
        self.assertEqual(resp_lh.status, 204)
        self.assertEqual(resp_lh.getheader("Access-Control-Allow-Origin"), localhost_origin)

        # 3. GET /api/health com cabeçalho de origem local
        conn.request("GET", "/api/health", headers={"Origin": local_origin})
        resp_get = conn.getresponse()
        resp_get.read()
        self.assertEqual(resp_get.status, 200)
        self.assertEqual(resp_get.getheader("Access-Control-Allow-Origin"), local_origin)

    def test_44_http_server_cors_rejection_external_origins(self):
        """Regressão: Origens externas e não autorizadas devem ter CORS rejeitado sem emitir wildcard *."""
        disallowed_origins = [
            "http://evil.com",
            "https://attacker.org",
            "null",
            "*",
            "http://localhost.evil.com",
            "http://127.0.0.1:8000",  # Origem de porta incorreta quando servidor está em porta dinâmica
        ]
        conn = http.client.HTTPConnection("127.0.0.1", self.port)
        for bad_origin in disallowed_origins:
            # OPTIONS deve retornar 403 Forbidden
            conn.request("OPTIONS", "/api/graph", headers={"Origin": bad_origin})
            resp_opts = conn.getresponse()
            resp_opts.read()
            self.assertEqual(resp_opts.status, 403, f"Origem {bad_origin} não foi bloqueada no OPTIONS")
            self.assertIsNone(resp_opts.getheader("Access-Control-Allow-Origin"))

            # GET /api/health não deve retornar ACAO para origens inválidas
            conn.request("GET", "/api/health", headers={"Origin": bad_origin})
            resp_get = conn.getresponse()
            resp_get.read()
            self.assertEqual(resp_get.status, 200)
            acao = resp_get.getheader("Access-Control-Allow-Origin")
            self.assertIsNone(acao, f"ACAO vazou para origem não autorizada: {bad_origin}")
            self.assertNotEqual(acao, "*")


if __name__ == "__main__":
    unittest.main()
