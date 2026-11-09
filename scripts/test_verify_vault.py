#!/usr/bin/env python3
"""
scripts/test_verify_vault.py — Testes unitários para a suíte de verificação do vault.
"""

import os
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from scripts import verify_vault
from scripts.verify_vault import VaultVerifier


class TestVerifyVault(unittest.TestCase):
    def setUp(self):
        self.repo_root = Path(__file__).resolve().parent.parent

    def test_verifier_against_canonical_repo(self):
        verifier = VaultVerifier(self.repo_root)
        passed, results = verifier.run_all(verbose=False)
        for check_name, errors in results.items():
            self.assertEqual(errors, [], f"Falha na verificação '{check_name}': {errors}")
        self.assertTrue(passed)

    def test_canonical_directories_detects_missing_dir(self):
        temp_dir = tempfile.mkdtemp(prefix="test_verify_missing_dir_")
        try:
            verifier = VaultVerifier(temp_dir)
            errors = verifier.check_canonical_directories()
            self.assertTrue(len(errors) > 0)
            self.assertTrue(any("Diretório canônico ausente" in e for e in errors))
        finally:
            shutil.rmtree(temp_dir, ignore_errors=True)

    def test_canonical_directories_detects_bad_permission(self):
        temp_dir = tempfile.mkdtemp(prefix="test_verify_bad_perm_")
        try:
            temp_path = Path(temp_dir)
            # Cria a estrutura mínima
            for d in verify_vault.CANONICAL_DIRECTORIES:
                target_d = temp_path / d
                target_d.mkdir(parents=True, exist_ok=True)
                (target_d / ".gitkeep").touch()
                target_d.chmod(0o755)
                (target_d / ".gitkeep").chmod(0o644)

            # Corrompe a permissão de um diretório
            bad_dir = temp_path / "vault" / "00-Meta"
            bad_dir.chmod(0o700)

            verifier = VaultVerifier(temp_path)
            errors = verifier.check_canonical_directories()
            self.assertTrue(any("Permissão incorreta em vault/00-Meta" in e for e in errors))
        finally:
            shutil.rmtree(temp_dir, ignore_errors=True)

    def test_constitution_detects_missing_gov_rule(self):
        temp_dir = tempfile.mkdtemp(prefix="test_verify_const_")
        try:
            temp_path = Path(temp_dir)
            vault_dir = temp_path / "vault"
            vault_dir.mkdir(parents=True, exist_ok=True)
            agent_md = vault_dir / "agent.md"
            agent_md.write_text("# Constituição sem regras\n", encoding="utf-8")

            verifier = VaultVerifier(temp_path)
            errors = verifier.check_constitution()
            self.assertTrue(any("Regra de governança ausente em agent.md: GOV-001" in e for e in errors))
        finally:
            shutil.rmtree(temp_dir, ignore_errors=True)

    def test_cryptographic_keys_detects_insecure_pem_permission(self):
        temp_dir = tempfile.mkdtemp(prefix="test_verify_keys_")
        try:
            temp_path = Path(temp_dir)
            keys_dir = temp_path / "keys"
            keys_dir.mkdir(parents=True, exist_ok=True)
            pem = keys_dir / "approval_broker.pem"
            pem.write_text("dummy pem", encoding="utf-8")
            pem.chmod(0o644)  # Permissão insegura para chave privada

            verifier = VaultVerifier(temp_path)
            errors = verifier.check_cryptographic_keys()
            self.assertTrue(any("Permissão insegura" in e for e in errors))
        finally:
            shutil.rmtree(temp_dir, ignore_errors=True)

    def test_main_cli_execution_returns_zero(self):
        with patch("sys.argv", ["verify_vault.py", "--repo-root", str(self.repo_root), "--quiet"]):
            code = verify_vault.main()
            self.assertEqual(code, 0)


if __name__ == "__main__":
    unittest.main()
