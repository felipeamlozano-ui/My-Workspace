#!/usr/bin/env python3
"""
scripts/test_clean_vault.py — Unit test suite for clean_vault.py hygiene and permissions.
"""

import os
import shutil
import stat
import tempfile
import time
import unittest
from pathlib import Path

from scripts.clean_vault import VaultHygieneManager


class TestVaultHygieneManager(unittest.TestCase):
    def setUp(self):
        self.test_dir = tempfile.mkdtemp(prefix="test_vault_")
        self.repo_root = Path(self.test_dir)
        self.vault_dir = self.repo_root / "vault"

        # Create mock directories
        for d in [
            "00-Meta",
            "01-Projects",
            "02-Contracts",
            "03-Findings",
            "04-Machine/plans",
            "04-Machine/runs",
            "04-Machine/scratch",
            "04-Machine/audio",
            "05-Graphify-Nodes",
        ]:
            (self.vault_dir / d).mkdir(parents=True, exist_ok=True)
            (self.vault_dir / d / ".gitkeep").touch()

        (self.repo_root / "scripts").mkdir(parents=True, exist_ok=True)
        (self.repo_root / "keys").mkdir(parents=True, exist_ok=True)

    def tearDown(self):
        shutil.rmtree(self.test_dir, ignore_errors=True)

    def test_protects_markdown_notes_and_constitution(self):
        note_meta = self.vault_dir / "00-Meta" / "hub.md"
        note_meta.write_text("# Central Hub\n")
        note_findings = self.vault_dir / "03-Findings" / "ADR_001.md"
        note_findings.write_text("# Finding 1\n")
        constitution = self.vault_dir / "agent.md"
        constitution.write_text("# Constitution\n")

        manager = VaultHygieneManager(
            repo_root=self.repo_root,
            vault_dir=self.vault_dir,
            dry_run=False,
        )
        manager.clean_os_and_compiler_junk()

        self.assertTrue(note_meta.exists())
        self.assertTrue(note_findings.exists())
        self.assertTrue(constitution.exists())
        self.assertTrue((self.vault_dir / "00-Meta" / ".gitkeep").exists())

    def test_deletes_os_junk_and_caches(self):
        junk_file = self.vault_dir / "01-Projects" / ".DS_Store"
        junk_file.write_text("junk")
        thumbs_file = self.repo_root / "Thumbs.db"
        thumbs_file.write_text("junk")
        cache_dir = self.repo_root / "scripts" / "__pycache__"
        cache_dir.mkdir(parents=True, exist_ok=True)
        (cache_dir / "test.cpython-311.pyc").write_text("bytecode")

        manager = VaultHygieneManager(
            repo_root=self.repo_root,
            vault_dir=self.vault_dir,
            dry_run=False,
        )
        manager.clean_os_and_compiler_junk()

        self.assertFalse(junk_file.exists())
        self.assertFalse(thumbs_file.exists())
        self.assertFalse(cache_dir.exists())

    def test_deletes_ephemeral_graph_dumps(self):
        graph_root = self.repo_root / "graph_data.json"
        graph_root.write_text('{"nodes": []}')
        graph_vault = self.vault_dir / "graph_data.json"
        graph_vault.write_text('{"nodes": []}')

        manager = VaultHygieneManager(
            repo_root=self.repo_root,
            vault_dir=self.vault_dir,
            dry_run=False,
        )
        manager.clean_ephemeral_graph_dumps()

        self.assertFalse(graph_root.exists())
        self.assertFalse(graph_vault.exists())

    def test_dry_run_leaves_files_intact(self):
        junk = self.vault_dir / ".DS_Store"
        junk.write_text("junk")

        manager = VaultHygieneManager(
            repo_root=self.repo_root,
            vault_dir=self.vault_dir,
            dry_run=True,
        )
        manager.clean_os_and_compiler_junk()

        self.assertTrue(junk.exists())
        self.assertEqual(len(manager.deleted_files), 1)

    def test_clean_scratch(self):
        scratch_file = self.vault_dir / "04-Machine" / "scratch" / "temp.log"
        scratch_file.write_text("temporary debug data")
        gitkeep = self.vault_dir / "04-Machine" / "scratch" / ".gitkeep"

        manager = VaultHygieneManager(
            repo_root=self.repo_root,
            vault_dir=self.vault_dir,
            dry_run=False,
        )
        manager.clean_machine_scratch(purge_scratch=True)

        self.assertFalse(scratch_file.exists())
        self.assertTrue(gitkeep.exists())

    def test_clean_old_runs(self):
        old_run = self.vault_dir / "04-Machine" / "runs" / "task_old"
        old_run.mkdir(parents=True, exist_ok=True)
        (old_run / "events.jsonl").write_text("{}")
        
        # Set mtime to 10 days ago
        ten_days_ago = time.time() - (10 * 86400)
        os.utime(old_run, (ten_days_ago, ten_days_ago))

        recent_run = self.vault_dir / "04-Machine" / "runs" / "task_new"
        recent_run.mkdir(parents=True, exist_ok=True)
        (recent_run / "events.jsonl").write_text("{}")

        manager = VaultHygieneManager(
            repo_root=self.repo_root,
            vault_dir=self.vault_dir,
            dry_run=False,
        )
        manager.clean_old_runs(retention_days=7)

        self.assertFalse(old_run.exists())
        self.assertTrue(recent_run.exists())

    def test_fix_permissions(self):
        test_dir = self.vault_dir / "01-Projects"
        test_file = test_dir / "card.md"
        test_file.write_text("# Card\n")
        test_script = self.repo_root / "scripts" / "tool.py"
        test_script.write_text("#!/usr/bin/env python3\n")
        priv_key = self.repo_root / "keys" / "approval_broker.pem"
        priv_key.write_text("PRIVATE KEY")
        pub_key = self.repo_root / "keys" / "approval_broker.pub"
        pub_key.write_text("PUBLIC KEY")

        # Set wrong permissions intentionally
        test_dir.chmod(0o777)
        test_file.chmod(0o666)
        test_script.chmod(0o644)
        priv_key.chmod(0o666)
        pub_key.chmod(0o666)

        manager = VaultHygieneManager(
            repo_root=self.repo_root,
            vault_dir=self.vault_dir,
            dry_run=False,
        )
        manager.fix_permissions()

        self.assertEqual(stat.S_IMODE(test_dir.stat().st_mode), 0o755)
        self.assertEqual(stat.S_IMODE(test_file.stat().st_mode), 0o644)
        self.assertEqual(stat.S_IMODE(test_script.stat().st_mode), 0o755)
        self.assertEqual(stat.S_IMODE(priv_key.stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(pub_key.stat().st_mode), 0o644)


if __name__ == "__main__":
    unittest.main()
