#!/usr/bin/env python3
"""
scripts/clean_vault.py — Agentic OS Vault Hygiene & Permission Guardian

Safely purges operating system garbage, compiler caches, and ephemeral graph dumps
while strictly safeguarding user markdown notes, knowledge graphs, and constitutional files.
Optionally normalizes filesystem permissions to address system umask 0000 anomalies.
"""

from __future__ import annotations

import argparse
import os
import shutil
import stat
import sys
import time
from pathlib import Path
from typing import List, Tuple

# Protected directories where markdown notes and architecture contracts reside.
# Files in these directories are NEVER purged by this hygiene script.
PROTECTED_KNOWLEDGE_DIRS = {
    "00-Meta",
    "01-Projects",
    "02-Contracts",
    "03-Findings",
    "05-Graphify-Nodes",
}

# OS junk patterns and ephemeral runtime files that must be cleaned
OS_JUNK_FILENAMES = {
    ".DS_Store",
    "Thumbs.db",
    "desktop.ini",
    "ehthumbs.db",
}

JUNK_EXTENSIONS = {
    ".pyc",
    ".pyo",
    ".swp",
    ".swo",
}

CACHE_DIR_NAMES = {
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    ".parcel-cache",
}

EPHEMERAL_ROOT_GRAPH_FILES = {
    "graph_data.json",
    "graph_fallback.js",
}


class VaultHygieneManager:
    def __init__(
        self,
        repo_root: Path,
        vault_dir: Path,
        dry_run: bool = False,
        verbose: bool = False,
    ):
        self.repo_root = repo_root.resolve()
        self.vault_dir = vault_dir.resolve()
        self.dry_run = dry_run
        self.verbose = verbose

        self.deleted_files: List[Path] = []
        self.deleted_dirs: List[Path] = []
        self.repaired_permissions: List[Tuple[Path, str, str]] = []
        self.bytes_freed: int = 0

    def log(self, message: str) -> None:
        if self.verbose:
            print(f"[clean_vault] {message}")

    def safe_remove_file(self, file_path: Path, reason: str) -> bool:
        """Safely removes an ephemeral junk file, verifying it is not protected."""
        # Safety assertion: Never remove .gitkeep
        if file_path.name == ".gitkeep":
            return False

        # Safety assertion: Never remove markdown notes in protected knowledge areas
        rel_to_vault = None
        try:
            rel_to_vault = file_path.relative_to(self.vault_dir)
        except ValueError:
            pass

        if rel_to_vault is not None:
            parts = rel_to_vault.parts
            if len(parts) > 0 and parts[0] in PROTECTED_KNOWLEDGE_DIRS:
                if file_path.suffix.lower() in {".md", ".yaml", ".yml"}:
                    self.log(f"SAFETY GUARD: Preserving user note {file_path}")
                    return False
            if parts == ("agent.md",):
                self.log(f"SAFETY GUARD: Preserving constitution {file_path}")
                return False

        file_size = 0
        try:
            file_size = file_path.stat().st_size
        except OSError:
            pass

        if self.dry_run:
            print(f"[DRY-RUN] Would delete file: {file_path} ({reason})")
        else:
            try:
                file_path.unlink()
                print(f"[DELETED] {file_path} ({reason})")
            except OSError as err:
                print(f"[ERROR] Could not delete {file_path}: {err}", file=sys.stderr)
                return False

        self.deleted_files.append(file_path)
        self.bytes_freed += file_size
        return True

    def safe_remove_tree(self, dir_path: Path, reason: str) -> bool:
        """Safely removes an entire cache directory (e.g. __pycache__)."""
        if dir_path.name == ".git" or dir_path.name == ".agents":
            return False

        # Verify not in protected knowledge dirs
        try:
            rel = dir_path.relative_to(self.vault_dir)
            if len(rel.parts) > 0 and rel.parts[0] in PROTECTED_KNOWLEDGE_DIRS:
                return False
        except ValueError:
            pass

        if self.dry_run:
            print(f"[DRY-RUN] Would delete directory: {dir_path} ({reason})")
        else:
            try:
                shutil.rmtree(dir_path)
                print(f"[DELETED DIR] {dir_path} ({reason})")
            except OSError as err:
                print(f"[ERROR] Could not delete directory {dir_path}: {err}", file=sys.stderr)
                return False

        self.deleted_dirs.append(dir_path)
        return True

    def clean_os_and_compiler_junk(self) -> None:
        """Scans both repo root and vault for OS junk, editor backups, and compiler caches."""
        scan_roots = [self.repo_root]
        if not self.vault_dir.is_relative_to(self.repo_root):
            scan_roots.append(self.vault_dir)

        for root_dir in scan_roots:
            if not root_dir.exists():
                continue
            for current_dir, dirs, files in os.walk(root_dir, topdown=True):
                curr_path = Path(current_dir)

                # Prune .git and .agents from traversal to avoid touching git metadata
                if ".git" in dirs:
                    dirs.remove(".git")

                # Check cache directories
                for d in list(dirs):
                    if d in CACHE_DIR_NAMES:
                        dir_to_remove = curr_path / d
                        self.safe_remove_tree(dir_to_remove, f"Compiler/Tool Cache: {d}")
                        dirs.remove(d)

                # Check files
                for f in files:
                    file_path = curr_path / f
                    if f in OS_JUNK_FILENAMES:
                        self.safe_remove_file(file_path, "OS junk file")
                    elif file_path.suffix.lower() in JUNK_EXTENSIONS or f.endswith("~"):
                        self.safe_remove_file(file_path, "Cache/Backup file")

    def clean_ephemeral_graph_dumps(self) -> None:
        """Removes ephemeral graph_data.json and fallback graphs from vault root or viewer."""
        candidates = [
            self.vault_dir / "graph_data.json",
            self.vault_dir / "graph_fallback.js",
            self.repo_root / "web" / "viewer" / "graph_data.json",
            self.repo_root / "graph_data.json",
        ]
        for candidate in candidates:
            if candidate.exists() and candidate.is_file():
                self.safe_remove_file(candidate, "Ephemeral 3D graph dump")

    def clean_machine_scratch(self, purge_scratch: bool = False) -> None:
        """Optionally purges uncommitted scratch files in 04-Machine/scratch."""
        if not purge_scratch:
            return

        scratch_dir = self.vault_dir / "04-Machine" / "scratch"
        if not scratch_dir.exists():
            return

        for current_dir, _, files in os.walk(scratch_dir):
            curr_path = Path(current_dir)
            for f in files:
                if f == ".gitkeep":
                    continue
                file_path = curr_path / f
                self.safe_remove_file(file_path, "Ephemeral agent scratch file")

    def clean_old_runs(self, retention_days: int | None = None) -> None:
        """Purges old task runs in 04-Machine/runs older than retention_days."""
        if retention_days is None or retention_days <= 0:
            return

        runs_dir = self.vault_dir / "04-Machine" / "runs"
        if not runs_dir.exists():
            return

        now = time.time()
        max_age_seconds = retention_days * 86400

        for item in runs_dir.iterdir():
            if item.name == ".gitkeep":
                continue
            if item.is_dir():
                mtime = item.stat().st_mtime
                if (now - mtime) > max_age_seconds:
                    self.safe_remove_tree(item, f"Run log older than {retention_days} days")

    def fix_permissions(self) -> None:
        """
        Normalizes filesystem permissions across the repository and vault:
        - Directories: 0755 (rwxr-xr-x)
        - Normal files (.md, .json, .yaml, configs, .gitkeep): 0644 (rw-r--r--)
        - Executables in scripts/: 0755 (rwxr-xr-x)
        - Private keys in keys/: 0600 (rw-------)
        - Public keys in keys/: 0644 (rw-r--r--)
        """
        print("[clean_vault] Enforcing POSIX security permissions (fixing umask 0000 anomalies)...")

        scan_targets = [self.repo_root]
        if not self.vault_dir.is_relative_to(self.repo_root):
            scan_targets.append(self.vault_dir)

        for target in scan_targets:
            if not target.exists():
                continue

            for current_dir, dirs, files in os.walk(target):
                curr_path = Path(current_dir)

                # Skip .git internals
                if ".git" in curr_path.parts:
                    continue

                # Directory permission: 0755
                dir_st = curr_path.stat()
                current_dir_mode = stat.S_IMODE(dir_st.st_mode)
                if current_dir_mode != 0o755:
                    if self.dry_run:
                        print(f"[DRY-RUN] Would chmod 0755 {curr_path} (current: {oct(current_dir_mode)})")
                    else:
                        try:
                            curr_path.chmod(0o755)
                            self.repaired_permissions.append((curr_path, oct(current_dir_mode), "0o755"))
                        except OSError as err:
                            print(f"[ERROR] chmod failed on {curr_path}: {err}", file=sys.stderr)

                for f in files:
                    file_path = curr_path / f
                    file_st = file_path.stat()
                    current_file_mode = stat.S_IMODE(file_st.st_mode)

                    # Determine target permission
                    target_mode = 0o644  # default for docs, notes, configs

                    # Scripts should be executable
                    if "scripts" in file_path.parts and file_path.suffix in {".py", ".sh", ".bash"}:
                        target_mode = 0o755
                    # Key security policy
                    elif "keys" in file_path.parts:
                        if file_path.suffix in {".pem", ".key"} or "private" in file_path.stem:
                            target_mode = 0o600
                        elif file_path.suffix == ".pub":
                            target_mode = 0o644

                    if current_file_mode != target_mode:
                        if self.dry_run:
                            print(f"[DRY-RUN] Would chmod {oct(target_mode)} {file_path} (current: {oct(current_file_mode)})")
                        else:
                            try:
                                file_path.chmod(target_mode)
                                self.repaired_permissions.append((file_path, oct(current_file_mode), oct(target_mode)))
                            except OSError as err:
                                print(f"[ERROR] chmod failed on {file_path}: {err}", file=sys.stderr)

    def print_summary(self) -> None:
        action_prefix = "Would delete" if self.dry_run else "Deleted"
        print("\n" + "=" * 60)
        print("VAULT HYGIENE SUMMARY")
        print("=" * 60)
        print(f"Files {action_prefix.lower()}:       {len(self.deleted_files)}")
        print(f"Directories {action_prefix.lower()}: {len(self.deleted_dirs)}")
        print(f"Disk space reclaimed:      {self.bytes_freed / 1024:.2f} KB")
        if self.repaired_permissions:
            print(f"Permissions repaired:      {len(self.repaired_permissions)}")
        print("=" * 60)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Agentic OS Vault Hygiene & Permission Guardian",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
    )
    parser.add_argument(
        "--repo-root",
        type=Path,
        default=Path("."),
        help="Path to repository root",
    )
    parser.add_argument(
        "--vault-dir",
        type=Path,
        default=None,
        help="Path to Obsidian Vault (defaults to <repo-root>/vault)",
    )
    parser.add_argument(
        "-n",
        "--dry-run",
        action="store_true",
        help="Preview actions without deleting files or altering permissions",
    )
    parser.add_argument(
        "--clean-scratch",
        action="store_true",
        help="Purge uncommitted ephemeral files from vault/04-Machine/scratch/",
    )
    parser.add_argument(
        "--clean-runs-days",
        type=int,
        default=None,
        metavar="DAYS",
        help="Purge task runs from vault/04-Machine/runs/ older than DAYS days",
    )
    parser.add_argument(
        "--fix-permissions",
        action="store_true",
        help="Enforce POSIX permission standards (0755 dirs, 0644 files, 0600 private keys)",
    )
    parser.add_argument(
        "-v",
        "--verbose",
        action="store_true",
        help="Enable detailed logging output",
    )
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    repo_root = args.repo_root.resolve()
    vault_dir = args.vault_dir.resolve() if args.vault_dir else (repo_root / "vault").resolve()

    if not repo_root.exists():
        print(f"[FATAL] Repository root does not exist: {repo_root}", file=sys.stderr)
        return 1

    manager = VaultHygieneManager(
        repo_root=repo_root,
        vault_dir=vault_dir,
        dry_run=args.dry_run,
        verbose=args.verbose,
    )

    print(f"Starting Vault Hygiene (repo={repo_root}, vault={vault_dir}, dry_run={args.dry_run})...")
    manager.clean_os_and_compiler_junk()
    manager.clean_ephemeral_graph_dumps()
    manager.clean_machine_scratch(purge_scratch=args.clean_scratch)
    manager.clean_old_runs(retention_days=args.clean_runs_days)

    if args.fix_permissions:
        manager.fix_permissions()

    manager.print_summary()
    return 0


if __name__ == "__main__":
    sys.exit(main())
