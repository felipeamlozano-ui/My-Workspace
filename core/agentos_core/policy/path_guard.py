"""
core/agentos_core/policy/path_guard.py — Strict Path Validation and Security Guard for Agentic OS.

Provides 7-stage deterministic path canonicalization, traversal defense,
symlink escape detection, Windows UNC/ADS/device blocking, allowed roots enforcement,
deny patterns secret shielding, read-only subtree mode protection, and secret masking.
"""

from __future__ import annotations

import argparse
import fnmatch
import json
import os
import re
import sys
import urllib.parse
from collections.abc import Sequence
from pathlib import Path
from typing import Optional

# ==============================================================================
# 7-Class Exception Hierarchy
# ==============================================================================


class PathGuardError(Exception):
    """Base exception for all PathGuard validation and security policy violations."""

    def __init__(self, message: str, path: str | Path | None = None) -> None:
        super().__init__(message)
        self.path = str(path) if path is not None else None


class PathTraversalError(PathGuardError):
    """Raised when traversal sequences ('..', null bytes, URL encoded) are detected."""

    pass


class SymlinkEscapeError(PathGuardError):
    """Raised when a symlink resolves to a target outside the allowed roots."""

    def __init__(
        self,
        message: str,
        path: str | Path | None = None,
        target_path: str | Path | None = None,
    ) -> None:
        super().__init__(message, path)
        self.target_path = str(target_path) if target_path is not None else None


class DisallowedRootError(PathGuardError):
    """Raised when a path is outside all allowed roots."""

    def __init__(
        self,
        message: str,
        path: str | Path | None = None,
        allowed_roots: list[str] | None = None,
    ) -> None:
        super().__init__(message, path)
        self.allowed_roots = allowed_roots or []


class BlockedPatternError(PathGuardError):
    """Raised when a path matches a blocked pattern (DENY_PATTERNS)."""

    def __init__(
        self,
        message: str,
        path: str | Path | None = None,
        matched_pattern: str | None = None,
    ) -> None:
        super().__init__(message, path)
        self.matched_pattern = matched_pattern


class InvalidPathError(PathGuardError):
    """Raised for malformed paths, UNC network shares, NTFS ADS, or reserved DOS devices."""

    pass


class ReadOnlyViolationError(PathGuardError):
    """Raised when a write/append operation is attempted on a read-only subtree."""

    def __init__(
        self,
        message: str,
        path: str | Path | None = None,
        subtree: str | None = None,
        mode: str = "w",
    ) -> None:
        super().__init__(message, path)
        self.subtree = subtree
        self.mode = mode


# ==============================================================================
# Security Constants
# ==============================================================================

RESERVED_DEVICE_NAMES: frozenset[str] = frozenset({
    "CON",
    "PRN",
    "AUX",
    "NUL",
    "CONIN$",
    "CONOUT$",
    "COM1",
    "COM2",
    "COM3",
    "COM4",
    "COM5",
    "COM6",
    "COM7",
    "COM8",
    "COM9",
    "LPT1",
    "LPT2",
    "LPT3",
    "LPT4",
    "LPT5",
    "LPT6",
    "LPT7",
    "LPT8",
    "LPT9",
})

DEFAULT_DENY_PATTERNS: tuple[str, ...] = (
    # SSH keys and configs
    ".ssh",
    "id_rsa*",
    "id_ed25519*",
    "id_ecdsa*",
    "id_dsa*",
    "known_hosts*",
    "authorized_keys*",
    # Cloud and API credentials
    ".aws",
    ".azure",
    ".gcp",
    "credentials*",
    # GPG, keys, certs
    ".gnupg",
    "*.pem",
    "*.key",
    "*.pfx",
    "*.p12",
    "*.pkcs12",
    # Password databases
    "*.kdbx",
    "*.keepass",
    # Environment variables
    ".env*",
    "*.env",
    # Browser profiles / sensitive databases
    "Login Data*",
    "Cookies*",
    "Web Data*",
    "History*",
    "Bookmarks*",
    # OS sensitive files
    "passwd",
    "shadow",
    "sudoers",
    "master.passwd",
    "SAM",
    "SYSTEM",
    "SECURITY",
    "SOFTWARE",
)

DEFAULT_READ_ONLY_SUBTREES: tuple[str, ...] = (
    "00-Meta",
    "01-Projects",
    "01-Inbox",
    "02-Contracts",
    "03-Findings",
    "05-Graphify-Nodes",
)

VALID_MODES: frozenset[str] = frozenset({
    "r",
    "rb",
    "w",
    "wb",
    "w+",
    "a",
    "ab",
    "a+",
    "r+",
    "x",
    "xb",
})

# ==============================================================================
# Secret Masking Implementation
# ==============================================================================

_RE_PEM = re.compile(
    r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----[\s\S]+?-----END (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"
)
_RE_URI = re.compile(r"\b([a-zA-Z][a-zA-Z0-9+.-]*://[^:\s@]+):([^@\s]+)@")
_RE_OPENAI = re.compile(r"\bsk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_\-]{15,}\b")
_RE_AWS = re.compile(r"\b(?:AKIA|ASIA|AROA|AIDA)[A-Z0-9]{12,30}\b")
_RE_GITHUB = re.compile(
    r"\b(?:gh[pousr]_[A-Za-z0-9_]{30,255}|github_pat_[A-Za-z0-9_]{40,255})\b"
)
_RE_JWT = re.compile(
    r"\beyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{4,}\b"
)
_RE_KEY_VAL = re.compile(
    r"""(?i)"""
    r"""(?<![A-Za-z0-9_])"""
    r"""(["']?)"""
    r"""(password|passwd|pwd|secret|api_key|apikey|access_token|auth_token|token|private_key)"""
    r"""\1"""
    r"""(\s*[:=]\s*)"""
    r"""(?:"""
    r"""(["'])((?:\\.|(?!\4)[^\r\n])*)\4"""
    r"""|"""
    r"""(?!\[REDACTED\])([^'"\s,;}{&\[\])\r\n]+)"""
    r""")"""
)


def _mask_key_val_match(m: re.Match[str]) -> str:
    """Helper to redact key-value secret matches while preserving quote styles."""
    key_quote = m.group(1) or ""
    key = m.group(2)
    sep = m.group(3)
    val_quote = m.group(4)

    # 1. Quoted value (preserves single or double quotes around [REDACTED])
    if val_quote:
        val = m.group(5)
        if val == "[REDACTED]":
            return m.group(0)
        return f"{key_quote}{key}{key_quote}{sep}{val_quote}[REDACTED]{val_quote}"

    # 2. Unquoted value
    val = m.group(6)
    if val == "[REDACTED]":
        return m.group(0)
    return f"{key_quote}{key}{key_quote}{sep}[REDACTED]"


def mask_secrets(text: str) -> str:
    """Masks API keys, passwords, AWS keys, GitHub tokens, JWTs, and PEM blocks

    with [REDACTED].
    """
    if not isinstance(text, str) or not text:
        return text if isinstance(text, str) else str(text)

    # 1. Redact PEM private key blocks
    text = _RE_PEM.sub("[REDACTED]", text)

    # 2. Redact URI embedded credentials
    text = _RE_URI.sub(r"\1:[REDACTED]@", text)

    # 3. Redact OpenAI keys
    text = _RE_OPENAI.sub("[REDACTED]", text)

    # 4. Redact AWS Access Keys
    text = _RE_AWS.sub("[REDACTED]", text)

    # 5. Redact GitHub tokens
    text = _RE_GITHUB.sub("[REDACTED]", text)

    # 6. Redact JWT tokens
    text = _RE_JWT.sub("[REDACTED]", text)

    # 7. Redact key-value secrets (passwords, tokens, JSON properties, etc.)
    text = _RE_KEY_VAL.sub(_mask_key_val_match, text)

    return text


# ==============================================================================
# PathGuard Class
# ==============================================================================


class PathGuard:
    """Deterministic path canonicalization, root containment, traversal defense,

    and secret masking engine for Agentic OS.
    """

    mask_secrets = staticmethod(mask_secrets)

    def __init__(
        self,
        allowed_roots: Sequence[Path | str] | None = None,
        deny_patterns: Sequence[str] | None = None,
        read_only_subtrees: Sequence[Path | str] | None = None,
        base_dir: Path | str | None = None,
    ) -> None:
        if base_dir:
            self.base_dir = Path(base_dir).resolve()
        else:
            self.base_dir = self._detect_repo_root()

        self.allowed_roots = self._init_allowed_roots(allowed_roots)
        self.deny_patterns = (
            list(deny_patterns)
            if deny_patterns is not None
            else list(DEFAULT_DENY_PATTERNS)
        )
        self.read_only_subtrees = (
            list(read_only_subtrees)
            if read_only_subtrees is not None
            else list(DEFAULT_READ_ONLY_SUBTREES)
        )

    def _detect_repo_root(self) -> Path:
        """Detect the project repository root."""
        # Check relative to this file
        current = Path(__file__).resolve()
        for parent in [current] + list(current.parents):
            if (parent / "vault").exists() or (parent / "PROJECT.md").exists():
                return parent
        return Path.cwd().resolve()

    def _init_allowed_roots(
        self, allowed_roots: Sequence[Path | str] | None
    ) -> list[Path]:
        """Initialize and resolve allowed root directories."""
        if allowed_roots is not None:
            roots: list[Path] = []
            for r in allowed_roots:
                p = Path(r)
                roots.append(
                    p.resolve()
                    if p.is_absolute()
                    else (self.base_dir / p).resolve()
                )
            return roots

        roots = []
        # 1. Environment variable AGENTIC_ALLOWED_ROOTS
        env_roots = os.environ.get("AGENTIC_ALLOWED_ROOTS")
        if env_roots:
            for r in env_roots.replace(":", ",").split(","):
                r = r.strip()
                if r:
                    roots.append(Path(r).resolve())

        # 2. Container standard roots
        roots.append(Path("/vault").resolve())
        roots.append(Path("/workspace").resolve())

        # 3. Host / repo roots
        vault_candidate = (self.base_dir / "vault").resolve()
        workspace_candidate = (self.base_dir / "workspace").resolve()
        if vault_candidate not in roots:
            roots.append(vault_candidate)
        if workspace_candidate not in roots:
            roots.append(workspace_candidate)

        return roots

    def canonicalize(self, path: Path | str) -> Path:
        """Resolve a path to its canonical absolute Path, eliminating symlinks and '..'

        without policy assertions.
        """
        p = Path(path)
        if not p.is_absolute():
            p = self.base_dir / p
        return p.resolve()

    def validate_path(
        self,
        path: Path | str,
        mode: str = "r",
        check_exists: bool = False,
        custom_roots: Sequence[Path | str] | None = None,
    ) -> Path:
        """Execute 7-stage deterministic security validation on candidate path:

        1. Raw syntax checks (empty, null bytes, UNC, device namespace, ADS, DOS
        devices, '..', percent-encoding).
        2. Mode validity check.
        3. Realpath resolution (handling symlink loops and broken symlinks).
        4. Root containment check (distinguishing SymlinkEscapeError vs
        DisallowedRootError).
        5. Deny patterns check (case-insensitive component matching).
        6. Existence check (when check_exists=True and mode is read).
        7. Read-only subtrees check (blocking write modes to protected
        subtrees).

        Returns canonical resolved Path.
        """
        # --- Stage 1: Raw Syntax & Character Checks ---
        if path is None:
            raise PathGuardError("Path cannot be None")
        raw_path = str(path)
        if not raw_path or raw_path.strip() == "":
            raise PathGuardError("Empty path is invalid", path=path)

        # 1.1 Null byte injection
        if "\x00" in raw_path or "%00" in raw_path.lower():
            raise PathTraversalError(
                f"Null byte injection detected in path: '{raw_path}'", path=path
            )

        # 1.2 UNC network paths and device namespace
        if raw_path.startswith(("\\\\", "//", "\\\\?\\", "\\\\.\\")):
            raise InvalidPathError(
                f"UNC or device namespace paths are prohibited: '{raw_path}'",
                path=path,
            )

        # 1.3 URL encoding normalization and traversal tokens
        decoded = raw_path
        for _ in range(3):
            unq = urllib.parse.unquote(decoded)
            if unq == decoded:
                break
            decoded = unq

        if "\x00" in decoded:
            raise PathTraversalError(
                f"Null byte injection detected in decoded path: '{raw_path}'",
                path=path,
            )

        if any(enc in decoded.lower() for enc in ("%2e", "%2f", "%5c")):
            raise PathTraversalError(
                f"Encoded traversal sequence detected in path: '{raw_path}'",
                path=path,
            )

        # 1.4 Directory traversal check
        norm_decoded = decoded.replace("\\", "/")
        segments = [s for s in norm_decoded.split("/") if s and s != "."]
        if ".." in segments:
            raise PathTraversalError(
                f"Directory traversal sequence '..' detected: '{raw_path}'",
                path=path,
            )

        p = Path(path)
        if ".." in p.parts:
            raise PathTraversalError(
                "Directory traversal sequence '..' detected in Path parts:"
                f" '{raw_path}'",
                path=path,
            )

        # 1.5 Alternate Data Streams (ADS) check
        check_ads = norm_decoded
        if re.match(r"^[A-Za-z]:[/]", check_ads):
            check_ads = check_ads[3:]
        elif re.match(r"^[A-Za-z]:$", check_ads):
            check_ads = ""

        if ":" in check_ads:
            raise InvalidPathError(
                "NTFS Alternate Data Stream or colon detected in path:"
                f" '{raw_path}'",
                path=path,
            )

        # 1.6 Reserved DOS device names & trailing space/dot
        for seg in segments:
            if re.match(r"^[A-Za-z]:$", seg):
                continue
            base_dev = seg.split(".")[0].upper()
            full_dev = seg.upper()
            if (
                base_dev in RESERVED_DEVICE_NAMES
                or full_dev in RESERVED_DEVICE_NAMES
            ):
                raise InvalidPathError(
                    f"Reserved device name prohibited: '{seg}' in '{raw_path}'",
                    path=path,
                )
            if (seg.endswith(".") and seg not in (".", "..")) or seg.endswith(
                " "
            ):
                raise InvalidPathError(
                    f"Trailing dot or space prohibited: '{seg}' in '{raw_path}'",
                    path=path,
                )

        # --- Stage 2: Access Mode Validation ---
        if mode not in VALID_MODES:
            raise ValueError(f"Invalid access mode: '{mode}'")

        # --- Stage 3: Realpath Resolution & Symlink Checks ---
        orig_check = (self.base_dir / p) if not p.is_absolute() else p

        # Check if original path or any parent involved a symlink
        def _has_symlink(cand: Path) -> bool:
            try:
                if cand.is_symlink():
                    return True
                for parent in cand.parents:
                    if parent.is_symlink():
                        return True
            except (OSError, ValueError):
                pass
            return False

        has_symlink = _has_symlink(orig_check) or _has_symlink(p)

        try:
            resolved = orig_check.resolve(strict=False)
        except RuntimeError as exc:
            raise SymlinkEscapeError(
                f"Circular symlink loop detected in path: '{raw_path}'",
                path=path,
            ) from exc
        except OSError as exc:
            import errno

            if exc.errno == errno.ELOOP:
                raise SymlinkEscapeError(
                    "Too many levels of symbolic links in path:"
                    f" '{raw_path}': {exc}",
                    path=path,
                ) from exc
            raise

        # --- Stage 4: Root Containment Check ---
        if custom_roots:
            active_roots = list(self.allowed_roots) + [
                (
                    Path(r).resolve()
                    if Path(r).is_absolute()
                    else (self.base_dir / r).resolve()
                )
                for r in custom_roots
            ]
        else:
            active_roots = self.allowed_roots

        is_contained = False
        for root in active_roots:
            try:
                if resolved.is_relative_to(root):
                    is_contained = True
                    break
            except AttributeError:
                try:
                    resolved.relative_to(root)
                    is_contained = True
                    break
                except ValueError:
                    continue

        if not is_contained:
            lexical_inside = False
            for root in active_roots:
                try:
                    if orig_check.is_relative_to(root):
                        lexical_inside = True
                        break
                except (AttributeError, ValueError):
                    pass

            if has_symlink or lexical_inside:
                raise SymlinkEscapeError(
                    f"Symlink target '{resolved}' escapes allowed roots",
                    path=path,
                    target_path=resolved,
                )
            else:
                raise DisallowedRootError(
                    f"Path '{resolved}' is outside allowed roots",
                    path=resolved,
                    allowed_roots=[str(r) for r in active_roots],
                )

        # --- Stage 5: Deny Patterns Check ---
        all_components = set(orig_check.parts) | set(resolved.parts)
        for comp in all_components:
            comp_clean = comp.strip("/\\")
            if not comp_clean:
                continue
            for pattern in self.deny_patterns:
                if fnmatch.fnmatchcase(comp_clean.lower(), pattern.lower()):
                    raise BlockedPatternError(
                        f"Path component '{comp_clean}' matches blocked pattern"
                        f" '{pattern}'",
                        path=path,
                        matched_pattern=pattern,
                    )

        # --- Stage 6: Existence Check ---
        if check_exists and mode.startswith("r"):
            if not resolved.exists():
                raise FileNotFoundError(f"File not found: '{resolved}'")

        # --- Stage 7: Read-Only Subtrees Check ---
        is_write = any(c in mode for c in ("w", "a", "x", "+"))
        if is_write:
            for ro_subtree in self.read_only_subtrees:
                ro_name = Path(ro_subtree).name
                ro_path = (
                    Path(ro_subtree).resolve()
                    if Path(ro_subtree).is_absolute()
                    else (self.base_dir / ro_subtree).resolve()
                )

                matched_ro = False
                try:
                    if resolved.is_relative_to(
                        ro_path
                    ) or orig_check.is_relative_to(ro_path):
                        matched_ro = True
                except (AttributeError, ValueError):
                    pass

                if not matched_ro and ro_name in resolved.parts:
                    matched_ro = True

                if matched_ro:
                    raise ReadOnlyViolationError(
                        f"Write access prohibited in read-only subtree"
                        f" '{ro_name}': {resolved}",
                        path=resolved,
                        subtree=ro_name,
                        mode=mode,
                    )

        return resolved

    def is_safe(
        self,
        path: Path | str,
        mode: str = "r",
        custom_roots: Sequence[Path | str] | None = None,
    ) -> bool:
        """Returns True if path passes all security validations, False otherwise

        (no exceptions raised).
        """
        try:
            self.validate_path(
                path, mode=mode, check_exists=False, custom_roots=custom_roots
            )
            return True
        except (PathGuardError, ValueError, OSError):
            return False


# ==============================================================================
# CLI Entry Point
# ==============================================================================


def main(argv: list[str] | None = None) -> int:
    """CLI entry point for PathGuard validation and secret masking."""
    parser = argparse.ArgumentParser(
        description=(
            "PathGuard CLI — Strict path canonicalization, containment, and"
            " secret masking"
        )
    )
    parser.add_argument(
        "pos_path", nargs="?", help="Target path to validate (positional)"
    )
    parser.add_argument(
        "--check", dest="check_path", help="Target path to validate"
    )
    parser.add_argument(
        "--mode",
        choices=["r", "w"],
        default="r",
        help="Access mode: 'r' (read) or 'w' (write), default: r",
    )
    parser.add_argument(
        "--allowed-roots",
        help="Comma-separated or colon-separated list of allowed root paths",
    )
    parser.add_argument(
        "--mask", help="Mask secrets in the provided string and output to stdout"
    )
    parser.add_argument(
        "--json", action="store_true", help="Format output as structured JSON"
    )
    parser.add_argument(
        "-q",
        "--quiet",
        action="store_true",
        help="Quiet mode: suppress textual messages",
    )

    args = parser.parse_args(argv)

    # 1. Secret masking mode
    if args.mask is not None:
        masked = mask_secrets(args.mask)
        if args.json:
            print(json.dumps({"masked": masked}))
        else:
            print(masked)
        return 0

    target = args.check_path or args.pos_path
    if not target:
        parser.error(
            "Target path must be specified via --check <path> or positional"
            " argument."
        )
        return 2

    # 2. Parse custom roots
    custom_roots = None
    if args.allowed_roots:
        raw_roots = [
            r.strip()
            for r in args.allowed_roots.replace(":", ",").split(",")
            if r.strip()
        ]
        custom_roots = [Path(r) for r in raw_roots]

    guard = PathGuard(allowed_roots=custom_roots)

    # 3. Execute validation
    try:
        canonical_path = guard.validate_path(target, mode=args.mode)
        if args.json:
            print(
                json.dumps({
                    "safe": True,
                    "input_path": str(target),
                    "canonical_path": str(canonical_path),
                    "mode": args.mode,
                })
            )
        elif not args.quiet:
            print(f"VALID: {canonical_path}")
        return 0
    except PathGuardError as exc:
        if args.json:
            print(
                json.dumps({
                    "safe": False,
                    "input_path": str(target),
                    "error": str(exc),
                    "error_type": exc.__class__.__name__,
                    "mode": args.mode,
                })
            )
        elif not args.quiet:
            sys.stderr.write(f"BLOCKED: [{exc.__class__.__name__}] {exc}\n")
        return 1
    except Exception as exc:
        if args.json:
            print(
                json.dumps({
                    "safe": False,
                    "input_path": str(target),
                    "error": str(exc),
                    "error_type": exc.__class__.__name__,
                    "mode": args.mode,
                })
            )
        elif not args.quiet:
            sys.stderr.write(f"ERROR: {exc}\n")
        return 1


if __name__ == "__main__":
    sys.exit(main())
