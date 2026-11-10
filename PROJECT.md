# Project: Agentic OS — Etapa 2 (Hardening do Servidor, Matriz de Ameaças e PathGuard)

## Architecture
Agentic OS Etapa 2 delivers defensive hardening across three core layers:
1. **Policy / Application Layer (`PathGuard`)**: Strict path canonicalization, directory traversal defense, symlink escape detection, Windows UNC/ADS/device blocking, `ALLOWED_ROOTS` enforcement, `DENY_PATTERNS` secret blocking, read-only knowledge vault enforcement (`READ_ONLY_SUBTREES`), secret masking, and hardening of local servers (`serve_viewer.py`).
2. **Host / POSIX Layer**: Continuous enforcement of POSIX permission standards (0755 for directories, 0644 for regular files, 0600 for private keys, 0755 for executable scripts), verified via `verify_vault.py` and `clean_vault.py --fix-permissions`.
3. **Network / Container Layer**: Verification of container boundaries (`scripts/verify_isolation.sh`, `make verify-isolation`): `agentic-net` direct internet isolation, `egress-proxy` Squid filtering, loopback port bindings (`127.0.0.1`), and zero `docker.sock` mounts.
4. **Governance / Threat Model**: Comprehensive STRIDE and OWASP Top 10 / LLM Top 10 threat matrix in `vault/00-Meta/threat_matrix.md` and `docs/security/threat-model.md` covering n8n, Dify, voice-svc, browser-gate, and core-api.

## Feature Inventory
| # | Feature | Description | Milestone | Source |
|---|---------|-------------|-----------|--------|
| 1 | Path Canonicalization & Realpath | Deterministic resolution of `realpath` before root containment check | M1 | Survey (Plano Mestre v1 §2, Aditivo v2) |
| 2 | Traversal & Injection Defense | Blocking of `..`, `%2e%2e`, null bytes, and path delimiters | M1 | Survey (Plano Mestre v1 §2) |
| 3 | Symlink Escape Detection | Prevention of symlinks inside allowed roots pointing to external targets | M1 | Survey (ORIGINAL_REQUEST.md, Plano Mestre v1) |
| 4 | Special Path & OS Quirks Defense | Blocking of UNC paths (`\\server`), NTFS ADS (`file:stream`), and reserved device names | M1 | Survey (Plano Mestre v1 §2, Aditivo v2) |
| 5 | Allowed Roots Enforcement | Configurable root boundaries (`/vault`, `/workspace`, repo root) with component-wise matching | M1 | Survey (ORIGINAL_REQUEST.md, Plano Mestre v1) |
| 6 | Deny Patterns & Secret Shield | Explicit blocking of `.ssh`, `.aws`, `.gnupg`, `.env*`, `*.pem`, `*.key`, `id_rsa*`, `credentials*`, browser data | M1 | Survey (Plano Mestre v1 §2, agent.md GOV-004) |
| 7 | Read-Only Subtrees Enforcement | Strict write blocking on knowledge vault (`00-Meta` .. `03-Findings`, `05-Graphify-Nodes`) | M1 | Survey (agent.md GOV-001, GOV-002) |
| 8 | Secret Masking | Regex redaction for `sk-`, `AKIA`, `ghp_`, JWT, passwords | M1 | Survey (Plano Mestre v1 §2) |
| 9 | Viewer Server Hardening | Integrate `PathGuard` into `scripts/serve_viewer.py`, enforce `127.0.0.1`, remove wildcard CORS | M1 | Survey (Plano Mestre v1 §2) |
| 10 | Isolation Verification Script | `scripts/verify_isolation.sh` with 5 automated audit stages (network, proxy, ports, docker.sock, POSIX) | M2 | Survey (ORIGINAL_REQUEST.md, Aditivo v2 §2.8) |
| 11 | Host POSIX Permissions Verifier | Continuous audit of 0755 dirs, 0644 files, 0600 pem keys in `verify_vault.py` | M2 | Survey (ORIGINAL_REQUEST.md, Plano Mestre v1) |
| 12 | Root Makefile Targets | Standardized targets: `all`, `test`, `test-security`, `verify-isolation`, `verify-vault`, `fix-permissions`, `audit` | M2 | Survey (ORIGINAL_REQUEST.md, Aditivo v2 §2.8) |
| 13 | n8n Threat Model & Mitigations | STRIDE & OWASP model: stateless, no executeCommand, block env, HMAC webhooks, no docker.sock | M3 | Survey (Aditivo v2 ADR-008, §2.3) |
| 14 | Dify Threat Model & Mitigations | STRIDE & OWASP model: read-only cognition, SSRF proxy patch, no plan generation | M3 | Survey (Aditivo v2 ADR-007, GOV-007) |
| 15 | voice-svc Threat Model & Mitigations | STRIDE & OWASP model: STT local, VRAM broker, step-up auth, HMAC signing | M3 | Survey (Aditivo v2 ADR-010, §2.7) |
| 16 | browser-gate Threat Model & Mitigations | STRIDE & OWASP model: 5 REST verbs, allowed_domains in plan_hash, DOM <= 24 KB, block eval/file:// | M3 | Survey (Aditivo v2 ADR-015, GOV-008) |
| 17 | Core API & Viewer Threat Model | STRIDE model: loopback bind, bearer token, secret masking, audit.jsonl logging | M3 | Survey (Plano Mestre v1 §2) |
| 18 | Threat Matrix Indexing & Integration | Creation of `vault/00-Meta/threat_matrix.md`, `docs/security/threat-model.md`, update `hub.md` | M3 | Survey (ORIGINAL_REQUEST.md, Plano Mestre v1) |
| 19 | PathGuard Unit Test Suite (≥ 25 cases) | Comprehensive test suite covering traversals, symlinks, ADS, UNC, secrets, read-only mode | M4 | Survey (Plano Mestre v1 §2, ORIGINAL_REQUEST.md) |
| 20 | Adversarial Hardening (Tier 5) | White-box adversarial testing, edge-case probes, mutation checks | M4 | Survey (Orchestrator Project Pattern) |
| 21 | Tag v0.2.0-hardening & Victory Handoff | Git commit, tag creation `v0.2.0-hardening`, formal report for Victory Auditor | M4 | Survey (ORIGINAL_REQUEST.md) |

## Milestones
| # | Name | Scope | Dependencies | Status |
|---|------|-------|-------------|--------|
| 1 | M1: PathGuard Policy & Integration | Features 1-9: `core/agentos_core/policy/path_guard.py`, `scripts/path_guard.py`, exception hierarchy, secret masking, `serve_viewer.py` integration | none | DONE |
| 2 | M2: Isolation Verification, POSIX & Makefile | Features 10-12: `scripts/verify_isolation.sh`, Makefile targets, `verify_vault.py` POSIX audit | none | DONE |
| 3 | M3: Threat Matrix & Security Docs | Features 13-18: `vault/00-Meta/threat_matrix.md`, `docs/security/threat-model.md`, `hub.md` update | none | DONE |
| 4 | M4: Final E2E Suite, Tier 5 Hardening & Tag v0.2.0 | Features 19-21: Pass 100% E2E tests, Tier 5 adversarial hardening, Git tag `v0.2.0-hardening`, Victory handoff | M1, M2, M3 | DONE |


## Interface Contracts
### `PathGuard` API Contract (`core/agentos_core/policy/path_guard.py` & `scripts/path_guard.py`)
- `PathGuard(allowed_roots: Sequence[Path | str] | None = None, deny_patterns: Sequence[str] | None = None, read_only_subtrees: Sequence[Path | str] | None = None)`
- `validate_path(path: Path | str, mode: str = "r", check_exists: bool = False, custom_roots: Sequence[Path | str] | None = None) -> Path`:
  - Returns canonical `Path`
  - Raises:
    - `PathTraversalError` (subclass of `PathGuardError`) on `..`, null bytes, encoding attacks
    - `SymlinkEscapeError` (subclass of `PathGuardError`) if symlink target leaves allowed roots
    - `DisallowedRootError` (subclass of `PathGuardError`) if target is outside allowed roots
    - `BlockedPatternError` (subclass of `PathGuardError`) if path matches `.env*`, `.ssh*`, `*.pem`, etc.
    - `InvalidPathError` (subclass of `PathGuardError`) for UNC, ADS, or reserved device names
    - `ReadOnlyViolationError` (subclass of `PathGuardError`) if write/append attempted on `READ_ONLY_SUBTREES`
- `is_safe(path: Path | str, mode: str = "r", custom_roots: Sequence[Path | str] | None = None) -> bool`:
  - Returns `True` if safe, `False` otherwise (does not raise).
- `mask_secrets(text: str) -> str`:
  - Replaces OpenAI keys (`sk-...`), AWS keys (`AKIA...`), GitHub tokens (`ghp_...`), JWT tokens (`ey...`), passwords with `[REDACTED]`.
- CLI Interface: `python3 scripts/path_guard.py --check <path> [--mode r|w] [--allowed-roots <path1,path2>]` -> exit code 0 if safe, 1 if unsafe.

### Isolation Verification Contract (`scripts/verify_isolation.sh`)
- Invocation: `bash scripts/verify_isolation.sh` or `make verify-isolation`
- Exit Code: `0` if all applicable isolation & POSIX checks pass; `1` on security breach.
- Resilience: If Docker is absent/inactive, skips container stages with descriptive warnings, executes host POSIX & traversal checks, and exits 0 if host checks pass.

## Code Layout
```text
agentic-os/
├── core/
│   └── agentos_core/
│       ├── __init__.py
│       └── policy/
│           ├── __init__.py
│           └── path_guard.py             # Canonical PathGuard module
├── scripts/
│   ├── path_guard.py                     # CLI wrapper / direct import re-export
│   ├── verify_isolation.sh               # 5-stage isolation verification script (chmod 0755)
│   ├── verify_vault.py                   # Extended with POSIX permission checks (chmod 0755)
│   ├── serve_viewer.py                   # Hardened viewer with PathGuard & 127.0.0.1 (chmod 0755)
│   └── test_path_guard.py                # Comprehensive PathGuard unit test suite (>= 25 tests)
├── vault/
│   └── 00-Meta/
│       ├── hub.md                        # Updated index with threat matrix link
│       └── threat_matrix.md              # Canonical STRIDE / OWASP Threat Matrix
├── docs/
│   └── security/
│       └── threat-model.md               # Monorepo technical security threat model
├── Makefile                              # Root automation targets
└── PROJECT.md                            # Living master project specification
```
