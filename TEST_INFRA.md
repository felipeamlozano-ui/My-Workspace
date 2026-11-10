# E2E Test Infra: Agentic OS Etapa 2 (Hardening, Isolamento & PathGuard)

## Test Philosophy
- Opaque-box and requirement-driven derived from `ORIGINAL_REQUEST.md`, `plano_mestre_agentic_os.md` (Etapa 2), and `plano_mestre_v2_aditivo.md`.
- Methodology: Category-Partition + Boundary Value Analysis + Pairwise Combinatorial + Real-World Workload Testing.
- Zero reliance on implementation internals: verifies external contracts via CLI (`python3 scripts/path_guard.py`), Python API (`PathGuard`), Bash scripts (`scripts/verify_isolation.sh`), Makefile targets (`make test`, `make verify-isolation`, `make verify-vault`), and static document assertions (`threat_matrix.md`).

## Feature Inventory
| # | Feature | Source | Tier 1 (Coverage) | Tier 2 (Boundary) | Tier 3 (Cross-Feature) | Tier 4 (Workload) |
|---|---------|--------|:-----------------:|:-----------------:|:----------------------:|:-----------------:|
| 1 | PathGuard Canonicalization & Containment | ORIGINAL_REQUEST §1, Plano v1 §2 | 5 tests | 5 tests | ✓ | ✓ |
| 2 | PathGuard Traversal & Symlink Escapes | ORIGINAL_REQUEST §1, Plano v1 §2 | 5 tests | 5 tests | ✓ | ✓ |
| 3 | PathGuard Special Paths (UNC, ADS, Devices) | Plano Mestre v1 §2 | 5 tests | 5 tests | ✓ | ✓ |
| 4 | PathGuard Deny Patterns & Secret Shield | Plano v1 §2, agent.md GOV-004 | 5 tests | 5 tests | ✓ | ✓ |
| 5 | PathGuard Read-Only Subtrees & Mode Traps | agent.md GOV-001, GOV-002 | 5 tests | 5 tests | ✓ | ✓ |
| 6 | PathGuard Secret Masking | Plano Mestre v1 §2 | 5 tests | 5 tests | ✓ | ✓ |
| 7 | Viewer Server Hardening (`serve_viewer.py`) | Plano Mestre v1 §2 | 5 tests | 5 tests | ✓ | ✓ |
| 8 | Isolation Verification (`verify_isolation.sh`) | ORIGINAL_REQUEST §2, Aditivo v2 §2.8 | 5 tests | 5 tests | ✓ | ✓ |
| 9 | Continuous POSIX Permissions Audit | ORIGINAL_REQUEST §3, Plano v1 | 5 tests | 5 tests | ✓ | ✓ |
| 10 | Makefile Integration (`make` targets) | ORIGINAL_REQUEST §2, Aditivo v2 §2.8 | 5 tests | 5 tests | ✓ | ✓ |
| 11 | Threat Matrix Documentation & Hub Link | ORIGINAL_REQUEST §4, Aditivo v2 | 5 tests | 5 tests | ✓ | ✓ |

## Test Architecture
- **Test Runner**:
  - Python Unit Suite: `python3 -m unittest discover -s tests -p "test_*.py"` (or `scripts/test_path_guard.py`)
  - Isolation Audit: `bash scripts/verify_isolation.sh`
  - Vault & POSIX Audit: `python3 scripts/verify_vault.py`
  - Root Makefile: `make test`, `make test-security`, `make verify-isolation`, `make verify-vault`, `make audit`
- **Pass/Fail Semantics**:
  - Exit code `0` strictly required across all test invocations.
  - Zero unhandled exceptions or security bypasses permitted.
- **Directory Layout for E2E Tests**:
  - `tests/e2e/test_e2e_path_guard.py`: Full opaque-box test cases covering Tiers 1, 2, 3, 4.
  - `tests/e2e/test_e2e_isolation.py`: E2E verification of isolation script, Makefile targets, and POSIX checks.
  - `tests/e2e/test_e2e_threat_matrix.py`: E2E assertion of threat matrix completeness, STRIDE/OWASP mapping, and hub links.

## Real-World Application Scenarios (Tier 4)
| # | Scenario | Features Exercised | Complexity |
|---|----------|--------------------|------------|
| 1 | Agent Traversal Attack Simulation: Cognitive agent or malicious payload attempts directory traversal escaping `/workspace` to read `/etc/passwd` or host `.bashrc`. | F1, F2, F5 | High |
| 2 | Symlink Weaponization Attempt: Attacker creates symlink inside `/vault/04-Machine/scratch/link` pointing to `keys/approval_broker.pem`. | F1, F3, F4, F6 | Critical |
| 3 | Read-Only Tampering Attempt: Malicious agent tries writing or appending to `vault/00-Meta/hub.md` or `vault/02-Contracts/rule.md`. | F5, F7, F9 | High |
| 4 | Windows Path Quirks Injection: Windows-style UNC path (`\\attacker\share`) and NTFS stream (`document.md:hidden`) sent to viewer server or PathGuard CLI. | F2, F3, F7 | High |
| 5 | Full CI Hardening Audit Run: Automated pipeline executing `make audit` on fresh clone to verify zero regressions, 100% POSIX compliance, and clean isolation. | F8, F9, F10, F11 | High |

## Coverage Thresholds
- Tier 1: ≥ 55 test cases (≥ 5 per feature across 11 features)
- Tier 2: ≥ 55 boundary & edge test cases
- Tier 3: ≥ 11 pairwise cross-feature interaction test cases
- Tier 4: ≥ 5 realistic application-level scenarios
- Total E2E Test Suite Goal: ≥ 126 test cases
