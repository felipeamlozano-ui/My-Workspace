# Technical Security Threat Model — Agentic OS

> **Status:** Ratified | **Version:** 2.0.0 | **Author:** Security Architecture & QA Team  
> **Related Document:** [threat_matrix.md](../../vault/00-Meta/threat_matrix.md) — Matriz Canônica de Ameaças STRIDE e OWASP  
> **Governance:** [agent.md](../../vault/agent.md) (`GOV-001` through `GOV-014`)  
> **Target Environment:** Dedicated Linux Workstation (AMD Ryzen 5 5500U, 12 GB RAM, AMD Radeon iGPU)

---

## 1. Executive Summary & Architectural Scope

**Agentic OS** is an autonomous agent operating framework designed to execute cognitive workflows, maintain an authoritative knowledge graph (ObsidianVault), and manage software repositories while enforcing continuous security and governance. The system coordinates:
- Cognitive reasoning engines invoked through the Google Antigravity CLI (`agy`) with JSON streaming output (`--output-format stream-json`).
- Workflow automation via `n8n` in an isolated, stateless configuration.
- Conversational RAG and cognitive routing via `dify` operating in read-only mode over `vault-mcp`.
- Local speech-to-text (STT) and voice interfaces via `voice-svc` using `faster-whisper` on local CPU/iGPU.
- Sandboxed web exploration via `browser-gate` sidecar exposing a restricted REST interface.
- Core local services: `serve_viewer.py` (3D graph viewer) and `core-api`, bound strictly to loopback (`127.0.0.1`).

Because autonomous agents interpret non-deterministic natural language, parse code ASTs, and invoke tools, conventional perimeter defenses are insufficient. Agentic OS implements a **Defense-in-Depth** and **Zero Trust** security architecture that prevents prompt injection, tool hijacking, container escape, and credential exfiltration from compromising the host system or repository integrity.

---

## 2. Layered Defensive Architecture

The defensive posture is organized into five complementary, interlocking layers:

```
+===================================================================================+
| Layer 1: Governance & Constitutional Rules (agent.md, GOV-001 .. GOV-014)         |
|  - Determinism before AI; Schema and AST pre-validation; Rule enforcement         |
+===================================================================================+
                                         |
                                         v
+===================================================================================+
| Layer 2: Filesystem Policy & Integrity Enforcement (PathGuard Engine)             |
|  - Strict canonicalization (realpath); Traversal defense; Symlink escape check    |
|  - ALLOWED_ROOTS; DENY_PATTERNS; READ_ONLY_SUBTREES; Secret masking (mask_secrets)|
+===================================================================================+
                                         |
                                         v
+===================================================================================+
| Layer 3: Container & Network Isolation (agentic-net, Squid Egress Proxy)          |
|  - Bridge network without external gateway; Egress allowlists (Squid proxy)       |
|  - Loopback bind (127.0.0.1); cap_drop: [ALL]; no-new-privileges; zero docker.sock|
+===================================================================================+
                                         |
                                         v
+===================================================================================+
| Layer 4: Cryptographic Human-in-the-Loop (HITL) Gate (Approval Broker)            |
|  - Ed25519 asymmetric signatures over plan_hash; Single-use 15-min challenges     |
|  - Assurance levels: device_signed (Passkey/PIN) vs channel_bound (Interactive)   |
+===================================================================================+
                                         |
                                         v
+===================================================================================+
| Layer 5: Immutable Forensic Audit Trail (audit.jsonl & events.jsonl)               |
|  - Append-only telemetry; ISO-8601 timestamps; [agentos:<dispatch_id>] keys       |
+===================================================================================+
```

### 2.1 Layer 1: Governance & Constitutional Rules
- **Authority:** [[agent|Constituição do Cofre (agent.md)]].
- **Enforcement:** Mandatory validation of constitutional rules `GOV-001` through `GOV-014` on all cognitive invocations.
- **Fail-Safe Principle:** If ambiguity, schema violation, or permission failure occurs, the task terminates immediately, records an incident to `audit.jsonl`, and alerts the operator without privilege escalation.

### 2.2 Layer 2: Filesystem Policy & Integrity Enforcement (`PathGuard`)
- **Canonicalization:** Every path is resolved to its physical canonical path via `Path.resolve()` / `os.path.realpath()`, neutralizing `..`, `%2e%2e`, and null bytes (`\x00`).
- **Symlink Escape Defense:** Symlinks are recursively evaluated; targets resolving outside the approved boundary trigger `SymlinkEscapeError`.
- **Allowed Subtrees (`ALLOWED_ROOTS`):** Confines file operations to explicit roots (`vault/00-Meta/` through `vault/03-Findings/`, `vault/05-Graphify-Nodes/`, task worktrees, and project directories).
- **Secret Shield (`DENY_PATTERNS`):** Ingestion or inspection of sensitive patterns (`.ssh`, `.gnupg`, `.env*`, `*.pem`, `*.key`, `id_rsa*`, browser profile stores) triggers `BlockedPatternError` (`GOV-004`).
- **Read-Only Knowledge Vault (`READ_ONLY_SUBTREES`):** Writing to knowledge subtrees (`00-Meta` .. `03-Findings`) triggers `ReadOnlyViolationError` (`GOV-001`). Write operations are strictly restricted to `vault/04-Machine/` (`GOV-002`) and ephemeral worktrees.
- **Secret Redaction (`mask_secrets`):** Deterministic regex masking replaces OpenAI keys (`sk-...`), AWS credentials (`AKIA...`), GitHub tokens (`ghp_...`), JWTs, and passwords with `[REDACTED]`.

### 2.3 Layer 3: Container & Network Isolation
- **Isolated Bridge Network (`agentic-net`):** Containers lack default internet gateways. Inter-container communication is restricted to verified ports.
- **Egress Proxying (Squid):** Outbound HTTP/HTTPS traffic is mediated through Squid with domain allowlists derived from the approved `plan_hash` (`GOV-008`). Internal metadata addresses (e.g. `169.254.169.254`) and internal subnets are blocked by ACLs.
- **Loopback Port Binding:** Host-facing ports are bound exclusively to `127.0.0.1`, preventing exposure to local LAN or public network interfaces.
- **Container Hardening:** Containers run with `security_opt: [no-new-privileges:true]`, `cap_drop: [ALL]`, non-root UIDs (`uid: 1000`), and process limits (`pids: 256`).
- **Zero Docker Socket Mounting (`GOV-010`):** `/var/run/docker.sock` is never mounted inside any container. Host commands are picked up via asynchronous pull by the host worker (ADR-009).

### 2.4 Layer 4: Cryptographic Human-in-the-Loop (HITL) Gate
- **Asymmetric Signature:** Destructive commands, code modifications, or merges into `main` require a signed challenge verified against the operator's Ed25519 public key (`keys/approval_broker.pub`, `GOV-006`).
- **Challenge Properties (`GOV-009`):** Short codes and tokens expire in 15 minutes, are single-use, and lock after 3 consecutive failed attempts.
- **Assurance Tiers (ADR-011):** High-risk operations demand `device_signed` assurance (Passkey/FIDO2 or mobile app signature); informational actions accept `channel_bound` approval.

### 2.5 Layer 5: Immutable Forensic Audit Trail
- **Append-Only Logging (`GOV-014`):** Every tool execution, state change, and security alert is appended to `vault/04-Machine/runs/audit.jsonl` and `events.jsonl`.
- **Traceability:** Records include UTC ISO-8601 timestamps, dispatch identifiers (`[agentos:<dispatch_id>]`), caller UUIDs, and tool invocation parameters.

---

## 3. Data Flow Diagram (DFD) & Trust Boundaries

### 3.1 DFD Level 1: Subsystem Architecture & Trust Boundaries

```text
       [ External Web / Public Internet ]
                       |
               (HTTP/HTTPS Egress)
                       v
         +----------------------------+
  [TB-1] | Egress Proxy (Squid Proxy) | <----------------------------+
         +----------------------------+                              |
                       |                                             |
            (Whitelisted Domains Only)                               |
                       v                                             |
+======================================================+             |
| Container Sandbox Execution Zone (agentic-net)       |             |
|                                                      |             |
|  +------------------+       +---------------------+  |             |
|  |   browser-gate   |       |   sandbox-worker    |  |             |
|  | (5 REST Verbs)   |       | (Ephemeral Worktree)|  |             |
|  +------------------+       +---------------------+  |             |
|           |                            |             |             |
+===========|============================|=============+             |
            | (24 KB DOM)                |                           |
            v                            v                           |
+======================================================+             |
| Internal Subsystems (Loopback 127.0.0.1, No Root)    |             |
|                                                      |             |
|  +------------------+       +---------------------+  |             |
|  |       n8n        |       |        dify         | -+ (Tools/MCP) |
|  |  (Stateless,     |       | (Read-Only Cognition|                |
|  |   Crypto-only)   |       |  ro_graph token)    |                |
|  +------------------+       +---------------------+                |
|           |                            |                           |
|           v                            v                           |
|  +------------------------------------------------+  |             |
|  |  voice-svc (faster-whisper, VRAM Broker int8)  |  |             |
|  +------------------------------------------------+  |             |
|           |                                          |             |
+===========|==========================================+             |
            | (HMAC Events / Loopback HTTP)                          |
  [TB-2]    v                                                        |
+======================================================+             |
| Host Operating System (Linux / AMD Ryzen 5 5500U)    |             |
|                                                      |             |
|  +------------------------------------------------+  |             |
|  | agy Cognitive Runtime (Host Orchestrator)      |  |             |
|  +------------------------------------------------+  |             |
|           |                                          |             |
|           | (validate_path / mask_secrets)           |             |
|  [TB-3]   v                                          |             |
|  +------------------------------------------------+  |             |
|  | PathGuard Policy Engine                        |  |             |
|  +------------------------------------------------+  |             |
|           |                                          |             |
|           +--------------------+                     |             |
|           |                    |                     |             |
|           v                    v                     |             |
|  +------------------+  +--------------------------+  |             |
|  | Knowledge Vault  |  | Append-Only Audit Trail  |  |             |
|  | (00-Meta..03-Fin)|  | (runs/audit.jsonl)       |  |             |
|  | [:ro Immutability|  +--------------------------+  |             |
|  +------------------+                                |             |
+======================================================+             |
            ^                                                        |
  [TB-4]    | (Ed25519 Signature over plan_hash)                     |
+======================================================+             |
| Operator / Human-in-the-Loop Gate                    |             |
|  - Workstation Terminal / Mobile App / WhatsApp      |             |
|  - Keys: approval_broker.pem (0600) / Passkey        |             |
+======================================================+             |
```

### 3.2 Trust Boundary Definitions

| Boundary | Demarcation | Primary Security Controls | Violations & Invariants |
| :--- | :--- | :--- | :--- |
| **TB-1** | Untrusted Web vs. Egress Proxy | Squid ACLs, strict domain whitelist in `plan_hash` (`GOV-008`), DOM payload quarantine `<untrusted_web>` capped at 24 KB (`GOV-013`). | Connection to unlisted domain triggers connection reset and container termination. |
| **TB-2** | Container Sandboxes vs. Host OS | Network bridge isolation (`agentic-net`), zero `/var/run/docker.sock` (`GOV-010`), `cap_drop: [ALL]`, `no-new-privileges:true`. | Attempted container breakout or socket access fails at kernel namespace level. |
| **TB-3** | Cognitive Agents vs. Filesystem | `PathGuard` deterministic validation: `realpath` canonicalization, `ALLOWED_ROOTS`, `DENY_PATTERNS`, `READ_ONLY_SUBTREES`, `mask_secrets`. | Directory traversal or symlink escape raises `PathGuardError` and terminates process. |
| **TB-4** | Operator Channel vs. Host Execution | Ed25519 asymmetric signature over `plan_hash` (`GOV-006`), 15-minute challenge TTL, 3-strike lockout (`GOV-009`). | Unsigned or tampered plan cannot modify repository files or merge into `main`. |
| **TB-5** | Network Ingress vs. Local Services | Mandatory binding to `127.0.0.1`, Bearer tokens on `core-api`, absence of public `0.0.0.0` bindings. | Direct inbound connections from LAN are dropped at host TCP socket layer. |

---

## 4. Attack Surface Analysis & Threat Assumptions

### 4.1 Attack Surface Breakdown

1. **Remote Web Surface (via `browser-gate`):**
   - *Threat Vectors:* Malicious web pages serving hidden CSS/JS prompt injections, oversized DOM payloads (DOM bombs), SSRF attempts to pivot to RFC 1918 addresses, repudiation of unauthorized web actions/data exfiltration, and exploit scripts attempting Chromium sandbox escapes.
   - *Mitigations:* 24 KB DOM truncation, `<untrusted_web>` quarantine wrapping, strict domain allowlist in Squid, restriction to 5 canonical REST verbs (`browse`, `click`, `type`, `scrape`, `screenshot`), immutable append-only logging in `audit.jsonl` with DOM/URL hashes and `plan_hash` correlation (`GOV-014`), total ban of `eval()` and `file://`.

2. **Filesystem & Path Traversal Surface:**
   - *Threat Vectors:* Path injection in tool parameters (`../../etc/shadow`), URL-encoded traversal (`%2e%2e`), null byte string termination (`file.txt\x00.md`), symlinks linking into private keys (`keys/approval_broker.pem`), Windows Alternate Data Streams (`file.md:stream`), and UNC network paths (`\\attacker\share`).
   - *Mitigations:* `PathGuard` 7-layer validation, rejection of uncanonicalized paths, explicit deny list for credentials (`GOV-004`), write lock on knowledge vault (`GOV-001`).

3. **Cognitive & LLM Reasoning Surface (via `dify` & `agy`):**
   - *Threat Vectors:* Indirect prompt injection from untrusted repositories or web content, model hallucination generating unauthorized commands, excessive agency (generating self-executing plans).
   - *Mitigations:* Dify confined to read-only cognition (`ro_graph` token, `GOV-007`), official plan generation restricted strictly to `agy plan` under human review, semantic prompt isolation.

4. **Acoustic & Voice Surface (via `voice-svc`):**
   - *Threat Vectors:* Audio deepfake impersonating the operator, acoustic replay attacks of recorded approval phrases, VRAM exhaustion causing GPU/system lockup.
   - *Mitigations:* Voice is never an authorization factor for destructive actions; step-up verification requires WhatsApp PIN / Passkey (`GOV-009`); VRAM broker automatically falls back to CPU int8 if VRAM < 2.8 GB; HMAC signing on `voice.command.v1` events.

5. **Container & Process Execution Surface:**
   - *Threat Vectors:* Escapes through the Docker daemon socket, privilege escalation via setuid binaries, resource starvation (fork bombs).
   - *Mitigations:* Complete absence of `docker.sock` in containers (`GOV-010`), `cap_drop: [ALL]`, `pids: 256`, 1024 MB RAM limit, non-root user `uid: 1000`.

### 4.2 Threat Assumptions & Adversary Model

- **Adversary Model:**
  - *Remote Web Adversary:* Controls external websites visited during research tasks; capable of embedding sophisticated prompt injection payloads and exploit kits.
  - *Malicious Code Contributor:* Submits pull requests or commits containing malicious ASTs, hidden symlinks, or obfuscated traversal strings.
  - *Acoustic Adversary:* Capable of recording or synthesizing voice samples of the system owner.
  - *Untrusted Local Process:* Unprivileged processes on the local machine scanning for open ports or unprotected sockets.
- **Security Assumptions (Trust Base):**
  - The host Linux kernel, cgroups v2, and namespaces implementation are sound and uncompromised.
  - The Ed25519 private key in `keys/approval_broker.pem` is protected by POSIX mode `0600` and has not been exfiltrated from the host.
  - The Python runtime and standard library cryptographic primitives execute reliably.

---

## 5. Subsystem Threat Mitigations & Verification

### 5.1 Subsystem Summary Matrix

| Subsystem | Core Function | Primary Threat Categories | Key Defense Mechanisms | Verification Method |
| :--- | :--- | :--- | :--- | :--- |
| **`n8n`** | Workflow Automation | Elevation of Privilege, Info Disclosure | Exclude `executeCommand`, block `$env`, crypto builtins only, HMAC on webhooks, loopback `127.0.0.1:5678`. | `docker inspect n8n`; `scripts/verify_isolation.sh`. |
| **`dify`** | Cognitive RAG & Chat | Tampering, Excessive Agency, SSRF | Read-only token `ro_graph` (`GOV-007`), no plan generation, Squid SSRF filter (`acl agentic_internal`). | `test_e2e_threat_matrix.py`; Squid ACL integration test. |
| **`voice-svc`** | Speech Processing | Spoofing, Denial of Service | Step-up auth (PIN/Passkey), VRAM broker with CPU int8 fallback, 100% offline `faster-whisper`, HMAC events. | VRAM broker threshold test; `test_e2e_threat_matrix.py`. |
| **`browser-gate`** | Headless Web Agent | Prompt Injection, SSRF, Breakout, Repudiation | 24 KB DOM limit, `<untrusted_web>` tag, 5 REST verbs, allowed domains whitelist, immutable `audit.jsonl` logging (`GOV-014`), zero `file://`, no `eval()`. | DOM size boundary test; `verify_isolation.sh`. |
| **`core-api` & `serve_viewer`** | Graph Viewer & Monorepo API | Traversal, Credential Leak, Spoofing, Privilege Escalation | Loopback `127.0.0.1`, GET-only read routes, Bearer auth, `PathGuard` canonicalization, `mask_secrets`, append-only `audit.jsonl`. | `scripts/test_path_guard.py`; `tests/e2e/test_e2e_path_guard.py`. |

---

## 6. Mapping with Constitutional Design Principles

| # | Constitutional Principle (`agent.md`) | Security & Architectural Mitigation | Code / Infrastructure Implementation |
| :--- | :--- | :--- | :--- |
| **P1** | **Determinismo antes de IA** | Pre-validation of paths and schemas before LLM context creation; static rejection of traversal strings. | `PathGuard.strict_canonicalize()`, AST checkers, schema validators. |
| **P2** | **Dormir por padrão** | Zero persistent LLM polling; containers and tools sleep when idle; ephemeral sandboxes destroyed on completion. | On-demand container bring-up, task-scoped worktrees, idle timeout controls. |
| **P3** | **Humano no circuito (HITL)** | All repository modifications and destructive commands require Ed25519 cryptographic approval of `plan_hash`. | `keys/approval_broker.pem`, challenge timeouts, `GOV-006`, `GOV-009`. |
| **P4** | **Isolamento por projeto** | Ephemeral task worktrees; distinct project sandboxes; dedicated network namespaces. | `agentic-net` isolation, task-specific directories, `PathGuard.ALLOWED_ROOTS`. |
| **P5** | **Contexto mínimo suficiente** | Agents navigate from `00-Meta/hub.md` and load subgraphs on demand; DOM captures restricted to 24 KB. | `vault-mcp` subgraph filtering, `browser-gate` 24 KB DOM cap (`GOV-013`). |
| **P6** | **Tudo auditável** | Monotonic append-only logging of all tool invocations, approvals, and security alerts. | `vault/04-Machine/runs/audit.jsonl`, `events.jsonl`, ISO-8601 timestamps. |
| **P7** | **Falha segura (Fail-Safe)** | Fail-closed security exceptions; immediate task termination upon governance violation; no privilege escalation. | `PathGuardError` hierarchy, process halt on violation, automated incident alerting. |
| **P8** | **Contratos explícitos** | Rigid interface schemas for API endpoints, webhook payloads, and AST identifiers. | OpenAPI schemas, JSON Schema contracts in `vault/02-Contracts/`. |
| **P9** | **Desenvolvimento incremental** | Atomic, verifiable task execution within ephemeral Git worktrees before merging. | Worktree isolation in `vault/04-Machine/scratch/`, Git commit verification. |
| **P10** | **Reprodutibilidade universal** | Standardized, automated verification targets reproducible across any conforming Linux host. | `scripts/verify_isolation.sh`, `scripts/verify_vault.py`, `Makefile` automation. |

---

## 7. Automated Verification & Continuous Security Auditing

Security and governance guarantees are validated continuously through automated test harnesses:

1. **PathGuard Unit & Boundary Suite:**
   - Command: `python3 scripts/test_path_guard.py`
   - Covers: Traversal attempts, symlink escapes, NTFS streams, UNC paths, secret masking, and read-only subtrees across 44+ test cases.

2. **Monorepo End-to-End Test Suite:**
   - Command: `python3 -m unittest discover -s tests -p "test_*.py"`
   - Covers: Full opaque-box evaluation across Tiers 1–4, verifying threat matrix compliance, link integrity, and isolation contracts.

3. **Vault Constitutional Audit:**
   - Command: `python3 scripts/verify_vault.py`
   - Covers: POSIX permission standards (0755 dirs, 0644 files, 0600 keys), constitutional rules `GOV-001` through `GOV-014`, frontmatter validity, and hub links.

4. **Container Isolation & Host Security Script:**
   - Command: `bash scripts/verify_isolation.sh` (or `make verify-isolation`)
   - Covers: Five-stage verification including direct internet isolation, egress proxying, loopback port bindings, zero `docker.sock` mounts, and host permissions.

5. **Integrated Make Automation:**
   - Standard targets: `make test`, `make test-security`, `make verify-isolation`, `make verify-vault`, `make audit`.
