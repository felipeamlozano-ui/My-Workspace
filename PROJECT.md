# Project: Agentic OS — BLOCO A (Infraestrutura & Barramento de Dados — Etapas 3 a 12)

## Architecture
O BLOCO A do Agentic OS estabelece a infraestrutura fundamental, a modelagem de dados transacional, a camada de acesso seguro ao cofre de conhecimento via FastMCP e o barramento transacional de eventos (Outbox Bridge com HMAC):
1. **Modelagem de Conhecimento e AST (Etapas 3 & 4)**: Homologação das fichas canônicas dos 7 projetos (`AgroSense`, `TupiLingo`, `RuinRunner`, `CoffeInsight`, `JogoEspanhol`, `CarGame`, `FlappyBird` + `PSOO`), nós AST correspondentes em `vault/05-Graphify-Nodes/` e atualização de `vault/projects.yaml`, `hub.md` e `verify_vault.py`.
2. **Malha Core Docker Compose & Hardening (Etapa 3B)**: `infra/compose/docker-compose.dev.yml` unificado com redes `agentic-net` (`internal: true`, sem IP masquerade) e `egress-net` (Squid proxy com `allowed_domains.txt`). Serviços: `agentic-db` (Postgres 16 Alpine com `init-multi-db.sh` para `n8n_db`, `ops_db`, `taskosaur_db`), `egress-proxy`, `n8n` (hardening estrito: sem executeCommand, bind `127.0.0.1:5678`) e `core-api`.
3. **Supabase Local, Migrations & RLS (Etapas 5 e 6)**: Esquema relacional em `infra/supabase/migrations/` para `events`, `tasks`, `plans`, `approvals`, `outbox`, `approval_challenges`, `channel_identities`. Roles `ingest_role` (insert-only em `events`) e `worker_role`, políticas de RLS e função segura `verify_approval_challenge`.
4. **FastMCP Server e Contratos (Etapas 7 e 8)**: Servidor FastAPI + FastMCP em `mcp/vault_mcp/server.py` (`FastMCP("vault-mcp", stateless_http=True)`), endpoints `/mcp` e `/openapi.json`, autenticado via Bearer Token, com ferramentas `query_project_ast`, `read_vault_contract`, `submit_finding` (com validação estrita via `PathGuard`).
5. **Outbox Bridge Confiável (Etapas 11 e 12)**: Worker em background em `services/outbox_bridge/worker.py` consumindo `outbox` via transação `SKIP LOCKED`, assinando requisições com HMAC-SHA256 (`X-AgentOS-Signature`) e despachando para webhooks n8n.
6. **Integração & Homologação**: Validação integral contra `make test`, `scripts/verify_isolation.sh`, `scripts/verify_vault.py`, commit consolidado e Git tag `v0.3.0-bloco-a`.

## Feature Inventory
| # | Feature | Description | Milestone | Source |
|---|---------|-------------|-----------|--------|
| 1 | Fichas Canônicas dos 7 Repositórios | Criar `vault/01-Projects/` para JogoEspanhol, CarGame, FlappyBird e homologar AgroSense, TupiLingo, RuinRunner, CoffeInsight | M1 | ORIGINAL_REQUEST §1, Etapa 3 |
| 2 | Nós AST e Grafo de Projetos | Gerar nós AST em `vault/05-Graphify-Nodes/`, atualizar `vault/projects.yaml`, `hub.md` e `verify_vault.py` | M1 | ORIGINAL_REQUEST §1, Etapa 4 |
| 3 | Docker Compose Unificado | Criar `infra/compose/docker-compose.dev.yml` com redes `agentic-net` (`internal: true`) e `egress-net` | M2 | ORIGINAL_REQUEST §2, Etapa 3B |
| 4 | Postgres Multi-DB Initialization | Script `infra/docker/postgres/init-multi-db.sh` para criação automática de `n8n_db`, `ops_db`, `taskosaur_db` | M2 | ORIGINAL_REQUEST §2, Etapa 3B |
| 5 | Egress Proxy (Squid) | Configuração de Squid em `infra/docker/squid/` com `allowed_domains.txt` para whitelisting | M2 | ORIGINAL_REQUEST §2, Etapa 3B |
| 6 | n8n Hardening | Configuração do n8n sem `executeCommand`, sem env access arbitrário, bind estrito `127.0.0.1:5678` | M2 | ORIGINAL_REQUEST §2, Etapa 3B |
| 7 | Core Schema DDL Migrations | Criar migração SQL com tabelas `events`, `tasks`, `plans`, `approvals`, `outbox`, `approval_challenges`, `channel_identities` | M3 | ORIGINAL_REQUEST §3, Etapa 5 |
| 8 | Database Roles & Permissions | Criar `ingest_role` (insert-only em `events`) e `worker_role` com permissões granulares | M3 | ORIGINAL_REQUEST §3, Etapa 6 |
| 9 | Row Level Security & Secure Functions | Ativar RLS em todas as tabelas e implementar função segura `verify_approval_challenge` com `SECURITY DEFINER` | M3 | ORIGINAL_REQUEST §3, Etapa 6 |
| 10 | FastMCP Server Implementation | Implementar `mcp/vault_mcp/server.py` com FastAPI + FastMCP (`FastMCP("vault-mcp", stateless_http=True)`) | M4 | ORIGINAL_REQUEST §4, Etapa 7 |
| 11 | MCP Endpoints & OpenAPI | Expor endpoints `/mcp` (Streamable HTTP / SSE) e `/openapi.json` com Bearer Token | M4 | ORIGINAL_REQUEST §4, Etapa 7 |
| 12 | Vault MCP Tools | Ferramentas `query_project_ast`, `read_vault_contract`, `submit_finding` com `PathGuard` e `FindingWriter` | M4 | ORIGINAL_REQUEST §4, Etapa 8 |
| 13 | Outbox Bridge Worker | Implementar `services/outbox_bridge/worker.py` com `SELECT ... FOR UPDATE SKIP LOCKED` | M5 | ORIGINAL_REQUEST §5, Etapa 11 |
| 14 | Outbox HMAC-SHA256 Signing | Cálculo de assinatura HMAC-SHA256 e envio via header `X-AgentOS-Signature` | M5 | ORIGINAL_REQUEST §5, Etapa 11 |
| 15 | Resilient Dispatch & Dead Letter | Mecanismo de retry com backoff exponencial e marcação de falhas/dead letter | M5 | ORIGINAL_REQUEST §5, Etapa 12 |
| 16 | E2E Integration & Verification | Executar suite unitária/E2E, `make verify-isolation`, `scripts/verify_vault.py` e commit/tag `v0.3.0-bloco-a` | M6 | ORIGINAL_REQUEST §5 |

## Milestones
| # | Name | Scope | Dependencies | Status |
|---|------|-------|-------------|--------|
| 1 | M1: Fichas Canônicas e AST dos 7 Repositórios | Features 1-2: `vault/01-Projects/`, `vault/05-Graphify-Nodes/`, `vault/projects.yaml`, `scripts/verify_vault.py` | none | PLANNED |
| 2 | M2: Docker Compose Unificado da Malha Core | Features 3-6: `infra/compose/docker-compose.dev.yml`, `infra/docker/postgres/init-multi-db.sh`, `infra/docker/squid/` | none | PLANNED |
| 3 | M3: Supabase/Postgres Migrations, Roles & RLS | Features 7-9: `infra/supabase/migrations/` DDL, roles, RLS policies, `verify_approval_challenge` | none | PLANNED |
| 4 | M4: FastMCP Server e Contratos | Features 10-12: `mcp/vault_mcp/server.py`, endpoints `/mcp`, `/openapi.json`, tools AST/Contract/Finding | M1 | PLANNED |
| 5 | M5: Outbox Bridge Confiável | Features 13-15: `services/outbox_bridge/worker.py`, SKIP LOCKED, HMAC-SHA256, dispatch loop | M3 | PLANNED |
| 6 | M6: Testes Integrados, Isolamento e Tag v0.3.0 | Feature 16: Suite unitária do Bloco A, `make verify-isolation`, `verify_vault.py`, commit e tag `v0.3.0-bloco-a` | M1, M2, M3, M4, M5 | PLANNED |

## Interface Contracts
### 1. Fichas de Projeto & Grafo AST
- `vault/01-Projects/{project_slug}.md`: Frontmatter YAML contendo `schema_version: 1`, `project`, `name`, `repository_path`, `primary_language`, `stack`, `health_status`, `owner`, `budget_tokens_monthly`, `test_command`, `tags`.
- `vault/projects.yaml`: Lista canônica de projetos com metadados para orquestração.
- `vault/05-Graphify-Nodes/graph_data.json`: Permissão `0644`.

### 2. Infraestrutura & Redes Docker Compose
- `agentic-net`: `internal: true`, isolada da internet direta.
- `egress-net`: Conecta `egress-proxy` para saída controlada via `allowed_domains.txt`.
- Portas: Bind estrito em `127.0.0.1` (ex.: `127.0.0.1:5678:5678` para n8n, `127.0.0.1:7070:7070` para vault-mcp, `127.0.0.1:8000:8000` para core-api).
- Zero `/var/run/docker.sock` montado em qualquer container.

### 3. Migrações DDL e RLS
- Tabelas: `events`, `tasks`, `plans`, `approvals`, `outbox`, `approval_challenges`, `channel_identities`.
- `ingest_role`: Permissão exclusiva de `INSERT` na tabela `events`.
- RLS ativado em 100% das tabelas.
- Função `verify_approval_challenge(p_token text, p_signature text)`: `SECURITY DEFINER`, expira em 15min, máximo 3 tentativas.

### 4. FastMCP Server (`mcp/vault_mcp/server.py`)
- FastAPI app com `FastMCP("vault-mcp", stateless_http=True)`.
- Rota `/mcp`: Streamable HTTP / SSE e JSON-RPC 2.0.
- Rota `/openapi.json`: Documentação OpenAPI para consumo pelo Dify.
- Tools:
  - `query_project_ast(project_name: str, symbol: Optional[str] = None)`
  - `read_vault_contract(contract_path: str)`
  - `submit_finding(project: str, title: str, severity: str, category: str, affected_nodes: list[str], summary: str, evidence: str, impact: str, recommendation: str, task_id: str)`
- Integração obrigatória com `PathGuard` para bloquear traversal e mascarar segredos.

### 5. Outbox Bridge Worker (`services/outbox_bridge/worker.py`)
- Consumo via `SELECT ... FOR UPDATE SKIP LOCKED`.
- Assinatura HMAC-SHA256 gerada com chave secreta (`OUTBOX_HMAC_SECRET`).
- Header: `X-AgentOS-Signature`.
- Despacho com retry e backoff exponencial.

## Code Layout
```text
agentic-os/
├── infra/
│   ├── compose/
│   │   └── docker-compose.dev.yml        # Malha de containers unificada com isolamento
│   ├── docker/
│   │   ├── postgres/
│   │   │   └── init-multi-db.sh          # Script de criação n8n_db, ops_db, taskosaur_db
│   │   └── squid/
│   │       ├── Dockerfile
│   │       ├── squid.conf
│   │       └── allowed_domains.txt       # Whitelist de egress proxy
│   └── supabase/
│       └── migrations/
│           ├── 20261112000001_core_schema.sql
│           └── 20261112000002_roles_and_rls.sql
├── mcp/
│   └── vault_mcp/
│       ├── __init__.py
│       ├── server.py                     # FastMCP / FastAPI server
│       ├── tools.py                      # AST, Contract e FindingWriter tools
│       └── Dockerfile
├── services/
│   └── outbox_bridge/
│       ├── __init__.py
│       ├── worker.py                     # Outbox Bridge com SKIP LOCKED e HMAC
│       └── Dockerfile
├── vault/
│   ├── 01-Projects/                      # Fichas dos 7 repositórios + psoo
│   ├── 02-Contracts/                     # Contratos de interface
│   ├── 03-Findings/                      # Achados gerados por agentes
│   ├── 05-Graphify-Nodes/                # Nós AST e graph_data.json
│   └── projects.yaml                     # Cadastro de projetos
├── scripts/
│   ├── verify_vault.py                   # Atualizado para validar os 8 projetos
│   └── sync_graphify.py                  # Sincronização do grafo de conhecimento
└── tests/
    ├── unit/
    │   ├── test_compose_spec.py
    │   ├── test_migrations_spec.py
    │   ├── test_vault_mcp.py
    │   └── test_outbox_bridge.py
    └── e2e/
```
