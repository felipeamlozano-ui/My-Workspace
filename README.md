# Agentic OS — Sistema Operacional Agêntico e Governança de Conhecimento

> **Ambiente:** Workstation Local / Monorepo  
> **Motor Cognitivo:** Google Antigravity CLI (`agy`)  
> **Memória Canônica:** Obsidian Vault com Topologia de 6 Pastas  
> **Hardware Alvo:** AMD Ryzen 5 5500U · 12 GB RAM · Perfil CPU-Only Quantizado (int8)

---

## 1. Visão Geral
O **Agentic OS** é uma arquitetura cognitiva autônoma, modular e auditável projetada para gerenciar o ciclo de vida completo de projetos de software (AgroSense, TupiLingo, RuinRunner, CoffeInsight, PSOO), integrando raciocínio em grafos de conhecimento, preservação de anotações no Obsidian Vault e execução supervisionada com portão de aprovação humana (HITL).

## 2. Estrutura do Monorepo
```text
agentic-os/
├── vault/                         # Cofre Obsidian (Memória de Longo Prazo)
│   ├── agent.md                   # Constituição e Governança (GOV-001 a GOV-014)
│   ├── projects.yaml              # Cadastro formal dos projetos
│   ├── 00-Meta/                   # Hub central (hub.md) e metadados
│   ├── 01-Projects/               # Fichas de projetos gerenciados
│   ├── 02-Contracts/              # Contratos de interface e schemas de eventos
│   ├── 03-Findings/               # Achados de auditoria e lições imutáveis
│   ├── 04-Machine/                # ÚNICA área de escrita de agentes (plans, runs, scratch, audio)
│   └── 05-Graphify-Nodes/         # Snapshots do grafo e dados da AST (graph_data.json)
├── scripts/                       # Utilitários de host e automações
│   ├── telemetry_hook.py          # Hook acionado pelos eventos do CLI agy
│   ├── sync_graphify.py           # Sincronizador determinístico do grafo
│   ├── serve_viewer.py            # Servidor HTTP local do visualizador 3D
│   ├── clean_vault.py             # Higienizador de caches e guardião de permissões
│   └── test_clean_vault.py        # Suíte de testes automatizados do higienizador
├── web/                           # Interfaces visuais
│   └── viewer/                    # Graphify 3D Viewer (HTML/CSS/JS)
├── keys/                          # Par de chaves criptográficas Ed25519 (HITL)
│   ├── approval_broker.pem        # Chave privada (chmod 600)
│   └── approval_broker.pub        # Chave pública (chmod 644)
├── docs/                          # Documentação e registros de arquitetura
│   └── adr/                       # ADR-001 a ADR-006
├── .agents/                       # Configurações do Google Antigravity CLI
│   └── hooks.json                 # Registro de ganchos PreToolUse, PostToolUse e Stop
├── .gitignore                     # Proteção contra vazamento de segredos e caches
├── .gitattributes                 # Normalização de quebras de linha (LF)
├── README.md                      # Este documento
└── CONTRIBUTING.md                # Diretrizes operacionais para humanos e agentes
```

## 3. Inicialização Rápida

### 3.1 Sincronizar o Grafo de Conhecimento
```bash
python3 scripts/sync_graphify.py
```

### 3.2 Iniciar o Visualizador 3D (Graphify)
```bash
python3 scripts/serve_viewer.py --port 8000
```
Acesse `http://127.0.0.1:8000` no seu navegador.

### 3.3 Higienizar o Cofre e Validar Permissões
```bash
python3 scripts/clean_vault.py --dry-run
python3 scripts/clean_vault.py --fix-permissions
```

## 4. Princípios de Governança
Qualquer agente cognitivo em execução obedece estritamente às leis estabelecidas em `vault/agent.md`:
- **GOV-001:** `00-Meta` a `03-Findings` são SOMENTE LEITURA (`:ro`).
- **GOV-002:** Escrita de agentes restrita a `04-Machine/`.
- **GOV-006:** Zero alterações em código sem aprovação humana assinada com Ed25519 (`plan_hash`).
