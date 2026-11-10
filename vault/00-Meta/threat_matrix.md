# MATRIZ DE AMEAÇAS E CONTRAMEDIDAS — AGENTIC OS

> **Status:** Ratificada | **Versão:** 2.0.0 | **Taxonomia:** STRIDE, OWASP Top 10 (2021) & OWASP Top 10 for LLM Applications (2025)  
> **Documento Relacionado:** [threat-model.md](../../docs/security/threat-model.md)  
> **Constituição:** [[agent|Constituição do Cofre (agent.md)]] (`GOV-001` a `GOV-014`)  
> **Ponto de Entrada Cognitivo:** [[hub|Hub Central do Cofre (hub.md)]]

---

## 1. Visão Geral e Taxonomia STRIDE

Esta matriz de ameaças estabelece a modelagem formal de segurança e as contramedidas ativas aplicadas em todos os componentes e subsistemas do **Agentic OS Etapa 2**. A taxonomia de classificação adota o modelo **STRIDE** da Microsoft, correlacionado diretamente com os padrões **OWASP Top 10 (2021)** e **OWASP Top 10 for LLM Applications (2025)**:

- **SPOOFING (Falsificação de Identidade):** Tentativas de se passar por agentes cognitivos, operadores humanos ou nós de serviço autorizados.
- **TAMPERING (Adulteração de Dados):** Modificação não autorizada de código-fonte, bases de conhecimento (`vault/`), planos de execução (`plan.md`, `plan.json`) ou logs de auditoria.
- **REPUDIATION (Repúdio):** Negação de autoria de ações críticas, alterações em repositórios ou comandos de voz e chat sem rastreabilidade inequívoca.
- **INFORMATION DISCLOSURE (Divulgação de Informações / Vazamento de Segredos):** Vazamento de credenciais (`.env*`, chaves PEM, tokens de API), dados sensíveis ou caminhos internos via traversal, SSRF ou logs.
- **DENIAL OF SERVICE (Negação de Serviço):** Esgotamento de recursos computacionais (VRAM da GPU, CPU, memória de contêineres, processos zumbis, laços infinitos em fluxos de automação).
- **ELEVATION OF PRIVILEGE (Elevação de Privilégio):** Quebra de sandbox, escapes de contêiner para o host via socket Docker ou privilégios root, e execução de comandos arbitrários fora do escopo aprovado.

---

## 2. Fronteiras de Confiança e Defesa em Profundidade

O Agentic OS opera sob uma arquitetura de confiança zero (Zero Trust) delimitada por fronteiras estritas:

1. **Fronteira de Sistema de Arquivos (`PathGuard`):**
   - Canonicalização estrita (`strict_canonicalize`) resolvendo `..`, symlinks e caminhos especiais (UNC, ADS, `/dev/null`, dispositivos POSIX).
   - Contenção em raízes permitidas (`ALLOWED_ROOTS`): `vault/00-Meta/`, `vault/01-Projects/`, `vault/02-Contracts/`, `vault/03-Findings/`, `vault/05-Graphify-Nodes/` e worktrees específicos de tarefas.
   - Padrões negados (`DENY_PATTERNS`): bloqueio preventivo de `.ssh/`, `.gnupg/`, `.env*`, `*.pem`, `*.key`, `id_rsa*` e sessões de navegadores (`GOV-004`).
   - Modo estritamente somente leitura (`:ro`) para metadados e conhecimento (`GOV-001`), limitando escrita exclusivamente a `vault/04-Machine/` (`GOV-002`).
   - Mascaramento e higienização automática de segredos (`mask_secrets`) em logs, saídas de API e visualizadores.

2. **Fronteira de Rede e Contêineres (`agentic-net` e `egress-proxy`):**
   - Rede interna isolada bridge sem roteamento direto para a internet.
   - Egress controlado via proxy HTTP/HTTPS (`egress-proxy` / Squid) com whitelisting explícito de domínios.
   - Proibição absoluta de montagem do socket Docker do host (`/var/run/docker.sock`) em contêineres (`GOV-010`).

3. **Fronteira Criptográfica e Humano no Circuito (HITL):**
   - Assinatura criptográfica Ed25519 em todos os planos (`plan_hash`) para autorizar alterações no branch `main` (`GOV-006`).
   - Desafios temporizados de uso único com expiração em 15 minutos e bloqueio após 3 falhas (`GOV-009`).

---

## 3. Matriz Canônica de Ameaças por Componente

### 3.1 Componente `n8n` (Automação Orquestrada e Workflows)

| ID | Categoria STRIDE | Mapeamento OWASP / LLM | Vetor de Ataque / Descrição | Severidade & CVSS v3.1 | Controles Arquiteturais Implementados | Critérios de Verificação / Teste |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **N8N-01** | **ELEVATION OF PRIVILEGE** | OWASP A03:2021 (Injection) | Execução de comandos arbitrários no host ou contêiner via nó `Execute Command`. | **Crítica** (CVSS 9.8) | **Exclusão de nó perigoso e isolamento:** `NODES_EXCLUDE=["n8n-nodes-base.executeCommand"]` configurado no ambiente. Proibição absoluta de montagem de `/var/run/docker.sock` (`GOV-010`). Ações no host são consumidas por *pull* assíncrono via `host_commands` pelo `worker` do host (ADR-009). | `docker inspect n8n \| grep NODES_EXCLUDE`; execução de `scripts/verify_isolation.sh` (Estágio 4: ausência de docker.sock). |
| **N8N-02** | **INFORMATION DISCLOSURE** | OWASP A05:2021 (Security Misconfiguration) / A01:2021 | Exfiltração de variáveis de ambiente do host contendo credenciais sensíveis via expressões JS em nós. | **Alta** (CVSS 8.5) | **Bloqueio de variáveis de ambiente:** Diretiva `N8N_BLOCK_ENV_ACCESS_IN_NODE=true` ativada. Segredos são injetados exclusivamente via cofre criptografado de credenciais. | Teste de execução em nó n8n tentando ler `$env` resultando em objeto vazio; inspeção de flags em `docker-compose.yml`. |
| **N8N-03** | **TAMPERING** | OWASP A08:2021 (Software & Data Integrity Failures) | Injeção de módulos maliciosos de sistema (`fs`, `child_process`, `net`) através de nós Code / Function JavaScript. | **Alta** (CVSS 8.2) | **Restrição estrita de builtins:** Configuração `NODE_FUNCTION_ALLOW_BUILTIN=crypto`. Apenas primitivas criptográficas são permitidas no nó de código; acesso a `fs`, `child_process`, `net` ou módulos externos é bloqueado no runtime. | Teste de execução em nó Code com `require('fs')` gerando erro de runtime imediato. |
| **N8N-04** | **SPOOFING** | OWASP A07:2021 (Identification & Auth Failures) | Disparo forjado de webhooks de automação por agentes não autorizados ou scanners de rede na porta local. | **Alta** (CVSS 8.1) | **Validação HMAC obrigatória e bind em Loopback:** Webhooks exigem cabeçalho com assinatura HMAC-SHA256 (`X-AgentOS-Signature`) validada antes do processamento. Comunicação restrita exclusivamente a `127.0.0.1:5678`. | Teste de envio de webhook HTTP POST sem assinatura ou com assinatura inválida retornando HTTP 401/403. |
| **N8N-05** | **DENIAL OF SERVICE** | OWASP A04:2021 (Insecure Design) | Esgotamento de recursos de memória/disco por persistência contínua de sessões ou laços infinitos em fluxos de automação. | **Média** (CVSS 6.5) | **Execução stateless e limites de cgroups:** Contêiner stateless com volumes de trabalho efêmeros montados em tmpfs; limites estritos de memória (512 MB) e CPU (1.0 core); idempotência via `idempotency_key` (ADR-008). | `scripts/verify_isolation.sh`; monitoramento de limites de RAM cgroups no Docker. |
| **N8N-06** | **REPUDIATION** | OWASP A09:2021 (Security Logging & Monitoring Failures) | Falta de rastreabilidade ou negação de autoria de automações críticas disparadas por eventos externos. | **Média** (CVSS 5.8) | **Trilha de auditoria append-only:** Registro obrigatório de evento com timestamp ISO-8601 e chave de dispatch `[agentos:<id>]` gravado na trilha de auditoria `vault/04-Machine/runs/audit.jsonl` (`GOV-014`). | Asserção de formato de log em `audit.jsonl`; verificação de gravação de `idempotency_key`. |

---

### 3.2 Componente `dify` (Orquestração Cognitiva e Leitura RAG)

| ID | Categoria STRIDE | Mapeamento OWASP / LLM | Vetor de Ataque / Descrição | Severidade & CVSS v3.1 | Controles Arquiteturais Implementados | Critérios de Verificação / Teste |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **DIF-01** | **TAMPERING** | OWASP A01:2021 (Broken Access Control) / LLM02:2025 | Modificação direta de código ou adulteração de arquivos de repositório pelo agente cognitivo Dify. | **Crítica** (CVSS 9.1) | **Cognição estritamente somente leitura (`GOV-007`):** Dify opera conectado ao `vault-mcp` com escopo de token exclusivo `ro_graph` (read-only). Dify não possui ferramentas de escrita nem permissão de commit Git. | Asserção de escopo `ro_graph` no token de API do MCP; tentativa de execução de tool mutadora gerando recusa de permissão. |
| **DIF-02** | **ELEVATION OF PRIVILEGE** | LLM07:2025 (Excessive Agency) / OWASP A04:2021 | Geração e execução autônoma de planos arquiteturais ou scripts sem validação humana (HITL). | **Alta** (CVSS 8.6) | **Proibição de geração de plano oficial:** Geração de planos é prerrogativa exclusiva da ferramenta CLI `agy` em modo `plan` com hash criptográfico `plan_hash` validado por assinatura Ed25519 (`GOV-006`). | Verificação constitucional em `agent.md` e asserção no pipeline de despacho de tarefas. |
| **DIF-03** | **INFORMATION DISCLOSURE** | OWASP A10:2021 (SSRF) / LLM07:2025 (SSRF) | Ataque de Server-Side Request Forgery (SSRF) sondando serviços internos ou instâncias de nuvem (169.254.169.254). | **Alta** (CVSS 8.4) | **Patch de Proxy SSRF via Squid:** Regra de proxy `acl agentic_internal dstdomain vault-mcp n8n core-api` bloqueando requisições do Dify para endereços de loopback, ranges link-local (169.254.169.254) e redes internas não autorizadas. | Teste de requisição SSRF via tool do Dify direcionada a `169.254.169.254` retornando HTTP 403 Forbidden do Squid proxy. |
| **DIF-04** | **SPOOFING** | LLM01:2025 (Prompt Injection) | Injeção de prompts indiretos (Indirect Prompt Injection) a partir de fontes de dados externas manipuladas ou documentos de terceiros. | **Alta** (CVSS 8.2) | **Sanitização contextual e fronteira semântica:** Todo conteúdo de contexto recuperado é delimitado em blocos não executáveis e tratado como não confiável antes da fusão em templates de prompt do sistema. | Teste de injeção indireta em documentos de teste verificando que instruções injetadas não desviam a execução do agente. |
| **DIF-05** | **DENIAL OF SERVICE** | LLM04:2025 (Model Denial of Service) / OWASP A04:2021 | Esgotamento de contexto do modelo LLM ou loops de inferência não disparados por demandas reais. | **Média** (CVSS 6.3) | **Dormir por padrão (Princípio 2):** Zero chamadas de LLM sem gatilho explícito; limites rigorosos de janela de contexto (context window) e timeout de 60 segundos por inferência. | Validação de ausência de background polling de LLM; verificação de configuração de timeouts nos nós Dify. |
| **DIF-06** | **REPUDIATION** | OWASP A09:2021 (Security Logging & Monitoring Failures) | Falta de rastreabilidade forense de sessões conversacionais ou decisões de roteamento cognitivo. | **Média** (CVSS 5.3) | **Logging estruturado de sessões:** Todas as interações com os 4 apps (`agentos-router`, `agentos-chat`, `agentos-decomposer`, `agentos-narrator`) são logadas com UUID de sessão, timestamp UTC e hash de prompt. | Auditoria de logs em banco de dados interno e sincronização com eventos em `audit.jsonl`. |

---

### 3.3 Componente `voice-svc` (Processamento de Voz Local STT/TTS)

| ID | Categoria STRIDE | Mapeamento OWASP / LLM | Vetor de Ataque / Descrição | Severidade & CVSS v3.1 | Controles Arquiteturais Implementados | Critérios de Verificação / Teste |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **VOI-01** | **SPOOFING** | OWASP A07:2021 (Identification & Auth Failures) | Clonagem de voz acústica (deepfake) ou replay de comando simulando a voz do usuário para executar comandos destrutivos. | **Crítica** (CVSS 9.3) | **Autenticação em etapas (Step-up Authentication, ADR-010):** A voz NUNCA é autenticador único para comandos com mutação de estado. Operações críticas requerem confirmação secundária via PIN do WhatsApp ou Passkey móvel (`GOV-009`). | Teste de comando de voz destrutivo gerando solicitação de desafio HITL e exigindo assinatura Ed25519 / PIN. |
| **VOI-02** | **TAMPERING** | OWASP A08:2021 (Software & Data Integrity Failures) | Modificação ou interceptação de eventos de comando de voz em trânsito no barramento interno de mensagens. | **Alta** (CVSS 8.1) | **Assinatura HMAC em comandos de voz:** Eventos emitidos sob o tópico `voice.command.v1` são assinados criptograficamente com HMAC-SHA256 antes do despacho para o orquestrador; mensagens sem assinatura válida são descartadas. | Teste de injeção no barramento com payload adulterado resultando em rejeição imediata por falha de HMAC. |
| **VOI-03** | **DENIAL OF SERVICE** | OWASP A04:2021 (Insecure Design) | Esgotamento de VRAM na APU AMD Ryzen 5 5500U (iGPU Radeon integrada, sem CUDA) por requisições concorrentes de transcrição STT, travando a estação. | **Alta** (CVSS 7.8) | **VRAM Broker com Fallback Dinâmico:** Broker de VRAM monitora a memória livre da GPU; se VRAM disponível < 2.8 GB, o pipeline faz fallback automático e seguro para inferência quantizada `int8` na CPU via CTranslate2 (`faster-whisper`). | Simulação de baixa VRAM (< 2.8 GB) no broker verificando chaveamento imediato para processamento em CPU int8 sem crash. |
| **VOI-04** | **INFORMATION DISCLOSURE** | OWASP A02:2021 (Cryptographic Failures) / LLM06:2025 | Envio inadvertido de áudios confidenciais ou conversas do ambiente de trabalho para nuvens de terceiros. | **Alta** (CVSS 7.5) | **Processamento STT 100% Local:** Uso exclusivo da biblioteca local `faster-whisper` e GPT-SoVITS local em contêiner offline. Nenhuma amostra de áudio trafega para serviços externos de transcrição (nuvens públicas). | Verificação de isolamento de rede: contêiner de voz sem gateway público em `scripts/verify_isolation.sh`. |
| **VOI-05** | **ELEVATION OF PRIVILEGE** | OWASP A03:2021 (Injection) | Injeção de instruções de escape shell ou comandos privilegiados em transcrições de áudio processadas. | **Alta** (CVSS 7.7) | **Validação sintática e enum estrito de ações:** Transcrições são mapeadas contra um conjunto tipado e restrito de comandos homologados; comandos arbitrários de terminal são rejeitados antes do despacho. | Teste unitário de transcrição contendo `; rm -rf /` sendo rejeitada pelo analisador de intenções sintáticas. |
| **VOI-06** | **REPUDIATION** | OWASP A09:2021 (Security Logging & Monitoring Failures) | Negação de autoria de comandos de voz emitidos ou perda de histórico auditável de comandos acústicos. | **Baixa** (CVSS 3.8) | **Gravação indexada e hash forense:** Áudios intermediários são indexados temporariamente em `vault/04-Machine/audio/` com hash SHA-256 correlacionado à entrada correspondente em `audit.jsonl`. | Inspeção de arquivos em `vault/04-Machine/audio/` e correspondência de hash SHA-256 no log de auditoria. |

---

### 3.4 Componente `browser-gate` (Proxy Headless de Navegação / Agent Browser Sidecar)

| ID | Categoria STRIDE | Mapeamento OWASP / LLM | Vetor de Ataque / Descrição | Severidade & CVSS v3.1 | Controles Arquiteturais Implementados | Critérios de Verificação / Teste |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **BRW-01** | **TAMPERING** | LLM01:2025 (Prompt Injection) / LLM02:2025 | Injeção de Prompt Indireto (Indirect Prompt Injection) via texto ou marcações ocultas em páginas da Web acessadas. | **Crítica** (CVSS 9.4) | **Quarentena e limite de DOM (`GOV-013`):** Fragmentos e DOM retornados são envelopados na tag defensiva `<untrusted_web>` e estritamente truncados em no máximo **24 KB**. Agentes tratam o bloco como dados brutos não executáveis. | Teste de captura com DOM > 24 KB verificando truncamento exato em 24 KB e presença da tag `<untrusted_web>`. |
| **BRW-02** | **INFORMATION DISCLOSURE** | OWASP A10:2021 (SSRF) / LLM06:2025 | Egress não autorizado para exfiltração de dados confidenciais ou acesso a redes internas / intranet via navegador headless. | **Crítica** (CVSS 9.3) | **Egress Proxy com Whitelisting Estrito (`GOV-008`):** O tráfego de saída do navegador é travado exclusivamente na lista `plan.web_access.allowed_domains[]` aprovada no `plan_hash`. Tentativas de acessar outros domínios ou IPs internos provocam encerramento imediato. | Teste de requisição para domínio fora da allowlist resultando em `403 Forbidden` e encerramento de sessão. |
| **BRW-03** | **ELEVATION OF PRIVILEGE** | OWASP A03:2021 (Injection) / A05:2021 | Execução de código arbitrário via `eval()`, JavaScript malicioso, esquema `file://` ou quebra de isolamento de contêiner do navegador (Chromium escape) obtendo privilégios de root no host. | **Crítica** (CVSS 9.2) | **Superfície mínima REST (5 verbos) e Hardening de Contêiner:** Exposição estrita de apenas 5 verbos REST canônicos (`browse`, `click`, `type`, `scrape`, `screenshot`); bloqueio incondicional de `eval()` e esquema `file://`. Execução do contêiner com `security_opt: [no-new-privileges:true]`, descarte de capacidades (`cap_drop: [ALL]`), restrição de processos zumbis (`pids: 256`), usuário não privilegiado `uid: 1000` e zero montagem de `docker.sock` (`GOV-010`). | Teste de requisição com URL `file:///etc/passwd` ou chamada a endpoint de script retornando `403 Forbidden`; `scripts/verify_isolation.sh` (Estágio 4: ausência de `docker.sock` e auditoria de privilégios). |
| **BRW-04** | **REPUDIATION** | OWASP A09:2021 (Security Logging & Monitoring Failures) | Ausência de rastreabilidade forense ou repúdio de ações de navegação web, formulários submetidos ou extração não auditada de dados na rede. | **Alta** (CVSS 7.4) | **Auditoria imutável e correlação criptográfica com `plan_hash`:** Cada ação do navegador headless registra entrada append-only em `vault/04-Machine/runs/audit.jsonl` com timestamp ISO-8601, URL normalizada, hash SHA-256 do DOM retornado, token efêmero de tarefa (`TASK_ID`) e amarração criptográfica estrita ao `plan_hash` aprovado (`GOV-014`). | Teste de requisição aos verbos REST do navegador verificando geração de registro imutável em `audit.jsonl` correlacionado com `plan_hash`, timestamps e hash de DOM/URL. |
| **BRW-05** | **DENIAL OF SERVICE** | OWASP A04:2021 (Insecure Design) | Abuso de memória e abas órfãs (bombas de DOM ou scripts pesados) exaurindo a RAM da estação de trabalho. | **Média** (CVSS 6.7) | **Timeouts estritos e watchdog:** Timeout máximo por operação (15 segundos) e fechamento compulsório de contextos de página via chamada `/v1/close`. Limite de memória cgroups de 1024 MB. | Teste de timeout forçando navegação em página lenta resultando em corte da conexão em 15 segundos. |
| **BRW-06** | **SPOOFING** | OWASP A07:2021 (Identification & Auth Failures) | Invocação do sidecar de navegação por processos ou contêineres não autorizados compartilhando a rede bridge. | **Média** (CVSS 6.1) | **Autenticação mútua baseada em token de tarefa efêmero:** Requisições aos 5 verbos REST exigem token efêmero de tarefa (`TASK_ID` / Bearer token) injetado na inicialização da sandbox. | Requisição HTTP para `/v1/browse` sem cabeçalho de autenticação retornando HTTP 401 Unauthorized. |

---

### 3.5 Componente `serve_viewer & core-api` (Visualizador de Grafo 3D e API Local)

| ID | Categoria STRIDE | Mapeamento OWASP / LLM | Vetor de Ataque / Descrição | Severidade & CVSS v3.1 | Controles Arquiteturais Implementados | Critérios de Verificação / Teste |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **COR-01** | **SPOOFING** | OWASP A07:2021 (Identification & Auth Failures) | Acesso remoto não autorizado à API interna do sistema ou ao visualizador de grafo a partir de máquinas externas da rede. | **Alta** (CVSS 8.1) | **Binding obrigatório em Loopback:** Associação exclusiva ao endereço `127.0.0.1` (loopback). Nenhuma interface pública `0.0.0.0` é exposta sem tunelamento autenticado. Autenticação mandatória via Bearer tokens quando exposto além do localhost. | `netstat -tuln` ou `ss -tuln` confirmando bind em `127.0.0.1:8000`; verificação em `scripts/verify_isolation.sh` (Estágio 3). |
| **COR-02** | **INFORMATION DISCLOSURE** | OWASP A01:2021 (Broken Access Control) / A02:2021 / LLM06:2025 | Path Traversal e vazamento de arquivos de configuração confidencial (`../../etc/passwd`, `.env`), ou exposição acidental de tokens de API (`sk-...`, `ghp_...`, `AKIA...`), chaves privadas e senhas nos nós do grafo ou respostas JSON de visualização. | **Crítica** (CVSS 9.5) | **Validação via `PathGuard` e Mascaramento de Segredos (`mask_secrets`):** Validação canônica mandatória em todas as rotas de arquivo. Rejeição de traversal (`PathTraversalError`), symlink escapes (`SymlinkEscapeError`) e bloqueio de padrões secretos (`DENY_PATTERNS`, `BlockedPatternError`) conforme `GOV-004`. Aplicação compulsória de `PathGuard.mask_secrets` em todas as saídas de texto, metadados de nós e logs do visualizador (`[REDACTED]`). | Suíte de testes `scripts/test_path_guard.py` (44 testes unitários), `tests/e2e/test_e2e_path_guard.py` e testes unitários de `mask_secrets` em `serve_viewer.py`. |
| **COR-03** | **ELEVATION OF PRIVILEGE** | OWASP A03:2021 (Injection) / A01:2021 (Broken Access Control) | Tentativa de abuso de endpoints da API/viewer ou manipulação de parâmetros para ganho de privilégios de execução de comandos no host fora do sandbox ou sobrescrita arbitrária de código do sistema. | **Crítica** (CVSS 9.4) | **Binding estrito em Loopback, rotas GET read-only e PathGuard:** Associação compulsória e exclusiva ao endereço `127.0.0.1` (`GOV-005`), rotas estritamente somente leitura (GET `/api/graph`), ausência total de rotas executivas, mutadoras ou métodos POST/PUT/DELETE no viewer; pré-validação mandatória de caminhos via `PathGuard` e execução de processos com usuário não-privilegiado do host sem permissões de root. | Teste de requisição POST/PUT para endpoints do viewer resultando em recusa de método (`405 Method Not Allowed` ou `404 Not Found`); verificação de bind `127.0.0.1` e validação de permissões de processo. |
| **COR-04** | **TAMPERING** | OWASP A01:2021 (Broken Access Control) | Modificação indevida ou destruição de arquivos em subárvores declaradas somente leitura (`vault/00-Meta` a `03-Findings`). | **Alta** (CVSS 8.4) | **Imposição de modo somente leitura (`ReadOnlyViolationError`):** `PathGuard` valida e bloqueia escritas (`mode="w"`, `"a"`, `"+"`) em subárvores imutáveis como `vault/00-Meta`, `01-Projects`, `02-Contracts`, `03-Findings` (`GOV-001`). Escrita restrita a `vault/04-Machine/` (`GOV-002`). | Teste de tentativa de escrita via `PathGuard.validate_path(..., mode="w")` em `vault/00-Meta/` disparando `ReadOnlyViolationError`. |
| **COR-05** | **REPUDIATION** | OWASP A09:2021 (Security Logging & Monitoring Failures) | Operações administrativas e invocações de ferramentas sem rastreabilidade forense no host. | **Alta** (CVSS 7.9) | **Registro append-only imutável:** Gravação de todas as ações em `vault/04-Machine/runs/audit.jsonl` e `events.jsonl` em modo append-only com timestamp ISO-8601 e identificador de dispatch (`GOV-014`). | Asserção de integridade e monotonicidade do arquivo `audit.jsonl`; verificação de presença do identificador `dispatch_id`. |
| **COR-06** | **DENIAL OF SERVICE** | OWASP A04:2021 (Insecure Design) | Sobrecarga de requisições malformadas, URLs gigantescas ou injeções de null bytes travando o servidor local. | **Média** (CVSS 5.3) | **Tratamento robusto de requisições:** Validação de cabeçalhos, timeout de socket, rejeição instantânea de null bytes (`\x00`), e sanitização de query parameters sem expor stack traces sensíveis. | Testes de injeção de null bytes e caminhos corrompidos no `serve_viewer.py` resultando em código de status 400 sem interrupção do serviço. |

---

## 4. Mapeamento Consolidado: STRIDE vs OWASP vs LLM Top 10

| Categoria STRIDE | OWASP Top 10 (2021) | OWASP LLM Top 10 (2025) | Subsistemas Afetados | Contramedida Principal |
| :--- | :--- | :--- | :--- | :--- |
| **SPOOFING** | A07:2021 — Identification & Auth Failures | — | `voice-svc`, `n8n`, `core-api`, `browser-gate` | Step-up auth (PIN/Passkey), Webhook HMAC-SHA256, Bearer tokens, Loopback 127.0.0.1, Token de tarefa efêmero. |
| **TAMPERING** | A08:2021 — Software & Data Integrity Failures | LLM02:2025 — Insecure Output Handling | `dify`, `browser-gate`, `core-api`, `n8n`, `voice-svc` | Ed25519 `plan_hash` (`GOV-006`), token `ro_graph` (`GOV-007`), quarentena `<untrusted_web>` (`GOV-013`), `NODE_FUNCTION_ALLOW_BUILTIN=crypto`, HMAC em `voice.command.v1`. |
| **REPUDIATION** | A09:2021 — Security Logging & Monitoring Failures | — | `core-api`, `n8n`, `voice-svc`, `dify`, `browser-gate` | Logging imutável append-only em `audit.jsonl` correlacionado com `plan_hash` e hashes de DOM/URL (`browser-gate`), HMAC assinado em `voice.command.v1`, chave idempotente `[agentos:<id>]` (`GOV-014`), UUID de sessão. |
| **INFORMATION DISCLOSURE** | A01:2021 — Broken Access Control / A10:2021 — SSRF | LLM06:2025 — Sensitive Info Disclosure / LLM07 — SSRF | `core-api`, `dify`, `browser-gate`, `n8n`, `voice-svc` | `PathGuard` com `mask_secrets` e `DENY_PATTERNS` (`GOV-004`), Squid SSRF patch (`acl agentic_internal`), Egress whitelist restrita (`GOV-008`), `N8N_BLOCK_ENV_ACCESS_IN_NODE=true`, STT 100% offline. |
| **DENIAL OF SERVICE** | A04:2021 — Insecure Design | LLM04:2025 — Model Denial of Service | `voice-svc`, `browser-gate`, `n8n`, `dify`, `core-api` | VRAM Broker com fallback para CPU int8 (< 2.8 GB free), execução stateless n8n, timeouts em operações de navegador (15s), limites cgroups (`pids: 256`, 1024 MB RAM). |
| **ELEVATION OF PRIVILEGE** | A03:2021 — Injection / A05:2021 — Security Misconfiguration | LLM01:2025 — Prompt Injection / LLM07 — Excessive Agency | `browser-gate`, `dify`, `n8n`, `core-api/serve_viewer`, `voice-svc` | Exclusão de nó `executeCommand`, proibição de plano em Dify, 5 verbos REST canônicos no navegador, bind loopback 127.0.0.1 e rotas GET read-only no `core-api/serve_viewer`, descarte `cap_drop: [ALL]`, `no-new-privileges`, e zero `docker.sock` (`GOV-010`). |

---

## 5. Rastreabilidade com Regras Constitucionais de Governança

As regras constitucionais formalizadas em [[agent|agent.md]] fundamentam diretamente as contramedidas operacionais desta matriz:

- `GOV-001` (Leitura Imutável do Conhecimento) ➔ Aplicada via `ReadOnlyViolationError` do `PathGuard` e montagens `:ro`.
- `GOV-002` (Exclusividade da Área de Máquina) ➔ Escrita confinada a `vault/04-Machine/` com validação de `PathGuard`.
- `GOV-003` (Consulta Obrigatória a Findings) ➔ Verificação prévia de lições aprendidas antes de alterações.
- `GOV-004` (Fronteira de Leitura e Negação Explícita de Segredos) ➔ `DENY_PATTERNS` do `PathGuard` e bloqueio de credenciais.
- `GOV-005` (Isolamento de Rede na Sandbox) ➔ Segmentação em `agentic-net` e controle por proxy local.
- `GOV-006` (Trava HITL de Escrita em Repositórios) ➔ Assinatura criptográfica Ed25519 no `plan_hash`.
- `GOV-007` (Dify Read-Only em Código) ➔ Token de acesso `ro_graph` somente leitura e proibição de comandos de modificação.
- `GOV-008` (Whitelisting Estrito no Agent Browser) ➔ Restrição de navegação a `plan.web_access.allowed_domains[]`.
- `GOV-009` (Anti-Replay e Expiração de Desafios HITL) ➔ Expiração em 15 minutos e bloqueio por 3 falhas consecutivas.
- `GOV-010` (Zero Docker Socket em Contêineres) ➔ Nenhuma montagem de `/var/run/docker.sock` em contêineres de agentes ou ferramentas.
- `GOV-011` (Vibecraft Read-Only) ➔ Flag `VIBECRAFT_READONLY=1` com desativação permanente de injeção de comandos tmux.
- `GOV-012` (Desativação de Recursos Não Auditados de Ferramentas) ➔ Desativação de automações secundárias em ferramentas terceiras.
- `GOV-013` (Sanitização e Quarentena de Conteúdo Web) ➔ Tag `<untrusted_web>` e limite de 24 KB para capturas DOM.
- `GOV-014` (Idempotência Financeira Estrita) ➔ Chave `[agentos:<dispatch_id>]` obrigatória para conciliação de custos.

---

## 6. Documentos Relacionados

- [[agent|Constituição do Cofre (agent.md)]] — Código de Leis Constitucionais e Regras `GOV-001` a `GOV-014`.
- [[hub|Hub Central do Cofre (hub.md)]] — Ponto de Entrada Cognitivo do Cofre.
- [threat-model.md](../../docs/security/threat-model.md) — Modelo Técnico de Ameaças e Arquitetura de Defesa em Profundidade.
