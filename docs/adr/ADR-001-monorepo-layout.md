# ADR-001: Adoção de Estrutura Monorepo para o Agentic OS

## Contexto
O Agentic OS engloba o cofre de conhecimento (Obsidian Vault), utilitários de instrumentação de agentes cognitivos (`agy`), serviços locais de visualização gráfica 3D e sandboxes de execução de código para múltiplos projetos independentes (AgroSense, TupiLingo, RuinRunner, CoffeInsight, PSOO). Manter múltiplos repositórios isolados na fase fundacional aumentaria o atrito de versionamento, quebrando links entre a constituição de governança e os contratos de código.

## Decisão
Adotamos uma estrutura de **Monorepo Consolidado** centrado em `/home/antigravity` (com link simbólico `agentic-os -> /home/antigravity`). O repositório abriga conjuntamente:
- `vault/`: Memória de longo prazo e constituição do sistema.
- `scripts/`: Utilitários operacionais e hooks do CLI `agy`.
- `web/viewer/`: Interface gráfica do visualizador Graphify.
- `docs/adr/`: Histórico formal de decisões de arquitetura.
- `keys/`: Chaves criptográficas HITL locais.
- `.agents/`: Configurações de hooks e MCP do Google Antigravity.

## Consequências
- **Positivas:** Rastreabilidade atômica de commits, auditoria centralizada de mudanças constitucionais e simplicidade de execução para o CLI `agy`.
- **Mitigações:** Separação estrita de permissões via `.gitignore` e regras de governança (`GOV-001` e `GOV-002`) para impedir que agentes alterem pastas indevidas.

## Alternativas Consideradas
- *Repositórios Múltiplos com Git Submodules:* Descartado devido à fragilidade de sincronização e complexidade desnecessária em ambiente local.
