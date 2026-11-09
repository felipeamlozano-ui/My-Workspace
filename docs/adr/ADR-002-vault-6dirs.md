# ADR-002: Particionamento do Obsidian Vault em 6 Pastas Canônicas

## Contexto
Agentes autônomos operando sobre bases de conhecimento em Markdown correm risco de poluir anotações pessoais, reescrever contratos vigentes ou corromper índices globais caso possuam permissão irrestrita de escrita em todo o sistema de arquivos.

## Decisão
Estruturar o Obsidian Vault estritamente em **6 diretórios funcionais**, aplicando fronteiras explícitas de leitura e escrita:
1. `vault/00-Meta/`: Metadados e índices centrais (`hub.md`). Modo `:ro`.
2. `vault/01-Projects/`: Fichas descritivas dos projetos gerenciados. Modo `:ro`.
3. `vault/02-Contracts/`: Contratos de interface e schemas de eventos. Modo `:ro`.
4. `vault/03-Findings/`: Repositório imutável de achados de auditoria. Modo `:ro` (escrita apenas via validador `FindingWriter`).
5. `vault/04-Machine/`: **Única partição de escrita livre para agentes (`:rw`)**, contendo `plans/`, `runs/`, `scratch/` e `audio/`.
6. `vault/05-Graphify-Nodes/`: Snapshots determinísticos do grafo e árvores sintáticas (ASTs).

## Consequências
- Isolamento estrito da memória do sistema.
- Proteção absoluta contra destruição de notas conceituais do usuário.
- Simplificação das políticas de segurança em montagens de contêineres Docker (`:ro` em `00` a `03`, `:rw` em `04`).
