# ADR-003: Integração Cognitiva Padronizada via Google Antigravity CLI (`agy`)

## Contexto
O ecossistema necessita de um runtime de inteligência artificial de alta confiabilidade para atuar como motor de julgamento e planejamento. É mandatório que o runtime opere com telemetria contínua e não execute comandos perigosos sem supervisão.

## Decisão
Padronizar a execução de agentes cognitivos exclusivamente através do **Google Antigravity CLI (`agy`)**, utilizando:
- Invocação estruturada via `agy --output-format stream-json`.
- Configuração de ganchos de ciclo de vida nativos em `.agents/hooks.json`.
- Roteamento dos eventos de ferramentas (`PreToolUse`, `PostToolUse`, `Stop`) para `scripts/telemetry_hook.py`.
- Persistência cronológica de telemetria em `vault/04-Machine/runs/<task-id>/events.jsonl`.

## Consequências
- Visibilidade total em tempo real de cada ferramenta e comando solicitado pelo agente.
- Capacidade de interrupção e auditoria forense imediata em caso de desvio das diretrizes constitucionais.
