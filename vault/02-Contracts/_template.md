---
schema_version: 1
id: "CTR-{{project_slug}}-{{contract_slug}}"
project: "{{project_slug}}"
type: "api" # api | data | event | ui | ffi
version: "1.0.0"
owners:
  - "Felipe"
nodes:
  - "{{project_slug}}:{{file_path}}:{{symbol}}"
status: "ativo" # rascunho | ativo | obsoleto
updated_at: "{{timestamp_utc}}"
tags:
  - "#contract"
  - "#project/{{project_slug}}"
---

# Contrato: {{contract_title}}

## 1. Finalidade e Escopo
Descrição sucinta da fronteira técnica acordada por este contrato.

## 2. Definição do Esquema (Schema)
```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "title": "{{contract_title}}",
  "type": "object",
  "properties": {},
  "required": []
}
```

## 3. Invariantes e Regras de Negócio
- Invariante 1: Os nós referenciados devem implementar validação estrita de entrada.
- Invariante 2: Modificações de quebra de compatibilidade exigem elevação de versão `MAJOR`.

## 4. Referências e Nós Vinculados
- Nós AST: `{{project_slug}}:{{file_path}}:{{symbol}}`
- Projeto: [[01-Projects/{{project_slug}}]]
