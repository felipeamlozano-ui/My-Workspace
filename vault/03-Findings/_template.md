---
schema_version: 1
id: "F-{{date_iso}}-{{slug}}"
project: "{{project_slug}}"
severity: "info" # info | baixa | media | alta | critica
category: "arquitetura" # seguranca | desempenho | bug | divida | arquitetura | decisao
affected_nodes:
  - "{{project_slug}}:{{file_path}}:{{symbol}}"
author_agent: "agy"
task_id: "{{task_id}}"
status: "aberto" # aberto | mitigado | descartado
created_at: "{{timestamp_utc}}"
tags:
  - "#finding"
  - "#project/{{project_slug}}"
  - "#severity/{{severity}}"
---

# {{title}}

## 1. Resumo
Descrição clara e concisa do achado em até três parágrafos, contextualizando a vulnerabilidade, gargalo ou oportunidade de melhoria identificada.

## 2. Evidência
Comprovação direta com caminhos de arquivo, números de linha, trechos de código e saídas de ferramentas:
```text
Arquivo: repos/{{project_slug}}/exemplo.py:42
Observação: Falta de validação de token CSRF no endpoint.
```

## 3. Impacto
Análise de risco das consequências operacionais, orçamentárias ou de segurança caso este achado permaneça não resolvido.

## 4. Recomendação
Passos concretos e acionáveis propostos pelo agente para a correção definitiva do problema.

## 5. Referências
- Ficha do Projeto: [[01-Projects/{{project_slug}}]]
- Contratos Relacionados: [[02-Contracts/{{project_slug}}/contrato]]
- Nó no Grafo: `{{project_slug}}:{{file_path}}:{{symbol}}`
