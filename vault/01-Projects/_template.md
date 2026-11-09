---
schema_version: 1
project: "{{project_slug}}"
name: "{{project_display_name}}"
repository_path: "repos/{{project_slug}}"
primary_language: "{{primary_language}}"
stack:
  - "{{stack_component_1}}"
  - "{{stack_component_2}}"
health_status: "operacional" # operacional | em_construcao | degradado | arquivado
owner: "Felipe"
budget_tokens_monthly: 1000000
test_command: "pytest"
tags:
  - "#project"
  - "#project/{{project_slug}}"
---

# Projeto: {{project_display_name}}

## 1. Visão Geral
Breve síntese do propósito, proposta de valor e arquitetura básica do projeto.

## 2. Contratos Ativos
- [[02-Contracts/{{project_slug}}/contrato_exemplo]]

## 3. Achados de Auditoria e Lições (Findings)
- [[03-Findings/F-xxxx-exemplo]]

## 4. Métricas e Grafo
- Identificador de AST base: `{{project_slug}}:root`
- Nós no grafo: [[05-Graphify-Nodes/graph_data.json]]
