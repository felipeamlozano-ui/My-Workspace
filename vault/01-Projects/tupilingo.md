---
schema_version: 1
project: "tupilingo"
name: "TupiLingo"
repository_path: "repos/tupilingo"
primary_language: "dart"
stack:
  - "flutter"
  - "dart"
  - "fastapi"
  - "postgresql"
health_status: "operacional"
owner: "Felipe"
budget_tokens_monthly: 1000000
test_command: "flutter test && pytest"
tags:
  - "#project"
  - "#project/tupilingo"
---

# Projeto: TupiLingo

## 1. Visão Geral
Aplicativo interativo de ensino e preservação de línguas indígenas (Tupi-Guarani), com cliente móvel desenvolvido em Flutter/Dart e backend de apoio em FastAPI.

## 2. Contratos Ativos
- [[02-Contracts/tupilingo/openapi_spec]]

## 3. Achados de Auditoria e Lições (Findings)
- [[03-Findings/F-2026-001-tupilingo-rls]]

## 4. Métricas e Grafo
- Identificador de AST base: `tupilingo:root`
