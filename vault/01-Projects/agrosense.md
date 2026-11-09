---
schema_version: 1
project: "agrosense"
name: "AgroSense"
repository_path: "repos/agrosense"
primary_language: "python"
stack:
  - "python"
  - "django"
  - "postgresql"
  - "iot-mqtt"
health_status: "operacional"
owner: "Felipe"
budget_tokens_monthly: 1500000
test_command: "pytest"
tags:
  - "#project"
  - "#project/agrosense"
---

# Projeto: AgroSense

## 1. Visão Geral
Laboratório piloto ponta a ponta do Agentic OS. Plataforma de monitoramento agropecuário e sensoriamento rural inteligente, integrando ingestão telemétrica de campo e backend em Django.

## 2. Contratos Ativos
- [[02-Contracts/agrosense/telemetry_ingest]]
- [[02-Contracts/agrosense/sensor_schema]]

## 3. Achados de Auditoria e Lições (Findings)
- Nenhum achado crítico no momento.

## 4. Métricas e Grafo
- Identificador de AST base: `agrosense:root`
