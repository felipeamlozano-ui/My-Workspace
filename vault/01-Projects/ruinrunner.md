---
schema_version: 1
project: "ruinrunner"
name: "RuinRunner"
repository_path: "repos/ruinrunner"
primary_language: "rust"
stack:
  - "rust"
  - "python"
  - "pyo3-ffi"
health_status: "em_construcao"
owner: "Felipe"
budget_tokens_monthly: 800000
test_command: "cargo test && pytest"
tags:
  - "#project"
  - "#project/ruinrunner"
---

# Projeto: RuinRunner

## 1. Visão Geral
Jogo tático e motor de simulação gráfica integrando um núcleo de alta performance escrito em Rust (`rust_core`) com automações e orquestração de IA em Python via ponte FFI (PyO3).

## 2. Contratos Ativos
- [[02-Contracts/ruinrunner/ffi_bridge_contract]]

## 3. Achados de Auditoria e Lições (Findings)
- Nenhum achado crítico no momento.

## 4. Métricas e Grafo
- Identificador de AST base: `ruinrunner:root`
