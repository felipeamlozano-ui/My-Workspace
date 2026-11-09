#!/usr/bin/env python3
"""
scripts/sync_graphify.py — Extrator e Sincronizador de Grafo do Obsidian Vault

Varre as pastas de conhecimento do vault (00-Meta a 03-Findings e agent.md),
extrai frontmatter YAML, tags hierárquicas e wikilinks [[...]], e compila o
grafo estruturado em vault/05-Graphify-Nodes/graph_data.json.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any, Dict, List, Set, Tuple


WIKILINK_PATTERN = re.compile(r"\[\[([^\]|]+)(?:\|[^\]]+)?\]\]")
TAG_PATTERN = re.compile(r"(#[a-zA-Z0-9_\-/]+)")


def parse_frontmatter(content: str) -> Tuple[Dict[str, Any], str]:
    """Extrai o bloco YAML delimitado por --- e o corpo do markdown."""
    if not content.startswith("---"):
        return {}, content

    parts = content.split("---", 2)
    if len(parts) < 3:
        return {}, content

    raw_yaml = parts[1].strip()
    body = parts[2]
    metadata: Dict[str, Any] = {}

    for line in raw_yaml.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if ":" in line:
            key, val = line.split(":", 1)
            key = key.strip()
            val = val.strip().strip('"').strip("'")
            if val.startswith("[") and val.endswith("]"):
                # Lista básica inline
                items = [x.strip().strip('"').strip("'") for x in val[1:-1].split(",") if x.strip()]
                metadata[key] = items
            else:
                metadata[key] = val

    return metadata, body


def scan_vault(vault_root: Path) -> Dict[str, Any]:
    """Varre o vault e monta as listas de nós e conexões."""
    nodes: List[Dict[str, Any]] = []
    links: List[Dict[str, Any]] = []
    seen_nodes: Set[str] = set()

    # Mapeamento de categorias de diretórios
    dir_categories = {
        "00-Meta": ("meta", "#3b82f6", 12),
        "01-Projects": ("project", "#10b981", 16),
        "02-Contracts": ("contract", "#8b5cf6", 10),
        "03-Findings": ("finding", "#ef4444", 10),
    }

    # 1. Processar agent.md na raiz do vault
    agent_file = vault_root / "agent.md"
    if agent_file.exists():
        node_id = "vault/agent"
        seen_nodes.add(node_id)
        nodes.append({
            "id": node_id,
            "name": "agent.md (Constituição)",
            "type": "constitution",
            "group": "governance",
            "color": "#f59e0b",
            "val": 20,
            "path": "vault/agent.md"
        })

    # 2. Varredura recursiva dos diretórios de conhecimento
    for folder_name, (cat_type, cat_color, cat_val) in dir_categories.items():
        folder_path = vault_root / folder_name
        if not folder_path.exists():
            continue

        for md_file in folder_path.rglob("*.md"):
            if md_file.name.startswith("."):
                continue

            rel_path = md_file.relative_to(vault_root).as_posix()
            node_id = str(rel_path)[:-3]  # remove extensão .md
            content = md_file.read_text(encoding="utf-8", errors="replace")
            meta, body = parse_frontmatter(content)

            display_name = meta.get("name") or meta.get("id") or md_file.stem
            node_color = cat_color

            # Ajuste de cor por severidade se for finding
            if cat_type == "finding":
                sev = meta.get("severity", "info")
                if sev == "critica":
                    node_color = "#b91c1c"
                elif sev == "alta":
                    node_color = "#dc2626"
                elif sev == "media":
                    node_color = "#f97316"
                elif sev == "baixa":
                    node_color = "#eab308"

            if node_id not in seen_nodes:
                seen_nodes.add(node_id)
                nodes.append({
                    "id": node_id,
                    "name": display_name,
                    "type": cat_type,
                    "group": folder_name,
                    "color": node_color,
                    "val": cat_val,
                    "path": f"vault/{rel_path}",
                    "metadata": meta
                })

            # Extração de wikilinks [[...]]
            for target in WIKILINK_PATTERN.findall(content):
                target_clean = target.strip().replace("\\", "/")
                if target_clean.endswith(".md"):
                    target_clean = target_clean[:-3]
                
                # Normalização de alvo
                links.append({
                    "source": node_id,
                    "target": target_clean,
                    "type": "wikilink"
                })

    return {
        "metadata": {
            "node_count": len(nodes),
            "link_count": len(links),
            "sync_version": "1.0"
        },
        "nodes": nodes,
        "links": links
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Sincronizador do Grafo Graphify")
    parser.add_argument("--vault-dir", default=None, help="Caminho raiz do vault")
    parser.add_argument("--output", default=None, help="Caminho do arquivo de saída JSON")
    args = parser.parse_args()

    base_dir = Path(__file__).resolve().parent.parent
    vault_root = Path(args.vault_dir) if args.vault_dir else base_dir / "vault"
    output_path = Path(args.output) if args.output else vault_root / "05-Graphify-Nodes" / "graph_data.json"

    output_path.parent.mkdir(parents=True, exist_ok=True)
    graph_data = scan_vault(vault_root)

    with output_path.open("w", encoding="utf-8") as f:
        json.dump(graph_data, f, indent=2, ensure_ascii=False)

    print(f"[sync_graphify] Grafo atualizado com sucesso: {graph_data['metadata']['node_count']} nós, {graph_data['metadata']['link_count']} arestas.")
    print(f"[sync_graphify] Destino: {output_path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
