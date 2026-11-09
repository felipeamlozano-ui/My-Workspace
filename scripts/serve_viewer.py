#!/usr/bin/env python3
"""
scripts/serve_viewer.py — Servidor HTTP Local para Visualização do Grafo 3D (Graphify)

Provê serviço estático para a interface web/viewer/ e disponibiliza
a rota JSON /api/graph apontando para vault/05-Graphify-Nodes/graph_data.json.
Nativo em Python (zero dependências externas), bind local seguro 127.0.0.1.
"""

from __future__ import annotations

import argparse
import http.server
import json
import os
import socketserver
import sys
from pathlib import Path


class GraphViewerHandler(http.server.SimpleHTTPRequestHandler):
    """Manipulador HTTP customizado que expõe a API do grafo e assets estáticos."""

    def __init__(self, *args, web_dir: Path, vault_dir: Path, **kwargs):
        self.web_dir = web_dir
        self.vault_dir = vault_dir
        super().__init__(*args, directory=str(web_dir), **kwargs)

    def do_GET(self) -> None:
        if self.path == "/api/health":
            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Access-Control-Allow-Origin", "*")
            self.end_headers()
            self.wfile.write(b'{"status": "ok", "service": "GraphViewer"}')
            return

        if self.path == "/api/graph":
            graph_file = self.vault_dir / "05-Graphify-Nodes" / "graph_data.json"
            if graph_file.exists():
                try:
                    data = graph_file.read_bytes()
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json; charset=utf-8")
                    self.send_header("Access-Control-Allow-Origin", "*")
                    self.end_headers()
                    self.wfile.write(data)
                    return
                except Exception as e:
                    self.send_response(500)
                    self.send_header("Content-Type", "application/json; charset=utf-8")
                    self.end_headers()
                    self.wfile.write(json.dumps({"error": str(e)}).encode("utf-8"))
                    return
            else:
                # Retorna grafo vazio caso ainda não tenha sido sincronizado
                self.send_response(200)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Access-Control-Allow-Origin", "*")
                self.end_headers()
                self.wfile.write(b'{"metadata": {"node_count": 0, "link_count": 0}, "nodes": [], "links": []}')
                return

        # Roteamento padrão de arquivos estáticos a partir de web/viewer/
        return super().do_GET()


def main() -> int:
    parser = argparse.ArgumentParser(description="Servidor HTTP do Graphify 3D Viewer")
    parser.add_argument("--host", default="127.0.0.1", help="Endereço de bind (padrão: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=8000, help="Porta HTTP (padrão: 8000)")
    parser.add_argument("--web-dir", default=None, help="Diretório estático web")
    parser.add_argument("--vault-dir", default=None, help="Diretório raiz do vault")
    args = parser.parse_args()

    base_dir = Path(__file__).resolve().parent.parent
    web_dir = Path(args.web_dir) if args.web_dir else base_dir / "web" / "viewer"
    vault_dir = Path(args.vault_dir) if args.vault_dir else base_dir / "vault"

    if not web_dir.exists():
        print(f"[serve_viewer] AVISO: Diretório web '{web_dir}' não encontrado. Criando...")
        web_dir.mkdir(parents=True, exist_ok=True)

    handler = lambda *h_args, **h_kwargs: GraphViewerHandler(
        *h_args, web_dir=web_dir, vault_dir=vault_dir, **h_kwargs
    )

    socketserver.TCPServer.allow_reuse_address = True
    with socketserver.TCPServer((args.host, args.port), handler) as httpd:
        print(f"[serve_viewer] Servidor Graphify ativo em http://{args.host}:{args.port}")
        print(f"[serve_viewer] Visualização web: {web_dir}")
        print(f"[serve_viewer] Endpoint API: http://{args.host}:{args.port}/api/graph")
        print("[serve_viewer] Pressione Ctrl+C para encerrar.")
        try:
            httpd.serve_forever()
        except KeyboardInterrupt:
            print("\n[serve_viewer] Encerrando servidor com segurança.")

    return 0


if __name__ == "__main__":
    sys.exit(main())
