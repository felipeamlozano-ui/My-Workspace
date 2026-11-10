#!/usr/bin/env python3
"""
scripts/serve_viewer.py — Servidor HTTP Local Blindado para o Visualizador Graphify 3D.

Provê serviço estático para a interface web/viewer/ e disponibiliza
a rota JSON /api/graph apontando para vault/05-Graphify-Nodes/graph_data.json.
Blindado com PathGuard, cabeçalhos de segurança, restrição estrita de loopback
(127.0.0.1), eliminação de wildcard CORS e desativação de listagem de diretórios.
"""

from __future__ import annotations

import argparse
import http.server
import json
import socketserver
import sys
from pathlib import Path
from urllib.parse import unquote, urlparse

# Injeção determinística de 'core' no sys.path para importação de agentos_core
_REPO_ROOT = Path(__file__).resolve().parent.parent
_CORE_DIR = _REPO_ROOT / "core"
if str(_CORE_DIR) not in sys.path:
    sys.path.insert(0, str(_CORE_DIR))
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

try:
    from agentos_core.policy.path_guard import (
        DEFAULT_DENY_PATTERNS,
        DEFAULT_READ_ONLY_SUBTREES,
        BlockedPatternError,
        DisallowedRootError,
        InvalidPathError,
        PathGuard,
        PathGuardError,
        PathTraversalError,
        ReadOnlyViolationError,
        SymlinkEscapeError,
        mask_secrets,
    )
except ImportError:
    from scripts.path_guard import (  # type: ignore
        DEFAULT_DENY_PATTERNS,
        DEFAULT_READ_ONLY_SUBTREES,
        BlockedPatternError,
        DisallowedRootError,
        InvalidPathError,
        PathGuard,
        PathGuardError,
        PathTraversalError,
        ReadOnlyViolationError,
        SymlinkEscapeError,
        mask_secrets,
    )


# Garante reuso de endereço em reinicializações rápidas do servidor e suites de teste
socketserver.TCPServer.allow_reuse_address = True


class GraphViewerHandler(http.server.SimpleHTTPRequestHandler):
    """Manipulador HTTP blindado com PathGuard, controle estrito de CORS e loopback."""

    def __init__(self, *args, web_dir: Path, vault_dir: Path, **kwargs):
        self.web_dir = web_dir.resolve()
        self.vault_dir = vault_dir.resolve()
        # Inicializa PathGuard com as raízes autorizadas do visualizador
        self.path_guard = PathGuard(
            allowed_roots=[self.web_dir, self.vault_dir],
            deny_patterns=list(DEFAULT_DENY_PATTERNS),
            read_only_subtrees=list(DEFAULT_READ_ONLY_SUBTREES),
        )
        self._security_error: str | None = None
        super().__init__(*args, directory=str(self.web_dir), **kwargs)

    def end_headers(self) -> None:
        """Envia cabeçalhos defensivos de segurança em todas as respostas HTTP."""
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header(
            "Content-Security-Policy",
            "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'",
        )
        super().end_headers()

    def send_cors_headers(self) -> None:
        """Substitui o wildcard CORS por validação estrita de origem local (127.0.0.1 / localhost)."""
        origin = self.headers.get("Origin")
        if not origin:
            return
        port = getattr(getattr(self, "server", None), "server_address", (None, 8000))[1]
        allowed_origins = {
            f"http://127.0.0.1:{port}",
            f"http://localhost:{port}",
        }
        if origin in allowed_origins:
            self.send_header("Access-Control-Allow-Origin", origin)
            self.send_header("Access-Control-Allow-Methods", "GET, HEAD, OPTIONS")
            self.send_header("Access-Control-Allow-Headers", "Content-Type, Authorization")
            self.send_header("Vary", "Origin")

    def send_json_error(self, status_code: int, message: str) -> None:
        """Retorna respostas de erro estruturadas em JSON com segredos mascarados."""
        self.send_response(status_code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_cors_headers()
        self.end_headers()
        sanitized_msg = mask_secrets(message)
        payload = json.dumps({"status": status_code, "error": sanitized_msg})
        self.wfile.write(payload.encode("utf-8"))

    def do_OPTIONS(self) -> None:
        """Suporte seguro a requisições CORS preflight em localhost."""
        origin = self.headers.get("Origin")
        port = getattr(getattr(self, "server", None), "server_address", (None, 8000))[1]
        if origin in {f"http://127.0.0.1:{port}", f"http://localhost:{port}"}:
            self.send_response(204)
            self.send_cors_headers()
            self.end_headers()
        else:
            self.send_json_error(403, "CORS Origin disallowed")

    def list_directory(self, path: str):
        """Desativa listagem automática de diretórios para mitigar enumeração de arquivos."""
        self.send_json_error(403, "Directory listing is prohibited.")
        return None

    def translate_path(self, path: str) -> str | None:
        """Sobrescreve a resolução de caminhos do SimpleHTTPRequestHandler:

        Canonicaliza e submete o caminho solicitado ao PathGuard contra web_dir ANTES
        de qualquer resolução permissiva para impedir que a biblioteca padrão elimine
        silenciosamente sequências de travessia ('..', '%2e%2e').
        Retorna string de caminho seguro ou None em caso de violação de segurança.
        """
        self._security_error = None
        parsed_path = urlparse(path).path

        # 1. Detecção de byte nulo no caminho bruto
        if "\x00" in path or "\x00" in parsed_path:
            self._security_error = "PathGuard security violation: Null byte injection detected in path"
            return None

        # 2. Resolução de múltiplos encodings e checagem de byte nulo
        decoded = parsed_path
        for _ in range(3):
            unq = unquote(decoded)
            if unq == decoded:
                break
            decoded = unq

        if "\x00" in decoded:
            self._security_error = "PathGuard security violation: Null byte injection detected in decoded path"
            return None

        # 3. Verificação de sequências e tokens de travessia antes da normalização
        norm = decoded.replace("\\", "/")
        segments = [s for s in norm.split("/") if s and s != "."]
        if ".." in segments:
            self._security_error = f"PathGuard security violation: Directory traversal sequence '..' detected: '{path}'"
            return None

        if any(enc in parsed_path.lower() for enc in ("%2e", "%2f", "%5c", "%00")):
            self._security_error = f"PathGuard security violation: Encoded traversal sequence detected in path: '{path}'"
            return None

        # 4. Validação prévia do alvo candidato no PathGuard
        rel = norm.lstrip("/")
        candidate = (self.web_dir / rel) if rel else self.web_dir
        try:
            self.path_guard.validate_path(
                candidate,
                mode="r",
                check_exists=False,
                custom_roots=[self.web_dir],
            )
        except PathGuardError as exc:
            self._security_error = f"PathGuard security violation: {exc}"
            return None

        # 5. Delegação segura ao super().translate_path(norm) para gestão de trailing slashes e validação final
        translated = super().translate_path(norm)
        try:
            safe_path = self.path_guard.validate_path(
                translated,
                mode="r",
                check_exists=False,
                custom_roots=[self.web_dir],
            )
            return str(safe_path)
        except PathGuardError as exc:
            self._security_error = f"PathGuard security violation: {exc}"
            return None

    def send_head(self):
        """Intercepta send_head para emitir 403 Forbidden se caminho inválido ou violação de PathGuard."""
        path = self.translate_path(self.path)
        if path is None or getattr(self, "_security_error", False):
            self.send_json_error(
                403,
                self._security_error or "Acesso proibido: Caminho fora das raizes permitidas",
            )
            return None
        return super().send_head()

    def do_GET(self) -> None:
        # 1. Endpoint de saúde
        if self.path == "/api/health":
            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_cors_headers()
            self.end_headers()
            self.wfile.write(b'{"status": "ok", "service": "GraphViewer"}')
            return

        # 2. Endpoint de grafo com validação via PathGuard
        if self.path == "/api/graph":
            graph_file = self.vault_dir / "05-Graphify-Nodes" / "graph_data.json"
            try:
                safe_graph = self.path_guard.validate_path(
                    graph_file,
                    mode="r",
                    check_exists=False,
                    custom_roots=[self.vault_dir],
                )
            except PathGuardError as exc:
                self.send_json_error(403, f"Access to graph data blocked by PathGuard: {exc}")
                return

            if safe_graph.exists():
                try:
                    raw_content = safe_graph.read_text(encoding="utf-8", errors="replace")
                    # Aplica máscara de segredos aos dados do grafo antes do envio
                    masked_content = mask_secrets(raw_content)
                    data = masked_content.encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json; charset=utf-8")
                    self.send_cors_headers()
                    self.end_headers()
                    self.wfile.write(data)
                    return
                except Exception as exc:
                    self.send_json_error(500, f"Error reading graph file: {exc}")
                    return
            else:
                self.send_response(200)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_cors_headers()
                self.end_headers()
                self.wfile.write(b'{"metadata": {"node_count": 0, "link_count": 0}, "nodes": [], "links": []}')
                return

        # 3. Interceptação e serviço de arquivos estáticos blindados por send_head()
        return super().do_GET()


def main() -> int:
    parser = argparse.ArgumentParser(description="Servidor HTTP do Graphify 3D Viewer")
    parser.add_argument("--host", default="127.0.0.1", help="Endereço de bind (padrão: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=8000, help="Porta HTTP (padrão: 8000)")
    parser.add_argument("--web-dir", default=None, help="Diretório estático web")
    parser.add_argument("--vault-dir", default=None, help="Diretório raiz do vault")
    parser.add_argument("--allow-insecure-bind", action="store_true", help="Permite bind em interfaces externas (não recomendado)")
    args = parser.parse_args()

    # Validação estrita de isolamento de rede loopback
    ALLOWED_LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1"}
    if args.host not in ALLOWED_LOOPBACK_HOSTS and not args.allow_insecure_bind:
        sys.stderr.write(
            f"[serve_viewer] ERRO DE SEGURANÇA: Bind no host '{args.host}' foi rejeitado.\n"
            f"O servidor exige vinculação exclusiva a endereços de loopback (127.0.0.1 ou localhost).\n"
            f"Use --allow-insecure-bind apenas se for expressamente necessário.\n"
        )
        return 1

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
        print(f"[serve_viewer] Servidor Graphify blindado ativo em http://{args.host}:{args.port}")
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
