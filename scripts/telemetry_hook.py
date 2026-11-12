#!/usr/bin/env python3
"""
scripts/telemetry_hook.py — Hook de Telemetria Operacional para Google Antigravity CLI (agy)

Intercepta os eventos PreToolUse, PostToolUse e Stop disparados pelo agy
e grava registros estruturados em vault/04-Machine/runs/<task-id>/events.jsonl.
Opera de modo não bloqueante e resiliente a falhas (exit 0 garantido).
"""

from __future__ import annotations

import argparse
import datetime
import json
import os
import select
import sys
from pathlib import Path
from typing import Any, Dict


def resolve_task_id(cli_task_id: str | None) -> str:
    """Resolve o task_id a partir do argumento CLI, variável de ambiente ou fallback UTC."""
    if cli_task_id and cli_task_id.strip():
        return cli_task_id.strip()

    env_task_id = os.environ.get("AGY_TASK_ID") or os.environ.get("TASK_ID")
    if env_task_id and env_task_id.strip():
        return env_task_id.strip()

    # Fallback determinístico baseado na data e sessão diária
    today = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%d")
    return f"session_{today}_default"


def parse_stdin_payload() -> Dict[str, Any]:
    """Lê com segurança dados fornecidos via stdin pelo runtime do agy de forma não bloqueante."""
    raw = ""
    try:
        if sys.stdin.isatty():
            return {}

        if sys.platform == "win32":
            # On Windows, select() only works on sockets, not file descriptors.
            raw = sys.stdin.read()
            if not raw or not raw.strip():
                return {}
            return json.loads(raw.strip())

        fd = sys.stdin.fileno()
        # Verificação não-bloqueante se há dados disponíveis para leitura imediata
        rlist, _, _ = select.select([fd], [], [], 0.0)
        if not rlist:
            return {}

        try:
            os.set_blocking(fd, False)
        except OSError:
            pass

        raw = sys.stdin.read()
        if not raw or not raw.strip():
            return {}
        raw = raw.strip()
        return json.loads(raw)
    except Exception:
        # Se não for JSON válido, encapsula como texto bruto
        return {"raw_input": raw} if "raw" in locals() and raw else {}


def main() -> int:
    parser = argparse.ArgumentParser(description="Hook de telemetria do agy")
    parser.add_argument("--event", required=True, choices=["pre_tool", "post_tool", "session_stop"],
                        help="Tipo de evento emitido pelo agy")
    parser.add_argument("--task-id", default=None, help="Identificador único da tarefa")
    parser.add_argument("--vault-dir", default=None, help="Caminho raiz do vault")
    args = parser.parse_args()

    try:
        # Resolução de diretórios
        base_dir = Path(__file__).resolve().parent.parent
        vault_root = Path(args.vault_dir) if args.vault_dir else base_dir / "vault"
        
        task_id = resolve_task_id(args.task_id)
        runs_dir = vault_root / "04-Machine" / "runs" / task_id
        runs_dir.mkdir(parents=True, exist_ok=True)
        
        # Garante permissões de diretório 0755
        try:
            runs_dir.chmod(0o755)
        except OSError:
            pass

        events_file = runs_dir / "events.jsonl"
        stdin_payload = parse_stdin_payload()

        event_record = {
            "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            "event": args.event,
            "task_id": task_id,
            "pid": os.getpid(),
            "payload": stdin_payload
        }

        with events_file.open("a", encoding="utf-8") as f:
            f.write(json.dumps(event_record, ensure_ascii=False) + "\n")

    except Exception as exc:
        # Fail-safe: Nunca quebra a execução do agy; apenas emite aviso no stderr
        sys.stderr.write(f"[telemetry_hook] Erro ao gravar evento {args.event}: {exc}\n")

    return 0


if __name__ == "__main__":
    sys.exit(main())
