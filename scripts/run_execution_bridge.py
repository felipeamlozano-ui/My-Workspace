#!/usr/bin/env python3
"""
scripts/run_execution_bridge.py — Standalone ExecutionBridge Daemon Runner.

Starts the background ExecutionBridge polling loop, waiting for tasks in APPROVED state,
and executes them safely in isolated Git worktrees.
"""

import logging
import os
import signal
import sys
import time
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))
core_path = REPO_ROOT / "core"
if core_path.is_dir() and str(core_path) not in sys.path:
    sys.path.insert(0, str(core_path))

from agentos_core.bridge.execution_bridge import ExecutionBridge

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] [%(name)s] %(message)s",
)
logger = logging.getLogger("agentos.bridge_runner")


def main():
    logger.info("Initializing Agentic OS ExecutionBridge Daemon...")
    bridge = ExecutionBridge(
        repo_root=REPO_ROOT,
        vault_root=REPO_ROOT / "vault",
        poll_interval=2.0,
    )

    def handle_signal(sig, frame):
        logger.info("Shutdown signal received (%s), stopping bridge daemon...", sig)
        bridge.stop()
        sys.exit(0)

    signal.signal(signal.SIGINT, handle_signal)
    signal.signal(signal.SIGTERM, handle_signal)

    bridge.start()
    logger.info("ExecutionBridge running. Polling for APPROVED tasks (Ctrl+C to stop).")

    try:
        while True:
            time.sleep(1.0)
    except KeyboardInterrupt:
        logger.info("KeyboardInterrupt received, stopping...")
        bridge.stop()


if __name__ == "__main__":
    main()
