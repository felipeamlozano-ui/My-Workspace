"""
tests/unit/test_launcher_spec.py — Verification of Launcher Scripts & WAHA Compose Service.

Covers:
1. Docker Compose waha service configuration (image, NOWEB engine, port 3000 loopback, volume).
2. One-click launcher scripts: start_agentic_os.bat, start_agentic_os.ps1, stop_agentic_os.bat.
3. Standalone ExecutionBridge runner script: scripts/run_execution_bridge.py.
"""

from pathlib import Path
import unittest
import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
COMPOSE_PATH = REPO_ROOT / "infra" / "compose" / "docker-compose.dev.yml"
START_BAT_PATH = REPO_ROOT / "start_agentic_os.bat"
START_PS1_PATH = REPO_ROOT / "start_agentic_os.ps1"
STOP_BAT_PATH = REPO_ROOT / "stop_agentic_os.bat"
BRIDGE_RUNNER_PATH = REPO_ROOT / "scripts" / "run_execution_bridge.py"


class TestLauncherAndWahaCompose(unittest.TestCase):
    """Test WAHA Docker Compose service and one-click launcher scripts."""

    def test_waha_service_in_docker_compose(self):
        self.assertTrue(COMPOSE_PATH.is_file(), f"Compose file missing at {COMPOSE_PATH}")
        with open(COMPOSE_PATH, "r", encoding="utf-8") as f:
            compose = yaml.safe_load(f)

        services = compose.get("services", {})
        self.assertIn("waha", services, "waha service must be declared in docker-compose.dev.yml")

        waha = services["waha"]
        self.assertEqual(waha.get("image"), "devlikeapro/waha:latest")

        # Check port binding strictly to 127.0.0.1:3000
        ports = waha.get("ports", [])
        self.assertTrue(
            any(str(p).startswith("127.0.0.1:3000") for p in ports),
            "waha port must be bound to 127.0.0.1:3000 (loopback only)",
        )

        # Check environment variables
        env = waha.get("environment", [])
        env_dict = {}
        if isinstance(env, list):
            for item in env:
                if "=" in item:
                    k, v = item.split("=", 1)
                    env_dict[k.strip()] = v.strip()
        elif isinstance(env, dict):
            env_dict = {str(k): str(v) for k, v in env.items()}

        self.assertEqual(env_dict.get("WHATSAPP_DEFAULT_ENGINE"), "NOWEB")
        self.assertIn("waha_data", str(waha.get("volumes", [])))

        # Check volume declared in root volumes
        volumes = compose.get("volumes", {})
        self.assertIn("waha_data", volumes, "waha_data volume must be declared in root volumes")

    def test_launcher_scripts_existence_and_content(self):
        self.assertTrue(START_BAT_PATH.is_file(), "start_agentic_os.bat must exist")
        self.assertTrue(START_PS1_PATH.is_file(), "start_agentic_os.ps1 must exist")
        self.assertTrue(STOP_BAT_PATH.is_file(), "stop_agentic_os.bat must exist")
        self.assertTrue(BRIDGE_RUNNER_PATH.is_file(), "scripts/run_execution_bridge.py must exist")

        # Validate start_agentic_os.bat contents
        with open(START_BAT_PATH, "r", encoding="utf-8", errors="ignore") as f:
            start_bat = f.read()
        self.assertIn(".venv", start_bat)
        self.assertIn("8080", start_bat)
        self.assertIn("3000", start_bat)
        self.assertIn("serve_vibecraft.py", start_bat)
        self.assertIn("run_execution_bridge.py", start_bat)

        # Validate start_agentic_os.ps1 contents
        with open(START_PS1_PATH, "r", encoding="utf-8", errors="ignore") as f:
            start_ps1 = f.read()
        self.assertIn(".venv", start_ps1)
        self.assertIn("8080", start_ps1)
        self.assertIn("3000", start_ps1)
        self.assertIn("serve_vibecraft.py", start_ps1)
        self.assertIn("run_execution_bridge.py", start_ps1)
        self.assertIn("docker info", start_ps1)
        self.assertIn("docker compose -f infra/compose/docker-compose.dev.yml up -d waha", start_ps1)
        self.assertIn("Docker Desktop", start_ps1)

        # Validate stop_agentic_os.bat contents
        with open(STOP_BAT_PATH, "r", encoding="utf-8", errors="ignore") as f:
            stop_bat = f.read()
        self.assertIn("AgenticOS-Bridge", stop_bat)
        self.assertIn("AgenticOS-Vibecraft", stop_bat)


if __name__ == "__main__":
    unittest.main()
