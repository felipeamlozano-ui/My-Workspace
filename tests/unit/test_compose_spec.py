"""
tests/unit/test_compose_spec.py
Static verification suite for docker-compose.dev.yml and infrastructure specs.
Validates:
- Strict loopback port bindings (127.0.0.1, no 0.0.0.0).
- Network isolation (agentic-net internal=True, egress-net presence).
- Zero docker.sock mounts across all services.
- n8n hardening directives (NODES_EXCLUDE, N8N_BLOCK_ENV_ACCESS_IN_NODE, crypto builtin, etc.).
- Multi-db init script mounting and database declarations.
- Squid egress proxy configuration and allowed_domains file.
"""

import os
import unittest
from pathlib import Path
import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
COMPOSE_PATH = REPO_ROOT / "infra" / "compose" / "docker-compose.dev.yml"
INIT_DB_SCRIPT_PATH = REPO_ROOT / "infra" / "docker" / "postgres" / "init-multi-db.sh"
SQUID_DIR = REPO_ROOT / "infra" / "docker" / "squid"
SQUID_CONF_PATH = SQUID_DIR / "squid.conf"
ALLOWED_DOMAINS_PATH = SQUID_DIR / "allowed_domains.txt"
SQUID_DOCKERFILE_PATH = SQUID_DIR / "Dockerfile"


class TestComposeSpec(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.assertTrue(
            cls,
            COMPOSE_PATH.is_file(),
            f"Compose file missing at: {COMPOSE_PATH}",
        )
        with open(COMPOSE_PATH, "r", encoding="utf-8") as f:
            cls.compose = yaml.safe_load(f)

    def test_networks_declared_and_isolated(self):
        """Validate agentic-net is internal=true and egress-net exists."""
        networks = self.compose.get("networks", {})
        self.assertIn("agentic-net", networks)
        self.assertIn("egress-net", networks)

        agentic_net = networks["agentic-net"]
        self.assertTrue(
            agentic_net.get("internal"),
            "agentic-net must have internal: true for strict network isolation",
        )

    def test_services_present(self):
        """Check all required core services are declared."""
        services = self.compose.get("services", {})
        required = ["agentic-db", "egress-proxy", "n8n", "core-api"]
        for svc in required:
            self.assertIn(svc, services, f"Service '{svc}' must be declared in compose")

    def test_strict_loopback_port_bindings(self):
        """Ensure all published ports strictly bind to 127.0.0.1 (no 0.0.0.0)."""
        services = self.compose.get("services", {})
        for svc_name, svc_cfg in services.items():
            ports = svc_cfg.get("ports", [])
            for port_mapping in ports:
                port_str = str(port_mapping)
                self.assertTrue(
                    port_str.startswith("127.0.0.1:"),
                    f"Service '{svc_name}' port '{port_str}' must strictly bind to 127.0.0.1",
                )
                self.assertNotIn(
                    "0.0.0.0",
                    port_str,
                    f"Service '{svc_name}' exposes port on 0.0.0.0: {port_str}",
                )

    def test_zero_docker_sock_mounts(self):
        """Ensure no service mounts /var/run/docker.sock (GOV-010)."""
        services = self.compose.get("services", {})
        for svc_name, svc_cfg in services.items():
            volumes = svc_cfg.get("volumes", [])
            for vol in volumes:
                vol_str = str(vol)
                self.assertNotIn(
                    "docker.sock",
                    vol_str,
                    f"Service '{svc_name}' mounts docker socket: {vol_str}",
                )

    def test_n8n_hardening_and_env(self):
        """Ensure n8n has hardening flags and excludes executeCommand."""
        n8n = self.compose["services"]["n8n"]
        env = n8n.get("environment", [])

        # Normalize env list or dict to dict
        env_dict = {}
        if isinstance(env, list):
            for item in env:
                if "=" in item:
                    k, v = item.split("=", 1)
                    env_dict[k.strip()] = v.strip()
        elif isinstance(env, dict):
            env_dict = {str(k): str(v) for k, v in env.items()}

        # Verify NODES_EXCLUDE contains n8n-nodes-base.executeCommand
        self.assertIn("NODES_EXCLUDE", env_dict)
        self.assertIn("n8n-nodes-base.executeCommand", env_dict["NODES_EXCLUDE"])

        # Verify N8N_BLOCK_ENV_ACCESS_IN_NODE=true
        self.assertIn("N8N_BLOCK_ENV_ACCESS_IN_NODE", env_dict)
        self.assertEqual(env_dict["N8N_BLOCK_ENV_ACCESS_IN_NODE"].lower(), "true")

        # Verify NODE_FUNCTION_ALLOW_BUILTIN=crypto
        self.assertIn("NODE_FUNCTION_ALLOW_BUILTIN", env_dict)
        self.assertEqual(env_dict["NODE_FUNCTION_ALLOW_BUILTIN"], "crypto")

        # Verify DB connection params
        self.assertEqual(env_dict.get("DB_TYPE"), "postgresdb")
        self.assertEqual(env_dict.get("DB_POSTGRESDB_DATABASE"), "n8n_db")

        # Verify network connections: only agentic-net
        networks = n8n.get("networks", [])
        self.assertIn("agentic-net", networks)
        self.assertNotIn("egress-net", networks)

        # Port must be 127.0.0.1:5678:5678
        self.assertIn("127.0.0.1:5678:5678", n8n.get("ports", []))

    def test_agentic_db_configuration(self):
        """Validate agentic-db postgres image, networks, and entrypoint mount."""
        db = self.compose["services"]["agentic-db"]
        self.assertIn("postgres:16-alpine", db.get("image", ""))
        self.assertIn("agentic-net", db.get("networks", []))
        self.assertNotIn("egress-net", db.get("networks", []))
        self.assertIn("127.0.0.1:5432:5432", db.get("ports", []))

        # Check entrypoint mount
        volumes = [str(v) for v in db.get("volumes", [])]
        has_init_script = any(
            "init-multi-db.sh:/docker-entrypoint-initdb.d/init-multi-db.sh" in v
            for v in volumes
        )
        self.assertTrue(has_init_script, "init-multi-db.sh must be mounted to initdb.d")

        # Healthcheck
        self.assertIn("healthcheck", db)

    def test_egress_proxy_configuration(self):
        """Validate egress-proxy is connected to both agentic-net and egress-net."""
        proxy = self.compose["services"]["egress-proxy"]
        networks = proxy.get("networks", [])
        self.assertIn("agentic-net", networks)
        self.assertIn("egress-net", networks)
        self.assertIn("127.0.0.1:3128:3128", proxy.get("ports", []))

        # Volumes mounting config and whitelist
        volumes = [str(v) for v in proxy.get("volumes", [])]
        has_conf = any("squid.conf:/etc/squid/squid.conf" in v for v in volumes)
        has_whitelist = any(
            "allowed_domains.txt:/etc/squid/allowed_domains.txt" in v for v in volumes
        )
        self.assertTrue(has_conf, "squid.conf must be mounted into egress-proxy")
        self.assertTrue(
            has_whitelist, "allowed_domains.txt must be mounted into egress-proxy"
        )

    def test_core_api_configuration(self):
        """Validate core-api ports and network."""
        api = self.compose["services"]["core-api"]
        self.assertIn("agentic-net", api.get("networks", []))
        self.assertNotIn("egress-net", api.get("networks", []))
        self.assertIn("127.0.0.1:8000:8000", api.get("ports", []))


class TestInfraFilesIntegrity(unittest.TestCase):
    def test_init_multi_db_script(self):
        """Validate init-multi-db.sh existence, executable bits, and content."""
        self.assertTrue(INIT_DB_SCRIPT_PATH.is_file())
        mode = os.stat(INIT_DB_SCRIPT_PATH).st_mode
        self.assertTrue(
            bool(mode & 0o111), "init-multi-db.sh must have executable permissions"
        )
        content = INIT_DB_SCRIPT_PATH.read_text(encoding="utf-8")
        self.assertIn("n8n_db", content)
        self.assertIn("ops_db", content)
        self.assertIn("taskosaur_db", content)
        self.assertIn("CREATE DATABASE", content)

    def test_squid_files(self):
        """Validate squid Dockerfile, conf, and allowed_domains."""
        self.assertTrue(SQUID_DOCKERFILE_PATH.is_file())
        self.assertTrue(SQUID_CONF_PATH.is_file())
        self.assertTrue(ALLOWED_DOMAINS_PATH.is_file())

        conf = SQUID_CONF_PATH.read_text(encoding="utf-8")
        self.assertIn("http_port 3128", conf)
        self.assertIn("allowed_domains.txt", conf)
        self.assertIn("http_access deny all", conf)

        allowed = ALLOWED_DOMAINS_PATH.read_text(encoding="utf-8")
        self.assertIn("openai.com", allowed)
        self.assertIn("anthropic.com", allowed)
        self.assertIn("github.com", allowed)


if __name__ == "__main__":
    unittest.main()
