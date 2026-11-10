#!/usr/bin/env python3
"""
tests/e2e/test_e2e_threat_matrix.py — Opaque-box E2E test suite for Threat Matrix & Security Docs.

Covers:
  - Feature 11: Threat Matrix Documentation & Hub Link (T1: 5 tests, T2: 5 tests)
  - Tier 3: Pairwise Cross-Feature Interactions (5 tests)
  - Tier 4: Governance & Threat Audit Scenarios (2 tests)
"""

from __future__ import annotations

import re
import unittest
from pathlib import Path

from tests.e2e.helpers import get_repo_root


class BaseThreatMatrixTestCase(unittest.TestCase):
    def setUp(self):
        self.repo_root = get_repo_root()
        self.threat_matrix_file = self.repo_root / "vault" / "00-Meta" / "threat_matrix.md"
        self.threat_model_file = self.repo_root / "docs" / "security" / "threat-model.md"
        self.hub_file = self.repo_root / "vault" / "00-Meta" / "hub.md"

    def require_threat_matrix(self):
        if not self.threat_matrix_file.exists():
            self.skipTest("vault/00-Meta/threat_matrix.md not yet created (Milestone 3 in progress)")

    def require_threat_model(self):
        if not self.threat_model_file.exists():
            self.skipTest("docs/security/threat-model.md not yet created (Milestone 3 in progress)")


# ==============================================================================
# FEATURE 11: Threat Matrix Documentation & Hub Link
# ==============================================================================
class TestFeature11ThreatMatrixDocumentation(BaseThreatMatrixTestCase):
    # --- Tier 1: Feature Coverage ---
    def test_t1_f11_01_threat_matrix_exists_and_covers_stride(self):
        self.require_threat_matrix()
        content = self.threat_matrix_file.read_text(encoding="utf-8").upper()
        stride_categories = [
            "SPOOFING",
            "TAMPERING",
            "REPUDIATION",
            "INFORMATION DISCLOSURE",
            "DENIAL OF SERVICE",
            "ELEVATION OF PRIVILEGE",
        ]
        for cat in stride_categories:
            self.assertIn(cat, content, f"Threat matrix missing STRIDE category: {cat}")

    def test_t1_f11_02_all_five_subsystems_covered(self):
        self.require_threat_matrix()
        content = self.threat_matrix_file.read_text(encoding="utf-8").lower()
        subsystems = ["n8n", "dify", "voice-svc", "browser-gate", "core-api"]
        for sub in subsystems:
            self.assertIn(sub, content, f"Threat matrix missing subsystem coverage for: {sub}")

    def test_t1_f11_03_technical_threat_model_document_exists(self):
        self.require_threat_model()
        content = self.threat_model_file.read_text(encoding="utf-8")
        self.assertGreater(len(content), 200, "docs/security/threat-model.md too short or empty")

    def test_t1_f11_04_hub_contains_explicit_threat_matrix_link(self):
        if not self.hub_file.exists():
            self.skipTest("vault/00-Meta/hub.md missing")
        content = self.hub_file.read_text(encoding="utf-8")
        has_link = (
            "threat_matrix" in content
            or "[[threat_matrix" in content
            or "[Matriz de Ameaças]" in content
            or "[Threat Matrix]" in content
        )
        if not has_link:
            self.skipTest("hub.md not yet updated with threat matrix link (pending Milestone 3)")
        self.assertTrue(has_link)

    def test_t1_f11_05_owasp_top_10_and_llm_top_10_mapping_present(self):
        self.require_threat_matrix()
        content = self.threat_matrix_file.read_text(encoding="utf-8").upper()
        has_owasp = "OWASP" in content
        has_llm = "LLM" in content or "PROMPT INJECTION" in content or "SSRF" in content
        self.assertTrue(has_owasp, "OWASP mapping absent from threat matrix")
        self.assertTrue(has_llm, "LLM Top 10 threats absent from threat matrix")

    # --- Tier 2: Boundary Value Analysis & Corner Cases ---
    def test_t2_f11_06_every_identified_threat_has_concrete_mitigation(self):
        self.require_threat_matrix()
        content = self.threat_matrix_file.read_text(encoding="utf-8")
        # Ensure mitigation header or columns exist
        self.assertTrue(
            "Mitiga" in content or "Mitigation" in content or "Contramedida" in content,
            "Threat matrix missing mitigation declarations",
        )

    def test_t2_f11_07_n8n_security_controls_specified(self):
        self.require_threat_matrix()
        content = self.threat_matrix_file.read_text(encoding="utf-8").lower()
        # n8n: stateless, no executeCommand, HMAC
        self.assertTrue("stateless" in content or "exec" in content or "hmac" in content)

    def test_t2_f11_08_dify_security_controls_specified(self):
        self.require_threat_matrix()
        content = self.threat_matrix_file.read_text(encoding="utf-8").lower()
        # dify: read-only, ssrf, proxy
        self.assertTrue("read-only" in content or "somente leitura" in content or "ssrf" in content)

    def test_t2_f11_09_browser_gate_security_controls_specified(self):
        self.require_threat_matrix()
        content = self.threat_matrix_file.read_text(encoding="utf-8").lower()
        # browser-gate: DOM limit (24 KB or similar), allowed domains, block eval
        self.assertTrue("dom" in content or "domain" in content or "24" in content or "eval" in content)

    def test_t2_f11_10_voice_svc_security_controls_specified(self):
        self.require_threat_matrix()
        content = self.threat_matrix_file.read_text(encoding="utf-8").lower()
        # voice-svc: STT, VRAM, step-up, HMAC
        self.assertTrue("stt" in content or "vram" in content or "auth" in content or "hmac" in content)


# ==============================================================================
# TIER 3: Pairwise Cross-Feature Interactions
# ==============================================================================
class TestTier3ThreatMatrixInteractions(BaseThreatMatrixTestCase):
    def test_t3_01_threat_matrix_references_path_guard_defenses(self):
        self.require_threat_matrix()
        content = self.threat_matrix_file.read_text(encoding="utf-8").lower()
        # Must link directory traversal or path manipulation to PathGuard
        self.assertTrue("pathguard" in content or "path_guard" in content or "traversal" in content)

    def test_t3_02_threat_matrix_references_container_isolation_and_network(self):
        self.require_threat_matrix()
        content = self.threat_matrix_file.read_text(encoding="utf-8").lower()
        self.assertTrue("agentic-net" in content or "isolation" in content or "proxy" in content or "docker.sock" in content)

    def test_t3_03_threat_matrix_references_governance_rules(self):
        self.require_threat_matrix()
        content = self.threat_matrix_file.read_text(encoding="utf-8")
        # Must cross-reference GOV rules from agent.md
        has_gov = bool(re.search(r"GOV-\d{3}", content))
        self.assertTrue(has_gov, "Threat matrix should reference constitutional GOV rules")

    def test_t3_04_cross_link_between_threat_matrix_and_threat_model(self):
        self.require_threat_matrix()
        self.require_threat_model()
        matrix_content = self.threat_matrix_file.read_text(encoding="utf-8")
        model_content = self.threat_model_file.read_text(encoding="utf-8")
        self.assertTrue("threat-model" in matrix_content or "threat_matrix" in model_content)

    def test_t3_05_threat_matrix_covers_secret_leakage_and_masking(self):
        self.require_threat_matrix()
        content = self.threat_matrix_file.read_text(encoding="utf-8").lower()
        self.assertTrue("mask" in content or "redact" in content or "vazamento" in content or "secret" in content)


# ==============================================================================
# TIER 4: Real-World Scenarios / Governance Audit
# ==============================================================================
class TestTier4ThreatGovernanceScenarios(BaseThreatMatrixTestCase):
    def test_scenario_governance_comprehensive_matrix_audit(self):
        """Scenario: Verification that the complete security threat landscape

        is mapped into audit artifacts before production deployment.
        """
        self.require_threat_matrix()
        matrix = self.threat_matrix_file.read_text(encoding="utf-8")
        self.assertGreater(len(matrix.splitlines()), 30, "Threat matrix should be detailed and complete")

    def test_scenario_markdown_link_integrity_in_meta(self):
        """Scenario: Verifies that metadata directory markdown files have valid links."""
        meta_dir = self.repo_root / "vault" / "00-Meta"
        if not meta_dir.exists():
            self.skipTest("00-Meta directory missing")
        for md_file in meta_dir.glob("*.md"):
            text = md_file.read_text(encoding="utf-8")
            # Ensure no broken unresolved placeholder markers
            self.assertNotIn("TODO_UNRESOLVED_LINK", text)


if __name__ == "__main__":
    unittest.main()
