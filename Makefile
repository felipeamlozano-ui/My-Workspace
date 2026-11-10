# ==============================================================================
# Agentic OS — Automation & Quality Assurance Makefile
#
# Standard Targets:
#   all:              Runs primary test suite (alias for 'test')
#   test:             Executes test-security and verify-vault
#   test-security:    Runs Python unit test discovery in scripts/
#   verify-isolation: Runs the 5-stage container and host isolation auditor
#   verify-vault:     Runs the constitutional vault integrity verifier
#   fix-permissions:  Repairs POSIX permissions across vault and repo
#   audit:            Executes comprehensive audit (test + verify-isolation)
# ==============================================================================

.DEFAULT_GOAL := all

.PHONY: all test test-security verify-isolation verify-vault fix-permissions audit

all: test

test: test-security verify-vault

test-security:
	python3 -m unittest discover -s scripts -p "test_*.py"

verify-isolation:
	bash scripts/verify_isolation.sh

verify-vault:
	python3 scripts/verify_vault.py

fix-permissions:
	python3 scripts/clean_vault.py --fix-permissions

audit: test verify-isolation
