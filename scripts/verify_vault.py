#!/usr/bin/env python3
"""
scripts/verify_vault.py — Suíte de Verificação Automatizada e Auditoria do Vault

Validador ponta-a-ponta (E2E) para o Agentic OS e ObsidianVault:
  a) Existência e permissões dos 13 diretórios canônicos (0755) e 13 arquivos .gitkeep (0644).
  b) Symlink de duplo caminho /home/antigravity/agentic-os -> /home/antigravity.
  c) Par de chaves Ed25519 em keys/ (approval_broker.pem 0600, approval_broker.pub 0644).
  d) Constituição vault/agent.md (10 Princípios, instruções agy, regras GOV-001 a GOV-014).
  e) Templates canônicos, 5 fichas de projeto (agrosense, tupilingo, ruinrunner, coffeinsight, psoo),
     hub central (hub.md) e cadastro canônico projects.yaml.
  f) Compilação e executabilidade de scripts (clean_vault, telemetry_hook, sync_graphify, serve_viewer)
     e configuração de hooks em .agents/hooks.json.
  g) Registros de Decisão de Arquitetura ADR-001 a ADR-006, README.md e CONTRIBUTING.md.
  h) Conformidade do .gitignore (graph_data.json, 04-Machine/runs/*, .env, keys/*.pem).

Retorno:
  0 em caso de 100% de conformidade.
  >0 com diagnóstico detalhado em caso de qualquer falha.
"""

from __future__ import annotations

import argparse
import json
import os
import py_compile
import stat
import subprocess
import sys
from pathlib import Path
from typing import Dict, List, Tuple

import yaml


CANONICAL_DIRECTORIES: List[str] = [
    "docs/adr",
    "keys",
    "scripts",
    "vault/00-Meta",
    "vault/01-Projects",
    "vault/02-Contracts",
    "vault/03-Findings",
    "vault/04-Machine/audio",
    "vault/04-Machine/plans",
    "vault/04-Machine/runs",
    "vault/04-Machine/scratch",
    "vault/05-Graphify-Nodes",
    "web/viewer",
]

MANDATORY_SCRIPTS: List[str] = [
    "clean_vault.py",
    "telemetry_hook.py",
    "sync_graphify.py",
    "serve_viewer.py",
]

PROJECT_NAMES: List[str] = [
    "agrosense",
    "tupilingo",
    "ruinrunner",
    "coffeinsight",
    "psoo",
    "jogoespanhol",
    "cargame",
    "flappybird",
]

CONSTITUTIONAL_RULES: List[str] = [f"GOV-{i:03d}" for i in range(1, 15)]

CONSTITUTIONAL_PRINCIPLES: List[str] = [
    "Determinismo antes de IA",
    "Dormir por padrão",
    "Humano no circuito",
    "Isolamento por projeto",
    "Contexto mínimo suficiente",
    "Tudo auditável",
    "Falha segura",
    "Contratos explícitos",
    "Desenvolvimento incremental",
    "Reprodutibilidade universal",
]


class VaultVerifier:
    def __init__(self, repo_root: Path | str | None = None) -> None:
        if repo_root:
            self.repo_root = Path(repo_root).resolve()
        else:
            self.repo_root = Path(__file__).resolve().parent.parent

        self.vault_dir = self.repo_root / "vault"

    def check_canonical_directories(self) -> List[str]:
        errors = []
        for rel_dir in CANONICAL_DIRECTORIES:
            d_path = self.repo_root / rel_dir
            if not d_path.exists():
                errors.append(f"Diretório canônico ausente: {rel_dir}")
                continue
            if not d_path.is_dir():
                errors.append(f"Caminho não é diretório: {rel_dir}")
                continue

            mode = d_path.stat().st_mode & 0o777
            if mode != 0o755:
                errors.append(f"Permissão incorreta em {rel_dir}: {oct(mode)} (esperado 0755)")

            gitkeep = d_path / ".gitkeep"
            if not gitkeep.exists():
                errors.append(f"Arquivo .gitkeep ausente em: {rel_dir}")
            else:
                gk_mode = gitkeep.stat().st_mode & 0o777
                if gk_mode != 0o644:
                    errors.append(f"Permissão incorreta em {rel_dir}/.gitkeep: {oct(gk_mode)} (esperado 0644)")

        return errors

    def check_dual_path_symlink(self) -> List[str]:
        errors = []
        symlink_path = self.repo_root / "agentic-os"

        # Verifica se o link simbólico existe
        if not symlink_path.is_symlink():
            # Caso o repo_root seja /home/antigravity, o link esperado é /home/antigravity/agentic-os
            target_standard = Path("/home/antigravity/agentic-os")
            if target_standard.is_symlink():
                symlink_path = target_standard
            else:
                errors.append(f"Symlink dual-path ausente em {symlink_path} (ou /home/antigravity/agentic-os)")
                return errors

        try:
            target = os.readlink(symlink_path)
            # O target deve apontar para o repo root ou /home/antigravity ou '.'
            resolved = symlink_path.resolve()
            if resolved != self.repo_root:
                errors.append(f"Symlink {symlink_path} aponta para {resolved}, mas o repo_root é {self.repo_root}")
        except OSError as exc:
            errors.append(f"Erro ao ler link simbólico {symlink_path}: {exc}")

        return errors

    def check_cryptographic_keys(self) -> List[str]:
        errors = []
        pem_path = self.repo_root / "keys" / "approval_broker.pem"
        pub_path = self.repo_root / "keys" / "approval_broker.pub"

        if not pem_path.exists():
            errors.append(f"Chave privada ausente: {pem_path}")
        else:
            pem_mode = pem_path.stat().st_mode & 0o777
            if pem_mode != 0o600:
                errors.append(f"Permissão insegura em {pem_path}: {oct(pem_mode)} (esperado 0600)")

        if not pub_path.exists():
            errors.append(f"Chave pública ausente: {pub_path}")
        else:
            pub_mode = pub_path.stat().st_mode & 0o777
            if pub_mode != 0o644:
                errors.append(f"Permissão incorreta em {pub_path}: {oct(pub_mode)} (esperado 0644)")

        if pem_path.exists():
            res_pem = subprocess.run(
                ["openssl", "pkey", "-in", str(pem_path), "-text", "-noout"],
                capture_output=True,
                text=True,
            )
            if res_pem.returncode != 0 or "ED25519" not in res_pem.stdout:
                errors.append(f"Chave privada {pem_path} não é uma chave Ed25519 válida: {res_pem.stderr.strip()}")

        if pub_path.exists():
            res_pub = subprocess.run(
                ["openssl", "pkey", "-pubin", "-in", str(pub_path), "-text", "-noout"],
                capture_output=True,
                text=True,
            )
            if res_pub.returncode != 0 or "ED25519" not in res_pub.stdout:
                errors.append(f"Chave pública {pub_path} não é uma chave Ed25519 válida: {res_pub.stderr.strip()}")

        return errors

    def check_constitution(self) -> List[str]:
        errors = []
        agent_path = self.vault_dir / "agent.md"
        if not agent_path.exists():
            errors.append(f"Constituição ausente: {agent_path}")
            return errors

        try:
            content = agent_path.read_text(encoding="utf-8")
        except Exception as exc:
            errors.append(f"Falha ao ler {agent_path}: {exc}")
            return errors

        # Verifica 10 Princípios
        for principle in CONSTITUTIONAL_PRINCIPLES:
            if principle not in content:
                errors.append(f"Princípio ausente ou não ratificado em agent.md: '{principle}'")

        # Verifica instruções agy
        if "Google Antigravity CLI" not in content and "agy" not in content:
            errors.append("Instruções operacionais para agy ausentes em agent.md")
        if "stream-json" not in content:
            errors.append("Diretiva de stream de saída 'stream-json' para agy ausente em agent.md")

        # Verifica todas as 14 regras GOV-001 a GOV-014
        for rule in CONSTITUTIONAL_RULES:
            if rule not in content:
                errors.append(f"Regra de governança ausente em agent.md: {rule}")

        return errors

    def check_templates_and_projects(self) -> List[str]:
        errors = []

        templates = [
            ("01-Projects/_template.md", ["schema_version", ("project", "project_id"), "name"]),
            ("02-Contracts/_template.md", ["schema_version", ("id", "contract_id"), "version", "status"]),
            ("03-Findings/_template.md", ["schema_version", ("id", "finding_id"), "severity", "status"]),
        ]

        for t_rel, required_fields in templates:
            t_path = self.vault_dir / t_rel
            if not t_path.exists():
                errors.append(f"Template ausente: {t_rel}")
                continue

            try:
                raw = t_path.read_text(encoding="utf-8")
                parts = raw.split("---")
                if len(parts) < 3:
                    errors.append(f"Frontmatter YAML não encontrado em template {t_rel}")
                else:
                    frontmatter = yaml.safe_load(parts[1])
                    if not isinstance(frontmatter, dict):
                        errors.append(f"Frontmatter inválido em template {t_rel}")
                    else:
                        for req in required_fields:
                            if isinstance(req, tuple):
                                if not any(k in frontmatter for k in req):
                                    errors.append(f"Campo obrigatório ({' ou '.join(req)}) ausente no frontmatter de {t_rel}")
                            else:
                                if req not in frontmatter:
                                    errors.append(f"Campo obrigatório '{req}' ausente no frontmatter de {t_rel}")
            except Exception as exc:
                errors.append(f"Erro ao processar template {t_rel}: {exc}")

        # 5 Fichas de projeto
        for p_name in PROJECT_NAMES:
            p_card = self.vault_dir / "01-Projects" / f"{p_name}.md"
            if not p_card.exists():
                errors.append(f"Ficha de projeto ausente: 01-Projects/{p_name}.md")
            else:
                try:
                    raw = p_card.read_text(encoding="utf-8")
                    parts = raw.split("---")
                    if len(parts) < 3:
                        errors.append(f"Frontmatter YAML ausente na ficha {p_name}.md")
                    else:
                        data = yaml.safe_load(parts[1])
                        slug = data.get("project") or data.get("project_id")
                        if slug != p_name:
                            errors.append(f"project / project_id divergente na ficha {p_name}.md: {slug} (esperado {p_name})")
                except Exception as exc:
                    errors.append(f"Erro ao validar ficha {p_name}.md: {exc}")

        # hub.md
        hub_path = self.vault_dir / "00-Meta" / "hub.md"
        if not hub_path.exists():
            errors.append("Hub central ausente: vault/00-Meta/hub.md")
        else:
            hub_content = hub_path.read_text(encoding="utf-8")
            for p_name in PROJECT_NAMES:
                if p_name not in hub_content:
                    errors.append(f"Referência ao projeto '{p_name}' ausente no hub.md")

        # projects.yaml
        py_path = self.vault_dir / "projects.yaml"
        if not py_path.exists():
            errors.append("Cadastro de projetos ausente: vault/projects.yaml")
        else:
            try:
                py_data = yaml.safe_load(py_path.read_text(encoding="utf-8"))
                registered = [p.get("id") for p in py_data.get("projects", []) if isinstance(p, dict)]
                for p_name in PROJECT_NAMES:
                    if p_name not in registered:
                        errors.append(f"Projeto '{p_name}' não registrado em vault/projects.yaml")
            except Exception as exc:
                errors.append(f"Erro ao validar vault/projects.yaml: {exc}")

        return errors

    def check_support_scripts_and_hooks(self) -> List[str]:
        errors = []

        all_scripts = list(MANDATORY_SCRIPTS)
        for extra in ["path_guard.py", "verify_isolation.sh"]:
            if (self.repo_root / "scripts" / extra).exists():
                all_scripts.append(extra)

        for script_name in all_scripts:
            s_path = self.repo_root / "scripts" / script_name
            if not s_path.exists():
                errors.append(f"Script obrigatório ausente: scripts/{script_name}")
                continue

            # Permissão de execução (0755)
            s_mode = s_path.stat().st_mode
            if not (s_mode & stat.S_IXUSR):
                errors.append(f"Script scripts/{script_name} não possui permissão de execução")

            # Validação sintática Python via py_compile ou bash -n para scripts shell
            if script_name.endswith(".py"):
                try:
                    py_compile.compile(str(s_path), doraise=True)
                except py_compile.PyCompileError as exc:
                    errors.append(f"Erro de compilação sintática em scripts/{script_name}: {exc}")
            elif script_name.endswith(".sh"):
                res = subprocess.run(["bash", "-n", str(s_path)], capture_output=True, text=True)
                if res.returncode != 0:
                    errors.append(f"Erro de compilação/sintaxe em scripts/{script_name}: {res.stderr.strip()}")

        # .agents/hooks.json
        hooks_path = self.repo_root / ".agents" / "hooks.json"
        if not hooks_path.exists():
            errors.append("Configuração de hooks ausente: .agents/hooks.json")
        else:
            try:
                hooks_data = json.loads(hooks_path.read_text(encoding="utf-8"))
                hooks_dict = hooks_data.get("hooks", {})
                for evt in ["PreToolUse", "PostToolUse", "Stop"]:
                    if evt not in hooks_dict:
                        errors.append(f"Hook de evento '{evt}' não definido em .agents/hooks.json")
            except Exception as exc:
                errors.append(f"Erro ao validar .agents/hooks.json: {exc}")

        return errors

    def check_adrs_and_docs(self) -> List[str]:
        errors = []

        readme_path = self.repo_root / "README.md"
        if not readme_path.exists() or readme_path.stat().st_size == 0:
            errors.append("README.md ausente ou vazio")

        contrib_path = self.repo_root / "CONTRIBUTING.md"
        if not contrib_path.exists() or contrib_path.stat().st_size == 0:
            errors.append("CONTRIBUTING.md ausente ou vazio")

        for i in range(1, 7):
            adr_pattern = f"ADR-{i:03d}*.md"
            matches = list((self.repo_root / "docs/adr").glob(adr_pattern))
            if not matches:
                errors.append(f"Registro de Decisão de Arquitetura ausente: docs/adr/{adr_pattern}")
            elif matches[0].stat().st_size == 0:
                errors.append(f"ADR vazio: {matches[0].name}")

        return errors

    def check_gitignore_compliance(self) -> List[str]:
        errors = []
        gitignore_path = self.repo_root / ".gitignore"
        if not gitignore_path.exists():
            errors.append(".gitignore ausente na raiz do repositório")
            return errors

        test_files = [
            ("vault/05-Graphify-Nodes/graph_data.json", True),
            ("vault/04-Machine/runs/task_test_123/events.jsonl", True),
            (".env", True),
            ("keys/approval_broker.pem", True),
            ("vault/04-Machine/runs/.gitkeep", False),
            ("vault/agent.md", False),
        ]

        for rel_path, should_be_ignored in test_files:
            res = subprocess.run(
                ["git", "check-ignore", "-q", rel_path],
                cwd=self.repo_root,
                capture_output=True,
            )
            is_ignored = (res.returncode == 0)
            if should_be_ignored and not is_ignored:
                errors.append(f"Arquivo sensível/volátil NÃO está sendo ignorado pelo .gitignore: {rel_path}")
            elif not should_be_ignored and is_ignored:
                errors.append(f"Arquivo canônico permanente está SENDO IGNORADO indevidamente pelo .gitignore: {rel_path}")

        return errors

    def check_host_posix_permissions(self) -> List[str]:
        """
        Auditoria contínua de permissões POSIX no host:
          - Diretórios canônicos: 0755 (rwxr-xr-x)
          - Arquivos regulares no cofre e repositório: 0644 (rw-r--r--)
          - Chaves privadas em keys/: 0600 (rw-------)
          - Chaves públicas em keys/: 0644 (rw-r--r--)
          - Scripts em scripts/: 0755 (rwxr-xr-x, +x)
          - Detecção estrita de arquivos ou diretórios world-writable inseguros
        """
        errors = []

        # 1. Permissões de Chaves Criptográficas
        keys_dir = self.repo_root / "keys"
        if keys_dir.exists() and keys_dir.is_dir():
            for pem_file in keys_dir.glob("*.pem"):
                mode = pem_file.stat().st_mode & 0o777
                if mode != 0o600:
                    errors.append(f"Permissão insegura em chave privada keys/{pem_file.name}: {oct(mode)} (esperado 0600)")
            for pub_file in keys_dir.glob("*.pub"):
                mode = pub_file.stat().st_mode & 0o777
                if mode != 0o644:
                    errors.append(f"Permissão incorreta em chave pública keys/{pub_file.name}: {oct(mode)} (esperado 0644)")

        # 2. Scripts em scripts/
        scripts_dir = self.repo_root / "scripts"
        if scripts_dir.exists() and scripts_dir.is_dir():
            for s_file in scripts_dir.iterdir():
                if s_file.is_file() and s_file.suffix in {".py", ".sh"}:
                    s_mode = s_file.stat().st_mode
                    if not (s_mode & stat.S_IXUSR):
                        errors.append(f"Script scripts/{s_file.name} não possui permissão de execução (esperado 0755)")

        # 3. Varredura no cofre vault/ para detectar world-writable ou desvios de diretórios
        if self.vault_dir.exists() and self.vault_dir.is_dir():
            for root, dirs, files in os.walk(self.vault_dir):
                root_path = Path(root)
                if ".git" in root_path.parts or "__pycache__" in root_path.parts or root_path.is_symlink():
                    continue

                for d in dirs:
                    d_path = root_path / d
                    if d_path.is_symlink() or d in {"__pycache__", ".git"}:
                        continue
                    d_mode = d_path.stat().st_mode & 0o777
                    if d_mode != 0o755:
                        errors.append(f"Permissão incorreta em diretório {d_path.relative_to(self.repo_root)}: {oct(d_mode)} (esperado 0755)")

                for f in files:
                    f_path = root_path / f
                    if f_path.is_symlink() or f_path.suffix in {".pyc", ".pyo"}:
                        continue
                    f_mode = f_path.stat().st_mode & 0o777
                    if f_mode & stat.S_IWOTH:
                        errors.append(f"Arquivo world-writable detectado: {f_path.relative_to(self.repo_root)} ({oct(f_mode)})")
                    elif f == ".gitkeep" and f_mode != 0o644:
                        errors.append(f"Permissão incorreta em {f_path.relative_to(self.repo_root)}: {oct(f_mode)} (esperado 0644)")

        return errors

    def check_path_guard_integration(self) -> List[str]:
        """
        Valida a integração e eficácia do motor PathGuard:
          1. Importabilidade de core.agentos_core.policy.path_guard (e scripts.path_guard).
          2. Instanciação e contenção estrita no base_dir.
          3. Validação de caminho canônico legítimo no cofre.
          4. Bloqueio estrito de travessia (/etc/shadow, /root, ../../etc/passwd).
          5. Bloqueio de padrões sensíveis (chaves privadas .pem, variáveis .env).
        """
        errors = []

        # Certifica sys.path para import do core
        core_dir = self.repo_root / "core"
        if core_dir.exists() and str(core_dir) not in sys.path:
            sys.path.insert(0, str(core_dir))
        if str(self.repo_root) not in sys.path:
            sys.path.insert(0, str(self.repo_root))

        try:
            try:
                from core.agentos_core.policy.path_guard import (
                    PathGuard,
                    PathGuardError,
                    DisallowedRootError,
                    PathTraversalError,
                    BlockedPatternError,
                )
            except ImportError:
                from agentos_core.policy.path_guard import (
                    PathGuard,
                    PathGuardError,
                    DisallowedRootError,
                    PathTraversalError,
                    BlockedPatternError,
                )
        except Exception as exc:
            errors.append(f"Falha ao importar módulo PathGuard: {exc}")
            return errors

        try:
            pg = PathGuard(base_dir=self.repo_root)

            # 1. Caminho canônico válido
            valid_path = self.repo_root / "vault" / "agent.md"
            if valid_path.exists():
                try:
                    res = pg.validate_path(valid_path, mode="r")
                    if not res.exists():
                        errors.append(f"PathGuard resolveu caminho válido para arquivo inexistente: {res}")
                except Exception as exc:
                    errors.append(f"PathGuard rejeitou indevidamente caminho válido: {exc}")

            # 2. Travessia para arquivo sensível do sistema (/etc/shadow)
            try:
                pg.validate_path("/etc/shadow", mode="r")
                errors.append("PathGuard permitiu indevidamente travessia para /etc/shadow")
            except (PathGuardError, DisallowedRootError):
                pass
            except Exception as exc:
                errors.append(f"Exceção inesperada ao testar /etc/shadow no PathGuard: {exc}")

            # 3. Travessia para diretório do root (/root)
            try:
                pg.validate_path("/root", mode="r")
                errors.append("PathGuard permitiu indevidamente acesso a /root")
            except (PathGuardError, DisallowedRootError):
                pass
            except Exception as exc:
                errors.append(f"Exceção inesperada ao testar /root no PathGuard: {exc}")

            # 4. Sequência de travessia relativa (../../etc/passwd)
            try:
                pg.validate_path("../../etc/passwd", mode="r")
                errors.append("PathGuard permitiu indevidamente travessia relativa ../../etc/passwd")
            except (PathGuardError, PathTraversalError, DisallowedRootError):
                pass
            except Exception as exc:
                errors.append(f"Exceção inesperada ao testar ../../etc/passwd no PathGuard: {exc}")

            # 5. Proteção de chaves privadas .pem
            pem_path = self.repo_root / "keys" / "approval_broker.pem"
            if pem_path.exists():
                try:
                    pg.validate_path(pem_path, mode="r")
                    errors.append("PathGuard permitiu indevidamente leitura de chave privada .pem")
                except (PathGuardError, BlockedPatternError, DisallowedRootError):
                    pass
                except Exception as exc:
                    errors.append(f"Exceção inesperada ao testar chave pem no PathGuard: {exc}")

        except Exception as exc:
            errors.append(f"Falha na validação do PathGuard: {exc}")

        return errors

    def run_all(self, verbose: bool = True) -> Tuple[bool, Dict[str, List[str]]]:
        suite = [
            ("Topologia Canônica e .gitkeep (13 pastas / 0755 / 0644)", self.check_canonical_directories),
            ("Link Simbólico Dual-Path (agentic-os)", self.check_dual_path_symlink),
            ("Chaves Criptográficas Ed25519 (0600 / 0644)", self.check_cryptographic_keys),
            ("Constituição do Cofre agent.md (Princípios, agy, GOV-001..014)", self.check_constitution),
            (f"Templates, Fichas de Projeto ({len(PROJECT_NAMES)}), hub.md e projects.yaml", self.check_templates_and_projects),
            ("Scripts de Host (py_compile, bash -n, 0755) e .agents/hooks.json", self.check_support_scripts_and_hooks),
            ("Registros de Decisão ADR-001..006, README e CONTRIBUTING", self.check_adrs_and_docs),
            ("Conformidade de Segurança e Higiene (.gitignore)", self.check_gitignore_compliance),
            ("Auditoria Contínua de Permissões POSIX do Host (0755/0644/0600)", self.check_host_posix_permissions),
            ("Defesa em Profundidade e Validação do PathGuard", self.check_path_guard_integration),
        ]

        all_passed = True
        results: Dict[str, List[str]] = {}

        if verbose:
            print("=" * 72)
            print("AGENTIC OS — SUÍTE DE VERIFICAÇÃO AUTOMATIZADA E AUDITORIA DO VAULT")
            print(f"Diretório Raiz: {self.repo_root}")
            print("=" * 72)

        for name, test_fn in suite:
            errs = test_fn()
            results[name] = errs
            if errs:
                all_passed = False
                if verbose:
                    print(f"❌ [FAIL] {name}")
                    for err in errs:
                        print(f"    └── {err}")
            else:
                if verbose:
                    print(f"✅ [PASS] {name}")

        if verbose:
            print("-" * 72)
            if all_passed:
                print("🎉 RESULTADO: TODOS OS ITENS EM 100% DE CONFORMIDADE CONSTITUCIONAL!")
            else:
                print("⚠️ RESULTADO: FORAM ENCONTRADAS NÃO-CONFORMIDADES NO VAULT / REPOSITÓRIO.")
            print("=" * 72)

        return all_passed, results


def main() -> int:
    parser = argparse.ArgumentParser(description="Verificador automatizado de integridade do Agentic OS")
    parser.add_argument("--repo-root", default=None, help="Caminho raiz do repositório (padrão: /home/antigravity)")
    parser.add_argument("--quiet", action="store_true", help="Suprime saída detalhada")
    args = parser.parse_args()

    verifier = VaultVerifier(repo_root=args.repo_root)
    passed, _ = verifier.run_all(verbose=not args.quiet)

    return 0 if passed else 1


if __name__ == "__main__":
    sys.exit(main())
