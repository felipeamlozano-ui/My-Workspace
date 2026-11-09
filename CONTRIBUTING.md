# Guia de Contribuição e Diretrizes Operacionais (Humanos & Agentes)

> **Atenção:** Este guia define as regras procedimentais obrigatórias para desenvolvedores humanos e agentes cognitivos operando via Google Antigravity CLI (`agy`).

---

## 1. Padrões de Commits e Branches

1. **Commits Convencionais:** Toda mensagem de commit deve seguir a especificação:
   - `feat(<escopo>): descrição da funcionalidade`
   - `fix(<escopo>): correção de bug ou contrato`
   - `docs(<escopo>): documentação ou alteração em ADR`
   - `refactor(<escopo>): melhoria sem alteração funcional`
   - `test(<escopo>): criação ou ajuste de suíte de testes`
2. **Branches de Agentes:**
   - Agentes operam exclusivamente em branches nomeados como:  
     `agent/<projeto>/<task-id>-<slug>`
   - É terminantemente vedado qualquer commit direto no branch `main` por processos automatizados.

## 2. Regras de Edição no Vault

1. **Pastas de Conhecimento (`00-Meta` a `03-Findings`):**
   - Não edite arquivos sem seguir os respectivos templates canônicos (`_template.md`).
   - Todos os arquivos Markdown devem conter cabeçalho YAML com `schema_version: 1`.
2. **Área de Máquina (`04-Machine`):**
   - Agentes devem criar subpastas específicas por `task_id`.
   - Logs devem ser anexados em formato JSONL.
3. **Wikilinks e Tags:**
   - Utilize a sintaxe `[[Caminho/Arquivo]]`.
   - Tags devem seguir taxonomia hierárquica (`#project/<nome>`, `#severity/<nivel>`).

## 3. Segurança e Segredos

- Jamais commite chaves privadas (`keys/*.pem`), arquivos `.env` ou credenciais de banco.
- Scripts Python devem ser compatíveis com Python 3.11+, tipados e livres de caminhos absolutos locais do usuário.
- Chaves privadas em `keys/` devem possuir permissão POSIX `600`.
