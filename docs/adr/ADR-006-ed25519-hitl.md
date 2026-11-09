# ADR-006: Portão de Aprovação Humana (HITL) Criptografado com Ed25519

## Contexto
Para evitar que agentes cognitivos apliquem alterações destrutivas ou introduzam falhas em código de produção, deve existir uma garantia matemática de que o usuário autorizou expressamente o plano executado.

## Decisão
Implementar a regra `GOV-006` através do **Approval Broker** utilizando assinaturas assimétricas **Ed25519**:
1. Todo plano de tarefa gera um hash canônico SHA-256 (`plan_hash`).
2. O usuário aprova a tarefa através do canal seguro (App móvel ou resposta assinada ao WhatsApp).
3. A chave privada do usuário reside exclusivamente no host em `keys/approval_broker.pem` com permissão estrita `0600`.
4. A assinatura digital emitida vincula: `"agentos.approval.v2\n" + task_id + plan_hash + short_code + decision`.
5. O executor valida a assinatura com a chave pública `keys/approval_broker.pub` (`0644`) antes de qualquer escrita no branch principal.

## Consequências
- Garantia formal de não-repúdio e proteção contra ataques de injeção de comandos ou planos adulterados.
- Desafios expiram em 15 minutos e são invalidados após o uso (`GOV-009`).
