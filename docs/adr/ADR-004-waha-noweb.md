# ADR-004: Emulação de WhatsApp via WAHA (Engine NOWEB/Baileys)

## Contexto
O canal móvel de interação com o usuário (alertas críticos, aprovação de tarefas HITL e consulta rápida) necessita de conectividade com o WhatsApp. A Meta Cloud API oficial impõe custos por conversa, burocracia de verificação de empresa e dependência de webhooks públicos expostos à internet.

## Decisão
Adotar o **WhatsApp HTTP API (WAHA)** operando com o motor **NOWEB / Baileys**, descartando a API oficial da nuvem da Meta.
- O serviço roda em contêiner Docker local no host.
- A comunicação com o usuário é autenticada por pareamento via QR Code.
- A aprovação humana trafega via mensagens estruturadas com códigos curtos de uso único (Short Codes).

## Consequências
- Custo zero de operação em repouso.
- Independência total de aprovações corporativas externas da Meta.
- Exige atenção à reconexão de sessão em caso de expiração do token de pareamento.
