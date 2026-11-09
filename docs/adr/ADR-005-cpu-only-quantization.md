# ADR-005: Execução de Modelos Locais com Quantização em CPU (int8)

## Contexto
A estação de trabalho do usuário possui um processador **AMD Ryzen 5 5500U** (6 núcleos / 12 threads), 12 GB de memória RAM total e placa de vídeo integrada **AMD Radeon Graphics** (sem suporte a aceleração CUDA da NVIDIA). O subsistema Docker/WSL2 está calibrado com limite operacional de 6.5 GB de RAM.

## Decisão
Definir o perfil de inferência local como **CPU-Only com Quantização int8**:
1. Whisper (STT) roda em modelo `small` ou `medium` quantizado via CTranslate2 / OpenVINO diretamente nos núcleos da CPU.
2. Modelos pesados de síntese de voz (GPT-SoVITS) operam sob demanda estrita com descarregamento automático da memória ao término.
3. Raciocínio cognitivo complexo e LLMs de grande porte são delegados a chamadas remotas de API (Google Gemini / Vertex AI Studio via CLI `agy`), poupando os 6.5 GB de RAM local para a compilação de código e sandboxes de teste.

## Consequências
- Operação estável do sistema sem travamento por estouro de memória (*Out of Memory / OOM*).
- Aproveitamento ideal do processador Ryzen sem degradação do ambiente do usuário.
