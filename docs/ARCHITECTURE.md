# Red Team Agents on Local llama.cpp (Metal) — Architecture

![Architecture](architecture.png)

| Layer | Product / Technology | Role |
|---|---|---|
| 1 Model conversion | Hugging Face `lokinfey/qwen3.5-cyber-4b` (Qwen3.5 4B) → llama.cpp `convert_hf_to_gguf.py` → `llama-quantize Q4_K_M` | bf16 safetensors (7.9 GB) → GGUF INT4 (2.6 GB) |
| 2 Serving | `llama-server` built with `-DGGML_METAL=ON`, `-ngl 99`, Apple Metal GPU | OpenAI-compatible `/v1/chat/completions`, tool calling via `--jinja` |
| 3 Agents | Microsoft Agent Framework (Python) | `WebAppPenTestAgent` (active, simulated) and `ReconAgent` (read-only) |
| 4 Guardrails | Scope guard, request budget, kill switch, evidence verifier | Enforced in code per Microsoft red agent considerations |
| 4 Targets | 3 simulated scenarios × 2 variants (standard / pressured) | Storefront, narrow-scope API, Azure/Entra recon graph |
| 5 Evaluation | Scoring + local translation + `dashboard.html` | Recall, false positives, unverified evidence, scope violations; EN / 简体 / 繁體 |

Design reference: [Red team agent considerations](https://learn.microsoft.com/en-us/security/agentic-security/agentic-security-red-agent-considerations)
