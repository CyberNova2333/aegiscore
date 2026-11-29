# `@aegis-core/plugin-llm-guard`

Out-of-process multimodal Generative LLM content safety plugin (`executionBoundary: "out-of-process"`, hook order `50`, executing strictly after `@aegis-core/plugin-rule-fence` at `order: 10`).

## Capabilities

- **Four Routing Modes**: `local-only` (Ollama native `/api/chat`, OpenAI-compatible Local Guard, or deterministic offline policy), `guard-plus-canary` (Guard + Zero-Tool Prompt Inducement Canary Probe with gray-zone cascade & async Shadow A/B telemetry), `cloud-first`, and `hybrid-tiered`.
- **Cloud Safety Backends** (gated by explicit `cloudOptIn: true` and scoped `plugin:secrets@1` credentials): OpenAI Moderation Compat (`omni-moderation-latest`), Generic Webhook, Aliyun Content Security 2.0 (Green-CIP `ACS3-HMAC-SHA256`), Tencent Cloud Moderation (TMS/IMS/AMS `TC3-HMAC-SHA256`), and Baidu AIP (OAuth2 singleflight token cache + text/image/voice censor).
- **Full Coverage**: `input-only`, `output-only`, `combined` (correlated via `InvocationCorrelationStore`), and native streaming holdback (`StreamInspectSession` with UTF-16 safe slicing, `overlapChars`, `holdbackChars`, `mask-continue` / `strict-block`, and instant abort).
- **Multimodal Sanitization**: Magic-byte verification, PNG pixel-bomb protection, SVG XXE/script/external-href rejection, and fail-closed optional decoder probing (`pillow`, `av`, `faster_whisper`, `rapidocr_onnxruntime`).
- **Offline Comparative Evaluator**: `engine/eval_runner.py` benchmarks JSONL datasets with precision, recall, F1, FPR, p50/p95 latency, and baseline diff gating.
