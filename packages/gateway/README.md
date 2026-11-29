# `@aegis-core/gateway`

Core runtime root plugin (`executionBoundary: "in-process-root"`) for AegisCore:

- `src/pipeline.mjs`: Cordis slot-backed moderation dispatch pipeline (`policy:rule@1` -> `content:inspect@1` -> `content:stream@1`).
- `src/http-server.mjs`: Native HTTP gateway serving `/v1/inspect`, `/v1/inspect/stream`, OpenAI-compatible `/v1/moderations`, and transparent OpenAI-compatible reverse proxy `/v1/chat/completions` (non-streaming and SSE holdback streaming).
- `src/plugin-secrets.mjs`: Namespaced `0600` extension & gateway secret store isolated behind `plugin:secrets@1` caller binding.
- `src/injection-alerts.mjs`: Built-in `node:sqlite` 10-minute sliding-window, 24h deduplicated prompt-injection & canary-inducement alert store.
- `src/ollama.mjs`: SSRF-pinned local/LAN Ollama lifecycle manager and model pull controller.
- `src/daemon.mjs`: Unified `startAegisDaemon` launcher verifying frozen RPM and mounting out-of-process `rule-fence` (`order: 10`) and `llm-guard` (`order: 50`) plugins.
