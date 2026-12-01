# AegisCore

[中文文档](./README.md) · [Architecture & Security Design](./DESIGN.md)

**AegisCore** is a standalone Generative LLM content moderation and filtering gateway built on a **Cordis 4 microkernel architecture**. It provides standalone moderation REST APIs, a transparent OpenAI-compatible reverse proxy (with real-time SSE streaming holdback and mid-stream abort), an embeddable Node.js SDK, and a zero-CDN single-origin loopback control console.

---

## Key Capabilities

- **Cordis 4 Microkernel & Non-Replaceable Mechanisms**
  - Verifies a frozen SHA-256 Root Plugin Manifest (`rpm.json`) at boot.
  - Locks `content:inspect@1` and `content:stream@1` behind `KernelGuard` `MechanismSlot` proxies (`allowReplace: false`) so extensions can observe or enrich pipelines without bypassing core enforcement.
  - Mechanical static layering verification (`pnpm run layering`) prevents cross-layer coupling.
- **Two-Stage Out-of-Process Fail-Closed Pipeline**
  1. **Stage 1 · Rule Fence (`@aegis-core/plugin-rule-fence`, `order: 10`)**: Deterministic offline Python loopback worker with zero model dependencies — detects cloud API secrets (AWS, OpenAI, GitHub, PEM, Slack, DB URIs), PII (GB 11643-1999 checksum IDs, Luhn payment cards, mobile numbers), prompt-injection signatures, destructive commands, plus custom keywords, regex blocks, redaction rules, and allowlists.
  2. **Stage 2 · Multimodal LLM Guard (`@aegis-core/plugin-llm-guard`, `order: 50`)**: Isolated Python loopback engine supporting Local Guard classifiers (Llama Guard 3, ShieldGemma, Ollama), Zero-Tool Canary Inducement Probes, Cloud safety providers (OpenAI-compatible, HTTPS Webhook, Aliyun Green 2.0, Tencent TMS/IMS/AMS, Baidu AIP), gray-zone hybrid tiering, and offline JSONL comparative evaluation.
- **Full Gateway Modes**
  - **Standalone Moderation APIs**: `POST /v1/inspect`, `POST /v1/inspect/stream`, and OpenAI-compatible `POST /v1/moderations`.
  - **OpenAI-Compatible Text Reverse Proxy**: `POST /v1/chat/completions` supporting non-streaming filtering/redaction and real-time SSE holdback buffers that abort upstream streams immediately upon mid-stream violations (`finish_reason: "content_filter"`).
  - **Node.js SDK**: Embed directly via `startAegisDaemon` and `createModerationDispatchPipeline`.
- **Automated Global / Per-Channel / Per-Conversation Threshold Alerting**
  - Built-in `node:sqlite` sliding-window alarm engine supporting customizable time windows (`10s`–`24h`), hit thresholds, anti-storm cooldowns, and targeted overrides for global traffic, specific channels (`channelRules`), and specific conversations (`conversationRules`).
  - SSRF-safe, DNS-pinned outbound alert dispatcher supporting Generic JSON Webhooks (with HMAC-SHA256 `X-Aegis-Signature-256`), Feishu, DingTalk, WeCom, and Slack — strictly zero-plaintext payloads, with signing secrets isolated in the write-only `alert-notifier` vault.
  - Exposes `GET /v1/alerts` plus full Console UI management, one-click test delivery, and delivery history logs.
- **Single-Origin Loopback Control Console (`@aegis-core/console`)**
  - Strictly loopback-bound (default `127.0.0.1:18897`) with `Host`, `Origin`, `Sec-Fetch-Site`, dual-phase CSRF, and per-tab auth header (`X-Aegis-Tab-Auth`) enforcement.
  - Supports **PassKey (WebAuthn)**, **scrypt strong passwords**, and zero-init local **Preview** mode (`pnpm run preview`).
  - Includes a live moderation playground, policy & proxy editor, rule-fence editor, Ollama manager, write-only 0600 secrets vault, and 10-minute sliding-window prompt-injection alerts.

---

## Requirements

- **Node.js** `>= 24`
- **pnpm** `12.x`
- **Python** `>= 3.10` (standard library only for core engines and tests)

---

## Quick Start

```bash
# Install dependencies and build offline console assets
pnpm install
pnpm run build:console

# Launch ephemeral zero-init loopback preview (Gateway :18800 + Console :18897)
pnpm run preview
```

For persistent production-style local operation:

```bash
pnpm run generate:rpm
pnpm run cli -- auth init --state-dir ~/.aegis-core
pnpm run start -- --state-dir ~/.aegis-core --require-frozen-rpm
```

---

## Verification & Testing

```bash
pnpm run check      # Node.js syntax check + Python py_compile across workspace
pnpm run layering   # Mechanical static architecture layering guard
pnpm test           # Full Node.js integration & Python unit test suites
pnpm run eval       # Offline JSONL policy evaluator
```

---

## License

Licensed under the standard **GNU Affero General Public License v3.0 (`AGPL-3.0-only`)**. See [LICENSE](./LICENSE).

### Gateway authentication and startup

Production application requests require a configured GATEWAY_API_KEY. A separate GATEWAY_ADMIN_API_KEY in the gateway-admin namespace protects status and alert queries. Unauthenticated access is restricted to explicit loopback preview. The gateway rejects requests before moderation plugins finish mounting, and bounds concurrent application requests (default 32).


### Text proxy security profile

The current `/v1/chat/completions` endpoint permits only an explicitly bounded text-message and single-choice profile. Unsupported content types, tool calls and arbitrary request fields are rejected. Upstream output is reconstructed from reviewed text and limited structured metadata. SSE inspection is sequential and backpressured, with an 8 MiB aggregate limit, 256 KiB event limit and 8192 data-event limit. A terminal marker is required; failures must not masquerade as normal completion. Gateway authorization credentials are never forwarded upstream; legacy `forwardAuthHeader` is normalized off. Multimodal inspection remains a separate capability requiring coverage validation.
