# AegisCore

[中文文档](./README.md) · [Architecture & Security Design](./DESIGN.md)

**AegisCore** is a standalone Generative LLM content moderation and filtering gateway built on a **Cordis 4 microkernel architecture**. It provides standalone moderation REST APIs, a transparent OpenAI-compatible reverse proxy (with real-time SSE streaming holdback and mid-stream abort), an embeddable Node.js SDK, and a zero-CDN single-origin loopback control console.

---

## Key Capabilities

- **Cordis 4 Microkernel & Non-Replaceable Mechanisms**
  - Verifies a frozen SHA-256 Root Plugin Manifest (`rpm.json`) at boot.
  - Locks `content:inspect@1` and `content:stream@1` behind `KernelGuard` `MechanismSlot` proxies (`allowReplace: false`) so extensions can observe or enrich pipelines without bypassing core enforcement.
  - Mechanical static layering verification (`pnpm run layering`) prevents cross-layer coupling.
  - Extension plugins use the public `@aegis/shared` SDK and its exported subpaths. The alias resolves to the same implementation as internal `@aegis-core/shared`, preserving the identity of classes, validation markers, and the secret-binding Symbol.
- **Two-Stage Out-of-Process Fail-Closed Pipeline**
  1. **Stage 1 · Rule Fence (`@aegis/plugin-rule-fence`, `order: 10`)**: Deterministic offline Python loopback worker with zero model dependencies — detects cloud API secrets (AWS, OpenAI, GitHub, PEM, Slack, DB URIs), PII (GB 11643-1999 checksum IDs, Luhn payment cards, mobile numbers), prompt-injection signatures, destructive commands, plus custom keywords, regex blocks, redaction rules, and allowlists.
  2. **Stage 2 · Multimodal LLM Guard (`@aegis/plugin-llm-guard`, `order: 50`)**: Isolated Python loopback engine supporting Local Guard classifiers (Llama Guard 3, ShieldGemma, Ollama), Zero-Tool Canary Inducement Probes, Cloud safety providers (OpenAI-compatible, HTTPS Webhook, Aliyun text PLUS with image review / AI Guardrails, Tencent TMS/IMS/AMS, Baidu AIP), gray-zone hybrid tiering, and offline JSONL comparative evaluation.
- **Full Gateway Modes & Observability**
  - **Standalone Moderation APIs**: `POST /v1/inspect`, `POST /v1/inspect/stream`, and OpenAI-compatible `POST /v1/moderations`.
  - **OpenAI-Compatible Reverse Proxy**: `POST /v1/chat/completions` supporting non-streaming filtering/redaction and real-time SSE holdback buffers (`streaming.holdbackChars` with `perRouteOverrides`; both stages keep independent windows by default, and enabling `deduplicateUpstreamHoldback` activates the [context-sharing protocol](./docs/PROTOCOLS.md) LA-1: a read-only withheld-tail snapshot widens every Stage 2 inspection input and shrinks its effective window without ever joining releasable text) that abort upstream streams immediately upon mid-stream violations (`finish_reason: "content_filter"`). `proxy-contract.mjs` also provides `normalizeChatCompletionRequest(..., { allowMultimodalInputs: true })` for strict allowlisted inline raster images.
  - **Metrics & Worker Self-Healing**: Admin-authenticated `GET /v1/metrics` reports pipeline latency quantiles (`p50`/`p95`/`p99`), request counters, and worker health in JSON or Prometheus text format (`?format=prometheus`). Node service managers enforce `AEGIS_WORKER_MAX_RSS_MB` (default `512`) and cleanly recycle idle Python workers exceeding the RSS ceiling. `AEGIS_WORKER_POOL_SIZE` (default `1`, max `8`) enables a horizontal per-plugin worker pool: stream requests are sharded by `streamId` FNV-1a affinity so in-instance session state never crosses instances, unkeyed requests spread by least in-flight, dormant slots wake only under pressure, and `/v1/metrics` exposes a per-instance `instances` array alongside unchanged top-level aggregate fields.
  - **Document inspection ceiling**: the byte budget for document (PDF) inspection is governed by `media.maxDocumentBytes` (default `256 KiB`, explicitly raisable up to `32 MiB`); images extracted via `AEGIS_SANDBOX_PDF_IMAGES` are verified against the shared pixel budget **incrementally per image**, and an over-budget image is rejected before it is decoded.
  - **Node.js SDK**: Embed directly via `startAegisDaemon` and `createModerationDispatchPipeline`.
- **Automated Global / Per-Channel / Per-Conversation Threshold Alerting**
  - Built-in `node:sqlite` sliding-window alarm engine supporting customizable time windows (`10s`–`24h`), hit thresholds, anti-storm cooldowns, and targeted overrides for global traffic, specific channels (`channelRules`), and specific conversations (`conversationRules`).
  - SSRF-safe, DNS-pinned outbound alert dispatcher supporting Generic JSON Webhooks (with HMAC-SHA256 `X-Aegis-Signature-256`), Feishu, DingTalk, WeCom, and Slack — strictly zero-plaintext payloads, with signing secrets isolated in the write-only `alert-notifier` vault.
  - Exposes `GET /v1/alerts` plus full Console UI management, one-click test delivery, and delivery history logs.
- **Single-Origin Loopback Control Console (`@aegis-core/console`)**
  - Strictly loopback-bound (default `127.0.0.1:18897`) with `Host`, `Origin`, `Sec-Fetch-Site`, dual-phase CSRF, and per-tab auth header (`X-Aegis-Tab-Auth`) enforcement.
  - Supports **PassKey (WebAuthn)**, **scrypt strong passwords**, and zero-init local **Preview** mode (`pnpm run preview`).
  - New passkeys require ML-DSA-65 support in both the browser and authenticator. Enroll them via `http://localhost:18897` — the browser-side registration entry point is offered only on the `localhost` hostname, matching the WebAuthn RP ID. Previously enrolled credentials continue to authenticate. Enroll and test a replacement before removing an old credential.
  - Includes a live moderation playground, policy & proxy editor, rule-fence editor, Ollama manager, write-only 0600 secrets vault, and 10-minute sliding-window prompt-injection alerts.

---

## Architecture Overview

```text
Client / App
     │
     ▼
┌────────────────────────────────────────────────────────────────────┐
│  @aegis-core/gateway (in-process-root · default 127.0.0.1:18800)   │
│  /v1/inspect · /v1/inspect/stream · /v1/moderations                │
│  /v1/chat/completions (OpenAI-compatible text proxy + SSE holdback)│
└───────────────────────────────┬────────────────────────────────────┘
                                │ Cordis 4 MechanismSlot (non-replaceable)
                                ▼
┌────────────────────────────────────────────────────────────────────┐
│  @aegis-core/kernel (Cordis 4 + RPM verify + KernelGuard + Policy) │
├─────────────────────────────────┬──────────────────────────────────┤
│ Stage 1 (order: 10)             │ Stage 2 (order: 50)              │
│ @aegis/plugin-rule-fence        │ @aegis/plugin-llm-guard          │
│ [out-of-process Python]         │ [out-of-process Python]          │
│ Secrets/PII/Injection/RCE/Regex │ Local Guard / Canary / Cloud APIs│
└─────────────────────────────────┴──────────────────────────────────┘
                                ▲
                                │ Callbacks & 0600 stores only
┌───────────────────────────────┴────────────────────────────────────┐
│  @aegis-core/console (in-process-root · default 127.0.0.1:18897)   │
│  Zero-CDN bundle · PassKey/scrypt · Playground · Ollama · Vault    │
└────────────────────────────────────────────────────────────────────┘
```

---

## Requirements

- **Node.js** `>= 24` (built-in `node:sqlite` & `node:test`, native TLS 1.3 `X25519MLKEM768` & `ML-DSA-65` AKP support)
- **pnpm** `12.x`
- **Python** `>= 3.10` (standard library only for core engines and tests; optional extras in `pyproject.toml`: `pip install -e ".[media]"` for `Pillow` image decoding, `".[regex]"` for optional `google-re2` (also set `AEGIS_FENCE_USE_RE2=1`), `".[pdf]"` for `pypdf`, or `".[all]"`. Set `AEGIS_SANDBOX_PDF_EXTRACT=1` to opt into isolated `-B -I` subprocess text-only PDF extraction, and additionally `AEGIS_SANDBOX_PDF_IMAGES=1` to turn sandbox-extracted embedded raster images into packets through the exact same full-decode pipeline as top-level images — inline images, vector drawing, attachments, annotations and actions remain blocked; the document byte ceiling is governed by `media.maxDocumentBytes`, default `256 KiB`, explicitly raisable within `16 KiB..16 MiB`, and extracted images are checked against the shared pixel budget incrementally per image, rejected before decode on overflow)
- **Outbound HTTPS (`TLS 1.3 + X25519MLKEM768`)**: Both the Node gateway and Python LLM worker enforce hybrid post-quantum TLS 1.3 without silent downgrade. If system Python links an older OpenSSL lacking `X25519MLKEM768`, point `AEGIS_PYTHON_PATH` to a compatible interpreter (see [Gateway Outbound HTTPS](./packages/gateway/README.md#outbound-https) and [LLM Guard Runtime](./plugins/llm-guard/README.md#outbound-https-runtime)).

---

## Quick Start

```bash
# Install dependencies and build offline console assets
pnpm install
pnpm run build:console

# Launch ephemeral zero-init loopback preview (Gateway :18800 + Console :18897)
pnpm run preview
```

Raster inspection requires Pillow even before cloud dispatch: MIME/magic, complete decoding and single-frame checks are mandatory. Custom regex requests run in isolated short-lived processes (up to four concurrent, three-second wall deadline) and fail closed on resource exhaustion. Console policy drafts stay in page memory across tab/theme/status refreshes, with separate pattern/replacement/rule-ID fields and route holdback controls.

For persistent production-style local operation, use the one-click Linux provisioner, the unified `aegis-core` management CLI, or Docker Compose:

```bash
# One-click local Linux setup (0700 state dir, distinct vault keys, console bundle, rpm.json, optional CLI & systemd unit)
./scripts/deploy.sh --dry-run --state-dir ~/.aegis-core --install-cli --install-systemd
./scripts/deploy.sh --state-dir ~/.aegis-core --install-cli --install-systemd

# Or manual setup
pnpm run generate:rpm
pnpm run cli -- auth init --state-dir ~/.aegis-core
pnpm run start -- --state-dir ~/.aegis-core --require-frozen-rpm
```

### Management CLI (`aegis-core`)

`pnpm run cli -- <command>` (or `~/.local/bin/aegis-core` when installed with `--install-cli`) supports global `--json` redacted output alongside all runtime and operational subcommands:

```bash
aegis-core doctor --state-dir ~/.aegis-core                   # Node/Python PQC TLS, ML-DSA-65, RPM & vault readiness
aegis-core secrets rotate --target gateway --grace-seconds 300 --state-dir ~/.aegis-core
aegis-core secrets rotate --target admin --grace-seconds 300 --state-dir ~/.aegis-core
aegis-core config validate --state-dir ~/.aegis-core
aegis-core status --state-dir ~/.aegis-core
aegis-core metrics --format prometheus --state-dir ~/.aegis-core
aegis-core alerts --state-dir ~/.aegis-core
aegis-core inspect --state-dir ~/.aegis-core --stage input --text "hello world"
aegis-core logs --decision block --since 1h --limit 20 --state-dir ~/.aegis-core
aegis-core auth list --state-dir ~/.aegis-core
aegis-core auth revoke --id <credentialId> --state-dir ~/.aegis-core
```

The CLI reaches the gateway through a dedicated constrained HTTP client: remote gateways must use `https://` (TLS 1.3 + `X25519MLKEM768`), embedded credentials and 3xx redirects are rejected, and response bodies are size-capped. All JSON output is recursively redacted before printing, including active grace keys. `doctor` verifies that business and admin keys (together with their active grace keys) never overlap, and `secrets rotate` skips the grace window with an explicit `graceSkippedReason` when the current key would collide with a peer key.

### Containerized Deployment (`compose.yaml`)

```bash
cp .env.example .env
# Populate distinct AEGIS_GATEWAY_API_KEY and AEGIS_GATEWAY_ADMIN_API_KEY in .env
docker compose up -d --build
```

`compose.yaml` binds strictly to `127.0.0.1:18800` by default and runs with a non-root user, `read_only: true`, `/tmp` tmpfs, and `cap_drop: [ALL]`; application files inside the image stay root-owned and read-only to the runtime account. The container image bundles Node 24 and Python 3.15 on Debian 13 Trixie (OpenSSL 3.5+), enabling native `TLS 1.3 + X25519MLKEM768` out of the box for both the gateway and Python moderation workers (`AEGIS_PYTHON_PATH` remains available for bare-metal overrides).

The Console **Alerts & Security** tab also lists enrolled PassKeys, surfaces migration guidance for legacy non-`ML-DSA-65` keys, and offers lockout-protected credential revocation (`POST /api/auth/passkey/revoke`).

### Inbound PQC Reverse Proxy & Monitoring (`deploy/`)

- **Reverse Proxy**: Ready-to-use `TLS 1.3 + X25519MLKEM768` templates for Caddy (`deploy/reverse-proxy/Caddyfile.aegis-core`) and Nginx (`deploy/reverse-proxy/nginx.aegis-core.conf`), exposing only `:18800` (never `:18897`); see `deploy/reverse-proxy/README.md` for positive and anti-downgrade verification.
- **Monitoring**: Prometheus alerting rules (`deploy/monitoring/prometheus-alerts.yaml`) and Grafana dashboard (`deploy/monitoring/grafana-dashboard.json`); worker-down alerts fire only while moderation traffic is active, so idle lazy-started workers never trigger false pages.
- **OTLP export & trace context (Opt-In)**: with `observability.otlpExporter` explicitly enabled, the gateway periodically pushes the same structured snapshot served by `/v1/metrics` to a self-hosted collector as OTLP/HTTP JSON (`/v1/metrics`, zero OTel SDK dependency, percentiles exported as gauges — histogram fields are never fabricated). Export reuses the exact DNS-pinned, `blockedOrigins`-aware, `TLS 1.3 + X25519MLKEM768` transport of the LLM reverse proxy; failures only increment a counter and never block traffic; the bearer token lives in the `gateway-observability` secrets unit (all exporter fields are editable from the Console "LLM moderation policy → observability export" section, tokens such as `OTLP_AUTH_TOKEN` can be written via the Console secrets manager or `secrets set --unit gateway-observability`); while disabled the exporter keeps a slow re-check poll, so a runtime enable takes effect immediately. With `observability.propagateTraceparent` enabled, well-formed W3C `traceparent` headers are echoed as `X-Aegis-Trace-Id` and forwarded verbatim to the upstream LLM (never written into audit records or moderation payloads; malformed values are silently ignored). Multi-tenant isolation remains deferred as a product-level decision; this gateway is a single-tenant service.

---

Frozen manifests now hash each root plugin’s complete `src/` tree, including its contract. Regenerate `rpm.json` from verified source after upgrading; old entry-only manifests are rejected.

## Workspace Structure

| Path | Package | Responsibility |
| --- | --- | --- |
| `packages/shared` | `@aegis-core/shared` / `@aegis/shared` | Zero-dependency contracts, validators, network SSRF policy, and config schemas |
| `packages/kernel` | `@aegis-core/kernel` | Cordis 4 microkernel launcher, `KernelGuard`, RPM verification, `PolicyTree`, and layering checks |
| `packages/gateway` | `@aegis-core/gateway` | Moderation pipeline, HTTP API, OpenAI proxy, SQLite injection alerts, Ollama manager, and 0600 secrets vault |
| `packages/console` | `@aegis-core/console` | Single-origin loopback console server, PassKey/scrypt auth, and `esbuild` offline web bundle |
| `plugins/rule-fence` | `@aegis/plugin-rule-fence` | Stage 1 out-of-process deterministic offline rule fence (`order: 10`) |
| `plugins/llm-guard` | `@aegis/plugin-llm-guard` | Stage 2 out-of-process multimodal LLM moderation engine & offline evaluator (`order: 50`) |

---

## Verification & Testing

```bash
pnpm run check      # Node.js syntax check, Unicode regex table sync & Python py_compile
pnpm run layering   # Mechanical static architecture layering guard
pnpm test           # Full Node.js integration & Python unit test suites (incl. Cloud Golden Fixtures)
pnpm run eval       # 104-sample offline JSONL policy evaluator (multilingual, hard negatives, redaction semantics)
pnpm run bench -- --requests 120 --concurrency 16 --stream-requests 30 --json  # Concurrent & SSE streaming latency benchmark
pnpm run test:ci && pnpm run build:console  # CI-equivalent suite + deterministic console bundle
python3 -B scripts/smoke-cloud-providers.py --dry-run  # Cloud provider live smoke script (safe skip without secrets)
```

---

## Aliyun text and image review

Keep `cloudProvider: "aliyun-green"` in the console policy or SDK moderation configuration and select the matching API set with `aliyunApiFamily`. The default remains `local-only` with `cloudOptIn: false`; cloud review requires explicit opt-in and a routing mode that invokes a cloud backend.

| `aliyunApiFamily` | Text input / output | Images |
| --- | --- | --- |
| `content-security` (default) | `TextModerationPlus`: `llm_query_moderation` / `llm_response_moderation` | `ImageModeration`: `aigcCheck` |
| `ai-guardrails` | `MultiModalGuard`: `query_security_check` / `response_security_check` | `MultiModalGuardForBase64`: image or joint text/image checks |

```json
{
  "mode": "cloud-first",
  "cloudOptIn": true,
  "cloudProvider": "aliyun-green",
  "aliyunApiFamily": "content-security",
  "cloudRegion": "cn-shanghai"
}
```

The selected family provides both text and image checks. API errors do not switch to the other family. The PLUS image route obtains temporary STS credentials, uploads validated image bytes with an OSS V4 signed request, and requests image review. The long-lived Green secret is never sent to OSS; credentials and images are not written to local files. The official temporary-image workflow documents a 30-minute retention period. This route currently supports the Shanghai, Beijing, Hangzhou, Shenzhen and Chengdu regions.

The Aliyun adapter accepts at most one fully decoded, single-frame image per inspection. Images enter through the standalone inspection API or SDK; the `/v1/chat/completions` HTTP proxy retains its text-only allowlist.

The adapter's release policy accepts only an explicit `RiskLevel: none` for Content Security, so `low` is also blocked; Guardrails requires `pass`. The host verifies the returned API family, completed calls and text/image coverage. Upgrade the plugin and Worker together: missing evidence from a stale Worker cannot authorize release. Detection dimensions still depend on cloud account configuration.

See the [LLM plugin guide](plugins/llm-guard/README.md#aliyun-api-families) for protocols, upload boundaries and official references. Normal tests use offline fixtures. The manual `plugins/llm-guard/test/aliyun_live_smoke.py` script requires `--live`, accepts `--api-family` and can include an image with `--include-image`; its availability does not establish successful live-account validation.

---

## License

Licensed under the standard **GNU Affero General Public License v3.0 (`AGPL-3.0-only`)**. See [LICENSE](./LICENSE).

### Gateway authentication and startup

Production application requests require a configured GATEWAY_API_KEY. A separate GATEWAY_ADMIN_API_KEY in the gateway-admin namespace protects `/v1/status`, `/v1/alerts`, and `/v1/metrics` (JSON and `?format=prometheus`). Unauthenticated access is restricted to explicit loopback preview. The gateway rejects requests before moderation plugins finish mounting, and bounds concurrent application requests (default 32). When binding wildcard addresses (`0.0.0.0` / `::`), `startAegisDaemon` dynamically expands loopback and local interface IPs into `blockedOrigins` to prevent self-proxy SSRF.


### Text proxy security profile

Global holdback accepts `32..2048` characters; route overrides accept `0..2048`. Explicit zero disables LLM-stage lookahead on that route, and finite windows cannot guarantee arbitrary-length semantic correlation. The current `/v1/chat/completions` endpoint permits only an explicitly bounded text-message and single-choice profile; unsupported content types and arbitrary request fields are rejected. After explicitly enabling `upstreamProxy.allowToolCalls` in the Console moderation policy, the endpoint additionally accepts **non-streaming** tool calls (`tools` / `tool_choice`, assistant `tool_calls` history and `tool` result messages): tool definitions (name, description, parameter schema), history and results all join the two-stage inspection, and upstream `tool_calls` (name and arguments) are rebuilt from the allowlist after output inspection; `stream:true` combined with `tools` is rejected at the entry (`STREAMING_TOOLS_UNSUPPORTED`), and legacy `functions` / `function_call` fields must be migrated to `tools`. After explicitly enabling `upstreamProxy.allowMultimodalInputs`, the endpoint additionally accepts bounded inline raster images (`data:image/(png|jpeg|gif|webp);base64`, at most 4 parts, each ≤ 4 MiB): the contract layer verifies the declared MIME against the decoded magic bytes, images enter the two-stage inspection alongside text and are forwarded upstream verbatim, and requests fail closed (never silently skipped) when no Pillow-capable decoder is available — including cloud mode. Upstream output is reconstructed from reviewed text, rebuilt `tool_calls` and limited structured metadata. SSE inspection is sequential and backpressured, with an 8 MiB aggregate limit, 256 KiB event limit and 8192 data-event limit. A terminal marker is required; failures must not masquerade as normal completion. Gateway authorization credentials are never forwarded upstream; legacy `forwardAuthHeader` is normalized off. Standalone-API multimodal inspection is covered by the offline media suites on Pillow-capable interpreters (0 skipped); authorized live cloud image validation remains a separately scheduled item and cannot be replaced by text-proxy passes.
