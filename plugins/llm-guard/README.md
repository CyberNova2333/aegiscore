# `@aegis/plugin-llm-guard`

Out-of-process multimodal Generative LLM content safety plugin (`executionBoundary: "out-of-process"`, hook order `50`, executing strictly after `@aegis/plugin-rule-fence` at `order: 10`).

## Capabilities

- **Four Routing Modes**: `local-only` (Ollama native `/api/chat`, OpenAI-compatible Local Guard, or deterministic offline policy), `guard-plus-canary` (Guard + Zero-Tool Prompt Inducement Canary Probe with gray-zone cascade & async Shadow A/B telemetry), `cloud-first`, and `hybrid-tiered`.
- **Cloud Safety Backends** (gated by explicit `cloudOptIn: true` and scoped `plugin:secrets@1` credentials): OpenAI Moderation Compat (`omni-moderation-latest`), Generic Webhook, Aliyun Content Security text PLUS + image review and AI Guardrails (Green-CIP `ACS3-HMAC-SHA256`, explicit API-family selection), Tencent Cloud Moderation (TMS/IMS/AMS `TC3-HMAC-SHA256`), and Baidu AIP (OAuth2 singleflight token cache + text/image/voice censor).
- **Full Coverage**: `input-only`, `output-only`, `combined` (correlated via `InvocationCorrelationStore`), and native streaming holdback (`StreamInspectSession` with UTF-16 safe slicing, `overlapChars`, `holdbackChars`, `mask-continue` / `strict-block`, and instant abort).
- **Multimodal Sanitization**: Magic-byte verification, PNG pixel-bomb protection, SVG XXE/script/external-href rejection, and fail-closed optional decoder probing (`pillow`, `av`, `faster_whisper`, `rapidocr_onnxruntime`).
- **Offline Comparative Evaluator**: `engine/eval_runner.py` benchmarks JSONL datasets with precision, recall, F1, FPR, p50/p95 latency, and baseline diff gating.

## Outbound HTTPS runtime

Cloud moderation and HTTPS model endpoints require TLS 1.3 with `X25519MLKEM768`. Select an interpreter whose `ssl.SSLContext.set_groups` can enable the group in the loaded OpenSSL library. Test the same executable that will launch the worker.

**Scoped Aliyun exception (2026-12-09).** Aliyun Green `green-cip(-vpc).<region>.aliyuncs.com` and exact temporary OSS bucket endpoints reject `X25519MLKEM768` with a TLS handshake failure while accepting TLS 1.3 + classical `X25519`. Setting `AEGIS_ALIYUN_TLS_MODE=x25519` enables the classical group **only** for those exact Aliyun hosts; VPC private-network access is limited to the exact `green-cip-vpc` host and OSS uses a separate exact bucket-host policy; host matching and the explicit switch are enforced in `engine/net_guard.py`, and all other outbound HTTPS (model upstream, OTLP, alerts, local guard) stays on the hybrid group. Default remains `required`. See [`docs/reviews/2026-12-09-aliyun-tls-exception.md`](../../docs/reviews/2026-12-09-aliyun-tls-exception.md) for evidence and residual risk. OSS image upload uses its own exact bucket-host policy under the same explicit switch.

```sh
export AEGIS_PYTHON_PATH=/absolute/path/to/your/python
"$AEGIS_PYTHON_PATH" -c 'import ssl; c = ssl.create_default_context(); c.set_groups("X25519MLKEM768"); print(ssl.OPENSSL_VERSION)'
```

The manager uses the explicit plugin `pythonPath` first, then `AEGIS_PYTHON_PATH`, then the system Python. A supervised interpreter with a private OpenSSL installation can use a wrapper that sets its own library search path and forwards all arguments. Keep that executable under trusted operator control. For private TLS trust, set `SSL_CERT_FILE` or `SSL_CERT_DIR` before starting the gateway. The worker verifies the original hostname and trust chain while connecting to the approved IP. An unsupported TLS runtime or peer causes the HTTPS request to fail. Offline review and explicitly authorized local HTTP retain their existing transport requirements.

## Aliyun API families

Keep `cloudProvider: "aliyun-green"` and select `aliyunApiFamily` explicitly:

| Family | Text input / output | Image review |
| --- | --- | --- |
| `content-security` | `TextModerationPlus`: `llm_query_moderation` / `llm_response_moderation` | `ImageModeration`: `aigcCheck` |
| `ai-guardrails` | `MultiModalGuard`: `query_security_check` / `response_security_check` | `MultiModalGuardForBase64`: `img_query_security_check` / `img_response_security_check`; text plus image uses `text_img_security_check` |

The shared configuration defaults to `content-security`; cloud dispatch still requires explicit opt-in and a routing mode that uses the cloud backend. A host assembly may select a different default. There is no automatic fallback between these API families.

```json
{
  "mode": "cloud-first",
  "cloudOptIn": true,
  "cloudProvider": "aliyun-green",
  "aliyunApiFamily": "content-security",
  "cloudRegion": "cn-shanghai"
}
```

Bind `ALIYUN_ACCESS_KEY_ID` and `ALIYUN_ACCESS_KEY_SECRET` through the host's namespaced secret service. All calls use Green API `2022-03-02`. Enable the selected text and image services and their detection dimensions in the corresponding cloud account.

### Image transport and release policy

Both families require a verified single-frame raster image and accept at most one image per inspection. The host may impose stricter byte, dimension and modality limits. Image validation finishes before the first cloud request; an extracted text fragment does not replace review of the original raster.

- Content Security first calls `DescribeUploadToken`, validates the temporary credentials and OSS destination, uploads the verified bytes using an OSS V4 signed `PUT`, and calls `ImageModeration` with the resulting bucket/object reference. Temporary STS credentials remain in memory; the long-lived Green secret is not sent to OSS. The official local-image workflow uses temporary cloud storage, documented as retaining files for 30 minutes. The implemented `aigcCheck` route is limited to `cn-shanghai`, `cn-beijing`, `cn-hangzhou`, `cn-shenzhen` and `cn-chengdu`.
- AI Guardrails sends the verified bytes in `ImageBase64Str`. When text accompanies an image, it performs the text guardrail call and a separate joint text/image call. The text services currently use the names without a `_pro` suffix.
- Content Security allows only a valid `RiskLevel: "none"` result; `low`, `medium`, `high`, allowlist-only results and contradictory results do not authorize release. This is the adapter's release policy.
- AI Guardrails allows only a valid `pass` result. `watch`, `mask`, `block`, incomplete coverage and transport/protocol errors cannot authorize release.

The Worker reports the selected API family and completed text/image calls. The host checks this evidence against the requested family and modalities, and rejects stale Workers that cannot provide the required evidence. Upgrade the plugin and Worker together.

The Green region remains the configured review region. Temporary OSS upload endpoints must match the same five-region public-host allowlist; the OSS V4 signing region comes from that validated endpoint and need not equal the Green region.

All calls in one inspection share a ten-second budget. Blocking system DNS resolution can exceed this elapsed time; an exhausted budget still prevents a successful review result. Host cancellation prevents release but does not withdraw an upload or review request already sent to the cloud.

### Verification boundary

Normal tests use local fixtures and do not contact paid services. `cloudConnectivityVerified: false` is a local capability statement, not an account connectivity result. The opt-in script `test/aliyun_live_smoke.py` requires `--live`; select `--api-family content-security` or `--api-family ai-guardrails`, and add `--include-image` for image review.

Detection dimensions depend on account configuration. Image content review does not establish a dedicated visual prompt-injection defense. No hallucination-check result is claimed without the required reference content.

Official protocol references: [Text PLUS](https://help.aliyun.com/zh/document_detail/2671445.html), [image content review](https://help.aliyun.com/zh/document_detail/2672918.html), [temporary upload](https://help.aliyun.com/zh/document_detail/2926827.html), [OSS V4](https://help.aliyun.com/zh/oss/developer-reference/recommend-to-use-signature-version-4), [Guardrails services](https://help.aliyun.com/zh/document_detail/2937221.html), [Guardrails Base64](https://help.aliyun.com/zh/document_detail/3046090.html).
