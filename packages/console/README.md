# `@aegis-core/console`

Single-origin loopback control console root plugin (`executionBoundary: "in-process-root"`, default `http://127.0.0.1:18897`) for AegisCore:

- Strictly loopback bound with Host/Origin/Sec-Fetch-Site/CSRF/Tab-Auth checks and zero-CDN strict CSP.
- PassKey (WebAuthn CBOR/COSE zero-dep verification) & scrypt strong-password authentication, plus ephemeral zero-initialization `previewAutoSession` mode for local evaluation.
- Live moderation playground (single-shot & streaming holdback), LLM moderation policy editor, Ollama model lifecycle controls, offline rule-fence editor & dry-run tester, write-only `plugin:secrets@1` vault UI, sliding-window prompt-injection alerts, and read-only declarative `console:panel@1` views.
