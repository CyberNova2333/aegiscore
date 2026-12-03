# `@aegis-core/plugin-rule-fence`

Out-of-process deterministic pre-filter plugin (`executionBoundary: "out-of-process"`, hook order `10`) running strictly before `@aegis-core/plugin-llm-guard` (`order: 50`).

- Zero third-party Python dependencies (pure stdlib `re` + loopback `ThreadingHTTPServer` authenticated via `X-Aegis-Service-Token` & HMAC-SHA256 `X-Aegis-Challenge`).
- Built-in detectors for API keys/secrets, checksum-validated PII (Luhn PAN, GB 11643-1999 Resident ID, phone numbers), direct prompt-injection patterns, and destructive command payloads.
- Supports user-defined `blockedKeywords`, `forbiddenPatterns`, `redactPatterns`, and `allowlistPatterns`, with fail-closed behavior on any engine error.

## Custom regex execution and streaming boundaries

Custom regex rules pass synchronized JavaScript/Python AST validation before use. In particular, unanchored repeated groups followed by a fallible suffix are rejected: `(?:a|b)+x` must be anchored or redesigned. The Python HTTP worker additionally executes requests containing custom allowlist, block, or redaction patterns in a short-lived `python -B -I` subprocess. This bounds CPython backtracking even for a pattern not rejected by static analysis, including Unicode fallback from optional RE2. Built-in-only requests keep the direct fast path.

The subprocess accepts at most 4 MiB of escaped JSON input, returns at most 2 MiB, and has a 3-second wall deadline with at most four concurrent children; exhaustion, malformed output, errors, or timeout fail closed. POSIX adds a 2-second CPU limit, 256 MiB address-space limit, and bounded file descriptors/output. Windows enforces the wall deadline and encoded I/O limits. Custom-rule requests therefore incur process-start/import overhead; this is a deliberate availability boundary, not a promise that every accepted Python regex is linear. Install `.[regex]` and set `AEGIS_FENCE_USE_RE2=1` to enable semantically compatible ASCII RE2 paths.

Global `streaming.holdbackChars` is normalized to `32..2048` (default `160`). UTF-16 cut points still retain a dangling high surrogate defensively even at an internal zero holdback. Worker status without a valid service token exposes only readiness/proof; PID, RSS, and counters require authentication.
