# `@aegis-core/plugin-rule-fence`

Out-of-process deterministic pre-filter plugin (`executionBoundary: "out-of-process"`, hook order `10`) running strictly before `@aegis-core/plugin-llm-guard` (`order: 50`).

- Zero third-party Python dependencies (pure stdlib `re` + loopback `ThreadingHTTPServer` authenticated via `X-Aegis-Service-Token` & HMAC-SHA256 `X-Aegis-Challenge`).
- Built-in detectors for API keys/secrets, checksum-validated PII (Luhn PAN, GB 11643-1999 Resident ID, phone numbers), direct prompt-injection patterns, and destructive command payloads.
- Supports user-defined `blockedKeywords`, `forbiddenPatterns`, `redactPatterns`, and `allowlistPatterns`, with fail-closed behavior on any engine error.
