# `@aegis-core/shared`

Zero-host, zero-Node, zero-dependency shared contracts and safety primitives for AegisCore (forbidden from importing `node:*`, `cordis`, host packages, or plugins).

Extension plugins use the public `@aegis/shared` SDK entry. The workspace alias resolves to this same implementation, including subpath exports, classes, validation markers and the secret-binding Symbol; it does not instantiate a second SDK. Internal packages may retain their existing import name.

Included contracts and primitives:

- `src/contracts.mjs`: Declarative root-plugin and extension-plugin contract validator with mandatory `executionBoundary`.
- `src/rpm.mjs`: Canonical JSON serialization, SHA-256 digest tagging, and frozen Root Plugin Manifest (RPM) validation.
- `src/deadline.mjs`: Boot deadline control (default 60s) with LIFO transactional rollback.
- `src/slots.mjs`: `ImplSlot` and `MechanismSlot` (`before`/`after`/`replace`, monotonic deny/escalate latches, and `WriteAuthorizer` guard hooks).
- `src/guard-types.mjs`: Closed slot definitions, root-only service boundaries, audit/reject codes, and metadata sanitizer.
- `src/content-guard.mjs`: `ContentInspect v1/v2` multimodal request/verdict protocol, OpenAI message extraction, and output redaction helpers.
- `src/network-policy.mjs`: Pure IPv4/IPv6 CIDR and mapped-address SSRF classifier and endpoint URL validator.
- `src/plugin-secrets.mjs`: Namespaced extension secret contract constants and validators.
- `src/moderation-config.mjs` & `src/fence-config.mjs`: Shared policy configuration schemas and validators for LLM moderation and offline rule fencing.
- `src/panel-schema.mjs` & `src/conversation.mjs`: Read-only declarative console panel schema and conversation attribution normalization.
