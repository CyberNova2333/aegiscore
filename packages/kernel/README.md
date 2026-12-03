# `@aegis-core/kernel`

Cordis 4 microkernel, RPM boot integrity verifier, stateless `PolicyTree`, `KernelGuard` AOP proxy, and mechanical layering guard for AegisCore:

- `src/boot.mjs`: Boots a Cordis `Context` within `BOOT_DEADLINE_MS` (60s), verifies RPM shape, manifest hash, and every root plugin source-tree SHA-256 hash (sorted complete `src/` inventory, including `contract.mjs`) (rolling back in LIFO order on failure), registers platform slots (`content:inspect@1`, `content:stream@1`, `policy:rule@1`, `gateway:ingress@1`, `console:panel@1`, `vault:backend@1`), and mounts out-of-process extension units behind restricted facades.
- `src/guard.mjs`: Intercepts Cordis `internal/get` waterfall lookups, enforces closed slots and root-only service isolation, strips Cordis internal symbols, binds caller-scoped `plugin:secrets@1` facades, and supports single-flight async escalation.
- `src/policy-tree.mjs` & `src/rules.mjs`: Pure permission tree (`Subject × Action × Resource × Condition`) with lexicographic specificity and `deny > escalate > allow` resolution.
- `test/layering.test.mjs`: Mechanical static scanner enforcing zero host imports in `@aegis-core/shared`, `cordis` exclusivity to `@aegis-core/kernel`, no cross-package relative imports, no cross-plugin static imports, and valid contracts on every package and plugin.
