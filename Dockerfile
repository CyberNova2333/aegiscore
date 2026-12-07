# syntax=docker/dockerfile:1
# SPDX-License-Identifier: AGPL-3.0-only

FROM node:24-bookworm-slim AS builder
WORKDIR /app

# Enable pnpm 12 matching root packageManager
RUN corepack enable && corepack prepare pnpm@12.22.0 --activate

# Copy workspace manifests first for deterministic dependency layer caching
COPY package.json pnpm-lock.yaml pnpm-workspace.yaml pyproject.toml ./
COPY packages/shared/package.json packages/shared/package.json
COPY packages/kernel/package.json packages/kernel/package.json
COPY packages/gateway/package.json packages/gateway/package.json
COPY packages/console/package.json packages/console/package.json
COPY plugins/rule-fence/package.json plugins/rule-fence/package.json
COPY plugins/llm-guard/package.json plugins/llm-guard/package.json

RUN pnpm install --frozen-lockfile

# Copy workspace source trees and build console bundle + frozen RPM manifest
COPY packages packages
COPY plugins plugins
COPY scripts scripts

RUN pnpm run build:console && pnpm run generate:rpm


FROM node:24-bookworm-slim AS runtime
WORKDIR /app

# Set INSTALL_PYTHON_EXTRAS=1 at build time to include distro Pillow for image checks.
# Note: Outbound cloud HTTPS requires a Python runtime linked against OpenSSL 3.5+ with
# X25519MLKEM768; mount one and point AEGIS_PYTHON_PATH at it if enabling cloud backends.
ARG INSTALL_PYTHON_EXTRAS=0

ENV NODE_ENV=production \
    PYTHONDONTWRITEBYTECODE=1 \
    AEGIS_STATE_DIR=/var/lib/aegis-core

RUN apt-get update \
    && apt-get install -y --no-install-recommends python3 ca-certificates \
    && if [ "$INSTALL_PYTHON_EXTRAS" = "1" ]; then apt-get install -y --no-install-recommends python3-pil; fi \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd -g 10001 aegis \
    && useradd -u 10001 -g 10001 -r -m -s /usr/sbin/nologin aegis \
    && install -d -m 0700 -o 10001 -g 10001 /var/lib/aegis-core

COPY --from=builder --chown=10001:10001 /app/package.json /app/pnpm-workspace.yaml /app/rpm.json ./
COPY --from=builder --chown=10001:10001 /app/node_modules ./node_modules
COPY --from=builder --chown=10001:10001 /app/packages ./packages
COPY --from=builder --chown=10001:10001 /app/plugins ./plugins
COPY --from=builder --chown=10001:10001 /app/scripts ./scripts

USER aegis

EXPOSE 18800

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
  CMD ["node", "-e", "fetch('http://127.0.0.1:18800/health').then((r)=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"]

CMD ["node", "scripts/aegis-cli.mjs", "start", "--state-dir", "/var/lib/aegis-core", "--gateway-host", "0.0.0.0", "--no-console", "--require-frozen-rpm"]
