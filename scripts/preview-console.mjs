#!/usr/bin/env node
// SPDX-License-Identifier: AGPL-3.0-only
// Zero-init ephemeral loopback preview launcher (Gateway + Console + Rule-Fence + LLM-Guard).
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { DEFAULT_ALERT_CONFIG, DEFAULT_FENCE_CONFIG, DEFAULT_MODERATION_CONFIG } from '@aegis-core/shared';
import {
  appendSanitizedAuditLog,
  startAegisDaemon,
  writeAlertConfigSync,
  writeFenceConfigSync,
  writeModerationConfigSync,
} from '@aegis-core/gateway';

const ROOT_DIR = path.resolve(import.meta.dirname, '..');

function parseArg(flag, fallback) {
  const idx = process.argv.indexOf(flag);
  if (idx < 0 || !process.argv[idx + 1]) return fallback;
  return process.argv[idx + 1];
}

function parsePort(flag, fallback) {
  const raw = parseArg(flag, null);
  if (raw === null) return fallback;
  const n = Number(raw);
  if (!Number.isInteger(n) || n < 0 || n > 65535) {
    throw new Error(`Invalid port for ${flag}: ${raw}`);
  }
  return n;
}

async function main() {
  const consolePort = parsePort('--port', 18897);
  const gatewayPort = parsePort('--gateway-port', 18800);
  const host = parseArg('--host', '127.0.0.1');

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'aegis-core-preview-'));
  let daemon = null;
  try {
    try { fs.chmodSync(tmpDir, 0o700); } catch {}

    writeModerationConfigSync(tmpDir, DEFAULT_MODERATION_CONFIG, { requirePrivateState: true });
    writeFenceConfigSync(tmpDir, DEFAULT_FENCE_CONFIG, { requirePrivateState: true });
    writeAlertConfigSync(tmpDir, DEFAULT_ALERT_CONFIG, { requirePrivateState: true });
    appendSanitizedAuditLog(tmpDir, 'preview_boot', {
      mode: 'local-only',
      stage1: 'rule-fence',
      stage2: 'llm-guard',
    });

    daemon = await startAegisDaemon({
      rootDir: ROOT_DIR,
      stateDir: tmpDir,
      requirePrivateState: true,
      gatewayHost: host,
      gatewayPort,
      enableGatewayHttp: true,
      allowUnauthenticatedLoopback: true,
      enableRuleFence: true,
      enableLlmGuard: true,
      consoleConfig: {
        host,
        port: consolePort,
        previewAutoSession: true,
      },
    });
  } catch (err) {
    try { await daemon?.stop?.(); } catch {}
    try { fs.rmSync(tmpDir, { recursive: true, force: true }); } catch {}
    throw err;
  }

  const payload = {
    ok: true,
    mode: 'preview',
    ephemeralStateDir: tmpDir,
    consoleUrl: daemon.consoleService?.url || null,
    gatewayUrl: daemon.gatewayServer?.url || null,
    endpoints: {
      health: `${daemon.gatewayServer?.url}/health`,
      alerts: `${daemon.gatewayServer?.url}/v1/alerts`,
      inspect: `${daemon.gatewayServer?.url}/v1/inspect`,
      inspectStream: `${daemon.gatewayServer?.url}/v1/inspect/stream`,
      moderations: `${daemon.gatewayServer?.url}/v1/moderations`,
      chatCompletions: `${daemon.gatewayServer?.url}/v1/chat/completions`,
    },
  };
  console.log(JSON.stringify(payload, null, 2));

  let shuttingDown = false;
  const shutdown = async () => {
    if (shuttingDown) return;
    shuttingDown = true;
    try { await daemon.stop(); } catch {}
    try { fs.rmSync(tmpDir, { recursive: true, force: true }); } catch {}
    process.exit(0);
  };
  process.on('SIGINT', () => { void shutdown(); });
  process.on('SIGTERM', () => { void shutdown(); });
}

main().catch(err => {
  console.error(err?.message || err);
  process.exitCode = 1;
});
