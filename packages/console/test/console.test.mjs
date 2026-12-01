// SPDX-License-Identifier: AGPL-3.0-only
import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import {
  DEFAULT_ALERT_CONFIG,
  DEFAULT_FENCE_CONFIG,
  DEFAULT_MODERATION_CONFIG,
  validateAlertConfig,
  validateFenceConfig,
  validateModerationConfig,
} from '@aegis-core/shared';
import { issueSetupTicketSync, startUnifiedConsole } from '../src/index.mjs';

function makeTempStateDir(prefix = 'aegis-core-console-') {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  if (process.platform !== 'win32') fs.chmodSync(dir, 0o700);
  return dir;
}

function parseSetCookies(headers) {
  const raw = headers.getSetCookie ? headers.getSetCookie() : [];
  const jar = new Map();
  for (const line of raw) {
    const first = line.split(';')[0];
    const eq = first.indexOf('=');
    if (eq > 0) jar.set(first.slice(0, eq).trim(), first.slice(eq + 1).trim());
  }
  return jar;
}

function mergeCookies(jar, nextHeaders) {
  for (const [k, v] of parseSetCookies(nextHeaders)) {
    if (!v) jar.delete(k);
    else jar.set(k, v);
  }
  return [...jar.entries()].map(([k, v]) => `${k}=${v}`).join('; ');
}

function rawHttpGet({ host = '127.0.0.1', port, path: reqPath = '/', headers = {} }) {
  return new Promise((resolve, reject) => {
    const req = http.request({ host, port, path: reqPath, method: 'GET', headers }, res => {
      const chunks = [];
      res.on('data', c => chunks.push(c));
      res.on('end', () => resolve({ status: res.statusCode, body: Buffer.concat(chunks).toString('utf8') }));
    });
    req.on('error', reject);
    req.end();
  });
}

test('Console enforces Host, CSRF, setup ticket, strong password auth, and write-only secrets', async () => {
  const stateDir = makeTempStateDir();
  let modConfig = DEFAULT_MODERATION_CONFIG;
  let fenceConfig = DEFAULT_FENCE_CONFIG;
  let alertConfig = DEFAULT_ALERT_CONFIG;
  const deliveries = [];
  const secretsMem = new Map();

  const consoleSvc = await startUnifiedConsole({
    host: '127.0.0.1',
    port: 0,
    stateDir,
    requirePrivateState: true,
    readModerationConfig: () => modConfig,
    writeModerationConfig: raw => { modConfig = validateModerationConfig(raw); return modConfig; },
    readFenceConfig: () => fenceConfig,
    writeFenceConfig: raw => { fenceConfig = validateFenceConfig(raw); return fenceConfig; },
    readAlertConfig: () => alertConfig,
    writeAlertConfig: raw => { alertConfig = validateAlertConfig(raw); return alertConfig; },
    getAlertDeliveries: () => deliveries,
    sendTestAlert: async ({ targetId }) => {
      const entry = { ok: true, targetId, targetKind: 'webhook', status: 'sent', httpStatus: 200, latencyMs: 12, createdAt: Date.now() };
      deliveries.unshift(entry);
      return entry;
    },
    getPluginSecretsAdmin: () => ({
      listUnitsMeta: () => [...secretsMem.entries()].map(([unitId, map]) => ({
        unitId,
        keys: [...map.keys()].sort(),
        updatedAt: new Date().toISOString(),
      })),
      setSecrets: (unitId, entries) => {
        const cur = secretsMem.get(unitId) || new Map();
        for (const [k, v] of Object.entries(entries)) cur.set(k, v);
        secretsMem.set(unitId, cur);
        return { unitId, keys: [...cur.keys()].sort(), updatedAt: new Date().toISOString() };
      },
      deleteSecret: (unitId, key) => {
        const cur = secretsMem.get(unitId) || new Map();
        const deleted = cur.delete(key);
        return { deleted, meta: { unitId, keys: [...cur.keys()].sort(), updatedAt: new Date().toISOString() } };
      },
    }),
    getDispatch: () => ({
      getTelemetry: () => ({ totalRequests: 3, allowed: 2, blocked: 1, redacted: 0, escalated: 0, streamSessions: 0, recent: [] }),
      inspect: async ({ text }) => ({
        decision: text.includes('BAD') ? 'block' : 'allow',
        score: text.includes('BAD') ? 0.99 : 0.01,
        ruleId: text.includes('BAD') ? 'TEST-BLOCK' : null,
        categories: text.includes('BAD') ? ['test'] : [],
      }),
    }),
  });

  try {
    const base = consoleSvc.url;
    const jar = new Map();

    // 1. Untrusted Host header rejected (DNS rebinding guard)
    const badHost = await rawHttpGet({ port: consoleSvc.port, path: '/api/auth/state', headers: { Host: 'evil.example:18897' } });
    assert.equal(badHost.status, 403);

    // 2. Unauthenticated /api/status rejected
    const unauth = await fetch(`${base}/api/status`);
    assert.equal(unauth.status, 401);

    // 3. Get initial CSRF & pre-auth cookie
    const authInitRes = await fetch(`${base}/api/auth/state`);
    assert.equal(authInitRes.status, 200);
    let cookieHeader = mergeCookies(jar, authInitRes.headers);
    const authInit = await authInitRes.json();
    assert.equal(authInit.authenticated, false);
    assert.equal(authInit.initialized, false);
    let csrfToken = authInit.csrfToken;
    assert.ok(csrfToken);

    // 4. Missing CSRF rejected
    const noCsrf = await fetch(`${base}/api/auth/setup/password`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: base, Cookie: cookieHeader },
      body: JSON.stringify({ setupToken: 'x', password: 'Strong!Password#9876' }),
    });
    assert.equal(noCsrf.status, 403);

    // 5. Issue CLI setup ticket & initialize strong password
    const ticket = issueSetupTicketSync(stateDir, { requirePrivateState: true });
    const setupRes = await fetch(`${base}/api/auth/setup/password`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Origin: base,
        Cookie: cookieHeader,
        'X-Aegis-CSRF': csrfToken,
      },
      body: JSON.stringify({ setupToken: ticket.setupToken, password: 'V3ry#Strong!AegisKey99' }),
    });
    assert.equal(setupRes.status, 200);
    cookieHeader = mergeCookies(jar, setupRes.headers);
    const setupBody = await setupRes.json();
    assert.equal(setupBody.ok, true);
    csrfToken = setupBody.csrfToken;
    const tabToken = setupBody.tabToken;
    assert.ok(tabToken);

    // 6. Authenticated GET /api/status requires tab token in default tab persistence mode
    const noTabRes = await fetch(`${base}/api/status`, { headers: { Cookie: cookieHeader } });
    assert.equal(noTabRes.status, 401);

    const statusRes = await fetch(`${base}/api/status`, {
      headers: { Cookie: cookieHeader, 'X-Aegis-Tab-Auth': tabToken },
    });
    assert.equal(statusRes.status, 200);
    const statusJson = await statusRes.json();
    assert.equal(statusJson.gateway.telemetry.totalRequests, 3);

    // 7. Playground inspect works
    const pgRes = await fetch(`${base}/api/playground/inspect`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Origin: base,
        Cookie: cookieHeader,
        'X-Aegis-CSRF': csrfToken,
        'X-Aegis-Tab-Auth': tabToken,
      },
      body: JSON.stringify({ stage: 'input', text: 'BAD payload' }),
    });
    assert.equal(pgRes.status, 200);
    const pgJson = await pgRes.json();
    assert.equal(pgJson.result.decision, 'block');

    // 8. Write-only Plugin Secrets Vault never returns plaintext
    const secretSave = await fetch(`${base}/api/plugin-secrets/save`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Origin: base,
        Cookie: cookieHeader,
        'X-Aegis-CSRF': csrfToken,
        'X-Aegis-Tab-Auth': tabToken,
      },
      body: JSON.stringify({ unitId: 'llm-guard', secrets: { OPENAI_API_KEY: 'sk-super-secret-value-999' } }),
    });
    assert.equal(secretSave.status, 200);
    const saveText = await secretSave.text();
    assert.ok(!saveText.includes('sk-super-secret-value-999'));

    const secretMeta = await fetch(`${base}/api/plugin-secrets/meta`, {
      headers: { Cookie: cookieHeader, 'X-Aegis-Tab-Auth': tabToken },
    });
    assert.equal(secretMeta.status, 200);
    const metaText = await secretMeta.text();
    assert.ok(metaText.includes('OPENAI_API_KEY'));
    assert.ok(!metaText.includes('sk-super-secret-value-999'));

    // 9. Alert rules config save, test-fire, and deliveries list
    const alertSave = await fetch(`${base}/api/alerts/config`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Origin: base,
        Cookie: cookieHeader,
        'X-Aegis-CSRF': csrfToken,
        'X-Aegis-Tab-Auth': tabToken,
      },
      body: JSON.stringify({
        config: {
          enabled: true,
          globalRule: { threshold: 5, windowSeconds: 180, cooldownSeconds: 60 },
          channelRules: [{ id: 'ch-1', channelId: 'prod-bot', threshold: 2, windowSeconds: 60 }],
          targets: [{ id: 'ops', name: 'Ops Hook', kind: 'webhook', url: 'https://hooks.example.com/aegis' }],
        },
      }),
    });
    assert.equal(alertSave.status, 200);
    const alertSaveJson = await alertSave.json();
    assert.equal(alertSaveJson.config.globalRule.windowSeconds, 180);
    assert.equal(alertSaveJson.config.channelRules[0].channelId, 'prod-bot');

    const alertTest = await fetch(`${base}/api/alerts/test`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Origin: base,
        Cookie: cookieHeader,
        'X-Aegis-CSRF': csrfToken,
        'X-Aegis-Tab-Auth': tabToken,
      },
      body: JSON.stringify({ targetId: 'ops' }),
    });
    assert.equal(alertTest.status, 200);
    const alertTestJson = await alertTest.json();
    assert.equal(alertTestJson.result.ok, true);

    const delivRes = await fetch(`${base}/api/alerts/deliveries`, {
      headers: { Cookie: cookieHeader, 'X-Aegis-Tab-Auth': tabToken },
    });
    assert.equal(delivRes.status, 200);
    const delivJson = await delivRes.json();
    assert.equal(delivJson.deliveries.length, 1);
  } finally {
    await consoleSvc.close();
    fs.rmSync(stateDir, { recursive: true, force: true });
  }
});

test('Console previewAutoSession automatically enters loopback preview mode when uninitialized', async () => {
  const stateDir = makeTempStateDir('aegis-core-preview-test-');
  const consoleSvc = await startUnifiedConsole({
    host: '127.0.0.1',
    port: 0,
    stateDir,
    requirePrivateState: true,
    previewAutoSession: true,
  });

  try {
    const res = await fetch(`${consoleSvc.url}/api/auth/state`);
    assert.equal(res.status, 200);
    const body = await res.json();
    assert.equal(body.authenticated, true);
    assert.equal(body.previewMode, true);
    assert.ok(body.tabToken);
    assert.ok(body.csrfToken);
  } finally {
    await consoleSvc.close();
    fs.rmSync(stateDir, { recursive: true, force: true });
  }
});
