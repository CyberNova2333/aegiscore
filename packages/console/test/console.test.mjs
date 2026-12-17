// SPDX-License-Identifier: AGPL-3.0-only
import assert from 'node:assert/strict';
import crypto, { generateKeyPairSync } from 'node:crypto';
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
import {
  createControlChannel,
  hashStrongPasswordAsync,
  issueSetupTicketSync,
  readWebUiAuthSync,
  setStrongPasswordAsync,
  startUnifiedConsole,
  verifyStrongPasswordAsync,
} from '../src/index.mjs';
import { enrollPasskeySync } from '../src/webui-auth.mjs';
import { redactErrorText } from '../src/http-security.mjs';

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
    writeFenceConfig: async raw => { fenceConfig = validateFenceConfig(raw); return fenceConfig; },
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

    // 10. Fence config endpoint rejects ReDoS patterns without overwriting saved config and accepts safe regexes
    const safeFenceRes = await fetch(`${base}/api/fence/config`, {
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
          forbiddenPatterns: ['^safe-[0-9]+$'],
        },
      }),
    });
    assert.equal(safeFenceRes.status, 200);
    const safeFenceJson = await safeFenceRes.json();
    assert.deepEqual(safeFenceJson.config.forbiddenPatterns, ['^safe-[0-9]+$']);

    const badFenceRes = await fetch(`${base}/api/fence/config`, {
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
          forbiddenPatterns: ['(a+)+'],
        },
      }),
    });
    assert.equal(badFenceRes.status, 400);
    const curFenceRes = await fetch(`${base}/api/fence/config`, {
      headers: { Cookie: cookieHeader, 'X-Aegis-Tab-Auth': tabToken },
    });
    assert.equal(curFenceRes.status, 200);
    const curFenceJson = await curFenceRes.json();
    assert.deepEqual(curFenceJson.config.forbiddenPatterns, ['^safe-[0-9]+$']);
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
    const cookieHeader = mergeCookies(new Map(), res.headers);
    const body = await res.json();
    assert.equal(body.authenticated, true);
    assert.equal(body.previewMode, true);
    assert.ok(body.tabToken);
    assert.ok(body.csrfToken);

    // Preview session MUST NOT bypass setup ticket to configure password or PassKey
    const setupPassRes = await fetch(`${consoleSvc.url}/api/auth/setup/password`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Origin: consoleSvc.url,
        Cookie: cookieHeader,
        'X-Aegis-CSRF': body.csrfToken,
        'X-Aegis-Tab-Auth': body.tabToken,
      },
      body: JSON.stringify({ password: 'V3ry#Strong!AegisKey99' }),
    });
    assert.equal(setupPassRes.status, 401);

    const setupPkRes = await fetch(`${consoleSvc.url}/api/auth/setup/passkey/options`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Origin: consoleSvc.url,
        Cookie: cookieHeader,
        'X-Aegis-CSRF': body.csrfToken,
        'X-Aegis-Tab-Auth': body.tabToken,
      },
      body: JSON.stringify({}),
    });
    assert.equal(setupPkRes.status, 401);
  } finally {
    await consoleSvc.close();
    fs.rmSync(stateDir, { recursive: true, force: true });
  }
});

test('Console enforces PassKey setup rate-limit, rotates session on /api/auth/settings, guards SSE headersSent, validates playground, and recovers invalid fence config', async () => {
  const stateDir = makeTempStateDir('aegis-core-console-sec-');
  const playgroundCalls = [];
  let failPanels = false;
  let fenceReadMode = 'broken';
  let fenceWriteError = null;

  const consoleSvc = await startUnifiedConsole({
    host: '127.0.0.1',
    port: 0,
    stateDir,
    requirePrivateState: true,
    staticPanels: [
      {
        id: 'flaky-panel',
        title: 'Flaky Panel',
        category: 'security',
        getSnapshot: () => {
          if (failPanels) throw new Error('Simulated panel crash');
          return { status: 'ok', summary: [{ label: 'State', value: 'ok', tone: 'ok' }] };
        },
      },
    ],
    readFenceConfig: () => {
      if (fenceReadMode === 'broken') {
        return {
          config: { ...DEFAULT_FENCE_CONFIG, forbiddenPatterns: ['(a+)+$'] },
          validationError: 'Unsafe regex pattern (a+)+$',
        };
      }
      return DEFAULT_FENCE_CONFIG;
    },
    writeFenceConfig: async raw => {
      if (fenceWriteError) throw fenceWriteError;
      return validateFenceConfig(raw);
    },
    getDispatch: () => ({
      getTelemetry: () => ({ totalRequests: 0, allowed: 0, blocked: 0, redacted: 0, escalated: 0, streamSessions: 0, recent: [] }),
      inspect: async req => {
        playgroundCalls.push({ kind: 'single', ...req });
        return { decision: 'allow', verdict: { decision: 'allow' } };
      },
      inspectStream: async req => {
        playgroundCalls.push({ kind: 'stream', ...req });
        return { blocked: false, decision: 'allow', releaseChunks: [] };
      },
    }),
  });

  try {
    const base = consoleSvc.url;
    const jar = new Map();
    const initRes = await fetch(`${base}/api/auth/state`);
    let cookieHeader = mergeCookies(jar, initRes.headers);
    const initData = await initRes.json();
    let csrfToken = initData.csrfToken;

    // 1. PassKey setup options enforces rate limit (429 after 5 failures)
    for (let i = 0; i < 5; i++) {
      const failRes = await fetch(`${base}/api/auth/setup/passkey/options`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Origin: base, Cookie: cookieHeader, 'X-Aegis-CSRF': csrfToken },
        body: JSON.stringify({ setupToken: 'wrong-token' }),
      });
      assert.equal(failRes.status, 401);
    }
    const lockedRes = await fetch(`${base}/api/auth/setup/passkey/options`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: base, Cookie: cookieHeader, 'X-Aegis-CSRF': csrfToken },
      body: JSON.stringify({ setupToken: 'wrong-token' }),
    });
    assert.equal(lockedRes.status, 429);
    const lockedVerify = await fetch(`${base}/api/auth/setup/passkey/verify`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: base, Cookie: cookieHeader, 'X-Aegis-CSRF': csrfToken },
      body: JSON.stringify({ setupToken: 'wrong-token' }),
    });
    assert.equal(lockedVerify.status, 429);
  } finally {
    await consoleSvc.close();
  }

  // Fresh console instance (clears lockout state) for authenticated flow tests
  const consoleSvc2 = await startUnifiedConsole({
    host: '127.0.0.1',
    port: 0,
    stateDir,
    requirePrivateState: true,
    readFenceConfig: () => ({
      config: { ...DEFAULT_FENCE_CONFIG, forbiddenPatterns: ['(a+)+$'] },
      validationError: 'Unsafe regex pattern (a+)+$',
    }),
    writeFenceConfig: async raw => {
      if (fenceWriteError) throw fenceWriteError;
      return validateFenceConfig(raw);
    },
    getDispatch: () => ({
      getTelemetry: () => {
        if (failPanels) throw new Error('Simulated SSE telemetry failure');
        return { totalRequests: 1, allowed: 1, blocked: 0, redacted: 0, escalated: 0, streamSessions: 0, recent: [] };
      },
      inspect: async req => {
        playgroundCalls.push({ kind: 'single', ...req });
        return { decision: 'allow', verdict: { decision: 'allow' } };
      },
      inspectStream: async req => {
        playgroundCalls.push({ kind: 'stream', ...req });
        return { blocked: false, decision: 'allow', releaseChunks: [] };
      },
    }),
  });

  try {
    const base = consoleSvc2.url;
    const jar = new Map();
    const initRes = await fetch(`${base}/api/auth/state`);
    let cookieHeader = mergeCookies(jar, initRes.headers);
    let csrfToken = (await initRes.json()).csrfToken;

    const ticket = issueSetupTicketSync(stateDir, { requirePrivateState: true });
    const setupRes = await fetch(`${base}/api/auth/setup/password`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: base, Cookie: cookieHeader, 'X-Aegis-CSRF': csrfToken },
      body: JSON.stringify({ setupToken: ticket.setupToken, password: 'V3ry#Strong!AegisKey99' }),
    });
    assert.equal(setupRes.status, 200);
    cookieHeader = mergeCookies(jar, setupRes.headers);
    const setupBody = await setupRes.json();
    csrfToken = setupBody.csrfToken;
    let tabToken = setupBody.tabToken;

    // 2. POST /api/auth/settings rotates session cleanly without kicking out current admin
    const settingsRes = await fetch(`${base}/api/auth/settings`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Origin: base,
        Cookie: cookieHeader,
        'X-Aegis-CSRF': csrfToken,
        'X-Aegis-Tab-Auth': tabToken,
      },
      body: JSON.stringify({ sessionPersistence: 'browser' }),
    });
    assert.equal(settingsRes.status, 200);
    cookieHeader = mergeCookies(jar, settingsRes.headers);
    const settingsBody = await settingsRes.json();
    assert.equal(settingsBody.authState.sessionPersistence, 'browser');
    assert.ok(settingsBody.csrfToken);
    assert.ok(settingsBody.tabToken);
    csrfToken = settingsBody.csrfToken;
    tabToken = settingsBody.tabToken;

    // Immediate subsequent request succeeds (and works without tabToken in browser persistence mode)
    const afterSwitchRes = await fetch(`${base}/api/status`, { headers: { Cookie: cookieHeader } });
    assert.equal(afterSwitchRes.status, 200);

    // 3. GET /api/fence/config returns 200 recovery draft + validationError; POST preserves 503
    const fenceGet = await fetch(`${base}/api/fence/config`, { headers: { Cookie: cookieHeader } });
    assert.equal(fenceGet.status, 200);
    const fenceGetJson = await fenceGet.json();
    assert.equal(fenceGetJson.ok, true);
    assert.deepEqual(fenceGetJson.config.forbiddenPatterns, ['(a+)+$']);
    assert.match(fenceGetJson.validationError, /Unsafe regex/);

    fenceWriteError = Object.assign(new Error('Rule-fence worker unavailable'), { status: 503 });
    const fence503 = await fetch(`${base}/api/fence/config`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: base, Cookie: cookieHeader, 'X-Aegis-CSRF': csrfToken },
      body: JSON.stringify({ config: { enabled: true, forbiddenPatterns: ['^ok$'] } }),
    });
    assert.equal(fence503.status, 503);
    fenceWriteError = null;

    // 4. POST /api/playground/inspect validates conversation, restricts route prefix, and sets skipAlerts: true
    const badRoute = await fetch(`${base}/api/playground/inspect`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: base, Cookie: cookieHeader, 'X-Aegis-CSRF': csrfToken },
      body: JSON.stringify({ stage: 'input', route: '/v1/chat/completions', text: 'hello' }),
    });
    assert.equal(badRoute.status, 400);

    const badConv = await fetch(`${base}/api/playground/inspect`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: base, Cookie: cookieHeader, 'X-Aegis-CSRF': csrfToken },
      body: JSON.stringify({ stage: 'input', text: 'hello', conversation: { type: 'invalid', id: 'bad id' } }),
    });
    assert.equal(badConv.status, 400);

    const okPg = await fetch(`${base}/api/playground/inspect`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: base, Cookie: cookieHeader, 'X-Aegis-CSRF': csrfToken },
      body: JSON.stringify({
        stage: 'input',
        route: '/console/playground/custom',
        text: 'hello',
        conversation: { type: 'group', id: 'room-1' },
      }),
    });
    assert.equal(okPg.status, 200);
    assert.equal(playgroundCalls[0].skipAlerts, true);
    assert.equal(playgroundCalls[0].route, '/console/playground/custom');
    assert.deepEqual(playgroundCalls[0].conversation, { type: 'group', id: 'room-1' });

    const okPgStream = await fetch(`${base}/api/playground/inspect`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: base, Cookie: cookieHeader, 'X-Aegis-CSRF': csrfToken },
      body: JSON.stringify({
        streaming: true,
        chunks: [
          'a',
          {
            type: 'text',
            text: 'b',
            blocked: true,
            heldBack: true,
            releaseChunks: [],
            redacted: true,
            rule: 'SPOOFED',
            verdict: { decision: 'redact', ruleId: 'FAKE' },
          },
        ],
      }),
    });
    assert.equal(okPgStream.status, 200);
    assert.equal(playgroundCalls[1].skipAlerts, true);
    assert.deepEqual(playgroundCalls[1].chunks, [
      { type: 'text', text: 'a' },
      { type: 'text', text: 'b' },
    ]);

    const badPgChunk = await fetch(`${base}/api/playground/inspect`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: base, Cookie: cookieHeader, 'X-Aegis-CSRF': csrfToken },
      body: JSON.stringify({ streaming: true, chunks: [123] }),
    });
    assert.equal(badPgChunk.status, 400);

    const pgOutputMedia = await fetch(`${base}/api/playground/inspect`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: base, Cookie: cookieHeader, 'X-Aegis-CSRF': csrfToken },
      body: JSON.stringify({
        stage: 'output',
        text: 'OUT_TEXT',
        payload: { harmless: true },
        modalityPackets: [{ modality: 'image', refKind: 'inline', mimeType: 'image/svg+xml', inlineData: 'PHN2Zy8+' }],
      }),
    });
    assert.equal(pgOutputMedia.status, 200);
    const lastPg = playgroundCalls[playgroundCalls.length - 1];
    assert.equal(lastPg.stage, 'output');
    assert.ok(lastPg.modalityPackets.some(p => p.modality === 'image' && p.mimeType === 'image/svg+xml'));
    assert.ok(lastPg.modalityPackets.some(p => p.modality === 'text' && p.inlineData === 'OUT_TEXT'));

    // 5. GET /api/events error AFTER writeHead(200) must not crash process with ERR_HTTP_HEADERS_SENT
    failPanels = true;
    await fetch(`${base}/api/events`, { headers: { Cookie: cookieHeader } }).then(r => r.text()).catch(() => {});
    failPanels = false;
    const stillAlive = await fetch(`${base}/api/auth/state`, { headers: { Cookie: cookieHeader } });
    assert.equal(stillAlive.status, 200);

    // 6. Async scrypt helpers, private state permission enforcement on webui-auth.json, and URL redaction
    const hash = await hashStrongPasswordAsync('V3ry#Strong!AegisKey99');
    assert.equal(await verifyStrongPasswordAsync('V3ry#Strong!AegisKey99', hash), true);
    assert.equal(await verifyStrongPasswordAsync('Wrong#Password!99999', hash), false);

    const redacted = redactErrorText('POST https://oapi.dingtalk.com/robot/send?access_token=abc&key=def&sign=ghi&secret=jkl');
    assert.ok(!redacted.includes('=abc') && !redacted.includes('=def') && !redacted.includes('=ghi') && !redacted.includes('=jkl'));

    if (process.platform !== 'win32') {
      const authFile = path.join(stateDir, 'webui-auth.json');
      fs.chmodSync(authFile, 0o644);
      const badModeRec = readWebUiAuthSync(stateDir, { requirePrivateState: true });
      assert.ok(badModeRec.error && /0600/.test(badModeRec.error), '0644 webui-auth.json must be rejected under requirePrivateState');
      fs.chmodSync(authFile, 0o600);
      const okModeRec = readWebUiAuthSync(stateDir, { requirePrivateState: true });
      assert.equal(okModeRec.error, null);
    }
  } finally {
    await consoleSvc2.close();
    fs.rmSync(stateDir, { recursive: true, force: true });
  }
});

test('Console prevents async scrypt TOCTOU races, bounds concurrent scrypt attempts, rolls back control.sock on bind failure, and checks stateDir permissions on cache hit', async () => {
  const stateDir = makeTempStateDir('aegis-core-console-r2-');
  const consoleSvc = await startUnifiedConsole({
    host: '127.0.0.1',
    port: 0,
    stateDir,
    requirePrivateState: true,
  });

  try {
    const base = consoleSvc.url;
    const jar = new Map();
    const initRes = await fetch(`${base}/api/auth/state`);
    let cookieHeader = mergeCookies(jar, initRes.headers);
    let csrfToken = (await initRes.json()).csrfToken;

    // 1. Concurrent POST /api/auth/setup/password with the SAME single-use setupToken: exactly one succeeds
    const ticket = issueSetupTicketSync(stateDir, { requirePrivateState: true });
    const reqInit = {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: base, Cookie: cookieHeader, 'X-Aegis-CSRF': csrfToken },
      body: JSON.stringify({ setupToken: ticket.setupToken, password: 'V3ry#Strong!AegisKey99' }),
    };
    const [r1, r2] = await Promise.all([
      fetch(`${base}/api/auth/setup/password`, reqInit),
      fetch(`${base}/api/auth/setup/password`, reqInit),
    ]);
    const statuses = [r1.status, r2.status].sort((a, b) => a - b);
    assert.equal(statuses[0], 200, 'First setup request must succeed');
    assert.ok([401, 409].includes(statuses[1]), `Second concurrent setup with same ticket must fail, got ${statuses[1]}`);

    // 2. Concurrent POST /api/auth/login/password burst hits in-flight scrypt concurrency limit (429)
    const freshInit = await fetch(`${base}/api/auth/state`);
    const loginJar = new Map();
    const loginCookie = mergeCookies(loginJar, freshInit.headers);
    const loginCsrf = (await freshInit.json()).csrfToken;
    const loginReq = {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: base, Cookie: loginCookie, 'X-Aegis-CSRF': loginCsrf },
      body: JSON.stringify({ password: 'Wrong#Password!Attempt1' }),
    };
    const burst = await Promise.all(Array.from({ length: 6 }, () => fetch(`${base}/api/auth/login/password`, loginReq)));
    const burstStatuses = burst.map(r => r.status);
    assert.ok(burstStatuses.includes(429), `Burst of concurrent scrypt logins must trigger 429, got ${burstStatuses.join(',')}`);

    // 3. Direct TOCTOU check: enrolling a PassKey while setStrongPasswordAsync awaits scrypt must abort password write (409) without wiping PassKey
    const raceDir = makeTempStateDir('aegis-core-console-race-');
    try {
      const raceTicket = issueSetupTicketSync(raceDir, { requirePrivateState: true });
      const pwPromise = setStrongPasswordAsync(raceDir, {
        password: 'V3ry#Strong!AegisKey99',
        setupToken: raceTicket.setupToken,
        requirePrivateState: true,
      });
      // Immediately enroll PassKey on the same tick while pwPromise is awaiting async scrypt
      enrollPasskeySync(raceDir, {
        credential: {
          credentialId: 'pk-race-cred-1',
          alg: -49,
          publicKeyPem: generateKeyPairSync('ml-dsa-65').publicKey.export({ type: 'spki', format: 'pem' }),
          signCount: 1,
          transports: ['internal'],
        },
        label: 'Race PassKey',
        requirePrivateState: true,
      });
      await assert.rejects(pwPromise, err => err && err.status === 409);
      const afterRace = readWebUiAuthSync(raceDir, { requirePrivateState: true });
      assert.equal(afterRace.requirePasskey, true);
      assert.equal(afterRace.passkeys.length, 1);
      assert.equal(afterRace.passkeys[0].id, 'pk-race-cred-1');

      // 4. Stat cache invalidates immediately when stateDir permissions are relaxed to 0755
      if (process.platform !== 'win32') {
        assert.equal(readWebUiAuthSync(raceDir, { requirePrivateState: true }).error, null);
        fs.chmodSync(raceDir, 0o755);
        const relaxed = readWebUiAuthSync(raceDir, { requirePrivateState: true });
        assert.ok(relaxed.error && /0700/.test(relaxed.error), 'Relaxing stateDir to 0755 must invalidate cache and fail');
        fs.chmodSync(raceDir, 0o700);
      }
    } finally {
      fs.rmSync(raceDir, { recursive: true, force: true });
    }

    // 5. startUnifiedConsole rolls back control.sock on port bind failure (EADDRINUSE) and closes socket on external controlChannel
    if (process.platform !== 'win32') {
      const conflictDir = makeTempStateDir('aegis-core-sock-rb-');
      try {
        const extChan = createControlChannel();
        const sockPath = path.join(conflictDir, 'control.sock');
        await assert.rejects(startUnifiedConsole({
          host: '127.0.0.1',
          port: consoleSvc.port, // occupied!
          stateDir: conflictDir,
          requirePrivateState: true,
          controlChannel: extChan,
          controlSocketPath: sockPath,
        }));
        assert.equal(fs.existsSync(sockPath), false, 'control.sock must be cleaned up when HTTP bind fails');
        assert.equal(extChan.getSocketPath(), null);
      } finally {
        fs.rmSync(conflictDir, { recursive: true, force: true });
      }

      const extDir = makeTempStateDir('aegis-core-sock-ext-');
      try {
        const extChan = createControlChannel();
        const sockPath = path.join(extDir, 'control.sock');
        const extSvc = await startUnifiedConsole({
          host: '127.0.0.1',
          port: 0,
          stateDir: extDir,
          requirePrivateState: true,
          controlChannel: extChan,
          controlSocketPath: sockPath,
        });
        assert.equal(fs.existsSync(sockPath), true);
        await extSvc.close();
        assert.equal(fs.existsSync(sockPath), false, 'close() must clean up control.sock started by startUnifiedConsole');
      } finally {
        fs.rmSync(extDir, { recursive: true, force: true });
      }
    }
  } finally {
    await consoleSvc.close();
    fs.rmSync(stateDir, { recursive: true, force: true });
  }
});


test('Console authentication preserves admission budgets and authorization versions across asynchronous work', async () => {
  const stateDir = makeTempStateDir('aegis-core-console-admission-');
  const initialPassword = 'V3ry#Strong!AegisKey99';
  const ticket = issueSetupTicketSync(stateDir, { requirePrivateState: true });
  await setStrongPasswordAsync(stateDir, { password: initialPassword, setupToken: ticket.setupToken });
  const svc = await startUnifiedConsole({ host: '127.0.0.1', port: 0, stateDir, requirePrivateState: true });
  const openRequests = [];
  try {
    const jar = new Map();
    const init = await fetch(svc.url + '/api/auth/state');
    const cookie = mergeCookies(jar, init.headers);
    const csrf = (await init.json()).csrfToken;
    const headers = { 'Content-Type': 'application/json', Origin: svc.url, Cookie: cookie, 'X-Aegis-CSRF': csrf };
    const login = await fetch(svc.url + '/api/auth/login/password', {
      method: 'POST', headers, body: JSON.stringify({ password: initialPassword }),
    });
    assert.equal(login.status, 200);
    const loggedIn = await login.json();
    const authCookie = mergeCookies(jar, login.headers);
    const authHeaders = {
      ...headers, Cookie: authCookie, 'X-Aegis-CSRF': loggedIn.csrfToken, 'X-Aegis-Tab-Auth': loggedIn.tabToken,
    };
    const candidates = ['F1rst#Rotation!Key299', 'N3xt#Rotation!Key399'];
    const rotations = await Promise.all(candidates.map(password => fetch(svc.url + '/api/auth/setup/password', {
      method: 'POST', headers: authHeaders, body: JSON.stringify({ password }),
    })));
    const winner = rotations.findIndex(r => r.status === 200);
    assert.notEqual(winner, -1);
    assert.equal(rotations.filter(r => r.status === 200).length, 1);
    assert.ok([401, 409].includes(rotations[1 - winner].status));
    const record = readWebUiAuthSync(stateDir);
    assert.equal(await verifyStrongPasswordAsync(candidates[winner], record.passwordHash), true);
    assert.equal(await verifyStrongPasswordAsync(candidates[1 - winner], record.passwordHash), false);
    const winnerBody = await rotations[winner].json();
    const winnerJar = new Map();
    const winnerCookie = mergeCookies(winnerJar, rotations[winner].headers);
    const current = await fetch(svc.url + '/api/auth/state', {
      headers: { Cookie: winnerCookie, 'X-Aegis-Tab-Auth': winnerBody.tabToken },
    });
    assert.equal((await current.json()).authenticated, true);

    const pre = await fetch(svc.url + '/api/auth/state');
    const preJar = new Map();
    const preCookie = mergeCookies(preJar, pre.headers);
    const preCsrf = (await pre.json()).csrfToken;
    const admissionHeaders = { 'Content-Type': 'application/json', Origin: svc.url, Cookie: preCookie, 'X-Aegis-CSRF': preCsrf };
    function pendingRequest(route, payload) {
      const raw = JSON.stringify(payload);
      let req;
      const response = new Promise((resolve, reject) => {
        req = http.request(svc.url + route, {
          method: 'POST',
          headers: { ...admissionHeaders, 'Content-Length': Buffer.byteLength(raw) },
        }, res => {
          res.resume();
          res.once('end', () => resolve(res.statusCode));
        });
        req.once('error', reject);
        req.setTimeout(3000, () => req.destroy(new Error('Admission regression request timed out.')));
        req.write(raw.slice(0, 1));
      });
      const pending = { req, response, finish() { req.end(raw.slice(1)); } };
      openRequests.push(pending);
      return pending;
    }
    const passwordRequests = Array.from({ length: 6 }, () =>
      pendingRequest('/api/auth/login/password', { password: 'Unmatched#Fixture!2026' }));
    const passkeyRequests = [
      pendingRequest('/api/auth/passkey/login/options', {}),
      pendingRequest('/api/auth/passkey/login/verify', {}),
    ];
    await new Promise(resolve => setTimeout(resolve, 30));
    for (const item of passwordRequests.slice(0, 4)) {
      item.finish();
      assert.equal(await item.response, 401);
    }
    for (const item of passwordRequests.slice(4)) item.finish();
    assert.deepEqual((await Promise.all(passwordRequests.slice(4).map(item => item.response))).sort(), [401, 429]);
    for (const item of passkeyRequests) {
      item.finish();
      assert.equal(await item.response, 429);
    }
  } finally {
    for (const item of openRequests) item.req.destroy();
    await Promise.allSettled(openRequests.map(item => item.response));
    await svc.close();
    fs.rmSync(stateDir, { recursive: true, force: true });
  }
});

test('Console authentication attempt reservations release idempotently and preserve cooldown behavior', async () => {
  const { createConsoleSessionBroker } = await import('../src/session-broker.mjs');
  const broker = createConsoleSessionBroker();
  const originalNow = Date.now;
  let now = originalNow();
  Date.now = () => now;
  try {
    const pending = Array.from({ length: 5 }, () => broker.reserveAuthAttempt());
    assert.ok(pending.every(Boolean));
    assert.equal(broker.reserveAuthAttempt(), null);
    pending[0].finish();
    pending[0].finish({ failed: true });
    const replacement = broker.reserveAuthAttempt();
    assert.ok(replacement);
    for (const attempt of pending.slice(1)) attempt.finish({ failed: true });
    replacement.finish({ failed: true });
    assert.ok(broker.getLockoutRemainingSec() > 0);
    assert.equal(broker.reserveAuthAttempt(), null);
    now += 61_000;
    const cooldownTrial = broker.reserveAuthAttempt();
    assert.ok(cooldownTrial);
    assert.equal(broker.reserveAuthAttempt(), null);
    cooldownTrial.finish();
    broker.clearAuthFailures();
    const renewed = Array.from({ length: 5 }, () => broker.reserveAuthAttempt());
    assert.ok(renewed.every(Boolean));
    for (const attempt of renewed) attempt.finish();
  } finally {
    Date.now = originalNow;
    broker.clearAll();
  }
});

test('WebAuthn enforces ML-DSA-65 for new registrations while preserving legacy assertion verification', async () => {
  const crypto = await import('node:crypto');
  const {
    PASSKEY_ALGORITHM,
    cosePublicKeyToPem,
    decodeCbor,
    verifyAuthenticationResponse,
  } = await import('../src/webauthn.mjs');

  assert.equal(PASSKEY_ALGORITHM, -49);

  // 1. cosePublicKeyToPem accepts RFC 9964 AKP/ML-DSA-65 (kty=7, alg=-49, 1952-byte pub)
  const mlDsa = generateKeyPairSync('ml-dsa-65');
  const mlJwk = mlDsa.publicKey.export({ format: 'jwk' });
  const rawPub = Buffer.from(mlJwk.pub, 'base64url');
  assert.equal(rawPub.length, 1952);
  const mlCose = Buffer.concat([
    Buffer.from([0xa3, 0x01, 0x07, 0x03, 0x38, 0x30, 0x20, 0x59, 0x07, 0xa0]),
    rawPub,
  ]);
  const imported = cosePublicKeyToPem(decodeCbor(mlCose));
  assert.equal(imported.alg, -49);
  assert.equal(crypto.createPublicKey(imported.publicKeyPem).asymmetricKeyType, 'ml-dsa-65');

  // 2. cosePublicKeyToPem rejects legacy EC2 (-7) and wrong-length AKP keys for new enrollment
  const legacyEc2Cose = Buffer.from([0xa3, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01]);
  assert.throws(() => cosePublicKeyToPem(decodeCbor(legacyEc2Cose)), /ML-DSA-65/);
  const shortAkpCose = Buffer.concat([
    Buffer.from([0xa3, 0x01, 0x07, 0x03, 0x38, 0x30, 0x20, 0x58, 0x20]),
    Buffer.alloc(32, 1),
  ]);
  assert.throws(() => cosePublicKeyToPem(decodeCbor(shortAkpCose)), /Invalid ML-DSA-65 public key/);

  // 3. enrollPasskeySync rejects legacy algorithms (-7 / Ed25519)
  const edPair = generateKeyPairSync('ed25519');
  const edPem = edPair.publicKey.export({ type: 'spki', format: 'pem' });
  const tempDir = makeTempStateDir('aegis-webauthn-mldsa-');
  try {
    assert.throws(() => enrollPasskeySync(tempDir, {
      credential: { credentialId: 'legacy-ed', alg: -8, publicKeyPem: edPem, signCount: 0 },
    }), /ML-DSA-65/);
  } finally {
    fs.rmSync(tempDir, { recursive: true, force: true });
  }

  // 4. verifyAuthenticationResponse verifies ML-DSA-65 and legacy Ed25519 credentials, and rejects bad lengths
  const allowedOrigins = new Set(['http://localhost:18897']);
  const challenge = 'mldsa-auth-challenge-1';
  const clientDataJSON = Buffer.from(JSON.stringify({
    type: 'webauthn.get',
    challenge,
    origin: 'http://localhost:18897',
  }), 'utf8').toString('base64url');
  const rpIdHash = crypto.createHash('sha256').update('localhost').digest();
  const counterBuf = Buffer.alloc(4);
  counterBuf.writeUInt32BE(2, 0);
  const authDataBytes = Buffer.concat([rpIdHash, Buffer.from([0x05]), counterBuf]);
  const signedPayload = Buffer.concat([
    authDataBytes,
    crypto.createHash('sha256').update(Buffer.from(clientDataJSON, 'base64url')).digest(),
  ]);

  const mlSig = crypto.sign(null, signedPayload, mlDsa.privateKey);
  assert.equal(mlSig.length, 3309);
  const mlAuthRes = verifyAuthenticationResponse({
    credential: {
      response: {
        clientDataJSON,
        authenticatorData: authDataBytes.toString('base64url'),
        signature: mlSig.toString('base64url'),
      },
    },
    storedPasskey: { alg: -49, publicKeyPem: imported.publicKeyPem, signCount: 1 },
    expectedChallenge: challenge,
    allowedOrigins,
  });
  assert.equal(mlAuthRes.newSignCount, 2);

  assert.throws(() => verifyAuthenticationResponse({
    credential: {
      response: {
        clientDataJSON,
        authenticatorData: authDataBytes.toString('base64url'),
        signature: Buffer.alloc(64).toString('base64url'),
      },
    },
    storedPasskey: { alg: -49, publicKeyPem: imported.publicKeyPem, signCount: 1 },
    expectedChallenge: challenge,
    allowedOrigins,
  }), /Invalid PassKey signature length/);

  const edSig = crypto.sign(null, signedPayload, edPair.privateKey);
  const edAuthRes = verifyAuthenticationResponse({
    credential: {
      response: {
        clientDataJSON,
        authenticatorData: authDataBytes.toString('base64url'),
        signature: edSig.toString('base64url'),
      },
    },
    storedPasskey: { alg: -8, publicKeyPem: edPem, signCount: 1 },
    expectedChallenge: challenge,
    allowedOrigins,
  });
  assert.equal(edAuthRes.newSignCount, 2);
});

test('revokePasskeySync blocks last-credential lockout unless force/replacement or password exists', async () => {
  const { revokePasskeySync } = await import('../src/index.mjs');
  const dir = makeTempStateDir('aegis-revoke-pk-');
  try {
    const k1 = generateKeyPairSync('ml-dsa-65').publicKey.export({ type: 'spki', format: 'pem' });
    const k2 = generateKeyPairSync('ml-dsa-65').publicKey.export({ type: 'spki', format: 'pem' });
    enrollPasskeySync(dir, { credential: { credentialId: 'pk-1', alg: -49, publicKeyPem: k1, signCount: 0 }, label: 'Key 1' });
    // Cannot revoke the sole passkey when no strong password is set unless allowEmpty=true
    assert.throws(() => revokePasskeySync(dir, { credentialId: 'pk-1' }), /Cannot revoke the last PassKey/);

    enrollPasskeySync(dir, { credential: { credentialId: 'pk-2', alg: -49, publicKeyPem: k2, signCount: 0 }, label: 'Key 2' });
    const before = readWebUiAuthSync(dir);
    const rev1 = revokePasskeySync(dir, { credentialId: 'pk-1' });
    assert.deepEqual(rev1, { revoked: true, credentialId: 'pk-1', remainingPasskeys: 1, hasPassword: false });
    const after1 = readWebUiAuthSync(dir);
    assert.equal(after1.authVersion, before.authVersion + 1);
    assert.equal(after1.passkeys.length, 1);
    assert.equal(after1.passkeys[0].id, 'pk-2');

    // Non-existent ID throws
    assert.throws(() => revokePasskeySync(dir, { credentialId: 'missing-id' }), /not found/i);

    // Forced removal clears requirePasskey so user is not permanently locked out
    const rev2 = revokePasskeySync(dir, { credentialId: 'pk-2', allowEmpty: true });
    assert.equal(rev2.remainingPasskeys, 0);
    const after2 = readWebUiAuthSync(dir);
    assert.equal(after2.requirePasskey, false);
    assert.equal(after2.passkeys.length, 0);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('POST /api/auth/passkey/revoke guards last credential, revokes secondary key, and rotates session', async () => {
  const dir = makeTempStateDir('aegis-console-pk-revoke-');
  const pk1 = generateKeyPairSync('ml-dsa-65');
  const pk2 = generateKeyPairSync('ml-dsa-65');
  enrollPasskeySync(dir, {
    credential: {
      credentialId: 'pk-ui-1',
      alg: -49,
      publicKeyPem: pk1.publicKey.export({ type: 'spki', format: 'pem' }),
      signCount: 0,
    },
    label: 'Primary PQC',
  });

  const consoleSvc = await startUnifiedConsole({
    host: '127.0.0.1',
    port: 0,
    stateDir: dir,
    requirePrivateState: true,
  });

  try {
    const base = `http://localhost:${consoleSvc.port}`;
    const jar = new Map();
    const stateRes = await fetch(`${base}/api/auth/state`);
    let cookieHeader = mergeCookies(jar, stateRes.headers);
    let csrfToken = (await stateRes.json()).csrfToken;

    const optsRes = await fetch(`${base}/api/auth/passkey/login/options`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: base, Cookie: cookieHeader, 'X-Aegis-CSRF': csrfToken },
      body: JSON.stringify({}),
    });
    assert.equal(optsRes.status, 200);
    const opts = await optsRes.json();

    const clientDataJSON = Buffer.from(JSON.stringify({
      type: 'webauthn.get',
      challenge: opts.publicKey.challenge,
      origin: base,
    }), 'utf8').toString('base64url');
    const rpIdHash = crypto.createHash('sha256').update('localhost').digest();
    const counter = Buffer.alloc(4);
    counter.writeUInt32BE(1, 0);
    const authData = Buffer.concat([rpIdHash, Buffer.from([0x05]), counter]);
    const sigPayload = Buffer.concat([
      authData,
      crypto.createHash('sha256').update(Buffer.from(clientDataJSON, 'base64url')).digest(),
    ]);
    const signature = crypto.sign(null, sigPayload, pk1.privateKey).toString('base64url');

    const verifyRes = await fetch(`${base}/api/auth/passkey/login/verify`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: base, Cookie: cookieHeader, 'X-Aegis-CSRF': csrfToken },
      body: JSON.stringify({
        challengeId: opts.challengeId,
        credential: {
          id: 'pk-ui-1',
          response: {
            clientDataJSON,
            authenticatorData: authData.toString('base64url'),
            signature,
          },
        },
      }),
    });
    assert.equal(verifyRes.status, 200);
    cookieHeader = mergeCookies(jar, verifyRes.headers);
    const loginBody = await verifyRes.json();
    const oldCookie = cookieHeader;
    csrfToken = loginBody.csrfToken;
    let tabToken = loginBody.tabToken;

    // 1. Revoking the last PassKey is blocked (400)
    const blockedRevoke = await fetch(`${base}/api/auth/passkey/revoke`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Origin: base,
        Cookie: cookieHeader,
        'X-Aegis-CSRF': csrfToken,
        'X-Aegis-Tab-Auth': tabToken,
      },
      body: JSON.stringify({ credentialId: 'pk-ui-1' }),
    });
    assert.equal(blockedRevoke.status, 400);
    assert.match((await blockedRevoke.json()).error, /Cannot revoke the last PassKey/);

    // 2. Enroll second PassKey, revoke the first, verify session rotation & old session invalidation
    enrollPasskeySync(dir, {
      credential: {
        credentialId: 'pk-ui-2',
        alg: -49,
        publicKeyPem: pk2.publicKey.export({ type: 'spki', format: 'pem' }),
        signCount: 0,
      },
      label: 'Backup PQC',
    });

    // Re-login after enroll (enrollPasskeySync bumps authVersion)
    const reOpts = await fetch(`${base}/api/auth/passkey/login/options`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: base, Cookie: cookieHeader, 'X-Aegis-CSRF': csrfToken },
      body: JSON.stringify({}),
    }).then(r => r.json());
    const reClientData = Buffer.from(JSON.stringify({ type: 'webauthn.get', challenge: reOpts.publicKey.challenge, origin: base }), 'utf8').toString('base64url');
    const c2 = Buffer.alloc(4);
    c2.writeUInt32BE(2, 0);
    const ad2 = Buffer.concat([rpIdHash, Buffer.from([0x05]), c2]);
    const sig2 = crypto.sign(null, Buffer.concat([ad2, crypto.createHash('sha256').update(Buffer.from(reClientData, 'base64url')).digest()]), pk1.privateKey).toString('base64url');
    const reVerify = await fetch(`${base}/api/auth/passkey/login/verify`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: base, Cookie: cookieHeader, 'X-Aegis-CSRF': csrfToken },
      body: JSON.stringify({
        challengeId: reOpts.challengeId,
        credential: { id: 'pk-ui-1', response: { clientDataJSON: reClientData, authenticatorData: ad2.toString('base64url'), signature: sig2 } },
      }),
    });
    assert.equal(reVerify.status, 200);
    const staleCookieHeader = mergeCookies(jar, reVerify.headers);
    const reBody = await reVerify.json();
    const staleTabToken = reBody.tabToken;

    const okRevoke = await fetch(`${base}/api/auth/passkey/revoke`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Origin: base,
        Cookie: staleCookieHeader,
        'X-Aegis-CSRF': reBody.csrfToken,
        'X-Aegis-Tab-Auth': staleTabToken,
      },
      body: JSON.stringify({ credentialId: 'pk-ui-1' }),
    });
    assert.equal(okRevoke.status, 200);
    const nextCookieHeader = mergeCookies(jar, okRevoke.headers);
    const revJson = await okRevoke.json();
    assert.equal(revJson.ok, true);
    assert.equal(revJson.revoked, true);
    assert.equal(revJson.remainingPasskeys, 1);
    assert.equal(revJson.authState.passkeyCount, 1);
    assert.equal(revJson.authState.passkeys[0].id, 'pk-ui-2');
    assert.notEqual(revJson.tabToken, staleTabToken);

    // Stale session tokens are rejected, rotated session tokens succeed
    const staleStatus = await fetch(`${base}/api/status`, {
      headers: { Cookie: oldCookie, 'X-Aegis-Tab-Auth': tabToken },
    });
    assert.equal(staleStatus.status, 401);

    const freshStatus = await fetch(`${base}/api/status`, {
      headers: { Cookie: nextCookieHeader, 'X-Aegis-Tab-Auth': revJson.tabToken },
    });
    assert.equal(freshStatus.status, 200);
  } finally {
    await consoleSvc.close();
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('GET /api/alerts/config recovers invalid stored config and webui-auth async mutators serialize concurrent operations', async () => {
  const dir = makeTempStateDir('aegis-console-alert-lock-');
  const pkA = generateKeyPairSync('ml-dsa-65');
  const pkB = generateKeyPairSync('ml-dsa-65');
  const pkC = generateKeyPairSync('ml-dsa-65');
  const pemA = pkA.publicKey.export({ type: 'spki', format: 'pem' });
  const pemB = pkB.publicKey.export({ type: 'spki', format: 'pem' });
  const pemC = pkC.publicKey.export({ type: 'spki', format: 'pem' });
  const { enrollPasskeyAsync, revokePasskeyAsync } = await import('../src/webui-auth.mjs');

  const brokenSvc = await startUnifiedConsole({
    stateDir: dir,
    host: '127.0.0.1',
    port: 0,
    previewAutoSession: true,
    readAlertConfig: () => {
      throw new Error('alert target t1 origin is in the blockedOrigins exclusion list.');
    },
    writeAlertConfig: raw => validateAlertConfig(raw),
  });
  try {
    const pre = await fetch(`${brokenSvc.url}/api/auth/state`);
    assert.equal(pre.status, 200);
    const cookie = mergeCookies(new Map(), pre.headers);
    const preBody = await pre.json();
    const recRes = await fetch(`${brokenSvc.url}/api/alerts/config`, {
      headers: { Cookie: cookie, 'X-Aegis-Tab-Auth': preBody.tabToken },
    });
    assert.equal(recRes.status, 200);
    const recBody = await recRes.json();
    assert.equal(recBody.ok, true);
    assert.deepEqual(recBody.config, DEFAULT_ALERT_CONFIG);
    assert.match(recBody.validationError, /blockedOrigins/);

    // Concurrent PassKey revoke + enroll must never resurrect the revoked credential
    enrollPasskeySync(dir, { credential: { credentialId: 'pk-lock-a', alg: -49, publicKeyPem: pemA, signCount: 0 }, label: 'A' });
    enrollPasskeySync(dir, { credential: { credentialId: 'pk-lock-b', alg: -49, publicKeyPem: pemB, signCount: 0 }, label: 'B' });
    await Promise.all([
      revokePasskeyAsync(dir, { credentialId: 'pk-lock-b' }),
      enrollPasskeyAsync(dir, { credential: { credentialId: 'pk-lock-c', alg: -49, publicKeyPem: pemC, signCount: 0 }, label: 'C' }),
    ]);
    const finalAuth = readWebUiAuthSync(dir, { requirePrivateState: true });
    assert.deepEqual(finalAuth.passkeys.map(p => p.id), ['pk-lock-a', 'pk-lock-c']);
  } finally {
    await brokenSvc.close();
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
