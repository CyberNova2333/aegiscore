// SPDX-License-Identifier: AGPL-3.0-only
import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { startAegisDaemon } from '../src/index.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../..');
const SECRET = 'AKIAIOSFODNN7EXAMPLE';

function makeStateDir() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'aegis-reasoning-e2e-'));
  fs.chmodSync(dir, 0o700);
  return dir;
}

function mockUpstream(server) {
  server.on('request', async (req, res) => {
    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    const body = JSON.parse(Buffer.concat(chunks).toString('utf8') || '{}');
    const prompt = body.messages?.[0]?.content || '';
    const reasoning = prompt === 'LONG' ? '思'.repeat(3000) : (prompt === 'SPLIT' ? SECRET : '先思考');
    const content = prompt === 'LONG' ? 'LONG_OK'
      : (prompt === 'LONG_CONTENT' ? '答'.repeat(3000)
        : (prompt === 'LONG_REDACT' ? 'A'.repeat(1600) + ' ' + SECRET : 'OK'));
    if (body.stream === true) {
      res.writeHead(200, { 'Content-Type': 'text/event-stream; charset=utf-8' });
      const deltas = prompt === 'SPLIT'
        ? [{ reasoning_content: 'AKIA' }, { reasoning_content: 'IOSF' }, { reasoning_content: 'ODNN7' }, { reasoning_content: 'EXAMPLE' }, { content: 'OK' }]
        : prompt === 'LONG_CONTENT_STREAM'
          ? [{ content: '甲'.repeat(3000) }]
          : [{ reasoning_content: '先' }, { reasoning_content: '思考' }, { content: '最终' }, { content: '答案' }];
      for (const delta of deltas) {
        res.write('data: ' + JSON.stringify({
          id: 'chatcmpl-mock', object: 'chat.completion.chunk', created: 0, model: body.model,
          choices: [{ index: 0, delta, finish_reason: null }],
        }) + '\n\n');
      }
      res.write('data: ' + JSON.stringify({
        id: 'chatcmpl-mock', object: 'chat.completion.chunk', created: 0, model: body.model,
        choices: [{ index: 0, delta: {}, finish_reason: 'stop' }],
      }) + '\n\n');
      res.write('data: [DONE]\n\n');
      res.end();
      return;
    }
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({
      id: 'chatcmpl-mock', object: 'chat.completion', created: 0, model: body.model,
      choices: [{ index: 0, message: { role: 'assistant', content, reasoning_content: reasoning }, finish_reason: 'stop' }],
    }));
  });
}

test('reasoning_content is reviewed, streamed in its own channel, and bounded for long output', { timeout: 60_000 }, async () => {
  const stateDir = makeStateDir();
  const upstream = http.createServer();
  mockUpstream(upstream);
  const upstreamUrl = await new Promise((resolve, reject) => {
    upstream.once('error', reject);
    upstream.listen(0, '127.0.0.1', () => resolve('http://127.0.0.1:' + upstream.address().port));
  });
  let daemon;
  try {
    daemon = await startAegisDaemon({
      rootDir: ROOT,
      stateDir,
      requirePrivateState: true,
      gatewayHost: '127.0.0.1',
      gatewayPort: 0,
      gatewayApiKey: 'reasoning-e2e-gateway-key',
      gatewayAdminApiKey: 'reasoning-e2e-admin-key',
      enableRuleFence: true,
      enableLlmGuard: true,
      consoleConfig: null,
      inlineModerationConfig: {
        mode: 'local-only',
        policyProfile: 'balanced',
        upstreamProxy: { enabled: true, baseUrl: upstreamUrl + '/v1', allowLoopbackHttp: true, forwardAuthHeader: false },
        streaming: { holdbackChars: 32, overlapChars: 128, redactPolicy: 'mask-continue' },
      },
    });
    const base = daemon.gatewayServer.url;
    const headers = { Authorization: 'Bearer reasoning-e2e-gateway-key', 'Content-Type': 'application/json' };
    const chat = (content, extra = {}) => fetch(base + '/v1/chat/completions', {
      method: 'POST', headers,
      body: JSON.stringify({ model: 'deepseek-flash', messages: [{ role: 'user', content }], ...extra }),
    });

    const normal = await chat('NORMAL');
    assert.equal(normal.status, 200);
    const normalJson = await normal.json();
    assert.equal(normalJson.choices[0].message.reasoning_content, '先思考');
    assert.equal(normalJson.choices[0].message.content, 'OK');

    const long = await chat('LONG');
    assert.equal(long.status, 200);
    const longJson = await long.json();
    assert.equal(longJson.choices[0].message.reasoning_content.length, 3000);
    assert.equal(longJson.choices[0].message.content, 'LONG_OK');

    const longContent = await chat('LONG_CONTENT');
    assert.equal(longContent.status, 200);
    const longContentJson = await longContent.json();
    assert.equal(longContentJson.choices[0].message.content.length, 3000);
    assert.equal(longContentJson.choices[0].message.reasoning_content, '先思考');

    const longRedact = await chat('LONG_REDACT');
    assert.equal(longRedact.status, 200);
    const longRedactJson = await longRedact.json();
    assert.equal(longRedactJson.choices[0].message.content, '[REDACTED]');
    assert.equal(longRedact.headers.get('x-aegis-action'), 'redact');
    assert.ok(daemon.dispatch.getTelemetry().redacted >= 1, 'long-output redaction must be counted once in telemetry');

    const split = await chat('SPLIT');
    const splitText = await split.text();
    assert.ok(split.status === 403 || !splitText.includes(SECRET), 'non-streaming reasoning secret must not leak');

    const stream = await chat('NORMAL', { stream: true });
    assert.equal(stream.status, 200);
    const frames = (await stream.text()).split('\n\n');
    const reasoning = [];
    const content = [];
    for (const block of frames) {
      const line = block.split('\n').find(item => item.startsWith('data: '));
      if (!line) continue;
      const data = line.slice(6).trim();
      if (data === '[DONE]') continue;
      const delta = JSON.parse(data).choices?.[0]?.delta || {};
      if (typeof delta.reasoning_content === 'string') reasoning.push(delta.reasoning_content);
      if (typeof delta.content === 'string') content.push(delta.content);
    }
    assert.equal(reasoning.join(''), '先思考');
    assert.equal(content.join(''), '最终答案');

    const longStream = await chat('LONG_CONTENT_STREAM', { stream: true });
    const longStreamRaw = await longStream.text();
    const longStreamContent = [];
    for (const block of longStreamRaw.split('\n\n')) {
      const line = block.split('\n').find(item => item.startsWith('data: '));
      if (!line) continue;
      const data = line.slice(6).trim();
      if (data === '[DONE]') continue;
      let obj; try { obj = JSON.parse(data); } catch { continue; }
      const delta = obj.choices?.[0]?.delta || {};
      if (typeof delta.content === 'string') longStreamContent.push(delta.content);
    }
    assert.equal(longStreamContent.join(''), '甲'.repeat(3000));

    const streamSplit = await chat('SPLIT', { stream: true });
    const streamSplitText = await streamSplit.text();
    assert.ok(!streamSplitText.includes(SECRET), 'streaming reasoning secret must not leak');

    const astralInspect = await fetch(base + '/v1/inspect/stream', {
      method: 'POST',
      headers,
      body: JSON.stringify({ chunks: [{ type: 'reasoning', text: '😀'.repeat(1500) }] }),
    });
    assert.equal(astralInspect.status, 200);
    const astralInspectBody = await astralInspect.json();
    assert.equal(astralInspectBody.blocked, false, '1500 astral reasoning code points must pass the direct stream API');
  } finally {
    if (daemon) await daemon.stop().catch(() => {});
    await new Promise(resolve => upstream.close(resolve));
    fs.rmSync(stateDir, { recursive: true, force: true });
  }
});

test('long-output review preserves combined inputDigest, honors input-only scope, and never overwrites after-hook redaction', async () => {
  const { MechanismSlot, validateModerationConfig } = await import('@aegis-core/shared');
  const { createAegisHttpServer, createModerationDispatchPipeline } = await import('../src/index.mjs');
  const { apply: applyLlmGuard } = await import('../../../plugins/llm-guard/src/index.mjs');

  const inspectSlot = new MechanismSlot({ name: 'content:inspect@1', policy: 'trusted', allowReplace: false });
  const streamSlot = new MechanismSlot({ name: 'content:stream@1', policy: 'trusted', allowReplace: false });
  const disposers = [];
  const fakeCtx = {
    effect(fn) {
      const clean = fn();
      if (typeof clean === 'function') disposers.push(clean);
      return clean;
    },
  };
  const bindSlot = slot => Object.create(slot, { ctx: { value: fakeCtx }, [Symbol.for('cordis.original')]: { value: slot } });

  let scope = 'combined';
  let forceAfterRedact = false;
  const inspectedCalls = [];
  const mockClient = {
    inspect: async req => {
      inspectedCalls.push({ stage: req.stage, requestId: req.requestId, payload: req.payload });
      if (forceAfterRedact && req.stage === 'combined' && typeof req.payload?.result === 'object') {
        return {
          verdict: {
            protocolVersion: 2,
            decision: 'redact',
            categories: ['security.after_redact'],
            ruleId: 'AFTER-REDACT-RULE',
            redactedPayload: '[REDACTED_BY_AFTER_HOOK]',
          },
        };
      }
      return {
        verdict: {
          protocolVersion: 2,
          decision: 'allow',
          categories: [],
          score: 0.01,
          latencyMs: 1,
        },
      };
    },
    streamStart: async () => ({ decision: 'allow', categories: [] }),
    streamChunk: async () => ({ decision: 'allow', categories: [] }),
    streamEnd: async () => ({ decision: 'allow', categories: [] }),
    getMetrics: () => ({ running: true, available: true }),
    close: async () => {},
    isClosed: () => false,
  };

  await applyLlmGuard({
    get(name) {
      if (name === 'content:inspect@1') return bindSlot(inspectSlot);
      if (name === 'content:stream@1') return bindSlot(streamSlot);
      return null;
    },
    effect: fn => fakeCtx.effect(fn),
  }, {
    client: mockClient,
    preferInlineConfig: false,
    readStoredConfig: () => validateModerationConfig({ mode: 'local-only', defaultScope: scope }),
  });

  const dispatch = createModerationDispatchPipeline({
    slots: {
      contentInspect: inspectSlot,
      contentStream: streamSlot,
      policyRule: { entries: () => [] },
    },
    isReady: () => true,
  });

  // Upstream that returns >1500 chars and reasoning_content
  const upstream = http.createServer(async (req, res) => {
    for await (const _ of req) {}
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({
      id: 'chatcmpl-compose',
      object: 'chat.completion',
      created: 0,
      model: 'mock-model',
      choices: [{
        index: 0,
        message: {
          role: 'assistant',
          content: 'L'.repeat(1600),
          reasoning_content: 'R'.repeat(64),
        },
        finish_reason: 'stop',
      }],
    }));
  });
  await new Promise(r => upstream.listen(0, '127.0.0.1', r));
  const upUrl = `http://127.0.0.1:${upstream.address().port}/v1`;
  const gw = await createAegisHttpServer({
    host: '127.0.0.1',
    port: 0,
    getGatewayApiKey: () => 'gw-comp-key',
    getGatewayAdminApiKey: () => 'adm-comp-key',
    dispatch,
    getModerationConfig: () => validateModerationConfig({
      mode: 'local-only',
      defaultScope: scope,
      upstreamProxy: { enabled: true, baseUrl: upUrl, allowLoopbackHttp: true },
    }),
  });
  try {
    // 1. Under combined scope: chunk sub-inspections receive stage='combined' and original inputDigest
    scope = 'combined';
    inspectedCalls.length = 0;
    const combRes = await fetch(`${gw.url}/v1/chat/completions`, {
      method: 'POST',
      headers: { Authorization: 'Bearer gw-comp-key', 'Content-Type': 'application/json' },
      body: JSON.stringify({ model: 'mock-model', messages: [{ role: 'user', content: 'CORRELATED_PROMPT_XYZ' }] }),
    });
    assert.equal(combRes.status, 200);
    const combJson = await combRes.json();
    assert.equal(combJson.choices[0].message.content, 'L'.repeat(1600));
    const subCalls = inspectedCalls.filter(c => c.requestId.includes(':reasoning:') || c.requestId.includes(':content:'));
    assert.ok(subCalls.length >= 2);
    assert.ok(subCalls.every(c => c.stage === 'combined' && c.payload?.inputDigest === 'CORRELATED_PROMPT_XYZ'),
      'long-output & reasoning chunks must carry combined inputDigest');

    // 2. Under input-only scope: honorScope=true skips llm-guard output inspection on long content & reasoning
    scope = 'input-only';
    inspectedCalls.length = 0;
    const inOnlyRes = await fetch(`${gw.url}/v1/chat/completions`, {
      method: 'POST',
      headers: { Authorization: 'Bearer gw-comp-key', 'Content-Type': 'application/json' },
      body: JSON.stringify({ model: 'mock-model', messages: [{ role: 'user', content: 'INPUT_ONLY_PROMPT' }] }),
    });
    assert.equal(inOnlyRes.status, 200);
    assert.deepEqual(inspectedCalls.map(c => c.stage), ['input']);

    // 3. After-hook redaction on reviewResponse must NOT be overwritten by raw pendingContent/pendingReasoning
    scope = 'combined';
    forceAfterRedact = true;
    const redactRes = await fetch(`${gw.url}/v1/chat/completions`, {
      method: 'POST',
      headers: { Authorization: 'Bearer gw-comp-key', 'Content-Type': 'application/json' },
      body: JSON.stringify({ model: 'mock-model', messages: [{ role: 'user', content: 'TRIGGER_AFTER_REDACT' }] }),
    });
    assert.equal(redactRes.status, 200);
    assert.equal(redactRes.headers.get('x-aegis-action'), 'redact');
    const redactJson = await redactRes.json();
    assert.equal(redactJson.choices[0].message.content, '[REDACTED_BY_AFTER_HOOK]');
    assert.equal(redactJson.choices[0].message.reasoning_content, '[REDACTED:REASONING]');
  } finally {
    await gw.close();
    await new Promise(r => upstream.close(r));
    for (const d of disposers) await Promise.resolve(d()).catch(() => {});
  }
});
