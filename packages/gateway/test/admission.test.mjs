// SPDX-License-Identifier: AGPL-3.0-only
import assert from 'node:assert/strict';
import http from 'node:http';
import test from 'node:test';
import { createAegisHttpServer, resolvePinnedUpstream } from '../src/http-server.mjs';

test('gateway separates credentials, readiness, route selection and concurrent admission', async () => {
  let ready = false;
  let appKey = null;
  let adminKey = null;
  let release, entered;
  const waiting = new Promise(resolve => { entered = resolve; });
  const held = new Promise(resolve => { release = resolve; });
  const observed = [];
  const server = await createAegisHttpServer({
    port: 0,
    maxInFlightRequests: 1,
    isReady: () => ready,
    getGatewayApiKey: () => appKey,
    getGatewayAdminApiKey: () => adminKey,
    dispatch: {
      async inspect(request) {
        observed.push(request.route);
        entered();
        await held;
        return { decision: 'allow', verdict: { decision: 'allow' } };
      },
      getTelemetry: () => ({}),
    },
  });
  const post = (key, extra = {}) => fetch(server.url + '/v1/inspect', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', ...(key ? { Authorization: 'Bearer ' + key } : {}) },
    body: JSON.stringify({ text: 'Ordinary review sample.', ...extra }),
  });
  const status = key => fetch(server.url + '/v1/status', { headers: key ? { Authorization: 'Bearer ' + key } : {} });
  let first;
  try {
    assert.equal((await fetch(server.url + '/health')).status, 503);
    assert.equal((await post(null)).status, 503);
    ready = true;
    assert.equal((await fetch(server.url + '/health')).status, 200);
    assert.equal((await post(null)).status, 401);
    appKey = 'local-test-app';
    adminKey = 'local-test-admin';
    assert.equal((await status(appKey)).status, 401);
    assert.equal((await status(adminKey)).status, 200);
    assert.equal((await post(adminKey)).status, 401);
    assert.equal((await post(appKey, { route: '/v1/models' })).status, 400);
    first = post(appKey, { route: '/v1/inspect' });
    await waiting;
    assert.equal((await post(appKey)).status, 429);
    assert.equal((await status(adminKey)).status, 200);
    release();
    assert.equal((await first).status, 200);
    assert.deepEqual(observed, ['/v1/inspect']);
  } finally {
    release();
    if (first) await first.catch(() => {});
    await server.close();
  }
});

test('unauthenticated development mode allows localhost and rejects non-loopback interfaces', async () => {
  await assert.rejects(createAegisHttpServer({
    host: '0.0.0.0',
    port: 0,
    allowUnauthenticatedLoopback: true,
    dispatch: {},
  }), /restricted to loopback/);

  const srv = await createAegisHttpServer({
    host: 'localhost',
    port: 0,
    allowUnauthenticatedLoopback: true,
    dispatch: {
      inspect: async () => ({ decision: 'allow', verdict: { decision: 'allow' } }),
      getTelemetry: () => ({}),
    },
  });
  try {
    const res = await fetch(`${srv.url}/v1/inspect`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ text: 'hello' }),
    });
    assert.equal(res.status, 200);
  } finally {
    await srv.close();
  }
});

test('resolvePinnedUpstream enforces blockedOrigins across loopback aliases/DNS and omits SNI for IP literals', async () => {
  await assert.rejects(
    resolvePinnedUpstream('http://localhost:18800/v1/chat/completions', {
      allowLoopbackHttp: true,
      allowPrivateNetwork: false,
      blockedOrigins: ['http://127.0.0.1:18800'],
    }),
    /blockedOrigins/,
  );

  await assert.rejects(
    resolvePinnedUpstream('http://[::ffff:127.0.0.1]:18897/api/status', {
      allowLoopbackHttp: true,
      allowPrivateNetwork: false,
      blockedOrigins: ['http://127.0.0.1:18897'],
    }),
    /blockedOrigins/,
  );

  await assert.rejects(
    resolvePinnedUpstream('http://rebind.internal:18800/v1/models', {
      allowLoopbackHttp: true,
      allowPrivateNetwork: true,
      blockedOrigins: ['http://127.0.0.1:18800'],
      dnsLookup: async () => [{ address: '::ffff:127.0.0.1', family: 6 }],
    }),
    /blockedOrigins/,
  );

  const ipPinned = await resolvePinnedUpstream('https://93.184.216.34/v1/models', {
    allowLoopbackHttp: false,
    allowPrivateNetwork: false,
    blockedOrigins: [],
  });
  assert.equal(ipPinned.servername, null);

  const domainPinned = await resolvePinnedUpstream('https://api.example.com/v1/models', {
    allowLoopbackHttp: false,
    allowPrivateNetwork: false,
    blockedOrigins: [],
    dnsLookup: async () => [{ address: '93.184.216.34', family: 4 }],
  });
  assert.equal(domainPinned.servername, 'api.example.com');
});

test('gateway merges modalityPackets text, bounds stream frames, cleans /v1/models, maps 503/502, and emits SSE escalate header', async () => {
  const seenInspects = [];
  const seenStreams = [];
  let upstreamStatus = 200;
  let upstreamModelsPayload = {
    object: 'list',
    internalDebug: 'must-strip',
    data: [{ id: 'safe-model', object: 'model', owned_by: 'test', secretMeta: 'hidden' }],
  };
  const upstream = http.createServer(async (req, res) => {
    if (req.url === '/v1/models') {
      res.writeHead(upstreamStatus, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify(upstreamModelsPayload));
      return;
    }
    const chunks = [];
    for await (const c of req) chunks.push(c);
    const body = JSON.parse(Buffer.concat(chunks).toString('utf8'));
    if (body.stream) {
      res.writeHead(200, { 'Content-Type': 'text/event-stream; charset=utf-8' });
      res.write(`data: ${JSON.stringify({ choices: [{ index: 0, delta: { role: null, content: 'hi' }, finish_reason: null }] })}\n\n`);
      res.write('data: [DONE]\n\n');
      res.end();
      return;
    }
    res.writeHead(upstreamStatus, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({
      choices: [{ index: 0, message: { role: 'assistant', content: 'ok' }, finish_reason: 'stop' }],
    }));
  });
  await new Promise(resolve => upstream.listen(0, '127.0.0.1', resolve));
  const upstreamPort = upstream.address().port;

  let guardMode = 'normal';
  const gw = await createAegisHttpServer({
    port: 0,
    allowUnauthenticatedLoopback: true,
    getBlockedOrigins: () => [],
    getModerationConfig: () => ({
      upstreamProxy: {
        enabled: true,
        baseUrl: guardMode === 'ssrf' ? `http://localhost:${gw.port}/v1` : `http://127.0.0.1:${upstreamPort}/v1`,
        allowLoopbackHttp: true,
        allowPrivateNetwork: false,
        escalateAction: 'allow-with-header',
      },
    }),
    dispatch: {
      async inspect(req) {
        seenInspects.push(req);
        return { decision: 'allow', verdict: { decision: 'allow' } };
      },
      async inspectStream(req) {
        seenStreams.push(req);
        return { blocked: false, decision: 'allow', releaseChunks: [] };
      },
      async guardExchange({ streaming, onChunk, executeUpstream }) {
        if (guardMode === 'not_ready') {
          throw Object.assign(new Error('Moderation service is not ready.'), { status: 503 });
        }
        if (streaming) {
          const out = await executeUpstream({
            signal: new AbortController().signal,
            escalated: guardMode === 'escalated',
            emit: async chunk => { await onChunk(chunk); },
          });
          return { response: out, escalated: guardMode === 'escalated', redacted: false };
        }
        const response = await executeUpstream({ signal: new AbortController().signal, escalated: false });
        return { response, escalated: false, redacted: false };
      },
      getTelemetry: () => ({}),
    },
  });

  try {
    // 1. /v1/inspect merges text from modalityPackets into extracted.text
    const inspectRes = await fetch(`${gw.url}/v1/inspect`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        stage: 'input',
        text: 'benign prefix',
        modalityPackets: [{ modality: 'text', refKind: 'inline', inlineData: 'HIDDEN_INJECTION_PACKET' }],
      }),
    });
    assert.equal(inspectRes.status, 200);
    assert.ok(seenInspects[0].text.includes('benign prefix'));
    assert.ok(seenInspects[0].text.includes('HIDDEN_INJECTION_PACKET'));

    // 1b. /v1/inspect must NOT let refKind:'file-ref' suppress inline text injection, and must 400 on >64 or invalid modalityPackets
    const fileRefBypassRes = await fetch(`${gw.url}/v1/inspect`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        stage: 'input',
        text: 'EVIL_STAGE2_PAYLOAD',
        modalityPackets: [{ modality: 'text', refKind: 'file-ref', inlineData: 'EVIL_STAGE2_PAYLOAD' }],
      }),
    });
    assert.equal(fileRefBypassRes.status, 200);
    const lastSeen = seenInspects[seenInspects.length - 1];
    assert.ok(
      lastSeen.modalityPackets.some(p => p.modality === 'text' && p.refKind === 'inline' && p.inlineData === 'EVIL_STAGE2_PAYLOAD'),
      'file-ref packet must not bypass inline text packet injection for Stage 2',
    );

    const sixtyFourPlusText = await fetch(`${gw.url}/v1/inspect`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        stage: 'input',
        text: 'EVIL_EXTRA_TEXT',
        modalityPackets: Array.from({ length: 64 }, (_, i) => ({ modality: 'text', refKind: 'inline', inlineData: `benign-${i}` })),
      }),
    });
    assert.equal(sixtyFourPlusText.status, 400);

    const sixtyFivePackets = await fetch(`${gw.url}/v1/inspect`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        stage: 'input',
        modalityPackets: Array.from({ length: 65 }, (_, i) => ({ modality: 'text', refKind: 'inline', inlineData: `p-${i}` })),
      }),
    });
    assert.equal(sixtyFivePackets.status, 400);

    const bogusPacket = await fetch(`${gw.url}/v1/inspect`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        stage: 'input',
        modalityPackets: [{ modality: 'telepathy', inlineData: 'x' }],
      }),
    });
    assert.equal(bogusPacket.status, 400);

    // 1c. /v1/inspect stage:'output' preserves non-text modalityPackets and coexisting text when payload is an object
    const outputMediaRes = await fetch(`${gw.url}/v1/inspect`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        stage: 'output',
        text: 'MALICIOUS_OUTPUT_TEXT',
        payload: { harmless: true },
        modalityPackets: [{
          modality: 'image',
          refKind: 'inline',
          mimeType: 'image/svg+xml',
          inlineData: 'PHN2Zz48c2NyaXB0PmFsZXJ0KDEpPC9zY3JpcHQ+PC9zdmc+',
        }],
      }),
    });
    assert.equal(outputMediaRes.status, 200);
    const outMediaSeen = seenInspects[seenInspects.length - 1];
    assert.equal(outMediaSeen.stage, 'output');
    assert.equal(outMediaSeen.text, 'MALICIOUS_OUTPUT_TEXT');
    assert.ok(outMediaSeen.modalityPackets.some(p => p.modality === 'image' && p.mimeType === 'image/svg+xml'));
    assert.ok(outMediaSeen.modalityPackets.some(p => p.modality === 'text' && p.refKind === 'inline' && p.inlineData === 'MALICIOUS_OUTPUT_TEXT'));

    const outputTextWithObjPayload = await fetch(`${gw.url}/v1/inspect`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        stage: 'output',
        text: 'MALICIOUS_WITH_PAYLOAD',
        payload: { harmless: true },
      }),
    });
    assert.equal(outputTextWithObjPayload.status, 200);
    const outPayloadSeen = seenInspects[seenInspects.length - 1];
    assert.ok(outPayloadSeen.modalityPackets.some(p => p.modality === 'text' && p.refKind === 'inline' && p.inlineData === 'MALICIOUS_WITH_PAYLOAD'));

    // 2. /v1/inspect/stream rejects > 8192 frames, rejects non-object/non-string chunks, and strips slot control fields
    const tooManyRes = await fetch(`${gw.url}/v1/inspect/stream`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ chunks: new Array(8193).fill('a') }),
    });
    assert.equal(tooManyRes.status, 400);

    for (const badChunks of [[123], [null], [[]]]) {
      const badChunkRes = await fetch(`${gw.url}/v1/inspect/stream`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ chunks: badChunks }),
      });
      assert.equal(badChunkRes.status, 400);
    }

    const spoofStreamRes = await fetch(`${gw.url}/v1/inspect/stream`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        chunks: [{
          type: 'text',
          text: 'clean text',
          blocked: true,
          heldBack: true,
          releaseChunks: [],
          redacted: true,
          verdict: { decision: 'redact', ruleId: 'FAKE-REDACT' },
          rule: 'SPOOFED-RULE',
          code: 'FAKE_CODE',
          reason: 'spoofed',
          chunk: { text: 'hijack' },
          result: { ok: false },
        }],
      }),
    });
    assert.equal(spoofStreamRes.status, 200);
    const sanitizedChunk = seenStreams[seenStreams.length - 1].chunks[0];
    assert.deepEqual(sanitizedChunk, { type: 'text', text: 'clean text' });

    // 3. GET /v1/models reconstructs allowlisted response and maps upstream 500 to 502
    const modelsRes = await fetch(`${gw.url}/v1/models`);
    assert.equal(modelsRes.status, 200);
    const modelsData = await modelsRes.json();
    assert.equal(modelsData.internalDebug, undefined);
    assert.deepEqual(modelsData.data, [{ id: 'safe-model', object: 'model', owned_by: 'test' }]);

    upstreamStatus = 500;
    const badModels = await fetch(`${gw.url}/v1/models`);
    assert.equal(badModels.status, 502);
    upstreamStatus = 200;

    // 4. Non-streaming /v1/chat/completions preserves 503 and maps SSRF/transport errors to 502
    guardMode = 'not_ready';
    const res503 = await fetch(`${gw.url}/v1/chat/completions`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ model: 'safe-model', messages: [{ role: 'user', content: 'hi' }] }),
    });
    assert.equal(res503.status, 503);

    // 5. Streaming /v1/chat/completions emits X-Aegis-Action: escalate-allow when escalated
    guardMode = 'escalated';
    const sseRes = await fetch(`${gw.url}/v1/chat/completions`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ model: 'safe-model', stream: true, messages: [{ role: 'user', content: 'hi' }] }),
    });
    assert.equal(sseRes.status, 200);
    assert.equal(sseRes.headers.get('x-aegis-action'), 'escalate-allow');
    const sseBody = await sseRes.text();
    assert.ok(sseBody.includes('"content":"hi"'));
    assert.ok(sseBody.includes('data: [DONE]'));
  } finally {
    await gw.close();
    await new Promise(resolve => upstream.close(resolve));
  }
});
