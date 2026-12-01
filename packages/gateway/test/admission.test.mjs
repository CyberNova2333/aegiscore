// SPDX-License-Identifier: AGPL-3.0-only
import assert from 'node:assert/strict';
import test from 'node:test';
import { createAegisHttpServer } from '../src/http-server.mjs';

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

test('unauthenticated development mode cannot listen on a non-loopback interface', async () => {
  await assert.rejects(createAegisHttpServer({
    host: '0.0.0.0',
    port: 0,
    allowUnauthenticatedLoopback: true,
    dispatch: {},
  }), /restricted to loopback/);
});
