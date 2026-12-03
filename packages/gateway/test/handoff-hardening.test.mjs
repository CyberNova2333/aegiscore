// SPDX-License-Identifier: AGPL-3.0-only
import assert from 'node:assert/strict';
import os from 'node:os';
import test from 'node:test';
import { collectWorkerMetrics, expandBoundOrigin } from '../src/daemon.mjs';
import { createAegisHttpServer } from '../src/http-server.mjs';
import { createModerationDispatchPipeline } from '../src/pipeline.mjs';

test('daemon expands mapped wildcard binds and strips raw/encoded IPv6 scope IDs', t => {
  t.mock.method(os, 'networkInterfaces', () => ({
    eth0: [{ address: '10.20.30.40', family: 'IPv4' }, { address: 'fe80::1234%eth0', family: 'IPv6' }],
  }));
  for (const host of ['0.0.0.0', '[::]', '[::ffff:0.0.0.0]', '[::ffff:0:0]', '[::0.0.0.0]']) {
    const origins = expandBoundOrigin(`http://${host}:18800`);
    for (const address of ['127.0.0.1', 'localhost', '[::1]', '10.20.30.40', '[fe80::1234]']) {
      assert.ok(origins.includes(`http://${address}:18800`), `${host} includes ${address}`);
    }
  }
  assert.deepEqual(expandBoundOrigin('http://[::1%lo]:18800'), ['http://[::1]:18800']);
  assert.deepEqual(expandBoundOrigin('http://[::1%25lo]:18800'), ['http://[::1]:18800']);
  assert.deepEqual(expandBoundOrigin('http://127.0.0.2:18800'), ['http://127.0.0.2:18800']);
});

test('gateway URL describes its actual bound address and metrics isolate failed providers', async t => {
  const namedServer = await createAegisHttpServer({ host: 'localhost', port: 0, dispatch: {} });
  try {
    const boundHost = namedServer.server.address().address;
    assert.equal(namedServer.host, boundHost.split('%')[0]);
    assert.equal(new URL(namedServer.url).hostname.replace(/^\[|\]$/g, ''), namedServer.host);
  } finally { await namedServer.close(); }
  let failAll = false;
  const providers = new Map([
    ['healthy', () => ({ running: true, lastWorkerRssBytes: 42, recycleCount: 1 })],
    ['broken', () => { throw new Error('private diagnostic'); }],
  ]);
  const server = await createAegisHttpServer({
    host: '127.0.0.1', port: 0,
    getGatewayApiKey: () => 'application-key',
    getGatewayAdminApiKey: () => 'admin-key',
    dispatch: { getTelemetry: () => ({ totalRequests: 2 }) },
    getWorkerMetrics: () => {
      if (failAll) throw new Error('private aggregate error');
      return collectWorkerMetrics(providers);
    },
  });
  t.after(() => server.close());
  assert.equal(server.host, server.server.address().address.split('%')[0]);
  const headers = { Authorization: 'Bearer admin-key' };
  const json = await fetch(`${server.url}/v1/metrics`, { headers }).then(r => r.json());
  assert.equal(json.workers.healthy.running, true);
  assert.equal(json.workers.broken.available, false);
  assert.equal(JSON.stringify(json).includes('private diagnostic'), false);
  const prometheus = await fetch(`${server.url}/v1/metrics?format=prometheus`, { headers }).then(r => r.text());
  let currentFamily;
  const families = new Set();
  for (const line of prometheus.trim().split('\n')) {
    if (line.startsWith('# TYPE ')) {
      currentFamily = line.split(' ')[2];
      assert.equal(families.has(currentFamily), false, 'metric families must not reopen');
      families.add(currentFamily);
    } else if (!line.startsWith('#')) {
      assert.equal(line.match(/^([a-z_]+)/)[1], currentFamily, 'all samples must follow their family HELP/TYPE');
    }
  }
  assert.match(prometheus, /aegis_worker_rss_bytes\{worker="healthy"\} 42/);
  assert.match(prometheus, /aegis_worker_running\{worker="broken"\} 0/);
  failAll = true;
  const failed = await fetch(`${server.url}/v1/metrics`, { headers });
  assert.equal(failed.status, 200);
  const failure = await failed.json();
  assert.equal(failure.workerMetricsAvailable, false);
  assert.deepEqual(failure.workers, {});
  assert.equal(failure.telemetry.totalRequests, 2);
});

test('latency telemetry uses a bounded window and monotonic duration samples', async t => {
  let clock = 0;
  let duration = 100_000;
  t.mock.method(performance, 'now', () => clock);
  const pipeline = createModerationDispatchPipeline({ slots: {
    policyRule: { entries: () => [] },
    contentStream: {},
    contentInspect: { run: async (input, core) => {
      clock += duration;
      return core(input);
    } },
  } });
  await pipeline.inspect({ text: 'safe' });
  duration = 7.125;
  for (let i = 0; i < 512; i++) await pipeline.inspect({ text: 'safe' });
  const telemetry = pipeline.getTelemetry();
  assert.equal(telemetry.totalRequests, 513);
  assert.deepEqual(telemetry.latencyMs, { samples: 512, p50: 7.125, p95: 7.125, p99: 7.125 });
});
