// SPDX-License-Identifier: AGPL-3.0-only
import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { startAegisDaemon } from '../src/index.mjs';
import { buildOtlpMetricsPayload, createOtlpMetricsExporter, parseTraceparent } from '../src/otel-export.mjs';
import { validateModerationConfig } from '@aegis-core/shared';

const ROOT_DIR = path.resolve(import.meta.dirname, '../../..');

function makeTempStateDir(prefix) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  if (process.platform !== 'win32') fs.chmodSync(dir, 0o700);
  return dir;
}

test('parseTraceparent accepts well-formed headers and rejects malformed or all-zero ids', () => {
  const parsed = parseTraceparent('00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01');
  assert.deepEqual(parsed, {
    version: '00',
    traceId: '4bf92f3577b34da6a3ce929d0e0e4736',
    parentId: '00f067aa0ba902b7',
    flags: '01',
    raw: '00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01',
  });
  // Uppercase input normalizes; whitespace is trimmed.
  assert.equal(parseTraceparent(' 00-ABCDEF0123456789ABCDEF0123456789-1234567890ABCDEF-AA ')?.traceId, 'abcdef0123456789abcdef0123456789');
  for (const bad of [
    null, '', 'garbage', '00-abc-abc-01',
    'ff-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01',
    '00-00000000000000000000000000000000-00f067aa0ba902b7-01',
    '00-4bf92f3577b34da6a3ce929d0e0e4736-0000000000000000-01',
    '00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-0G',
  ]) {
    assert.equal(parseTraceparent(bad), null, `expected null for ${JSON.stringify(bad)}`);
  }
});

test('buildOtlpMetricsPayload exports gauges and monotonic sums without fabricating histograms', () => {
  const payload = buildOtlpMetricsPayload({
    uptimeSec: 12.5,
    inFlight: 2,
    maxInFlightRequests: 32,
    telemetry: {
      latencyMs: { samples: 8, p50: 10, p95: 40, p99: 90 },
      totalRequests: 5, blocked: 1, redacted: 1, allowed: 3,
    },
    workers: {
      // Real service-manager metrics expose `lastWorkerRssBytes` (M-2 regression).
      'rule-fence': { running: true, pid: 4242, lastWorkerRssBytes: 1024, recycleCount: 1 },
      'llm-guard': { running: false, lastWorkerRssBytes: 0 },
      'legacy-sdk': { running: true, rssBytes: 2048 },
    },
  }, { nowMs: 1700000000000 });
  const metrics = payload.resourceMetrics[0].scopeMetrics[0].metrics;
  const byName = new Map(metrics.map(m => [m.name, m]));
  assert.equal(byName.get('aegis_gateway_uptime_seconds').gauge.dataPoints[0].asDouble, 12.5);
  assert.equal(byName.get('aegis_gateway_latency_p50_ms').gauge.dataPoints[0].asDouble, 10);
  assert.equal(byName.get('aegis_gateway_total_requests_total').sum.isMonotonic, true);
  assert.equal(byName.get('aegis_gateway_total_requests_total').sum.dataPoints[0].asDouble, 5);
  assert.equal(byName.get('aegis_worker_rule_fence_running').gauge.dataPoints[0].asDouble, 1);
  assert.equal(byName.get('aegis_worker_llm_guard_running').gauge.dataPoints[0].asDouble, 0);
  assert.equal(byName.get('aegis_worker_rule_fence_recycles_total').sum.dataPoints[0].asDouble, 1);
  assert.equal(byName.get('aegis_worker_rule_fence_rss_bytes').gauge.dataPoints[0].asDouble, 1024);
  assert.equal(byName.get('aegis_worker_llm_guard_rss_bytes').gauge.dataPoints[0].asDouble, 0);
  assert.equal(byName.get('aegis_worker_legacy_sdk_rss_bytes').gauge.dataPoints[0].asDouble, 2048);
  // Non-finite or absent values are skipped instead of emitting empty points.
  assert.equal(byName.has('aegis_gateway_escalated_total'), false);
  assert.equal(metrics.every(m => m.histogram === undefined), true);
  const attrs = payload.resourceMetrics[0].resource.attributes;
  assert.equal(attrs.find(a => a.key === 'service.name')?.value.stringValue, 'aegis-core');
});

test('createOtlpMetricsExporter forwards OTLP JSON via the injected pinned transport and degrades softly', async () => {
  const calls = [];
  const cfg = () => ({
    observability: { otlpExporter: {
      enabled: true, endpoint: 'http://127.0.0.1:4318', intervalMs: 600000, timeoutMs: 2000,
      allowLoopbackHttp: true, authTokenSecret: 'OTLP_AUTH_TOKEN',
    } },
  });
  const exporter = createOtlpMetricsExporter({
    getModerationConfig: cfg,
    collectSnapshot: () => ({ uptimeSec: 1, telemetry: { totalRequests: 0 }, workers: {} }),
    getAuthToken: key => (key === 'OTLP_AUTH_TOKEN' ? 'vault-token-value' : null),
    forwardJson: async (endpoint, opts) => { calls.push({ endpoint, opts }); return { status: 200, data: {} }; },
  });
  const started = exporter.start();
  assert.equal(started, true);
  await exporter.exportOnce();
  exporter.stop();
  assert.equal(calls.length, 1);
  assert.equal(calls[0].endpoint, 'http://127.0.0.1:4318/v1/metrics');
  assert.equal(calls[0].opts.headers.Authorization, 'Bearer vault-token-value');
  assert.equal(calls[0].opts.proxyOpts.allowLoopbackHttp, true);
  assert.match(JSON.stringify(calls[0].opts.body), /aegis_gateway_uptime_seconds/);

  // Transport failures are counted, never thrown into the gateway.
  const failing = createOtlpMetricsExporter({
    getModerationConfig: cfg,
    collectSnapshot: () => ({}),
    forwardJson: async () => { throw new Error('collector down'); },
  });
  const stats = await failing.exportOnce();
  assert.equal(stats.failed, 1);
  assert.match(stats.lastError, /collector down/);

  // Non-2xx collector responses must count as failures, not successes.
  const rejected = createOtlpMetricsExporter({
    getModerationConfig: cfg,
    collectSnapshot: () => ({}),
    forwardJson: async () => ({ status: 401, data: {} }),
  });
  const rejectedStats = await rejected.exportOnce();
  assert.equal(rejectedStats.failed, 1);
  assert.equal(rejectedStats.sent, 0);
  assert.match(rejectedStats.lastError, /401/);

  // Query/fragment endpoints cannot be combined with the /v1/metrics path.
  const queryExporter = createOtlpMetricsExporter({
    getModerationConfig: () => ({
      observability: { otlpExporter: { enabled: true, endpoint: 'http://127.0.0.1:4318?x=1', allowLoopbackHttp: true } },
    }),
    collectSnapshot: () => ({}),
    forwardJson: async () => ({ status: 200, data: {} }),
  });
  const queryStats = await queryExporter.exportOnce();
  assert.equal(queryStats.failed, 1);
  assert.match(queryStats.lastError, /query or fragment/);

  // Disabled or unconfigured exporters export nothing.
  const disabled = createOtlpMetricsExporter({
    getModerationConfig: () => ({ observability: { otlpExporter: { enabled: false, endpoint: null } } }),
    collectSnapshot: () => ({}),
    forwardJson: async () => { calls.push({ unexpected: true }); },
  });
  await disabled.exportOnce();
  assert.equal(calls.length, 1);
});

test('createOtlpMetricsExporter picks up a runtime-enabled config through the disabled re-check poll', async () => {
  // M-1 regression: enabling otlpExporter after server start (hot config save)
  // must take effect without a process restart. The disabled path keeps a slow
  // re-check poll; a short injected poll interval makes the tick observable.
  const calls = [];
  const mutableCfg = { observability: { otlpExporter: { enabled: false, endpoint: null } } };
  const exporter = createOtlpMetricsExporter({
    getModerationConfig: () => mutableCfg,
    collectSnapshot: () => ({ uptimeSec: 1, telemetry: { totalRequests: 0 }, workers: {} }),
    forwardJson: async () => { calls.push(Date.now()); return { status: 200, data: {} }; },
    disabledPollMs: 15,
  });
  assert.equal(exporter.start(), true);
  try {
    // Still disabled: the poll ticks but exports nothing.
    await new Promise(resolve => setTimeout(resolve, 40));
    assert.equal(calls.length, 0);
    // Hot-enable: the next re-check tick must export.
    mutableCfg.observability.otlpExporter = {
      enabled: true, endpoint: 'http://127.0.0.1:4318', intervalMs: 600000, allowLoopbackHttp: true,
    };
    await new Promise(resolve => setTimeout(resolve, 80));
    assert.equal(calls.length >= 1, true, 'runtime-enabled exporter must export without restart');
  } finally {
    exporter.stop();
  }
  // Toggling off then on again must also recover via the same poll: a stopped
  // exporter restarts into the disabled re-check path and picks the enable back
  // up without any process restart.
  mutableCfg.observability.otlpExporter.enabled = false;
  assert.equal(exporter.start(), true);
  const before = calls.length;
  await new Promise(resolve => setTimeout(resolve, 40));
  assert.equal(calls.length, before, 'disabled exporter must stop exporting');
  mutableCfg.observability.otlpExporter.enabled = true;
  await new Promise(resolve => setTimeout(resolve, 120));
  assert.equal(calls.length > before, true, 're-enabled exporter must resume exporting');
  exporter.stop();
});

test('observability config normalizes strict booleans and rejects plaintext http collectors off loopback', () => {
  const defaults = validateModerationConfig({});
  assert.equal(defaults.observability.otlpExporter.enabled, false);
  assert.equal(defaults.observability.otlpExporter.endpoint, null);
  assert.equal(defaults.observability.otlpExporter.intervalMs, 15000);
  assert.equal(defaults.observability.propagateTraceparent, false);
  const enabled = validateModerationConfig({
    observability: {
      otlpExporter: { enabled: true, endpoint: 'http://127.0.0.1:4318', intervalMs: 30000, timeoutMs: 3000, allowLoopbackHttp: true },
      propagateTraceparent: true,
    },
  });
  assert.equal(enabled.observability.otlpExporter.enabled, true);
  assert.equal(enabled.observability.otlpExporter.endpoint, 'http://127.0.0.1:4318/');
  assert.equal(enabled.observability.otlpExporter.intervalMs, 30000);
  assert.equal(enabled.observability.propagateTraceparent, true);
  assert.throws(() => validateModerationConfig({
    observability: { otlpExporter: { enabled: true, endpoint: 'http://collector.example.com:4318' } },
  }));
  assert.throws(() => validateModerationConfig({
    observability: { otlpExporter: { authTokenSecret: 'bad secret!' } },
  }));
  // One-character secret names pass the old regex but not the vault key
  // contract (>=2 chars); reject them at configuration time instead of failing
  // every export tick at runtime.
  assert.throws(() => validateModerationConfig({
    observability: { otlpExporter: { authTokenSecret: 'A' } },
  }));
  const truthy = validateModerationConfig({
    observability: { otlpExporter: { enabled: 'yes' }, propagateTraceparent: 1 },
  });
  assert.equal(truthy.observability.otlpExporter.enabled, false);
  assert.equal(truthy.observability.propagateTraceparent, false);
});

test('daemon OTLP exporter ships real snapshots to a loopback collector and traceparent propagates upstream', { timeout: 30_000 }, async () => {
  const stateDir = makeTempStateDir('aegis-otel-e2e-');
  const collectorBodies = [];
  const collectorHeaders = [];
  const collector = http.createServer((req, res) => {
    const chunks = [];
    req.on('data', chunk => chunks.push(chunk));
    req.on('end', () => {
      collectorBodies.push(JSON.parse(Buffer.concat(chunks).toString('utf8')));
      collectorHeaders.push(req.headers);
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end('{}');
    });
  });
  let upstreamTraceparents = [];
  const upstream = http.createServer(async (req, res) => {
    upstreamTraceparents.push(req.headers.traceparent);
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({
      id: 'chatcmpl-otel', object: 'chat.completion', created: Math.floor(Date.now() / 1000),
      model: 'otel-model',
      choices: [{ index: 0, message: { role: 'assistant', content: 'ok' }, finish_reason: 'stop' }],
    }));
  });
  const listen = server => new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', () => resolve('http://127.0.0.1:' + server.address().port));
  });
  let daemon;
  try {
    const collectorUrl = await listen(collector);
    const upstreamUrl = await listen(upstream);
    daemon = await startAegisDaemon({
      rootDir: ROOT_DIR, stateDir, requirePrivateState: true,
      gatewayHost: '127.0.0.1', gatewayPort: 0,
      gatewayApiKey: 'otel-gateway-key', gatewayAdminApiKey: 'otel-admin-key',
      enableRuleFence: true, enableLlmGuard: true, consoleConfig: null,
      inlineModerationConfig: {
        mode: 'local-only', policyProfile: 'balanced',
        upstreamProxy: { enabled: true, baseUrl: upstreamUrl + '/v1', allowLoopbackHttp: true, forwardAuthHeader: false },
        observability: {
          otlpExporter: {
            enabled: true, endpoint: collectorUrl, intervalMs: 600000, timeoutMs: 3000, allowLoopbackHttp: true,
          },
          propagateTraceparent: true,
        },
      },
    });
    // One manual export cycle validates the real snapshot path end-to-end.
    await daemon.gatewayServer.otlpExporter.exportOnce();
    assert.equal(collectorBodies.length, 1);
    const metrics = collectorBodies[0].resourceMetrics[0].scopeMetrics[0].metrics;
    const names = new Set(metrics.map(m => m.name));
    assert.ok(names.has('aegis_gateway_uptime_seconds'));
    assert.ok(names.has('aegis_gateway_inflight_requests'));
    // M-2 regression: real service-manager worker metrics (lastWorkerRssBytes)
    // must surface as worker RSS gauges, not only in the synthetic unit test.
    assert.ok(names.has('aegis_worker_rule_fence_rss_bytes'), 'rule-fence worker RSS must be exported');
    assert.ok(names.has('aegis_worker_llm_guard_rss_bytes'), 'llm-guard worker RSS must be exported');
    assert.equal(collectorHeaders[0]['content-type'], 'application/json');

    // Trace context: well-formed traceparent echoes, forwards upstream, and a
    // malformed value is silently ignored.
    const traceparent = '00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01';
    const res = await fetch(daemon.gatewayServer.url + '/v1/chat/completions', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: 'Bearer otel-gateway-key', traceparent },
      body: JSON.stringify({ model: 'otel-model', messages: [{ role: 'user', content: 'hello trace' }] }),
      signal: AbortSignal.timeout(10000),
    });
    assert.equal(res.status, 200);
    assert.equal(res.headers.get('x-aegis-trace-id'), '4bf92f3577b34da6a3ce929d0e0e4736');
    assert.equal(upstreamTraceparents.at(-1), traceparent);

    const badRes = await fetch(daemon.gatewayServer.url + '/v1/chat/completions', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: 'Bearer otel-gateway-key', traceparent: 'not-a-trace' },
      body: JSON.stringify({ model: 'otel-model', messages: [{ role: 'user', content: 'hello again' }] }),
      signal: AbortSignal.timeout(10000),
    });
    assert.equal(badRes.status, 200);
    assert.equal(badRes.headers.get('x-aegis-trace-id'), null);
    assert.equal(upstreamTraceparents.at(-1), undefined);
  } finally {
    if (daemon) await daemon.stop();
    await new Promise(resolve => { collector.closeIdleConnections?.(); collector.close(resolve); });
    await new Promise(resolve => { upstream.closeIdleConnections?.(); upstream.close(resolve); });
    fs.rmSync(stateDir, { recursive: true, force: true });
  }
});
