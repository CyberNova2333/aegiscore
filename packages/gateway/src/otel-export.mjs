// SPDX-License-Identifier: AGPL-3.0-only
// Lightweight OpenTelemetry-compatible observability for the gateway:
// - W3C traceparent parsing (zero-payload hex identifiers only)
// - OTLP/HTTP JSON metrics payload construction (no OTel SDK dependency)
// - A bounded opt-in exporter that reuses the caller's pinned upstream
//   transport, so DNS pinning, blockedOrigins and hybrid post-quantum TLS
//   apply exactly as they do for the LLM reverse proxy.
const TRACEPARENT_RE = /^([0-9a-f]{2})-([0-9a-f]{32})-([0-9a-f]{16})-([0-9a-f]{2})$/;

/**
 * Parse a W3C traceparent header value. Returns null for absent or malformed
 * values and rejects all-zero ids per the W3C spec. Trace ids are opaque hex
 * identifiers; no payload is ever embedded in or derived from them.
 */
export function parseTraceparent(raw) {
  if (typeof raw !== 'string') return null;
  const match = TRACEPARENT_RE.exec(raw.trim().toLowerCase());
  if (!match) return null;
  const [, version, traceId, parentId, flags] = match;
  if (version === 'ff') return null;
  if (/^0+$/.test(traceId) || /^0+$/.test(parentId)) return null;
  return { version, traceId, parentId, flags, raw: raw.trim() };
}

function gaugeMetric(name, value, nowNs) {
  return {
    name,
    gauge: {
      dataPoints: Number.isFinite(value) ? [{ asDouble: Math.round(value * 10000) / 10000, timeUnixNano: nowNs }] : [],
    },
  };
}

function monotonicSumMetric(name, value, nowNs) {
  return {
    name,
    sum: {
      dataPoints: Number.isFinite(value) ? [{ asDouble: value, timeUnixNano: nowNs }] : [],
      aggregationTemporality: 2,
      isMonotonic: true,
    },
  };
}

function snake(value) {
  return String(value)
    .replace(/([a-z0-9])([A-Z])/g, '$1_$2')
    .replace(/[^A-Za-z0-9_]+/g, '_')
    .replace(/__+/g, '_')
    .replace(/^_|_$/g, '')
    .toLowerCase();
}

/**
 * Build an OTLP/HTTP JSON metrics payload (ExportMetricsServiceRequest) from
 * the gateway metrics snapshot. Percentiles are exported as gauges — the
 * gateway keeps a bounded sample ring, not histogram buckets, so histogram
 * fields are never fabricated.
 */
export function buildOtlpMetricsPayload(snapshot, { serviceName = 'aegis-core', nowMs = Date.now() } = {}) {
  const nowNs = String(Math.round(nowMs * 1e6));
  const telemetry = snapshot?.telemetry || {};
  const workers = snapshot?.workers && typeof snapshot.workers === 'object' ? snapshot.workers : {};
  const latency = telemetry.latencyMs || {};
  const metrics = [];
  metrics.push(gaugeMetric('aegis_gateway_uptime_seconds', snapshot?.uptimeSec ?? 0, nowNs));
  metrics.push(gaugeMetric('aegis_gateway_inflight_requests', snapshot?.inFlight ?? 0, nowNs));
  metrics.push(gaugeMetric('aegis_gateway_max_inflight_requests', snapshot?.maxInFlightRequests ?? 0, nowNs));
  for (const name of ['samples', 'p50', 'p95', 'p99']) {
    if (Number.isFinite(latency[name])) {
      const suffix = name === 'samples' ? 'samples' : name;
      metrics.push(gaugeMetric(`aegis_gateway_latency_${suffix}_ms`, latency[name], nowNs));
    }
  }
  for (const name of ['totalRequests', 'blocked', 'redacted', 'escalated', 'allowed', 'streamSessions', 'failClosed']) {
    if (Number.isFinite(telemetry[name])) {
      metrics.push(monotonicSumMetric(`aegis_gateway_${snake(name)}_total`, telemetry[name], nowNs));
    }
  }
  for (const [plugin, info] of Object.entries(workers)) {
    if (!info || typeof info !== 'object') continue;
    const snakePlugin = snake(plugin);
    metrics.push(gaugeMetric(`aegis_worker_${snakePlugin}_running`, info.running === true ? 1 : 0, nowNs));
    if (Number.isFinite(info.pid)) metrics.push(gaugeMetric(`aegis_worker_${snakePlugin}_pid`, info.pid, nowNs));
    // M-2 (2026-12-09 cyclic review): the service managers expose the worker
    // RSS as `lastWorkerRssBytes`; accept a hand-rolled `rssBytes` provider too.
    const rssBytes = info.lastWorkerRssBytes ?? info.rssBytes;
    if (Number.isFinite(rssBytes)) metrics.push(gaugeMetric(`aegis_worker_${snakePlugin}_rss_bytes`, rssBytes, nowNs));
    if (Number.isFinite(info.recycleCount)) metrics.push(monotonicSumMetric(`aegis_worker_${snakePlugin}_recycles_total`, info.recycleCount, nowNs));
  }
  return {
    resourceMetrics: [{
      resource: {
        attributes: [
          { key: 'service.name', value: { stringValue: serviceName } },
          { key: 'service.version', value: { stringValue: String(snapshot?.serviceVersion || '1.0.0-alpha.0') } },
        ],
      },
      scopeMetrics: [{
        scope: { name: 'aegis-core.gateway', version: '1' },
        metrics,
      }],
    }],
  };
}

/**
 * Create the opt-in OTLP metrics exporter. Failures never throw into the
 * gateway: each tick records a counter and the next interval retries. The
 * configuration is re-read every tick so hot updates apply immediately.
 * Transport is injected by the HTTP server factory (pinned upstream JSON
 * forwarding) to avoid a circular module dependency and to guarantee the
 * same SSRF policy as every other outbound request.
 */
export function createOtlpMetricsExporter({
  getModerationConfig,
  collectSnapshot,
  getAuthToken = null,
  forwardJson = null,
  disabledPollMs = 30_000,
} = {}) {
  if (typeof getModerationConfig !== 'function' || typeof collectSnapshot !== 'function') {
    throw new Error('createOtlpMetricsExporter requires config and snapshot callbacks.');
  }
  if (typeof forwardJson !== 'function') {
    throw new Error('createOtlpMetricsExporter requires an injected pinned forwardJson transport.');
  }
  const stats = { sent: 0, failed: 0, lastError: null, lastSentAt: null };
  let timer = null;
  let inFlight = false;
  let stopped = true;

  async function exportOnce() {
    if (inFlight) return stats;
    inFlight = true;
    try {
      const exporterCfg = getModerationConfig()?.observability?.otlpExporter;
      if (!exporterCfg?.enabled || !exporterCfg.endpoint) return stats;
      const payload = buildOtlpMetricsPayload(collectSnapshot());
      const headers = {};
      if (typeof getAuthToken === 'function' && typeof exporterCfg.authTokenSecret === 'string') {
        const token = getAuthToken(exporterCfg.authTokenSecret);
        if (typeof token === 'string' && token.length) headers.Authorization = `Bearer ${token}`;
      }
      const base = new URL(exporterCfg.endpoint);
      if (base.search || base.hash) throw new Error('OTLP collector endpoint must not include a query or fragment.');
      const endpoint = new URL('/v1/metrics', base.origin + base.pathname.replace(/\/+$/, '')).href;
      const res = await forwardJson(endpoint, {
        method: 'POST',
        body: payload,
        headers,
        timeoutMs: exporterCfg.timeoutMs || 5000,
        proxyOpts: {
          allowLoopbackHttp: exporterCfg.allowLoopbackHttp === true,
          allowPrivateNetwork: exporterCfg.allowPrivateNetwork === true,
        },
      });
      if (!res || !Number.isInteger(res.status) || res.status < 200 || res.status >= 300) {
        throw new Error('OTLP collector returned HTTP ' + String(res?.status ?? 'unknown') + '.');
      }
      stats.sent += 1;
      stats.lastSentAt = Date.now();
      stats.lastError = null;
    } catch (err) {
      stats.failed += 1;
      stats.lastError = String(err?.message || err).slice(0, 200);
    } finally {
      inFlight = false;
    }
    return stats;
  }

  function schedule() {
    // M-1 (2026-12-09 cyclic review): a disabled or unreadable config must keep
    // a slow re-check poll alive, otherwise enabling the exporter at runtime
    // (config save / hot update) would never take effect until restart. Enabled
    // deployments tick at their configured interval; disabled ones poll slowly.
    let intervalMs = Number.isInteger(disabledPollMs) && disabledPollMs > 0 ? disabledPollMs : 30_000;
    try {
      const exporterCfg = getModerationConfig()?.observability?.otlpExporter;
      if (exporterCfg?.enabled && exporterCfg.endpoint) {
        intervalMs = Number.isInteger(exporterCfg.intervalMs) ? exporterCfg.intervalMs : 15000;
      }
    } catch { /* unreadable moderation config: keep the slow re-check poll */ }
    if (timer) clearTimeout(timer);
    timer = setTimeout(() => {
      exportOnce().finally(() => {
        if (!stopped) schedule();
      });
    }, intervalMs);
    timer.unref?.();
    return true;
  }

  return Object.freeze({
    start() {
      if (!stopped) return false;
      stopped = false;
      return schedule();
    },
    stop() {
      stopped = true;
      if (timer) { clearTimeout(timer); timer = null; }
      return true;
    },
    exportOnce,
    getStats: () => ({ ...stats, active: !stopped && timer !== null }),
  });
}
