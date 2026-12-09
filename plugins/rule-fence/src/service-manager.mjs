// SPDX-License-Identifier: AGPL-3.0-only
// Out-of-process manager and strict loopback HTTP client for the Python deterministic rule-fence worker.
import crypto from 'node:crypto';
import http from 'node:http';
import path from 'node:path';
import { spawn } from 'node:child_process';
import {
  CONTENT_INSPECT_V2_PROTOCOL_VERSION,
  assertSafeRegexPattern,
  validateContentInspectVerdict,
} from '@aegis/shared';

const PLUGIN_ROOT = path.resolve(import.meta.dirname, '..');
const MAX_RESPONSE_BYTES = 2 * 1024 * 1024;
const MAX_STDOUT_BUF_CHARS = 16 * 1024;
const DEFAULT_MAX_WORKER_RSS_BYTES = 512 * 1024 * 1024;

function parseRssLimit(raw, multiplier = 1) {
  if (typeof raw === 'boolean' || (typeof raw !== 'number' && typeof raw !== 'string')
    || (typeof raw === 'string' && raw.trim() === '')) {
    throw new TypeError('Worker RSS limit must be a non-negative number.');
  }
  const amount = Number(raw);
  const bytes = Math.trunc(amount * multiplier);
  if (!Number.isFinite(amount) || amount < 0 || !Number.isSafeInteger(bytes) || (amount > 0 && bytes < 1)) {
    throw new RangeError('Worker RSS limit must be zero or at least one byte.');
  }
  return bytes;
}

function resolveDefaultMaxWorkerRssBytes() {
  const raw = process.env.AEGIS_WORKER_MAX_RSS_MB;
  return raw === undefined ? DEFAULT_MAX_WORKER_RSS_BYTES : parseRssLimit(raw, 1024 * 1024);
}

function normalizeMaxWorkerRssBytes(raw) {
  return raw === undefined || raw === null ? resolveDefaultMaxWorkerRssBytes() : parseRssLimit(raw);
}

function formatLoopbackHostForUrl(host) {
  const bare = String(host || '').trim().replace(/^\[|\]$/g, '');
  return bare.includes(':') ? `[${bare}]` : bare;
}

function assertLoopbackHost(rawHost) {
  const bare = String(rawHost || '').trim().toLowerCase().replace(/^\[|\]$/g, '');
  if (bare !== '127.0.0.1' && bare !== 'localhost' && bare !== '::1') {
    throw new Error(`Rule-fence engine endpoint must bind strictly to loopback (got ${rawHost}).`);
  }
  return bare;
}

function assertLoopbackUrl(rawUrl) {
  const parsed = new URL(rawUrl);
  if (parsed.protocol !== 'http:') throw new Error('Rule-fence client only permits loopback http:// endpoints.');
  if (parsed.username || parsed.password || (parsed.pathname && parsed.pathname !== '/') || parsed.search || parsed.hash) {
    throw new Error('Rule-fence baseUrl must be a bare loopback origin.');
  }
  assertLoopbackHost(parsed.hostname);
  return parsed.origin;
}

function sanitizedEnv() {
  const env = { PYTHONUTF8: '1', PYTHONIOENCODING: 'utf-8', PYTHONDONTWRITEBYTECODE: '1' };
  for (const key of ['PATH', 'LANG', 'LC_ALL', 'LC_CTYPE', 'HOME', 'USERPROFILE', 'TMPDIR', 'TEMP', 'TMP', 'SystemRoot', 'WINDIR']) {
    if (typeof process.env[key] === 'string') env[key] = process.env[key];
  }
  if (process.env.AEGIS_FENCE_USE_RE2 !== undefined) {
    env.AEGIS_FENCE_USE_RE2 = ['1', 'true', 'yes', 'on'].includes(process.env.AEGIS_FENCE_USE_RE2.trim().toLowerCase()) ? '1' : '0';
  }
  return env;
}

function waitWithSignal(promise, signal) {
  if (!signal) return promise;
  if (signal.aborted) return Promise.reject(new Error('Rule-fence request cancelled.'));
  return new Promise((resolve, reject) => {
    const onAbort = () => reject(new Error('Rule-fence request cancelled.'));
    signal.addEventListener('abort', onAbort, { once: true });
    promise.then(
      val => {
        signal.removeEventListener('abort', onAbort);
        resolve(val);
      },
      err => {
        signal.removeEventListener('abort', onAbort);
        reject(err);
      },
    );
  });
}

function httpJsonRequest(baseUrl, pathname, { method = 'GET', body, timeoutMs = 8000, signal, token = null, extraHeaders = null } = {}) {
  const origin = assertLoopbackUrl(baseUrl);
  const parsed = new URL(pathname, origin);
  const payloadBuf = body !== undefined ? Buffer.from(JSON.stringify(body), 'utf8') : null;
  const headers = {
    Accept: 'application/json',
    ...(extraHeaders && typeof extraHeaders === 'object' ? extraHeaders : {}),
    ...(typeof token === 'string' && token ? { 'X-Aegis-Service-Token': token } : {}),
    ...(payloadBuf !== null ? { 'Content-Type': 'application/json', 'Content-Length': String(payloadBuf.length) } : {}),
  };

  return new Promise((resolve, reject) => {
    if (signal?.aborted) { reject(new Error('Rule-fence request cancelled.')); return; }
    let settled = false;
    let timer = null;
    const done = (err, value) => {
      if (settled) return;
      settled = true;
      if (timer) clearTimeout(timer);
      if (signal) signal.removeEventListener('abort', onAbort);
      if (err) reject(err);
      else resolve(value);
    };

    const req = http.request({
      hostname: parsed.hostname.replace(/^\[|\]$/g, ''),
      port: parsed.port || 80,
      path: parsed.pathname + parsed.search,
      method,
      headers,
      timeout: timeoutMs,
    }, res => {
      const chunks = [];
      let bytes = 0;
      res.on('data', chunk => {
        bytes += chunk.length;
        if (bytes > MAX_RESPONSE_BYTES) {
          req.destroy();
          done(new Error('Rule-fence response exceeded 2 MiB limit.'));
          return;
        }
        chunks.push(chunk);
      });
      res.on('end', () => {
        const text = Buffer.concat(chunks).toString('utf8');
        let json = null;
        try { json = text ? JSON.parse(text) : {}; } catch {}
        done(null, { status: res.statusCode || 0, data: json, rawText: text });
      });
      res.on('error', err => done(err));
    });

    const onAbort = () => { req.destroy(); done(new Error('Rule-fence request cancelled.')); };
    if (signal) signal.addEventListener('abort', onAbort, { once: true });
    timer = setTimeout(() => { req.destroy(); done(new Error(`Rule-fence timed out after ${timeoutMs}ms.`)); }, timeoutMs);
    timer.unref?.();
    req.on('error', err => done(err));
    if (payloadBuf) req.write(payloadBuf);
    req.end();
  });
}

function terminateChild(proc) {
  if (!proc || proc.exitCode !== null || proc.signalCode !== null) return Promise.resolve();
  return new Promise((resolve, reject) => {
    const onExit = () => { clearTimeout(timer); resolve(); };
    const timer = setTimeout(() => {
      try {
        // SIGKILL is a request, not proof of exit. Keep waiting for the exit event.
        if (!proc.kill('SIGKILL') && (proc.exitCode !== null || proc.signalCode !== null)) onExit();
      } catch (error) { proc.removeListener('exit', onExit); reject(error); }
    }, 2000);
    timer.unref?.();
    proc.once('exit', onExit);
    try { proc.kill('SIGTERM'); } catch (error) { clearTimeout(timer); proc.removeListener('exit', onExit); reject(error); }
  });
}

export function createRuleFenceClient(options = {}) {
  const rawPool = options.poolSize !== undefined && options.poolSize !== null
    ? options.poolSize
    : (Number.isInteger(Number(process.env.AEGIS_WORKER_POOL_SIZE)) ? Number(process.env.AEGIS_WORKER_POOL_SIZE) : 1);
  const poolSize = Number.isInteger(rawPool) && rawPool > 1 ? Math.min(8, rawPool) : 1;
  const poolable = poolSize > 1 && !options.baseUrl && options.spawnService !== false && typeof options.inspectTransport !== 'function';
  if (!poolable) return createSingleRuleFenceWorkerClient(options);

  // Horizontal worker pool (D-06), mirroring the moderation engine pool: one
  // stream stays pinned to one instance (context-sharing protocol §3), unkeyed
  // requests spread by least in-flight, and dormant slots wake only under
  // spawn pressure. Each slot is a full single-worker client with unchanged
  // lazy-start, watchdog and idle-recycle semantics.
  const slots = Array.from({ length: poolSize }, () => createSingleRuleFenceWorkerClient({ ...options }));

  function pickSlot(affinityKey) {
    if (typeof affinityKey === 'string' && affinityKey) {
      // Stage 2 truncates requestId/streamId to 128 chars on the wire; hash
      // the same normalized key so generation observation matches routing.
      return slots[fnv1a32(affinityKey.slice(0, 128)) % slots.length];
    }
    let bestStarted = null;
    for (const slot of slots) {
      const m = slot.getMetrics();
      if (!m.running) continue;
      if (!bestStarted || m.inFlight < bestStarted.metrics.inFlight) bestStarted = { slot, metrics: m };
    }
    if (bestStarted) {
      if (bestStarted.metrics.inFlight >= RULE_FENCE_SPAWN_PRESSURE) {
        for (const slot of slots) {
          if (!slot.getMetrics().running) return slot;
        }
      }
      return bestStarted.slot;
    }
    return slots[0];
  }

  const pool = {
    async ensureRunning({ signal } = {}) { return slots[0].ensureRunning({ signal }); },
    async inspect(inspectRequest, config, { signal } = {}) {
      // M-3 (2026-12-09 cyclic review): the fence worker holds no per-instance
      // cross-round state (stream state lives in the Node plugin), so affinity
      // is only honored for stream stages; single-shot rounds spread by least
      // in-flight so low traffic converges back to one running instance.
      const stage = inspectRequest?.stage;
      const streamStage = stage === 'stream_start' || stage === 'stream_chunk' || stage === 'stream_end';
      const key = (typeof inspectRequest?.streamId === 'string' && inspectRequest.streamId)
        || (streamStage && typeof inspectRequest?.requestId === 'string' && inspectRequest.requestId)
        || null;
      return pickSlot(key).inspect(inspectRequest, config, { signal });
    },
    getMetricsForAffinity(affinityKey) {
      if (typeof affinityKey !== 'string' || !affinityKey) return pool.getMetrics();
      return slots[fnv1a32(affinityKey.slice(0, 128)) % slots.length].getMetrics();
    },
    // Regex validation is a global configuration operation: always the primary slot.
    async validateRegexes(patterns, { signal } = {}) { return slots[0].validateRegexes(patterns, { signal }); },
    async getHealth({ signal } = {}) { return slots[0].getHealth({ signal }); },
    async checkWorkerMemory({ signal } = {}) {
      let checked = false;
      let recycled = false;
      let deferred = false;
      let rssBytes = 0;
      for (const slot of slots) {
        const res = await slot.checkWorkerMemory({ signal });
        checked = checked || res.checked === true;
        recycled = recycled || res.recycled === true;
        deferred = deferred || res.deferred === true;
        rssBytes = Math.max(rssBytes, res.rssBytes || 0);
      }
      return { checked, recycled, deferred, rssBytes };
    },
    getMetrics() {
      const list = slots.map(slot => slot.getMetrics());
      const primary = list[0];
      return {
        ...primary,
        running: list.some(m => m.running === true),
        inFlight: list.reduce((acc, m) => acc + (m.inFlight || 0), 0),
        recycleCount: list.reduce((acc, m) => acc + (m.recycleCount || 0), 0),
        pendingRecycle: list.some(m => m.pendingRecycle === true),
        poolSize: slots.length,
        instances: list.map((m, index) => ({
          index,
          running: m.running === true,
          pid: m.pid ?? null,
          inFlight: m.inFlight || 0,
          recycleCount: m.recycleCount || 0,
          rssBytes: m.lastWorkerRssBytes || 0,
        })),
      };
    },
    async close() { await Promise.all(slots.map(slot => slot.close())); },
    isClosed: () => slots.every(slot => slot.isClosed()),
  };
  return Object.freeze(pool);
}

const RULE_FENCE_SPAWN_PRESSURE = 2;

function fnv1a32(value) {
  let hash = 0x811c9dc5;
  for (let i = 0; i < value.length; i += 1) {
    hash ^= value.charCodeAt(i);
    hash = Math.imul(hash, 0x01000193) >>> 0;
  }
  return hash >>> 0;
}

function createSingleRuleFenceWorkerClient({
  baseUrl = null,
  pythonPath = process.env.AEGIS_PYTHON_PATH?.trim() || (process.platform === 'win32' ? 'python' : 'python3'),
  host = '127.0.0.1',
  port = 0,
  spawnService = !baseUrl,
  timeoutMs = 8000,
  serviceToken = null,
  inspectTransport = null,
  maxWorkerRssBytes = undefined,
  rssCheckIntervalMs = 30000,
} = {}) {
  const safeHost = assertLoopbackHost(host);
  if (!Number.isInteger(port) || port < 0 || port > 65535) throw new RangeError('Rule-fence port must be an integer from 0 to 65535.');
  const effectiveMaxRssBytes = normalizeMaxWorkerRssBytes(maxWorkerRssBytes);
  const effectiveCheckIntervalMs = Number.isFinite(Number(rssCheckIntervalMs)) && Number(rssCheckIntervalMs) > 0
    ? Math.max(50, Math.trunc(Number(rssCheckIntervalMs)))
    : 0;
  let activeBaseUrl = baseUrl ? assertLoopbackUrl(baseUrl) : null;
  let child = null;
  let starting = null;
  let recycling = null;
  let closed = false;
  let activeToken = typeof serviceToken === 'string' && serviceToken ? serviceToken : null;
  let inFlightCount = 0;
  let recycleCount = 0;
  let lastWorkerRssBytes = 0;
  let lastWorkerPid = null;
  let pendingRecycle = false;
  let externalHealthy = false;

  function clearExternalHealth() {
    if (spawnService) return;
    externalHealthy = false;
    lastWorkerRssBytes = 0;
    lastWorkerPid = null;
  }

  function recordExternalBusinessSuccess() {
    if (!spawnService) externalHealthy = true;
  }

  async function recycleIdleChild() {
    if (recycling) return recycling;
    if (closed || !spawnService || !child || inFlightCount > 0) return false;
    const proc = child;
    pendingRecycle = false;
    child = null;
    lastWorkerRssBytes = 0;
    lastWorkerPid = null;
    activeBaseUrl = null;
    if (spawnService) activeToken = null;
    recycleCount += 1;
    recycling = (async () => {
      await terminateChild(proc);
      return true;
    })().finally(() => {
      recycling = null;
    });
    return recycling;
  }

  async function ensureRunning({ signal } = {}) {
    if (typeof inspectTransport === 'function') return 'in-process://mock-fence';
    if (closed) throw new Error('Rule-fence client is closed.');
    if (signal?.aborted) throw new Error('Rule-fence request cancelled.');
    if (recycling) await waitWithSignal(recycling, signal);
    if (closed) throw new Error('Rule-fence client is closed.');
    if (signal?.aborted) throw new Error('Rule-fence request cancelled.');
    if (activeBaseUrl && !spawnService) return activeBaseUrl;
    if (activeBaseUrl && child && child.exitCode === null && child.signalCode === null) return activeBaseUrl;
    if (!spawnService) throw new Error('Rule-fence baseUrl is not configured.');

    if (!starting) {
      starting = (async () => {
        const spawnToken = crypto.randomBytes(32).toString('base64url');
        const proc = spawn(
          pythonPath,
          ['-B', '-m', 'engine.server', '--host', safeHost, '--port', String(port || 0)],
          {
            cwd: PLUGIN_ROOT,
            shell: false,
            windowsHide: true,
            env: { ...sanitizedEnv(), AEGIS_FENCE_SERVICE_TOKEN: spawnToken },
            stdio: ['ignore', 'pipe', 'pipe'],
          },
        );
        child = proc;
        lastWorkerPid = proc.pid ?? lastWorkerPid;
        activeToken = spawnToken;
        let exited = false;
        let readyPort = 0;
        let stdoutBuf = '';
        proc.on('error', () => { exited = true; });
        proc.once('exit', () => {
          exited = true;
          if (child === proc) {
            child = null;
            lastWorkerRssBytes = 0;
            lastWorkerPid = null;
            pendingRecycle = false;
            if (spawnService) { activeBaseUrl = null; activeToken = null; }
          }
        });
        proc.stdout?.on('data', chunk => {
          if (readyPort) return;
          stdoutBuf += chunk.toString('utf8');
          if (stdoutBuf.length > MAX_STDOUT_BUF_CHARS) {
            stdoutBuf = stdoutBuf.slice(-MAX_STDOUT_BUF_CHARS);
          }
          let nl;
          while ((nl = stdoutBuf.indexOf('\n')) >= 0) {
            const line = stdoutBuf.slice(0, nl).trim();
            stdoutBuf = stdoutBuf.slice(nl + 1);
            if (!readyPort && line.startsWith('AEGIS_FENCE_READY ')) {
              try {
                const parsed = JSON.parse(line.slice('AEGIS_FENCE_READY '.length));
                if (Number.isInteger(parsed?.port) && parsed.port > 0 && parsed.port <= 65535 && (port === 0 || parsed.port === port)) {
                  readyPort = parsed.port;
                  stdoutBuf = '';
                }
              } catch {}
            }
          }
        });
        proc.stderr?.resume();

        const deadline = Date.now() + Math.max(4000, timeoutMs);
        while (Date.now() < deadline && !closed && !exited) {
          if (readyPort > 0) {
            const url = assertLoopbackUrl(`http://${formatLoopbackHostForUrl(safeHost)}:${readyPort}`);
            try {
              const challenge = crypto.randomBytes(16).toString('hex');
              const expectedProof = crypto.createHmac('sha256', spawnToken).update(`status:${challenge}`, 'utf8').digest('hex');
              const probe = await httpJsonRequest(url, '/api/status', {
                timeoutMs: 1000,
                token: spawnToken,
                extraHeaders: { 'X-Aegis-Challenge': challenge },
              });
              const actualProof = typeof probe.data?.token_proof === 'string' ? probe.data.token_proof : '';
              const ok = actualProof.length === expectedProof.length
                && crypto.timingSafeEqual(Buffer.from(actualProof, 'utf8'), Buffer.from(expectedProof, 'utf8'));
              if (closed || child !== proc || activeToken !== spawnToken || exited) break;
              if (probe.status === 200 && probe.data?.status === 'ok' && ok) {
                lastWorkerRssBytes = Number(probe.data?.metrics?.rssBytes) || 0;
                lastWorkerPid = Number(probe.data?.metrics?.pid) || proc.pid || null;
                activeBaseUrl = url;
                return url;
              }
            } catch {}
          }
          await new Promise(r => setTimeout(r, 50));
        }
        if (child === proc) child = null;
        if (spawnService) activeToken = null;
        await terminateChild(proc);
        throw new Error('Failed to start out-of-process rule-fence engine.');
      })().finally(() => { starting = null; });
      starting.catch(() => {});
    }
    return waitWithSignal(starting, signal);
  }

  async function inspect(inspectRequest, config, { signal } = {}) {
    const stage = inspectRequest?.stage || 'input';
    inFlightCount += 1;
    try {
      const body = { request: inspectRequest, config };
      if (typeof inspectTransport === 'function') {
        const raw = await inspectTransport(body, { signal });
        return {
          verdict: validateContentInspectVerdict(raw?.verdict ?? raw, {
            stage,
            expectedProtocolVersion: CONTENT_INSPECT_V2_PROTOCOL_VERSION,
          }),
          telemetry: raw?.telemetry ?? { engineUsed: 'rule-fence', fallbackUsed: false },
        };
      }
      const url = await ensureRunning({ signal });
      const res = await httpJsonRequest(url, '/api/inspect', {
        method: 'POST',
        body,
        timeoutMs,
        signal,
        token: activeToken,
      });
      if (res.status !== 200 || !res.data?.verdict) {
        throw new Error(`Rule-fence returned HTTP ${res.status}`);
      }
      const verdict = validateContentInspectVerdict(res.data.verdict, {
        stage,
        expectedProtocolVersion: CONTENT_INSPECT_V2_PROTOCOL_VERSION,
      });
      recordExternalBusinessSuccess();
      return { verdict, telemetry: res.data.telemetry || { engineUsed: 'rule-fence', fallbackUsed: false } };
    } catch (error) {
      clearExternalHealth();
      return {
        verdict: validateContentInspectVerdict({
          protocolVersion: CONTENT_INSPECT_V2_PROTOCOL_VERSION,
          decision: 'block',
          categories: ['fence.fail_closed'],
          ruleId: 'FENCE-ENGINE-UNAVAILABLE',
          failClosed: true,
          reason: `Offline rule-fence unavailable (fail-closed): ${error?.message || 'engine error'}.`,
          ...(inspectRequest?.requestId ? { requestId: inspectRequest.requestId } : {}),
        }, { stage }),
        telemetry: { engineUsed: 'rule-fence-fail-closed', fallbackUsed: false },
      };
    } finally {
      inFlightCount = Math.max(0, inFlightCount - 1);
      if (pendingRecycle && inFlightCount === 0 && !closed && !recycling) {
        void recycleIdleChild().catch(() => {});
      }
    }
  }

  async function validateRegexes(patterns, { signal } = {}) {
    if (!Array.isArray(patterns) || patterns.length === 0) return { ok: true };
    if (patterns.length > 256) {
      const bad = new Error('patterns cannot exceed 256 entries');
      bad.status = 400;
      throw bad;
    }
    if (typeof inspectTransport === 'function') {
      for (const raw of patterns) {
        if (typeof raw !== 'string' || !raw.trim()) continue;
        try {
          assertSafeRegexPattern(raw, 'rule-fence');
        } catch (err) {
          const bad = new Error(err?.message || 'Invalid regular expression pattern.');
          bad.status = 400;
          throw bad;
        }
      }
      return { ok: true };
    }
    inFlightCount += 1;
    let url;
    let res;
    try {
      try {
        url = await ensureRunning({ signal });
        res = await httpJsonRequest(url, '/api/validate-regex', {
          method: 'POST',
          body: { patterns },
          timeoutMs: 3000,
          signal,
          token: activeToken,
        });
      } catch (err) {
        clearExternalHealth();
        const unavailable = new Error(err?.message || 'Rule-fence engine unavailable.');
        unavailable.status = 503;
        unavailable.cause = err;
        throw unavailable;
      }
      if (res.status === 200 && res.data?.ok === true) {
        recordExternalBusinessSuccess();
        return { ok: true };
      }
      if (res.status === 400) {
        const bad = new Error(res.data?.error || 'Invalid Python regular expression pattern.');
        bad.status = 400;
        throw bad;
      }
      clearExternalHealth();
      const unavailable = new Error(res.data?.error || `Rule-fence validation failed with HTTP ${res.status}.`);
      unavailable.status = 503;
      throw unavailable;
    } finally {
      inFlightCount = Math.max(0, inFlightCount - 1);
      if (pendingRecycle && inFlightCount === 0 && !closed && !recycling) {
        void recycleIdleChild().catch(() => {});
      }
    }
  }

  async function getHealth({ signal } = {}) {
    if (typeof inspectTransport === 'function') return { status: 'ok', engine: 'rule-fence', mode: 'mock-transport' };
    if (!activeBaseUrl || closed) return null;
    const healthUrl = activeBaseUrl;
    const healthToken = activeToken;
    const healthChild = child;
    try {
      const res = await httpJsonRequest(healthUrl, '/api/status', { timeoutMs: 1200, signal, token: healthToken });
      if (closed || activeBaseUrl !== healthUrl || activeToken !== healthToken || child !== healthChild) return null;
      const metrics = res.data?.metrics;
      // Minimal public readiness is not authenticated health evidence.
      const healthy = res.status === 200 && res.data?.status === 'ok'
        && metrics && Number.isInteger(metrics.pid) && metrics.pid > 0
        && typeof metrics.rssBytes === 'number' && Number.isFinite(metrics.rssBytes) && metrics.rssBytes >= 0;
      if (!healthy) {
        clearExternalHealth();
        return null;
      }
      externalHealthy = true;
      lastWorkerRssBytes = metrics.rssBytes;
      lastWorkerPid = metrics.pid;
      return res.data;
    } catch {
      if (activeBaseUrl === healthUrl && activeToken === healthToken && child === healthChild) clearExternalHealth();
      return null;
    }
  }

  async function checkWorkerMemory({ signal } = {}) {
    if (!spawnService || closed || typeof inspectTransport === 'function' || !activeBaseUrl || !child || effectiveMaxRssBytes <= 0) {
      return { checked: false, recycled: false, deferred: false, rssBytes: lastWorkerRssBytes };
    }
    const probeUrl = activeBaseUrl;
    const probeToken = activeToken;
    const probeChild = child;
    try {
      const res = await httpJsonRequest(probeUrl, '/api/status', { timeoutMs: 1200, signal, token: probeToken });
      if (res.status !== 200 || !res.data || closed || activeBaseUrl !== probeUrl || child !== probeChild || activeToken !== probeToken) {
        return { checked: false, recycled: false, deferred: false, rssBytes: lastWorkerRssBytes };
      }
      const rssBytes = Number(res.data?.metrics?.rssBytes) || 0;
      const pid = Number(res.data?.metrics?.pid) || lastWorkerPid;
      lastWorkerRssBytes = rssBytes;
      lastWorkerPid = pid;
      if (rssBytes > effectiveMaxRssBytes) {
        pendingRecycle = true;
        if (inFlightCount === 0) {
          const recycled = await recycleIdleChild();
          return { checked: true, recycled, deferred: false, rssBytes };
        }
        return { checked: true, recycled: false, deferred: true, rssBytes };
      }
      pendingRecycle = false;
      return { checked: true, recycled: false, deferred: false, rssBytes };
    } catch {
      return { checked: false, recycled: false, deferred: false, rssBytes: lastWorkerRssBytes };
    }
  }

  function getMetrics() {
    return {
      running: !closed && (spawnService ? Boolean(child && child.exitCode === null && child.signalCode === null) : externalHealthy),
      externallyManaged: !spawnService,
      pid: child?.pid ?? lastWorkerPid,
      inFlight: inFlightCount,
      recycleCount,
      pendingRecycle,
      lastWorkerRssBytes,
      maxWorkerRssBytes: effectiveMaxRssBytes,
    };
  }

  const watchdogTimer = (spawnService && effectiveMaxRssBytes > 0 && effectiveCheckIntervalMs > 0)
    ? setInterval(() => {
        if (!closed && child && activeBaseUrl) {
          void checkWorkerMemory().catch(() => {});
        }
      }, effectiveCheckIntervalMs)
    : null;
  watchdogTimer?.unref?.();

  async function close() {
    closed = true;
    externalHealthy = false;
    if (watchdogTimer) clearInterval(watchdogTimer);
    if (starting) await starting.catch(() => {});
    if (recycling) await recycling.catch(() => {});
    const proc = child;
    child = null;
    lastWorkerRssBytes = 0;
    lastWorkerPid = null;
    activeBaseUrl = null;
    pendingRecycle = false;
    if (spawnService) activeToken = null;
    await terminateChild(proc);
  }

  return Object.freeze({
    ensureRunning,
    inspect,
    validateRegexes,
    getHealth,
    checkWorkerMemory,
    getMetrics,
    close,
    isClosed: () => closed,
  });
}
