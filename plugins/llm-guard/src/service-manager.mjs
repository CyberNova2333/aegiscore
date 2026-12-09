// SPDX-License-Identifier: AGPL-3.0-only
// Out-of-process manager and strict loopback HTTP client for the Python multimodal LLM guard engine.
import crypto from 'node:crypto';
import http from 'node:http';
import path from 'node:path';
import { spawn } from 'node:child_process';
import {
  CONTENT_INSPECT_V2_PROTOCOL_VERSION,
  validateContentInspectVerdict,
} from '@aegis/shared';

const PLUGIN_ROOT = path.resolve(import.meta.dirname, '..');
const MAX_RESPONSE_BYTES = 2 * 1024 * 1024;
const DEFAULT_MAX_WORKER_RSS_BYTES = 512 * 1024 * 1024;

function resolveDefaultMaxWorkerRssBytes() {
  const raw = process.env.AEGIS_WORKER_MAX_RSS_MB;
  return raw === undefined ? DEFAULT_MAX_WORKER_RSS_BYTES : parseRssLimit(raw, 1024 * 1024);
}

function parseRssLimit(raw, multiplier = 1) {
  if ((typeof raw !== 'number' && typeof raw !== 'string') || (typeof raw === 'string' && !raw.trim())) {
    throw new TypeError('Worker RSS limit must be a non-negative number; only explicit 0 disables it.');
  }
  const n = Number(raw);
  const bytes = Math.trunc(n * multiplier);
  if (!Number.isFinite(n) || n < 0 || !Number.isSafeInteger(bytes) || (n > 0 && bytes < 1)) {
    throw new TypeError('Worker RSS limit must resolve to a non-negative safe integer byte count.');
  }
  return bytes;
}

function normalizeMaxWorkerRssBytes(raw) {
  if (raw === undefined || raw === null) return resolveDefaultMaxWorkerRssBytes();
  return parseRssLimit(raw);
}

const PROVIDER_SECRET_KEYS = Object.freeze({
  'openai-compat': Object.freeze(['OPENAI_API_KEY']),
  webhook: Object.freeze(['WEBHOOK_API_KEY', 'OPENAI_API_KEY']),
  'aliyun-green': Object.freeze(['ALIYUN_ACCESS_KEY_ID', 'ALIYUN_ACCESS_KEY_SECRET']),
  'tencent-tms': Object.freeze(['TENCENT_SECRET_ID', 'TENCENT_SECRET_KEY']),
  'baidu-aip': Object.freeze(['BAIDU_API_KEY', 'BAIDU_SECRET_KEY']),
});

function formatLoopbackHostForUrl(host) {
  const bare = String(host || '').trim().replace(/^\[|\]$/g, '');
  return bare.includes(':') ? `[${bare}]` : bare;
}

export function assertLoopbackHost(rawHost) {
  const bare = String(rawHost || '').trim().toLowerCase().replace(/^\[|\]$/g, '');
  if (bare !== '127.0.0.1' && bare !== 'localhost' && bare !== '::1') {
    throw new Error(`LLM guard engine endpoint must bind strictly to loopback (got ${rawHost}).`);
  }
  return bare;
}

function assertLoopbackUrl(rawUrl) {
  const parsed = new URL(rawUrl);
  if (parsed.protocol !== 'http:') throw new Error('LLM guard client only permits loopback http:// endpoints.');
  if (parsed.username || parsed.password || (parsed.pathname && parsed.pathname !== '/') || parsed.search || parsed.hash) {
    throw new Error('LLM guard baseUrl must be a bare loopback origin without credentials or path.');
  }
  assertLoopbackHost(parsed.hostname);
  return parsed.origin;
}

function sanitizedEngineEnv() {
  const env = { PYTHONUTF8: '1', PYTHONIOENCODING: 'utf-8', PYTHONDONTWRITEBYTECODE: '1' };
  for (const key of ['PATH', 'LANG', 'LC_ALL', 'LC_CTYPE', 'HOME', 'USERPROFILE', 'TMPDIR', 'TEMP', 'TMP', 'SystemRoot', 'WINDIR', 'SSL_CERT_FILE', 'SSL_CERT_DIR']) {
    if (typeof process.env[key] === 'string') env[key] = process.env[key];
  }
  if (process.env.AEGIS_SANDBOX_PDF_EXTRACT !== undefined) {
    const rawSandbox = process.env.AEGIS_SANDBOX_PDF_EXTRACT.trim().toLowerCase();
    env.AEGIS_SANDBOX_PDF_EXTRACT = ['1', 'true', 'yes', 'on'].includes(rawSandbox) ? '1' : '0';
  }
  if (process.env.AEGIS_SANDBOX_PDF_IMAGES !== undefined) {
    const rawImages = process.env.AEGIS_SANDBOX_PDF_IMAGES.trim().toLowerCase();
    env.AEGIS_SANDBOX_PDF_IMAGES = ['1', 'true', 'yes', 'on'].includes(rawImages) ? '1' : '0';
  }
  if (process.env.AEGIS_ALIYUN_TLS_MODE !== undefined) {
    const aliyunTlsMode = String(process.env.AEGIS_ALIYUN_TLS_MODE).trim();
    if (aliyunTlsMode && aliyunTlsMode !== 'required' && aliyunTlsMode !== 'x25519') {
      throw new Error('AEGIS_ALIYUN_TLS_MODE must be required or x25519.');
    }
    if (aliyunTlsMode) env.AEGIS_ALIYUN_TLS_MODE = aliyunTlsMode;
  }
  return env;
}

function normalizeTimeoutMs(raw, fallback = 15000) {
  const n = Number(raw);
  return Number.isFinite(n) ? Math.max(500, Math.trunc(n)) : fallback;
}

function httpJsonRequest(baseUrl, pathname, { method = 'GET', body, timeoutMs = 15000, signal, token = null, extraHeaders = null } = {}) {
  const origin = assertLoopbackUrl(baseUrl);
  if (typeof pathname !== 'string' || !pathname.startsWith('/') || pathname.startsWith('//')) {
    throw new Error('Invalid moderation engine loopback path.');
  }
  const parsed = new URL(pathname, origin);
  if (parsed.origin !== origin) throw new Error('Moderation engine request path cannot escape service origin.');
  const effectiveTimeout = normalizeTimeoutMs(timeoutMs, 15000);
  const payloadBuf = body !== undefined ? Buffer.from(JSON.stringify(body), 'utf8') : null;
  const headers = {
    Accept: 'application/json',
    ...(extraHeaders && typeof extraHeaders === 'object' ? extraHeaders : {}),
    ...(typeof token === 'string' && token ? { 'X-Aegis-Service-Token': token } : {}),
    ...(payloadBuf !== null ? { 'Content-Type': 'application/json', 'Content-Length': String(payloadBuf.length) } : {}),
  };

  return new Promise((resolve, reject) => {
    if (signal?.aborted) { reject(new Error('LLM moderation request cancelled.')); return; }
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
      timeout: effectiveTimeout,
    }, res => {
      const chunks = [];
      let bytes = 0;
      res.on('data', chunk => {
        bytes += chunk.length;
        if (bytes > MAX_RESPONSE_BYTES) {
          req.destroy();
          done(new Error('LLM moderation engine response exceeded 2 MiB limit.'));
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

    const onAbort = () => { req.destroy(); done(new Error('LLM moderation request cancelled.')); };
    if (signal) signal.addEventListener('abort', onAbort, { once: true });
    timer = setTimeout(() => { req.destroy(); done(new Error(`LLM moderation engine timed out after ${effectiveTimeout}ms.`)); }, effectiveTimeout);
    timer.unref?.();
    req.on('error', err => done(err));
    if (payloadBuf) req.write(payloadBuf);
    req.end();
  });
}

function terminateChildProcess(proc) {
  if (!proc || !proc.pid || proc.exitCode !== null || proc.signalCode !== null) return Promise.resolve();
  return new Promise(resolve => {
    const done = () => {
      clearTimeout(timer);
      proc.removeListener('exit', done);
      proc.removeListener('close', done);
      resolve();
    };
    // Rebinding a fixed port is safe only after the previous process exited.
    const timer = setTimeout(() => { try { proc.kill('SIGKILL'); } catch {} }, 2000);
    timer.unref?.();
    proc.once('exit', done);
    proc.once('close', done);
    try { proc.kill('SIGTERM'); } catch { if (proc.exitCode !== null || proc.signalCode !== null) done(); }
  });
}

function waitWithSignal(promise, signal) {
  if (!signal) return promise;
  return new Promise((resolve, reject) => {
    const onAbort = () => reject(new Error('LLM moderation request cancelled.'));
    if (signal.aborted) { onAbort(); return; }
    signal.addEventListener('abort', onAbort, { once: true });
    promise.then(
      value => { signal.removeEventListener('abort', onAbort); resolve(value); },
      error => { signal.removeEventListener('abort', onAbort); reject(error); },
    );
  });
}

function resolveScopedAuthCredentials(secretsFacade, config) {
  if (!secretsFacade || typeof secretsFacade.hasSecret !== 'function' || typeof secretsFacade.getSecret !== 'function') {
    return {};
  }
  const auth = {};
  const maybeRead = key => {
    try {
      if (secretsFacade.hasSecret(key)) {
        const val = secretsFacade.getSecret(key);
        if (typeof val === 'string' && val.length > 0) auth[key] = val;
      }
    } catch {}
  };
  maybeRead('LOCAL_GUARD_API_KEY');
  maybeRead('CANARY_API_KEY');
  if (config?.cloudOptIn === true) {
    const providerKeys = PROVIDER_SECRET_KEYS[config.cloudProvider] || [];
    for (const key of providerKeys) maybeRead(key);
  }
  return auth;
}

export function buildFailClosedModerationVerdict(stage, reason, { ruleId = 'MODERATION-ENGINE-ERROR', requestId = '', decision = null } = {}) {
  const resolvedDecision = decision || 'block';
  return validateContentInspectVerdict({
    protocolVersion: CONTENT_INSPECT_V2_PROTOCOL_VERSION,
    decision: resolvedDecision,
    categories: ['moderation.fail_closed'],
    ruleId,
    failClosed: true,
    reason,
    ...(requestId ? { requestId } : {}),
  }, { stage });
}

export function createModerationEngineClient(options = {}) {
  const rawPool = options.poolSize !== undefined && options.poolSize !== null
    ? options.poolSize
    : (Number.isInteger(Number(process.env.AEGIS_WORKER_POOL_SIZE)) ? Number(process.env.AEGIS_WORKER_POOL_SIZE) : 1);
  const poolSize = Number.isInteger(rawPool) && rawPool > 1 ? Math.min(8, rawPool) : 1;
  // Pools apply to spawned loopback workers only: external baseUrl services
  // and in-process transports are managed by their deployment owner.
  const poolable = poolSize > 1 && !options.baseUrl && options.spawnService !== false && typeof options.inspectTransport !== 'function';
  if (!poolable) return createSingleModerationWorkerClient(options);

  // Horizontal worker pool (D-06). Per the context-sharing protocol (§3), one
  // stream's rounds stay pinned to one instance: pickSlot routes by an
  // affinity key (streamId, falling back to requestId) so in-instance session
  // state (SC-1 digest cache) never goes cross-instance. Unkeyed requests
  // spread across started slots by least in-flight, waking dormant slots only
  // under spawn pressure. Every slot is a full single-worker client, so lazy
  // start, the RSS watchdog and idle recycling keep their exact semantics.
  const slots = Array.from({ length: poolSize }, () => createSingleModerationWorkerClient({ ...options }));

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
      if (bestStarted.metrics.inFlight >= WORKER_SPAWN_PRESSURE) {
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
      // M-3 (2026-12-09 cyclic review): affinity exists to keep per-instance
      // stream state (SC-1 digest cache) on one worker. Single-shot
      // input/output/combined rounds carry a fresh requestId per request —
      // hashing those would spray trivial traffic across every slot and defeat
      // the least-in-flight / dormant-slot design. Only stream stages hash
      // (streamId first; requestId fallback covers SDK stream callers that
      // omit streamId but repeat one id across rounds).
      const stage = inspectRequest?.stage;
      const streamStage = stage === 'stream_start' || stage === 'stream_chunk' || stage === 'stream_end';
      const key = (typeof inspectRequest?.streamId === 'string' && inspectRequest.streamId)
        || (streamStage && typeof inspectRequest?.requestId === 'string' && inspectRequest.requestId)
        || null;
      return pickSlot(key).inspect(inspectRequest, config, { signal });
    },
    // L-1: per-affinity slot metrics so callers tracking worker generations
    // (SC-1 digest pins) observe the slot that actually serves the stream,
    // not the pool's primary slot.
    getMetricsForAffinity(affinityKey) {
      if (typeof affinityKey !== 'string' || !affinityKey) return pool.getMetrics();
      return slots[fnv1a32(affinityKey.slice(0, 128)) % slots.length].getMetrics();
    },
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
    getBaseUrl: () => slots[0].getBaseUrl?.() ?? null,
  };
  return Object.freeze(pool);
}

const WORKER_SPAWN_PRESSURE = 2;

function fnv1a32(value) {
  let hash = 0x811c9dc5;
  for (let i = 0; i < value.length; i += 1) {
    hash ^= value.charCodeAt(i);
    hash = Math.imul(hash, 0x01000193) >>> 0;
  }
  return hash >>> 0;
}

function createSingleModerationWorkerClient({
  baseUrl = null,
  pythonPath = process.env.AEGIS_PYTHON_PATH?.trim() || (process.platform === 'win32' ? 'python' : 'python3'),
  host = '127.0.0.1',
  port = 0,
  spawnService = !baseUrl,
  timeoutMs = 15000,
  serviceToken = null,
  secretsFacade = null,
  inspectTransport = null,
  getBlockedOrigins = null,
  blockedOrigins = [],
  maxWorkerRssBytes = undefined,
  rssCheckIntervalMs = 30000,
} = {}) {
  const safeHost = assertLoopbackHost(host);
  const boundedTimeoutMs = normalizeTimeoutMs(timeoutMs, 15000);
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

  async function recycleIdleChild() {
    if (recycling) return recycling;
    if (closed || !spawnService || !child || inFlightCount > 0) return false;
    const proc = child;
    pendingRecycle = false;
    child = null;
    activeBaseUrl = null;
    lastWorkerRssBytes = 0;
    lastWorkerPid = null;
    if (spawnService) activeToken = null;
    recycleCount += 1;
    recycling = (async () => {
      await terminateChildProcess(proc);
      return true;
    })().finally(() => {
      recycling = null;
    });
    return recycling;
  }

  async function ensureRunning({ signal } = {}) {
    if (closed) throw new Error('LLM moderation engine client is closed.');
    if (signal?.aborted) throw new Error('LLM moderation request cancelled.');
    if (typeof inspectTransport === 'function') return 'in-process://mock-transport';
    if (recycling) await waitWithSignal(recycling, signal);
    if (closed) throw new Error('LLM moderation engine client is closed.');
    if (signal?.aborted) throw new Error('LLM moderation request cancelled.');
    if (activeBaseUrl && !spawnService) return activeBaseUrl;
    if (activeBaseUrl && child && child.exitCode === null && child.signalCode === null) return activeBaseUrl;
    if (!spawnService) throw new Error('LLM moderation engine baseUrl is not configured.');

    if (!starting) {
      starting = (async () => {
        const parsedPort = Number(port);
        const targetPort = Number.isInteger(parsedPort) && parsedPort > 0 && parsedPort <= 65535 ? parsedPort : 0;
        if (closed) throw new Error('LLM moderation engine client is closed.');
        const spawnToken = crypto.randomBytes(32).toString('base64url');
        const proc = spawn(
          pythonPath,
          ['-B', '-m', 'engine.server', '--host', safeHost, '--port', String(targetPort)],
          {
            cwd: PLUGIN_ROOT,
            shell: false,
            windowsHide: true,
            env: {
              ...sanitizedEngineEnv(),
              AEGIS_MODERATION_SERVICE_TOKEN: spawnToken,
            },
            stdio: ['ignore', 'pipe', 'pipe'],
          },
        );
        child = proc;
        lastWorkerPid = proc.pid ?? lastWorkerPid;
        activeToken = spawnToken;
        let exited = false;
        let spawnErr = null;
        let readyPort = 0;
        let stdoutBuf = '';
        proc.on('error', err => { spawnErr = err; exited = true; });
        proc.once('exit', () => {
          exited = true;
          if (child === proc) {
            child = null;
            pendingRecycle = false;
            lastWorkerRssBytes = 0;
            lastWorkerPid = null;
            if (spawnService) { activeBaseUrl = null; activeToken = null; }
          }
        });
        proc.stdout?.on('data', chunk => {
          stdoutBuf += chunk.toString('utf8');
          if (stdoutBuf.length > 65536) stdoutBuf = stdoutBuf.slice(-16384);
          let nl;
          while ((nl = stdoutBuf.indexOf('\n')) >= 0) {
            const line = stdoutBuf.slice(0, nl).trim();
            stdoutBuf = stdoutBuf.slice(nl + 1);
            if (!readyPort && line.startsWith('AEGIS_READY ')) {
              try {
                const parsed = JSON.parse(line.slice('AEGIS_READY '.length));
                const bound = Number(parsed?.port);
                if (Number.isInteger(bound) && bound > 0 && bound <= 65535 && (targetPort === 0 || bound === targetPort)) {
                  readyPort = bound;
                }
              } catch {}
            }
          }
        });
        proc.stderr?.resume();

        const deadline = Date.now() + Math.max(4000, boundedTimeoutMs);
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
              const proofMatches = actualProof.length === expectedProof.length
                && crypto.timingSafeEqual(Buffer.from(actualProof, 'utf8'), Buffer.from(expectedProof, 'utf8'));
              if (probe.status === 200 && probe.data?.status === 'ok' && proofMatches) {
                if (closed || child !== proc || activeToken !== spawnToken || exited) break;
                lastWorkerRssBytes = Number(probe.data?.metrics?.rssBytes) || 0;
                lastWorkerPid = Number(probe.data?.metrics?.pid) || proc.pid || null;
                activeBaseUrl = url;
                return url;
              }
            } catch {}
          }
          await new Promise(r => setTimeout(r, 60));
        }
        if (child === proc) {
          child = null;
          lastWorkerRssBytes = 0;
          lastWorkerPid = null;
          if (spawnService) activeToken = null;
        }
        await terminateChildProcess(proc);
        throw new Error(spawnErr ? `Failed to spawn LLM guard engine (${spawnErr.code || 'spawn_error'}).` : 'Failed to start out-of-process LLM guard engine.');
      })().finally(() => { starting = null; });
      starting.catch(() => {});
    }

    return waitWithSignal(starting, signal);
  }

  async function inspect(inspectRequest, config, { signal } = {}) {
    const stage = inspectRequest?.stage || 'input';
    inFlightCount += 1;
    try {
      if (closed || signal?.aborted) throw new Error('LLM moderation client is closed or cancelled.');
      const auth = resolveScopedAuthCredentials(secretsFacade, config);
      const currentOrigins = typeof getBlockedOrigins === 'function' ? getBlockedOrigins() : blockedOrigins;
      if (!Array.isArray(currentOrigins) || currentOrigins.some(origin => typeof origin !== 'string')) {
        throw new TypeError('Invalid runtime blocked origin policy.');
      }
      const body = { request: inspectRequest, config, auth, networkPolicy: { blockedOrigins: [...currentOrigins] } };
      if (typeof inspectTransport === 'function') {
        const rawVerdict = await inspectTransport(body, { signal });
        return {
          verdict: validateContentInspectVerdict(rawVerdict?.verdict ?? rawVerdict, {
            stage,
            expectedProtocolVersion: CONTENT_INSPECT_V2_PROTOCOL_VERSION,
          }),
          telemetry: rawVerdict?.telemetry ?? { engineUsed: 'mock-transport', fallbackUsed: false },
        };
      }
      const url = await ensureRunning({ signal });
      const res = await httpJsonRequest(url, '/api/inspect', {
        method: 'POST',
        body,
        timeoutMs: boundedTimeoutMs,
        signal,
        token: activeToken,
      });
      if (res.status === 413) {
        return {
          verdict: buildFailClosedModerationVerdict(
            stage,
            'Moderation request exceeded engine IPC payload size limit.',
            {
              ruleId: 'MODERATION-PAYLOAD-TOO-LARGE',
              requestId: inspectRequest?.requestId || '',
              decision: 'block',
            },
          ),
          telemetry: { engineUsed: 'fail-closed', fallbackUsed: false },
        };
      }
      if (res.status !== 200 || !res.data?.verdict) {
        if (!spawnService) externalHealthy = false;
        throw new Error(`Moderation engine returned HTTP ${res.status}`);
      }
      const verdict = validateContentInspectVerdict(res.data.verdict, {
        stage,
        expectedProtocolVersion: CONTENT_INSPECT_V2_PROTOCOL_VERSION,
      });
      if (!spawnService && !closed) externalHealthy = true;
      return { verdict, telemetry: res.data.telemetry || null };
    } catch (error) {
      if (!spawnService && !signal?.aborted) {
        externalHealthy = false;
        lastWorkerRssBytes = 0;
        lastWorkerPid = null;
      }
      const isCancelled = signal?.aborted;
      const failDecision = (stage === 'input' || stage === 'stream_start')
        && config?.fallback?.onAllFailedInput === 'escalate'
        ? 'escalate'
        : 'block';
      return {
        verdict: buildFailClosedModerationVerdict(
          stage,
          isCancelled
            ? 'LLM content moderation cancelled (fail-closed).'
            : `LLM content moderation unavailable: ${error?.message || 'engine error'}.`,
          {
            ruleId: isCancelled ? 'MODERATION-CANCELLED' : 'MODERATION-ENGINE-UNAVAILABLE',
            requestId: inspectRequest?.requestId || '',
            decision: isCancelled ? 'block' : failDecision,
          },
        ),
        telemetry: { engineUsed: 'fail-closed', fallbackUsed: false },
      };
    } finally {
      inFlightCount = Math.max(0, inFlightCount - 1);
      if (pendingRecycle && inFlightCount === 0 && !closed && !recycling) {
        void recycleIdleChild().catch(() => {});
      }
    }
  }

  async function getHealth({ signal } = {}) {
    if (closed || signal?.aborted) return null;
    if (typeof inspectTransport === 'function') return { status: 'ok', mode: 'mock-transport' };
    if (!activeBaseUrl || closed) return null;
    try {
      const res = await httpJsonRequest(activeBaseUrl, '/api/status', { timeoutMs: 1200, signal, token: activeToken });
      if (!spawnService) {
        // A configured URL is not proof that an external worker is healthy.
        externalHealthy = !closed && res.status === 200 && res.data?.status === 'ok' && Boolean(res.data?.metrics);
        lastWorkerRssBytes = externalHealthy ? (Number(res.data.metrics.rssBytes) || 0) : 0;
        lastWorkerPid = externalHealthy ? (Number(res.data.metrics.pid) || null) : null;
      }
      return !closed && res.status === 200 ? res.data : null;
    } catch {
      if (!spawnService) {
        externalHealthy = false;
        lastWorkerRssBytes = 0;
        lastWorkerPid = null;
      }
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
      managed: spawnService,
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
    if (watchdogTimer) clearInterval(watchdogTimer);
    if (starting) await starting.catch(() => {});
    if (recycling) await recycling.catch(() => {});
    const proc = child;
    child = null;
    activeBaseUrl = null;
    pendingRecycle = false;
    lastWorkerRssBytes = 0;
    lastWorkerPid = null;
    if (spawnService) activeToken = null;
    await terminateChildProcess(proc);
  }

  return Object.freeze({
    ensureRunning,
    inspect,
    getHealth,
    checkWorkerMemory,
    getMetrics,
    close,
    isClosed: () => closed,
    getBaseUrl: () => activeBaseUrl,
  });
}
