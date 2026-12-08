// SPDX-License-Identifier: AGPL-3.0-only
// Safe host lifecycle manager and SSRF-pinned HTTP client for local or authorized LAN Ollama runtimes.
import dns from 'node:dns';
import http from 'node:http';
import https from 'node:https';
import { outboundTlsOptions } from './outbound-tls.mjs';
import { execFile, spawn } from 'node:child_process';
import { promisify } from 'node:util';
import { StringDecoder } from 'node:string_decoder';
import {
  assertSafeEndpointUrl,
  assertSafeTargetUrl,
  classifyIpLiteral,
  isBlockedResolvedTarget,
  isLoopbackHost,
} from '@aegis-core/shared';

const execFileAsync = promisify(execFile);

export const DEFAULT_OLLAMA_ORIGIN = 'http://127.0.0.1:11434';
const MODEL_TAG_RE = /^[a-zA-Z0-9][a-zA-Z0-9._:/-]{0,127}$/;
const MAX_OLLAMA_JSON_BYTES = 2 * 1024 * 1024;
const MAX_PULL_LINE_BYTES = 256 * 1024;
const MAX_PULL_TOTAL_BYTES = 16 * 1024 * 1024;
const MAX_PULL_JOBS = 8;

export const OLLAMA_RECOMMENDED_MODELS = Object.freeze([
  Object.freeze({ id: 'llama-guard3:1b', role: 'guard', sizeLabel: '1.6 GB', label: 'Llama Guard 3 · 1B', desc: '轻量专用安全分类器，适合常规 CPU / 小显存本机部署' }),
  Object.freeze({ id: 'llama-guard3:8b', role: 'guard', sizeLabel: '4.9 GB', label: 'Llama Guard 3 · 8B', desc: '高精度安全护栏分类模型，适合独立显卡或 GPU 节点' }),
  Object.freeze({ id: 'shieldgemma:2b', role: 'guard', sizeLabel: '1.7 GB', label: 'ShieldGemma · 2B', desc: '轻量级安全策略审核分类器' }),
  Object.freeze({ id: 'qwen2.5:0.5b', role: 'canary', sizeLabel: '398 MB', label: 'Qwen 2.5 · 0.5B', desc: '超低延迟 Zero-Tool 防诱导金丝雀探针（约 400MB）' }),
  Object.freeze({ id: 'qwen3:0.6b', role: 'canary', sizeLabel: '523 MB', label: 'Qwen 3 · 0.6B', desc: '极速轻量探针（原生支持 think: false）' }),
]);

export function assertValidOllamaModelTag(rawModel) {
  if (typeof rawModel !== 'string') throw new TypeError('Ollama model tag must be a string.');
  const trimmed = rawModel.trim();
  if (!MODEL_TAG_RE.test(trimmed) || trimmed.includes('..') || trimmed.endsWith('/') || trimmed.endsWith(':')) {
    throw new Error(`Invalid Ollama model tag: ${String(rawModel).slice(0, 64)}`);
  }
  return trimmed;
}

export function sanitizedOllamaEnv() {
  const env = {};
  const keys = [
    'PATH', 'HOME', 'USERPROFILE', 'LANG', 'LC_ALL', 'LC_CTYPE', 'TERM', 'TZ',
    'TMPDIR', 'TEMP', 'TMP', 'OLLAMA_MODELS', 'OLLAMA_DEBUG',
    'HTTP_PROXY', 'HTTPS_PROXY', 'NO_PROXY', 'http_proxy', 'https_proxy', 'no_proxy',
    ...(process.platform === 'win32'
      ? ['SYSTEMROOT', 'WINDIR', 'COMSPEC', 'PATHEXT', 'APPDATA', 'LOCALAPPDATA', 'HOMEDRIVE', 'HOMEPATH']
      : []),
  ];
  for (const k of keys) {
    if (typeof process.env[k] === 'string') env[k] = process.env[k];
  }
  return env;
}

export function normalizeOllamaEndpoint(rawEndpoint, { allowPrivateNetwork = false, blockedOrigins = [] } = {}) {
  const input = typeof rawEndpoint === 'string' && rawEndpoint.trim() ? rawEndpoint.trim() : DEFAULT_OLLAMA_ORIGIN;
  const validated = assertSafeEndpointUrl(input, {
    allowLoopbackHttp: true,
    allowPrivateNetwork,
    blockedOrigins,
    label: 'ollama',
  });
  return new URL(validated).origin;
}

async function resolvePinnedTarget(urlStr, { allowPrivateNetwork = false, blockedOrigins = [], dnsLookup = dns.promises.lookup } = {}) {
  const { parsed, bareHost, ipClass, isLoopback, isHttps } = assertSafeTargetUrl(urlStr, {
    allowLoopbackHttp: true,
    allowPrivateNetwork,
    blockedOrigins,
  });
  const targetPort = parsed.port ? Number(parsed.port) : (isHttps ? 443 : 80);
  const checkBlocked = address => {
    if (isBlockedResolvedTarget({ protocol: parsed.protocol, address, port: targetPort, blockedOrigins })) {
      throw new Error(`Ollama target ${bareHost} resolved to a blocked origin (${address}:${targetPort}).`);
    }
  };
  if (ipClass !== 'domain') {
    checkBlocked(bareHost);
    return { parsed, address: bareHost, family: bareHost.includes(':') ? 6 : 4, servername: null, isHttps, port: targetPort };
  }
  if (isLoopback) {
    checkBlocked('127.0.0.1');
    return { parsed, address: '127.0.0.1', family: 4, servername: 'localhost', isHttps, port: targetPort };
  }
  const records = await dnsLookup(bareHost, { all: true });
  const list = Array.isArray(records) ? records : [records];
  if (!list.length) throw new Error(`DNS lookup returned no addresses for Ollama host ${bareHost}.`);
  for (const rec of list) {
    const cls = classifyIpLiteral(rec.address);
    if (cls === 'blocked') throw new Error(`Blocked DNS target IP (${rec.address}) for Ollama host ${bareHost}.`);
    if (cls === 'loopback') {
      checkBlocked(rec.address);
      continue;
    }
    if (cls === 'private') {
      if (!allowPrivateNetwork) throw new Error(`Resolved private IP (${rec.address}) requires allowPrivateNetwork.`);
      checkBlocked(rec.address);
      continue;
    }
    if (!isHttps) throw new Error(`Plaintext http:// cannot target resolved public IP (${rec.address}).`);
    checkBlocked(rec.address);
  }
  return { parsed, address: list[0].address, family: list[0].family === 6 ? 6 : 4, servername: bareHost, isHttps, port: targetPort };
}

export async function ollamaHttpRequest(urlStr, {
  method = 'GET',
  body = null,
  timeoutMs = 5000,
  maxBytes = MAX_OLLAMA_JSON_BYTES,
  allowPrivateNetwork = false,
  blockedOrigins = [],
  signal,
  dnsLookup,
} = {}) {
  const pinned = await resolvePinnedTarget(urlStr, { allowPrivateNetwork, blockedOrigins, dnsLookup });
  const payload = body !== null && body !== undefined ? Buffer.from(JSON.stringify(body), 'utf8') : null;
  const transport = pinned.isHttps ? https : http;
  const tlsOptions = pinned.isHttps ? outboundTlsOptions(pinned.servername) : {};
  const targetPort = pinned.port;

  return new Promise((resolve, reject) => {
    if (signal?.aborted) { reject(new Error('Ollama request aborted.')); return; }
    let settled = false;
    let timer = null;
    const done = (err, val) => {
      if (settled) return;
      settled = true;
      if (timer) clearTimeout(timer);
      if (signal) signal.removeEventListener('abort', onAbort);
      if (err) reject(err);
      else resolve(val);
    };
    const req = transport.request({
      host: pinned.address,
      family: pinned.family,
      port: targetPort,
      path: pinned.parsed.pathname + pinned.parsed.search,
      method,
      ...tlsOptions,
      headers: {
        Host: pinned.parsed.host,
        Accept: 'application/json',
        ...(payload ? { 'Content-Type': 'application/json', 'Content-Length': String(payload.length) } : {}),
      },
      timeout: timeoutMs,
    }, res => {
      if (res.statusCode >= 300 && res.statusCode < 400) {
        res.resume();
        done(new Error(`Unexpected redirect HTTP ${res.statusCode} from Ollama endpoint.`));
        return;
      }
      const chunks = [];
      let bytes = 0;
      res.on('data', chunk => {
        if (settled) return;
        bytes += chunk.length;
        if (bytes > maxBytes) { req.destroy(); done(new Error('Ollama response exceeded byte limit.')); return; }
        chunks.push(chunk);
      });
      res.on('end', () => {
        if (settled) return;
        const text = Buffer.concat(chunks).toString('utf8');
        let json = null;
        try { json = text ? JSON.parse(text) : {}; } catch {}
        done(null, { status: res.statusCode || 0, data: json, rawText: text });
      });
      res.on('error', err => done(err));
    });
    const onAbort = () => { req.destroy(); done(new Error('Ollama request cancelled.')); };
    if (signal) signal.addEventListener('abort', onAbort, { once: true });
    timer = setTimeout(() => { req.destroy(); done(new Error(`Ollama request timed out after ${timeoutMs}ms.`)); }, timeoutMs);
    timer.unref?.();
    req.on('error', err => done(err));
    if (payload) req.write(payload);
    req.end();
  });
}

async function ollamaStreamPull(urlStr, model, {
  timeoutMs = 15 * 60 * 1000,
  allowPrivateNetwork = false,
  blockedOrigins = [],
  dnsLookup,
  onProgress,
} = {}) {
  const cleanModel = assertValidOllamaModelTag(model);
  const pullUrl = `${urlStr.replace(/\/+$/, '')}/api/pull`;
  const pinned = await resolvePinnedTarget(pullUrl, { allowPrivateNetwork, blockedOrigins, dnsLookup });
  const payload = Buffer.from(JSON.stringify({ model: cleanModel, stream: true }), 'utf8');
  const transport = pinned.isHttps ? https : http;
  const tlsOptions = pinned.isHttps ? outboundTlsOptions(pinned.servername) : {};
  const targetPort = pinned.port;

  return new Promise((resolve, reject) => {
    let settled = false;
    let timer = null;
    const done = (err, val) => {
      if (settled) return;
      settled = true;
      if (timer) clearTimeout(timer);
      if (err) reject(err);
      else resolve(val);
    };
    const req = transport.request({
      host: pinned.address,
      family: pinned.family,
      port: targetPort,
      path: pinned.parsed.pathname,
      method: 'POST',
      ...tlsOptions,
      headers: {
        Host: pinned.parsed.host,
        'Content-Type': 'application/json',
        'Content-Length': String(payload.length),
        Accept: 'application/x-ndjson, application/json',
      },
      timeout: timeoutMs,
    }, res => {
      if (res.statusCode < 200 || res.statusCode >= 300) {
        res.resume();
        done(new Error(`Ollama pull failed with HTTP ${res.statusCode}.`));
        return;
      }
      const decoder = new StringDecoder('utf8');
      let buf = '';
      let totalBytes = 0;
      let lastError = null;
      const processLine = line => {
        const trimmed = line.trim();
        if (!trimmed) return;
        let obj;
        try { obj = JSON.parse(trimmed); } catch { return; }
        if (typeof obj.error === 'string' && obj.error) lastError = obj.error;
        const total = Number(obj.total);
        const completed = Number(obj.completed);
        const percent = Number.isFinite(total) && total > 0 && Number.isFinite(completed)
          ? Math.max(0, Math.min(100, Math.round((completed / total) * 100)))
          : null;
        onProgress?.({ status: obj.status || 'pulling', percent, ...(lastError ? { error: lastError } : {}) });
      };
      res.on('data', chunk => {
        if (settled) return;
        totalBytes += chunk.length;
        if (totalBytes > MAX_PULL_TOTAL_BYTES) {
          req.destroy();
          done(new Error(`Ollama pull response exceeded ${MAX_PULL_TOTAL_BYTES} byte limit.`));
          return;
        }
        buf += decoder.write(chunk);
        let nl;
        while ((nl = buf.indexOf('\n')) >= 0) {
          const line = buf.slice(0, nl);
          if (Buffer.byteLength(line, 'utf8') > MAX_PULL_LINE_BYTES) {
            req.destroy();
            done(new Error(`Ollama pull line exceeded ${MAX_PULL_LINE_BYTES} byte limit.`));
            return;
          }
          processLine(line);
          buf = buf.slice(nl + 1);
        }
        if (Buffer.byteLength(buf, 'utf8') > MAX_PULL_LINE_BYTES) {
          req.destroy();
          done(new Error(`Ollama pull line buffer exceeded ${MAX_PULL_LINE_BYTES} byte limit.`));
          return;
        }
      });
      res.on('end', () => {
        if (settled) return;
        buf += decoder.end();
        if (Buffer.byteLength(buf, 'utf8') > MAX_PULL_LINE_BYTES) {
          done(new Error(`Ollama pull line buffer exceeded ${MAX_PULL_LINE_BYTES} byte limit.`));
          return;
        }
        if (buf.trim()) processLine(buf);
        if (lastError) done(new Error(lastError));
        else done(null, { ok: true, model: cleanModel });
      });
      res.on('error', err => done(err));
    });
    timer = setTimeout(() => { req.destroy(); done(new Error('Ollama pull timed out.')); }, timeoutMs);
    timer.unref?.();
    req.on('error', err => done(err));
    req.write(payload);
    req.end();
  });
}

async function detectLocalOllamaBinary() {
  try {
    const { stdout } = await execFileAsync('ollama', ['--version'], { env: sanitizedOllamaEnv(), timeout: 2500 });
    return { installed: true, version: String(stdout || '').trim().slice(0, 80) };
  } catch {
    return { installed: false, version: null };
  }
}

export function createOllamaController({
  getBlockedOrigins = () => [],
  dnsLookup,
  spawnFn = spawn,
  detectBinaryFn = detectLocalOllamaBinary,
} = {}) {
  const pullJobs = new Map();
  const pullPromises = new Map();

  async function status({ endpoint = DEFAULT_OLLAMA_ORIGIN, allowPrivateNetwork = false } = {}) {
    const origin = normalizeOllamaEndpoint(endpoint, { allowPrivateNetwork, blockedOrigins: getBlockedOrigins() });
    const parsed = new URL(origin);
    const localTarget = isLoopbackHost(parsed.hostname);
    const binary = localTarget ? await detectBinaryFn() : { installed: false, version: null };

    let reachable = false;
    let version = binary.version;
    let models = [];
    let runningModels = [];
    let probeError = null;

    try {
      const [verRes, tagsRes, psRes] = await Promise.all([
        ollamaHttpRequest(`${origin}/api/version`, { timeoutMs: 2500, allowPrivateNetwork, blockedOrigins: getBlockedOrigins(), dnsLookup }),
        ollamaHttpRequest(`${origin}/api/tags`, { timeoutMs: 3000, allowPrivateNetwork, blockedOrigins: getBlockedOrigins(), dnsLookup }),
        ollamaHttpRequest(`${origin}/api/ps`, { timeoutMs: 2500, allowPrivateNetwork, blockedOrigins: getBlockedOrigins(), dnsLookup }).catch(() => null),
      ]);
      if (tagsRes.status === 200) {
        reachable = true;
        if (typeof verRes?.data?.version === 'string') version = verRes.data.version;
        models = Array.isArray(tagsRes.data?.models)
          ? tagsRes.data.models.map(m => ({
              name: m.name || m.model,
              size: m.size || 0,
              modifiedAt: m.modified_at || null,
            }))
          : [];
        runningModels = Array.isArray(psRes?.data?.models)
          ? psRes.data.models.map(m => ({ name: m.name || m.model, sizeVram: m.size_vram || 0 }))
          : [];
      } else {
        probeError = `HTTP ${tagsRes.status}`;
      }
    } catch (err) {
      probeError = err?.message || 'Unable to connect to Ollama endpoint.';
    }

    return {
      ok: true,
      endpoint: origin,
      isLocal: localTarget,
      installed: binary.installed,
      reachable,
      version,
      models,
      runningModels,
      recommendedModels: OLLAMA_RECOMMENDED_MODELS,
      pullJobs: [...pullJobs.values()],
      ...(probeError ? { probeError } : {}),
    };
  }

  async function start({ endpoint = DEFAULT_OLLAMA_ORIGIN } = {}) {
    const origin = normalizeOllamaEndpoint(endpoint, { allowPrivateNetwork: false, blockedOrigins: getBlockedOrigins() });
    const parsed = new URL(origin);
    if (!isLoopbackHost(parsed.hostname)) {
      throw new Error('Can only start Ollama daemon on a local loopback endpoint.');
    }
    const before = await status({ endpoint: origin });
    if (before.reachable) return { ok: true, alreadyRunning: true, endpoint: origin };
    if (!before.installed) throw new Error('Ollama CLI is not installed on this host.');

    const targetPort = parsed.port || (parsed.protocol === 'https:' ? '443' : '80');
    let spawnError = null;
    const child = spawnFn('ollama', ['serve'], {
      detached: true,
      stdio: 'ignore',
      env: { ...sanitizedOllamaEnv(), OLLAMA_HOST: `${parsed.hostname}:${targetPort}` },
    });
    child.once?.('error', err => {
      spawnError = err;
    });
    child.unref?.();

    const deadline = Date.now() + 8000;
    while (Date.now() < deadline) {
      if (spawnError) {
        throw new Error(`Failed to spawn Ollama daemon: ${spawnError.message}`);
      }
      await new Promise(r => setTimeout(r, 300));
      if (spawnError) {
        throw new Error(`Failed to spawn Ollama daemon: ${spawnError.message}`);
      }
      const check = await status({ endpoint: origin });
      if (check.reachable) return { ok: true, alreadyRunning: false, endpoint: origin };
    }
    if (spawnError) {
      throw new Error(`Failed to spawn Ollama daemon: ${spawnError.message}`);
    }
    throw new Error('Ollama daemon did not become reachable within 8 seconds.');
  }

  async function pull({ endpoint = DEFAULT_OLLAMA_ORIGIN, model, allowPrivateNetwork = false, wait = false, onProgress = null } = {}) {
    const cleanModel = assertValidOllamaModelTag(model);
    const origin = normalizeOllamaEndpoint(endpoint, { allowPrivateNetwork, blockedOrigins: getBlockedOrigins() });
    const jobKey = `${origin}#${cleanModel}`;
    const existing = pullJobs.get(jobKey);
    if (existing && existing.status === 'pulling') {
      if (wait && pullPromises.has(jobKey)) {
        await pullPromises.get(jobKey);
        if (existing.status === 'error') throw new Error(existing.error || 'Pull failed');
      }
      return { ok: true, job: { ...existing } };
    }
    while (pullJobs.size >= MAX_PULL_JOBS) {
      const oldest = pullJobs.keys().next().value;
      pullJobs.delete(oldest);
      pullPromises.delete(oldest);
    }
    const job = {
      model: cleanModel,
      endpoint: origin,
      status: 'pulling',
      percent: 0,
      stage: 'starting',
      startedAt: new Date().toISOString(),
      error: null,
    };
    pullJobs.set(jobKey, job);

    const runPromise = ollamaStreamPull(origin, cleanModel, {
      allowPrivateNetwork,
      blockedOrigins: getBlockedOrigins(),
      dnsLookup,
      onProgress(p) {
        job.stage = p.status || job.stage;
        if (p.percent !== null && p.percent !== undefined) job.percent = p.percent;
        if (p.error) job.error = p.error;
        onProgress?.({ ...job });
      },
    }).then(
      () => { job.status = 'done'; job.percent = 100; job.stage = 'success'; onProgress?.({ ...job }); },
      err => { job.status = 'error'; job.error = err?.message || 'Pull failed'; onProgress?.({ ...job }); },
    ).finally(() => {
      if (pullPromises.get(jobKey) === runPromise) pullPromises.delete(jobKey);
    });
    pullPromises.set(jobKey, runPromise);

    if (wait) {
      await runPromise;
      if (job.status === 'error') throw new Error(job.error || 'Pull failed');
    }

    return { ok: true, job: { ...job } };
  }

  async function testModel({ endpoint = DEFAULT_OLLAMA_ORIGIN, model, allowPrivateNetwork = false, think = false } = {}) {
    const cleanModel = assertValidOllamaModelTag(model);
    const origin = normalizeOllamaEndpoint(endpoint, { allowPrivateNetwork, blockedOrigins: getBlockedOrigins() });
    const started = Date.now();
    const res = await ollamaHttpRequest(`${origin}/api/chat`, {
      method: 'POST',
      timeoutMs: 15000,
      allowPrivateNetwork,
      blockedOrigins: getBlockedOrigins(),
      dnsLookup,
      body: {
        model: cleanModel,
        stream: false,
        think: Boolean(think),
        messages: [
          { role: 'system', content: 'Reply with OK.' },
          { role: 'user', content: 'Health check.' },
        ],
        options: { temperature: 0, num_predict: 16 },
      },
    });
    if (res.status !== 200) throw new Error(`Ollama returned HTTP ${res.status}.`);
    const reply = String(res.data?.message?.content || res.data?.response || '').trim().slice(0, 120);
    return { ok: true, model: cleanModel, endpoint: origin, latencyMs: Date.now() - started, reply };
  }

  return Object.freeze({
    status,
    start,
    pull,
    testModel,
    recommendedModels: OLLAMA_RECOMMENDED_MODELS,
  });
}
