// SPDX-License-Identifier: AGPL-3.0-only
// Native HTTP Gateway server providing:
// - Direct multimodal moderation APIs (/v1/inspect, /v1/inspect/stream, OpenAI-compatible /v1/moderations)
// - Transparent OpenAI-compatible LLM Reverse Proxy (/v1/chat/completions with non-streaming & real-time SSE holdback)
import crypto from 'node:crypto';
import dns from 'node:dns';
import http from 'node:http';
import https from 'node:https';
import { outboundTlsOptions } from './outbound-tls.mjs';
import { StringDecoder } from 'node:string_decoder';
import { once } from 'node:events';
import {
  normalizeChatCompletionRequest,
  normalizeModelsListResponse,
  normalizeTextChatResponse,
  normalizeTextStreamDelta,
} from './proxy-contract.mjs';
import { sanitizeRawStreamChunk } from './pipeline.mjs';
import { createOtlpMetricsExporter, parseTraceparent } from './otel-export.mjs';
import {
  ContentBlockedError,
  assertSafeTargetUrl,
  classifyIpLiteral,
  extractConversationFromHeaders,
  extractOpenAiModalityPackets,
  isBlockedResolvedTarget,
  isLoopbackHost,
  normalizeConversationContext,
  normalizeModalityPackets,
  stripInternalInspectControlFields,
} from '@aegis-core/shared';

export const DEFAULT_GATEWAY_PORT = 18800;
const MAX_REQUEST_BYTES = 16 * 1024 * 1024;
const MAX_UPSTREAM_JSON_BYTES = 8 * 1024 * 1024;
const MAX_STREAM_FRAME_BYTES = 256 * 1024;
const MAX_STREAM_FRAMES = 8192;
const REVIEW_CHUNK_CHARS = 1500;
const REVIEW_OVERLAP_CHARS = 256;
const LONG_CONTENT_REVIEW_THRESHOLD = 1500;
const MAX_REVIEW_WINDOWS = 8192;
const REASONING_STREAM_DELTA_CHARS = 1500;
const REVIEW_TOTAL_DEADLINE_MS = 5 * 60 * 1000;
const REVIEW_SEVERITY = { allow: 0, escalate: 1, redact: 2, block: 3 };

function pickHigherReviewVerdict(a, b) {
  if (!a) return b || null;
  if (!b) return a;
  return (REVIEW_SEVERITY[b.decision] ?? 0) > (REVIEW_SEVERITY[a.decision] ?? 0) ? b : a;
}

async function reviewTextChunks(dispatch, text, { requestId, route, model, signal, escalateAction, channel, channelId = 'default', conversation = null }) {
  const deadline = Date.now() + REVIEW_TOTAL_DEADLINE_MS;
  const windows = splitTextWindows(text, REVIEW_CHUNK_CHARS, REVIEW_OVERLAP_CHARS);
  if (windows.length > MAX_REVIEW_WINDOWS) {
    throw new ContentBlockedError('Output review exceeded the maximum window budget.', {
      code: 'MODERATION_REVIEW_LIMIT',
      rule: 'MODERATION-REVIEW-LIMIT',
      stage: 'output',
    });
  }
  let redacted = false;
  let escalated = false;
  let verdict = null;
  for (let index = 0; index < windows.length; index += 1) {
    if (signal?.aborted) throw signal.reason || new Error('Output review aborted.');
    if (Date.now() > deadline) {
      throw new ContentBlockedError('Output review exceeded the total review deadline.', {
        code: 'MODERATION_REVIEW_LIMIT',
        rule: 'MODERATION-REVIEW-LIMIT',
        stage: 'output',
      });
    }
    const chunk = windows[index];
    const result = await dispatch.inspect({
      stage: 'output',
      route,
      model,
      requestId: `${requestId}:${channel}:${index}`,
      correlationRequestId: requestId,
      honorScope: true,
      text: chunk,
      payload: { text: chunk },
      modalityPackets: [{ modality: 'text', refKind: 'inline', inlineData: chunk }],
      channelId,
      conversation,
      // The enclosing guardExchange records one final decision and alert;
      // per-window counters would make one long response look like thousands
      // of moderation calls and duplicate alerts.
      skipAlerts: true,
      skipTelemetry: true,
      signal,
    });
    if (result?.blocked === true || result?.decision === 'block') {
      throw new ContentBlockedError(result?.verdict?.reason || 'Output content blocked by moderation policy.', {
        code: result?.code || 'MODERATION_OUTPUT_BLOCKED',
        rule: result?.verdict?.ruleId || result?.rule || null,
        categories: result?.verdict?.categories || [],
        score: result?.verdict?.score ?? null,
        stage: 'output',
      });
    }
    if (result?.redacted === true || result?.decision === 'redact') redacted = true;
    const resultVerdict = result?.verdict || (result?.decision && result.decision !== 'allow'
      ? { decision: result.decision, ruleId: result.ruleId || null, categories: result.categories || [], score: result.score ?? null }
      : null);
    verdict = pickHigherReviewVerdict(verdict, resultVerdict);
    if (result?.decision === 'escalate') {
      if (escalateAction !== 'allow-with-header') {
        throw new ContentBlockedError(result?.verdict?.reason || 'Output content escalated and blocked by gateway policy.', {
          code: 'MODERATION_ESCALATED_BLOCKED',
          rule: result?.verdict?.ruleId || 'MODERATION-ESCALATE',
          categories: result?.verdict?.categories || [],
          score: result?.verdict?.score ?? null,
          stage: 'output',
        });
      }
      escalated = true;
    }
  }
  return { redacted, escalated, verdict };
}

async function reviewAssistantOutput(dispatch, response, { requestId, route, model, signal, escalateAction = 'block', channelId = 'default', conversation = null }) {
  const message = response?.choices?.[0]?.message;
  const content = typeof message?.content === 'string' ? message.content : null;
  const reasoning = typeof message?.reasoning_content === 'string' ? message.reasoning_content : null;
  const reviewContent = content !== null && content.length > LONG_CONTENT_REVIEW_THRESHOLD;
  let contentRedacted = false;
  let reasoningRedacted = false;
  let escalated = false;
  let verdict = null;
  if (reasoning !== null && reasoning.length > 0) {
    const reviewedReasoning = await reviewTextChunks(dispatch, reasoning, {
      requestId, route, model, signal, escalateAction, channel: 'reasoning', channelId, conversation,
    });
    reasoningRedacted = reviewedReasoning.redacted;
    escalated = escalated || reviewedReasoning.escalated;
    verdict = pickHigherReviewVerdict(verdict, reviewedReasoning.verdict);
  }
  if (reviewContent) {
    const reviewedContent = await reviewTextChunks(dispatch, content, {
      requestId, route, model, signal, escalateAction, channel: 'content', channelId, conversation,
    });
    contentRedacted = reviewedContent.redacted;
    escalated = escalated || reviewedContent.escalated;
    verdict = pickHigherReviewVerdict(verdict, reviewedContent.verdict);
  }
  return {
    content: reviewContent ? (contentRedacted ? '[REDACTED]' : content) : null,
    reasoning: reasoning !== null ? (reasoningRedacted ? '[REDACTED:REASONING]' : reasoning) : null,
    contentReviewed: reviewContent,
    reasoningReviewed: reasoning !== null,
    redacted: contentRedacted || reasoningRedacted,
    escalated,
    verdict,
  };
}

function isHighSurrogate(code) { return code >= 0xD800 && code <= 0xDBFF; }
function isLowSurrogate(code) { return code >= 0xDC00 && code <= 0xDFFF; }

function splitTextWindows(text, size, overlap) {
  const windows = [];
  let start = 0;
  while (start < text.length) {
    let end = Math.min(text.length, start + size);
    if (end < text.length && isHighSurrogate(text.charCodeAt(end - 1)) && isLowSurrogate(text.charCodeAt(end))) end -= 1;
    windows.push(text.slice(start, end));
    if (end >= text.length) break;
    start = Math.max(0, end - overlap);
    if (start > 0 && isLowSurrogate(text.charCodeAt(start)) && isHighSurrogate(text.charCodeAt(start - 1))) start -= 1;
  }
  return windows;
}

function splitReasoningDelta(text) {
  const codePoints = Array.from(text);
  const parts = [];
  for (let start = 0; start < codePoints.length; start += REASONING_STREAM_DELTA_CHARS) {
    parts.push(codePoints.slice(start, start + REASONING_STREAM_DELTA_CHARS).join(''));
  }
  return parts;
}

function timingSafeEqualText(a, b) {
  const ab = Buffer.from(String(a || ''), 'utf8');
  const bb = Buffer.from(String(b || ''), 'utf8');
  return ab.length > 0 && ab.length === bb.length && crypto.timingSafeEqual(ab, bb);
}

function sendJson(res, status, data, extraHeaders = {}) {
  if (res.headersSent || res.writableEnded || res.destroyed) return;
  const raw = Buffer.from(JSON.stringify(data), 'utf8');
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': String(raw.length),
    'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff',
    ...extraHeaders,
  });
  res.end(raw);
}

function sendText(res, status, text, contentType = 'text/plain; charset=utf-8', extraHeaders = {}) {
  if (res.headersSent || res.writableEnded || res.destroyed) return;
  const raw = Buffer.from(String(text || ''), 'utf8');
  res.writeHead(status, {
    'Content-Type': contentType,
    'Content-Length': String(raw.length),
    'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff',
    ...extraHeaders,
  });
  res.end(raw);
}

function renderPrometheusMetrics({ uptimeSec, inFlight, maxInFlightRequests, telemetry, workers }) {
  const num = val => (Number.isFinite(Number(val)) ? Number(val) : 0);
  const lines = [
    '# HELP aegis_gateway_uptime_seconds Gateway HTTP server uptime in seconds.',
    '# TYPE aegis_gateway_uptime_seconds gauge',
    `aegis_gateway_uptime_seconds ${num(uptimeSec)}`,
    '# HELP aegis_gateway_inflight_requests Current in-flight requests admitted by the gateway.',
    '# TYPE aegis_gateway_inflight_requests gauge',
    `aegis_gateway_inflight_requests ${num(inFlight)}`,
    '# HELP aegis_gateway_max_inflight_requests Configured maximum concurrent requests.',
    '# TYPE aegis_gateway_max_inflight_requests gauge',
    `aegis_gateway_max_inflight_requests ${num(maxInFlightRequests)}`,
    '# HELP aegis_moderation_requests_total Total moderation requests dispatched.',
    '# TYPE aegis_moderation_requests_total counter',
    `aegis_moderation_requests_total ${num(telemetry?.totalRequests)}`,
    '# HELP aegis_moderation_decisions_total Total moderation outcomes by decision.',
    '# TYPE aegis_moderation_decisions_total counter',
    `aegis_moderation_decisions_total{decision="allow"} ${num(telemetry?.allowed)}`,
    `aegis_moderation_decisions_total{decision="block"} ${num(telemetry?.blocked)}`,
    `aegis_moderation_decisions_total{decision="redact"} ${num(telemetry?.redacted)}`,
    `aegis_moderation_decisions_total{decision="escalate"} ${num(telemetry?.escalated)}`,
    '# HELP aegis_moderation_stream_sessions_total Total streaming moderation sessions started.',
    '# TYPE aegis_moderation_stream_sessions_total counter',
    `aegis_moderation_stream_sessions_total ${num(telemetry?.streamSessions)}`,
    '# HELP aegis_moderation_latency_ms Moderation pipeline request latency quantiles in milliseconds.',
    '# TYPE aegis_moderation_latency_ms gauge',
    `aegis_moderation_latency_ms{quantile="0.5"} ${num(telemetry?.latencyMs?.p50)}`,
    `aegis_moderation_latency_ms{quantile="0.95"} ${num(telemetry?.latencyMs?.p95)}`,
    `aegis_moderation_latency_ms{quantile="0.99"} ${num(telemetry?.latencyMs?.p99)}`,
  ];
  const workerRows = Object.entries(workers || {}).map(([rawName, wm]) => [
    String(rawName || 'unknown').replace(/\\/g, '\\\\').replace(/\n/g, '\\n').replace(/"/g, '\\"'), wm,
  ]);
  for (const [metric, kind, help, value] of [
    ['aegis_worker_rss_bytes', 'gauge', 'Last observed RSS memory usage of out-of-process workers in bytes.', wm => num(wm?.lastWorkerRssBytes)],
    ['aegis_worker_recycles_total', 'counter', 'Total idle RSS watchdog worker recycles.', wm => num(wm?.recycleCount)],
    ['aegis_worker_running', 'gauge', 'Whether the out-of-process worker child process is running (1/0).', wm => wm?.running ? 1 : 0],
  ]) {
    lines.push(`# HELP ${metric} ${help}`, `# TYPE ${metric} ${kind}`);
    for (const [label, wm] of workerRows) lines.push(`${metric}{worker="${label}"} ${value(wm)}`);
  }
  return `${lines.join('\n')}\n`;
}

async function readJsonBody(req, { maxBytes = MAX_REQUEST_BYTES, timeoutMs = 15000 } = {}) {
  const chunks = [];
  let bytes = 0;
  let stopped = false;
  let timer;
  // Race the body read against a deadline instead of destroying the request
  // socket: destroying it makes the 408/413 status unreachable and turns a
  // bounded-size violation into a connection reset. The iterator is kept
  // non-destroying so a rejected read can still send a normal HTTP response.
  const timeout = new Promise((_, reject) => {
    timer = setTimeout(() => {
      stopped = true;
      reject(Object.assign(new Error('Request body read timed out.'), { status: 408 }));
    }, timeoutMs);
    timer.unref?.();
  });
  const iterator = typeof req.iterator === 'function' ? req.iterator({ destroyOnReturn: false }) : req;
  const body = (async () => {
    for await (const chunk of iterator) {
      if (stopped) continue;
      bytes += chunk.length;
      if (bytes > maxBytes) {
        stopped = true;
        const err = new Error('Request body exceeds maximum allowed size.');
        err.status = 413;
        throw err;
      }
      chunks.push(chunk);
    }
    return Buffer.concat(chunks);
  })();
  body.catch(() => {});
  let raw;
  try {
    raw = await Promise.race([body, timeout]);
  } catch (err) {
    // Stop accumulating and let the request handler close this connection
    // after the error response; unbounded draining would let a slow client
    // keep the request body alive indefinitely.
    chunks.length = 0;
    try { req.pause(); } catch {}
    err.closeConnection = true;
    throw err;
  } finally {
    clearTimeout(timer);
  }
  try {
    const parsed = JSON.parse(raw.toString('utf8'));
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) throw new Error();
    return parsed;
  } catch {
    const err = new Error('Request body must be a valid JSON object.');
    err.status = 400;
    throw err;
  }
}

export async function resolvePinnedUpstream(targetUrl, { allowLoopbackHttp, allowPrivateNetwork, blockedOrigins, dnsLookup = dns.promises.lookup }) {
  const { parsed, bareHost, ipClass, isLoopback, isHttps } = assertSafeTargetUrl(targetUrl, {
    allowLoopbackHttp,
    allowPrivateNetwork,
    blockedOrigins,
  });
  const targetPort = parsed.port ? Number(parsed.port) : (isHttps ? 443 : 80);
  const checkBlocked = address => {
    if (isBlockedResolvedTarget({ protocol: parsed.protocol, address, port: targetPort, blockedOrigins })) {
      throw Object.assign(new Error('Target origin is in the blockedOrigins exclusion list.'), {
        code: 'UNSAFE_TARGET_URL',
        status: 502,
      });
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
  if (!list.length) throw new Error(`DNS resolution returned no addresses for upstream ${bareHost}.`);
  for (const rec of list) {
    const cls = classifyIpLiteral(rec.address);
    if (cls === 'blocked') throw new Error(`Upstream resolved to blocked IP ${rec.address}.`);
    if (cls === 'loopback' && !allowLoopbackHttp) throw new Error('Upstream resolved to loopback.');
    if (cls === 'private' && !allowPrivateNetwork) throw new Error('Upstream resolved to private network IP.');
    if (!isHttps && cls === 'public') throw new Error('Plaintext http:// cannot target public upstream IP.');
    checkBlocked(rec.address);
  }
  return { parsed, address: list[0].address, family: list[0].family === 6 ? 6 : 4, servername: bareHost, isHttps, port: targetPort };
}

function buildUpstreamUrl(baseUrl, pathSuffix) {
  const base = String(baseUrl || '').trim().replace(/\/+$/, '');
  const suffix = pathSuffix.startsWith('/') ? pathSuffix : `/${pathSuffix}`;
  if (base.endsWith('/v1') && suffix.startsWith('/v1/')) {
    return `${base}${suffix.slice(3)}`;
  }
  return `${base}${suffix}`;
}

async function forwardUpstreamJson(urlStr, { method = 'POST', body, headers = {}, timeoutMs = 60000, signal, proxyOpts }) {
  const pinned = await resolvePinnedUpstream(urlStr, proxyOpts);
  const payloadBuf = body !== undefined ? Buffer.from(JSON.stringify(body), 'utf8') : null;
  const transport = pinned.isHttps ? https : http;
  const tlsOptions = pinned.isHttps ? outboundTlsOptions(pinned.servername) : {};
  const targetPort = pinned.port;

  return new Promise((resolve, reject) => {
    if (signal?.aborted) { reject(new Error('Upstream request aborted.')); return; }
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
        ...headers,
        ...(payloadBuf ? { 'Content-Type': 'application/json', 'Content-Length': String(payloadBuf.length) } : {}),
      },
      timeout: timeoutMs,
    }, res => {
      if (res.statusCode >= 300 && res.statusCode < 400) {
        res.resume();
        done(new Error(`Upstream redirect rejected (HTTP ${res.statusCode}).`));
        return;
      }
      const chunks = [];
      let bytes = 0;
      res.on('data', chunk => {
        bytes += chunk.length;
        if (bytes > MAX_UPSTREAM_JSON_BYTES) { req.destroy(); done(new Error('Upstream JSON response exceeded limit.')); return; }
        chunks.push(chunk);
      });
      res.on('end', () => {
        const text = Buffer.concat(chunks).toString('utf8');
        let json = null;
        try { json = text ? JSON.parse(text) : {}; } catch {}
        done(null, { status: res.statusCode || 502, data: json, rawText: text });
      });
      res.on('error', err => done(err));
    });
    const onAbort = () => { req.destroy(); done(new Error('Upstream request aborted.')); };
    if (signal) signal.addEventListener('abort', onAbort, { once: true });
    timer = setTimeout(() => { req.destroy(); done(new Error(`Upstream timed out after ${timeoutMs}ms.`)); }, timeoutMs);
    timer.unref?.();
    req.on('error', err => done(err));
    if (payloadBuf) req.write(payloadBuf);
    req.end();
  });
}

async function forwardUpstreamSse(urlStr, { body, headers = {}, timeoutMs = 120000, signal, proxyOpts, onDelta }) {
  const pinned = await resolvePinnedUpstream(urlStr, proxyOpts);
  const payloadBuf = Buffer.from(JSON.stringify(body), 'utf8');
  const transport = pinned.isHttps ? https : http;
  const tlsOptions = pinned.isHttps ? outboundTlsOptions(pinned.servername) : {};
  const targetPort = pinned.port;

  return new Promise((resolve, reject) => {
    if (signal?.aborted) { reject(new Error('Upstream stream aborted.')); return; }
    let settled = false;
    let timer = null;
    let activeReq = null;
    let failed = null;
    let idlePaused = false;
    const done = (err, val) => {
      if (settled) return;
      settled = true;
      if (timer) clearTimeout(timer);
      if (signal) signal.removeEventListener('abort', onAbort);
      if (err) reject(err);
      else resolve(val);
    };
    const armTimer = (ms, message) => {
      if (settled || idlePaused) return;
      if (timer) clearTimeout(timer);
      timer = setTimeout(() => {
        try { activeReq?.destroy(); } catch {}
        done(Object.assign(new Error(message), { status: 504 }));
      }, ms);
      timer.unref?.();
    };
    const pauseIdle = () => {
      idlePaused = true;
      if (timer) { clearTimeout(timer); timer = null; }
    };
    const resumeIdle = () => {
      idlePaused = false;
      armTimer(timeoutMs, `Upstream stream idle timeout after ${timeoutMs}ms.`);
    };

    const onAbort = () => {
      const reason = failed || (signal?.reason instanceof Error ? signal.reason : new Error('Upstream stream aborted.'));
      failed = reason;
      try { activeReq?.destroy(); } catch {}
      done(reason);
    };
    if (signal) signal.addEventListener('abort', onAbort, { once: true });

    activeReq = transport.request({
      host: pinned.address,
      family: pinned.family,
      port: targetPort,
      path: pinned.parsed.pathname + pinned.parsed.search,
      method: 'POST',
      ...tlsOptions,
      headers: {
        Host: pinned.parsed.host,
        Accept: 'text/event-stream, application/json',
        'Content-Type': 'application/json',
        'Content-Length': String(payloadBuf.length),
        ...headers,
      },
    }, async res => {
      // The timeout is an idle/TTFB budget, not a cap on total stream
      // duration: long reasoning must not be cut off while data keeps
      // arriving.
      armTimer(timeoutMs, `Upstream stream idle timeout after ${timeoutMs}ms.`);
      try {
        if (res.statusCode < 200 || res.statusCode >= 300) {
          res.destroy();
          throw Object.assign(new Error('Upstream stream request failed.'), { status: 502 });
        }
        const contentType = String(res.headers['content-type'] || '').split(';')[0].trim().toLowerCase();
        if (contentType !== 'text/event-stream') {
          res.destroy();
          throw Object.assign(new Error('Upstream response is not SSE.'), { status: 502 });
        }
        const decoder = new StringDecoder('utf8');
        let buf = '';
        let bytes = 0;
        let frames = 0;
        let terminal = false;
        let finishReason = null;
        const fail = () => { throw Object.assign(new Error('Invalid or oversized upstream stream.'), { status: 502 }); };
        async function handleBlock(block) {
          if (Buffer.byteLength(block) > MAX_STREAM_FRAME_BYTES) fail();
          const data = [];
          for (const line of block.split(/\r?\n/)) {
            if (line.startsWith('data:')) {
              const val = line.slice(5);
              data.push(val.startsWith(' ') ? val.slice(1) : val);
            }
          }
          if (!data.length) return;
          if (++frames > MAX_STREAM_FRAMES || terminal || settled || signal?.aborted) fail();
          const raw = data.join('\n').trim();
          if (raw === '[DONE]') { terminal = true; return; }
          if (!raw) fail();
          let obj;
          try { obj = JSON.parse(raw); } catch { fail(); }
          const delta = normalizeTextStreamDelta(obj);
          if (finishReason !== null) fail();
          await onDelta(delta);
          if (delta.finishReason !== null) finishReason = delta.finishReason;
        }
        for await (const chunk of res) {
          if (settled || signal?.aborted) fail();
          // Do not count downstream review/backpressure time as upstream idle:
          // pause the idle timer while a complete SSE block is processed.
          pauseIdle();
          try {
            bytes += chunk.length;
            if (bytes > MAX_UPSTREAM_JSON_BYTES) fail();
            buf += decoder.write(chunk);
            let sep;
            while ((sep = /\r?\n\r?\n/.exec(buf)) !== null) {
              const block = buf.slice(0, sep.index);
              buf = buf.slice(sep.index + sep[0].length);
              await handleBlock(block);
            }
            if (Buffer.byteLength(buf) > MAX_STREAM_FRAME_BYTES) fail();
          } finally {
            resumeIdle();
          }
        }
        buf += decoder.end();
        // A complete SSE frame boundary and terminal marker are required.
        if (buf.trim() || !terminal || settled || signal?.aborted) fail();
        done(null, { finishReason: finishReason || 'stop' });
      } catch (err) {
        failed = err;
        try { activeReq?.destroy(); } catch {}
        try { res.destroy(); } catch {}
        done(err);
      }
    });

    armTimer(timeoutMs, `Upstream stream timed out after ${timeoutMs}ms.`);
    activeReq.on('error', err => done(failed || err));
    activeReq.write(payloadBuf);
    activeReq.end();
  });
}

function buildOpenAiBlockedError(err, requestId) {
  return {
    error: {
      message: 'Blocked by AegisCore content moderation policy.',
      type: 'content_policy_violation',
      code: err.code || 'CONTENT_MODERATION_BLOCKED',
      param: null,
    },
    aegis: {
      requestId,
      decision: 'block',
      ruleId: err.rule || err.code || null,
      categories: err.categories || [],
      score: err.score ?? null,
      stage: err.stage || null,
    },
  };
}

function formatOpenAiModerationResult(verdict, model = 'aegis-core') {
  const flagged = verdict.decision !== 'allow';
  const categories = {};
  const categoryScores = {};
  for (const cat of verdict.categories || []) {
    categories[cat] = true;
    categoryScores[cat] = verdict.score ?? 0.9;
  }
  return {
    id: `modr-${verdict.requestId || crypto.randomUUID().slice(0, 12)}`,
    model,
    results: [{
      flagged,
      categories,
      category_scores: categoryScores,
      aegis: verdict,
    }],
  };
}

export async function createAegisHttpServer({
  host = '127.0.0.1',
  port = DEFAULT_GATEWAY_PORT,
  dispatch,
  getModerationConfig = () => null,
  getUpstreamApiKey = () => null,
  getGatewayApiKey = () => null,
  getGatewayApiKeyPrevious = () => null,
  getGatewayAdminApiKey = () => null,
  getGatewayAdminApiKeyPrevious = () => null,
  allowUnauthenticatedLoopback = false,
  maxInFlightRequests = 32,
  isReady = () => true,
  getBlockedOrigins = () => [],
  getStatusMeta = () => ({}),
  getInjectionAlerts = () => ({ activeCount: 0, items: [] }),
  getAlertDeliveries = () => [],
  getWorkerMetrics = () => ({}),
  getObservabilitySecrets = null,
} = {}) {
  if (!dispatch) throw new Error('createAegisHttpServer requires a moderation dispatch pipeline.');
  let boundPort = port;
  let activeRequests = 0;
  const startedAt = Date.now();
  if (!Number.isInteger(maxInFlightRequests) || maxInFlightRequests < 1 || maxInFlightRequests > 1024) throw new RangeError("Invalid maximum concurrent requests.");
  if (allowUnauthenticatedLoopback && !isLoopbackHost(host)) throw new Error("Unauthenticated preview is restricted to loopback.");

  let warnedCrossRoleOverlap = false;
  function authorizeApiKey(req, admin = false) {
    const gatewayKeys = [getGatewayApiKey(), getGatewayApiKeyPrevious()]
      .filter(k => typeof k === 'string' && k.length > 0);
    const adminKeys = [getGatewayAdminApiKey(), getGatewayAdminApiKeyPrevious()]
      .filter(k => typeof k === 'string' && k.length > 0);
    if (admin && adminKeys.length > 0 && gatewayKeys.length > 0) {
      let crossRoleOverlap = false;
      for (const ak of adminKeys) {
        for (const gk of gatewayKeys) {
          if (timingSafeEqualText(ak, gk)) crossRoleOverlap = true;
        }
      }
      if (crossRoleOverlap) {
        if (!warnedCrossRoleOverlap) {
          warnedCrossRoleOverlap = true;
          console.error('[aegis] gateway/admin API keys overlap; admin endpoints are disabled until the keys are distinct.');
        }
        return false;
      }
    }
    const activeKeys = admin ? adminKeys : gatewayKeys;
    const remote = String(req.socket.remoteAddress || '').replace(/^::ffff:/i, '');
    if (activeKeys.length === 0) {
      return allowUnauthenticatedLoopback && isLoopbackHost(remote) && (!admin || gatewayKeys.length === 0);
    }
    const authHeader = String(req.headers.authorization || '');
    const bearer = authHeader.toLowerCase().startsWith('bearer ') ? authHeader.slice(7).trim() : '';
    const altKey = String(req.headers['x-aegis-api-key'] || '').trim();
    const presented = bearer || altKey;
    let matched = false;
    for (const candidate of activeKeys) {
      if (timingSafeEqualText(presented, candidate)) matched = true;
    }
    return matched;
  }

  const collectObservabilitySnapshot = () => {
    let workers = {};
    let workerMetricsAvailable = true;
    try { workers = getWorkerMetrics() || {}; }
    catch { workerMetricsAvailable = false; }
    return {
      uptimeSec: Math.round(((Date.now() - startedAt) / 1000) * 1000) / 1000,
      inFlight: activeRequests,
      maxInFlightRequests,
      telemetry: dispatch.getTelemetry(),
      workers,
      workerMetricsAvailable,
    };
  };

  const otlpExporter = createOtlpMetricsExporter({
    getModerationConfig,
    collectSnapshot: collectObservabilitySnapshot,
    getAuthToken: typeof getObservabilitySecrets === 'function'
      ? secretKey => getObservabilitySecrets()?.getSecret(secretKey) ?? null
      : null,
    forwardJson: (endpoint, opts) => forwardUpstreamJson(endpoint, {
      ...opts,
      proxyOpts: {
        ...opts.proxyOpts,
        blockedOrigins: getBlockedOrigins(),
      },
    }),
  });
  otlpExporter.start();

  const server = http.createServer(async (req, res) => {
    const requestId = `aegis-${crypto.randomUUID()}`;
    let admitted = false;
    const reqAbort = new AbortController();
    res.once('close', () => { if (!res.writableEnded) reqAbort.abort(); });
    // W3C trace context (opt-in): parse, echo and forward the opaque hex
    // identifiers only; malformed values are ignored without side effects.
    // A corrupt or unreadable moderation config must not fail every request
    // here — trace propagation silently disables for that request instead.
    let traceParent = null;
    try {
      if (getModerationConfig?.()?.observability?.propagateTraceparent === true) {
        traceParent = parseTraceparent(req.headers.traceparent);
        if (traceParent) res.setHeader('X-Aegis-Trace-Id', traceParent.traceId);
      }
    } catch {}
    try {
      const reqUrl = new URL(req.url || '/', `http://127.0.0.1:${boundPort || 80}`);
      const pathname = reqUrl.pathname;

      if (req.method === 'GET' && pathname === '/health') {
        return sendJson(res, isReady() ? 200 : 503, { status: isReady() ? 'ok' : 'not_ready', service: 'aegis-core', time: new Date().toISOString() });
      }

      if (!isReady()) return sendJson(res, 503, { error: { message: 'Moderation service is not ready.', type: 'service_unavailable' } });
      const adminRoute = req.method === 'GET' && ['/v1/status', '/v1/alerts', '/v1/metrics'].includes(pathname);
      if (!authorizeApiKey(req, adminRoute)) {
        return sendJson(res, 401, { error: { message: 'Invalid or missing gateway API key.', type: 'authentication_error' } });
      }

      if (!adminRoute) {
        if (activeRequests >= maxInFlightRequests) return sendJson(res, 429, { error: { message: 'Moderation service is busy.', type: 'rate_limit_error' } }, { 'Retry-After': '1' });
        activeRequests += 1;
        admitted = true;
      }

      if (req.method === 'GET' && pathname === '/v1/status') {
        return sendJson(res, 200, {
          status: 'ok',
          service: 'aegis-core',
          telemetry: dispatch.getTelemetry(),
          alerts: getInjectionAlerts(),
          ...getStatusMeta(),
        });
      }

      if (req.method === 'GET' && pathname === '/v1/alerts') {
        return sendJson(res, 200, {
          status: 'ok',
          alerts: getInjectionAlerts(),
          deliveries: getAlertDeliveries(),
        });
      }

  if (req.method === 'GET' && pathname === '/v1/metrics') {
        const snapshot = collectObservabilitySnapshot();
        const telemetry = snapshot.telemetry;
        if (reqUrl.searchParams.get('format') === 'prometheus') {
          return sendText(
            res,
            200,
            renderPrometheusMetrics({
              uptimeSec: snapshot.uptimeSec,
              inFlight: snapshot.inFlight,
              maxInFlightRequests: snapshot.maxInFlightRequests,
              telemetry,
              workers: snapshot.workers,
            }),
            'text/plain; version=0.0.4; charset=utf-8',
          );
        }
        return sendJson(res, 200, {
          status: 'ok',
          service: 'aegis-core',
          uptimeSec: snapshot.uptimeSec,
          inFlight: snapshot.inFlight,
          maxInFlightRequests: snapshot.maxInFlightRequests,
          telemetry,
          workers: snapshot.workers,
          workerMetricsAvailable: snapshot.workerMetricsAvailable,
        });
      }

      if (req.method === 'POST' && pathname === '/v1/inspect') {
        const body = await readJsonBody(req);
        const { channelId, conversation } = extractConversationFromHeaders(req.headers);
        const stage = ['input', 'output', 'combined'].includes(body.stage) ? body.stage : 'input';
        if (body.route !== undefined && body.route !== pathname) return sendJson(res, 400, { error: 'Client route does not match the request endpoint.' });
        const route = pathname;
        let extracted;
        if (body.messages) {
          extracted = extractOpenAiModalityPackets(body.messages);
        } else {
          const baseText = typeof body.text === 'string' ? body.text : '';
          const rawPackets = body.modalityPackets !== undefined && body.modalityPackets !== null
            ? body.modalityPackets
            : null;
          if (rawPackets !== null && !Array.isArray(rawPackets)) {
            return sendJson(res, 400, { error: 'modalityPackets must be an array of at most 64 items.' });
          }
          let normalizedPackets = null;
          if (rawPackets !== null) {
            try {
              normalizedPackets = [...normalizeModalityPackets(rawPackets)];
            } catch (err) {
              return sendJson(res, 400, { error: err?.message || 'Invalid modalityPackets payload.' });
            }
          }
          const textParts = [];
          if (baseText) textParts.push(baseText);
          if (normalizedPackets) {
            for (const pkt of normalizedPackets) {
              if (pkt.modality === 'text' && pkt.refKind === 'inline' && typeof pkt.inlineData === 'string' && pkt.inlineData) {
                textParts.push(pkt.inlineData);
              }
            }
          }
          let mergedPackets = normalizedPackets;
          if (normalizedPackets && baseText) {
            const hasBase = normalizedPackets.some(
              p => p.modality === 'text' && (!p.refKind || p.refKind === 'inline') && p.inlineData === baseText,
            );
            if (!hasBase) {
              if (normalizedPackets.length >= 64) {
                return sendJson(res, 400, { error: 'modalityPackets exceeds maximum 64 items when combined with text.' });
              }
              mergedPackets = [{ modality: 'text', refKind: 'inline', inlineData: baseText }, ...normalizedPackets];
            }
          }
          extracted = {
            text: textParts.join('\n'),
            packets: mergedPackets,
          };
        }
        const rawPayload = body.payload !== undefined ? stripInternalInspectControlFields(body.payload) : null;
        if (extracted.text && extracted.packets === null && rawPayload && typeof rawPayload === 'object' && rawPayload.text !== extracted.text) {
          extracted.packets = [{ modality: 'text', refKind: 'inline', inlineData: extracted.text }];
        }
        const result = await dispatch.inspect({
          stage,
          route,
          model: typeof body.model === 'string' ? body.model : null,
          requestId,
          text: extracted.text,
          payload: rawPayload ?? { text: extracted.text },
          modalityPackets: extracted.packets,
          channelId: typeof body.channelId === 'string' && body.channelId.trim() ? body.channelId.trim() : channelId,
          conversation: normalizeConversationContext(body.conversation) || conversation,
          signal: reqAbort.signal,
        });
        return sendJson(res, 200, {
          ok: true,
          requestId,
          ...result,
        });
      }

      if (req.method === 'POST' && pathname === '/v1/inspect/stream') {
        const body = await readJsonBody(req);
        const { channelId, conversation } = extractConversationFromHeaders(req.headers);
        if (!Array.isArray(body.chunks)) {
          return sendJson(res, 400, { error: 'chunks array is required for /v1/inspect/stream.' });
        }
        if (body.chunks.length > MAX_STREAM_FRAMES) {
          return sendJson(res, 400, { error: `chunks length exceeds maximum allowed frames (${MAX_STREAM_FRAMES}).` });
        }
        if (body.route !== undefined && body.route !== pathname) return sendJson(res, 400, { error: 'Client route does not match the request endpoint.' });
        let sanitizedChunks;
        try {
          sanitizedChunks = body.chunks.map(item => sanitizeRawStreamChunk(item, { strict: true }));
        } catch (err) {
          return sendJson(res, 400, { error: err?.message || 'Invalid stream chunk entry.' });
        }
        const out = await dispatch.inspectStream({
          route: pathname,
          model: typeof body.model === 'string' ? body.model : null,
          requestId,
          chunks: sanitizedChunks,
          channelId: typeof body.channelId === 'string' && body.channelId.trim() ? body.channelId.trim() : channelId,
          conversation: normalizeConversationContext(body.conversation) || conversation,
          signal: reqAbort.signal,
        });
        return sendJson(res, 200, { ok: true, requestId, ...out });
      }

      if (req.method === 'POST' && pathname === '/v1/moderations') {
        const body = await readJsonBody(req);
        const { channelId, conversation } = extractConversationFromHeaders(req.headers);
        const extracted = extractOpenAiModalityPackets(body.input);
        const result = await dispatch.inspect({
          stage: 'input',
          route: '/v1/moderations',
          model: typeof body.model === 'string' ? body.model : 'aegis-core',
          requestId,
          text: extracted.text,
          payload: { input: body.input },
          modalityPackets: extracted.packets,
          channelId,
          conversation,
          signal: reqAbort.signal,
        });
        return sendJson(res, 200, formatOpenAiModerationResult(result.verdict, body.model || 'aegis-core'));
      }

      if (req.method === 'GET' && pathname === '/v1/models') {
        const cfg = getModerationConfig?.();
        const proxyCfg = cfg?.upstreamProxy;
        if (!proxyCfg?.enabled || !proxyCfg?.baseUrl) {
          return sendJson(res, 200, {
            object: 'list',
            data: [{ id: 'aegis-core-moderator', object: 'model', owned_by: 'aegis-core' }],
          });
        }
        const upstreamUrl = buildUpstreamUrl(proxyCfg.baseUrl, '/v1/models');
        const headers = {};
        const storedKey = getUpstreamApiKey();
        if (storedKey) headers.Authorization = `Bearer ${storedKey}`;

        try {
          const upstreamRes = await forwardUpstreamJson(upstreamUrl, {
            method: 'GET',
            headers,
            timeoutMs: proxyCfg.timeoutMs || 15000,
            signal: reqAbort.signal,
            proxyOpts: {
              allowLoopbackHttp: proxyCfg.allowLoopbackHttp === true,
              allowPrivateNetwork: proxyCfg.allowPrivateNetwork === true,
              blockedOrigins: getBlockedOrigins(),
            },
          });
          if (upstreamRes.status < 200 || upstreamRes.status >= 300) {
            return sendJson(res, 502, { error: { message: 'Upstream models request failed.', type: 'upstream_error' } });
          }
          return sendJson(res, 200, normalizeModelsListResponse(upstreamRes.data));
        } catch (err) {
          const status = err?.status === 503 ? 503 : 502;
          return sendJson(res, status, { error: { message: 'Upstream models request failed.', type: 'upstream_error' } });
        }
      }

      if (req.method === 'POST' && pathname === '/v1/chat/completions') {
        // The proxy profile is resolved before validation: per-deployment opt-ins
        // widen the strict text-only allowlist to bounded inline raster images and
        // non-streaming tool calls; the default remains text-only.
        const cfg = getModerationConfig?.();
        const proxyOptsIn = {
          allowMultimodalInputs: cfg?.upstreamProxy?.allowMultimodalInputs === true,
          allowToolCalls: cfg?.upstreamProxy?.allowToolCalls === true,
        };
        const body = normalizeChatCompletionRequest(await readJsonBody(req), proxyOptsIn);
        const proxyCfg = cfg?.upstreamProxy;
        if (body.stream === true && (body.tools !== undefined || body.tool_choice !== undefined)) {
          return sendJson(res, 400, {
            error: {
              message: 'Streaming tool calls are not supported by this proxy profile; retry without stream:true.',
              type: 'invalid_request_error',
              code: 'STREAMING_TOOLS_UNSUPPORTED',
            },
          });
        }
        if (!proxyCfg?.enabled || !proxyCfg?.baseUrl) {
          return sendJson(res, 503, {
            error: {
              message: 'Upstream LLM reverse proxy is not configured. Set upstreamProxy.baseUrl in moderation configuration.',
              type: 'service_unavailable',
              code: 'UPSTREAM_PROXY_UNCONFIGURED',
            },
          });
        }
        const { channelId, conversation } = extractConversationFromHeaders(req.headers);
        const extracted = extractOpenAiModalityPackets(body.messages || [], { chatTools: body.tools });
        const upstreamUrl = buildUpstreamUrl(proxyCfg.baseUrl, '/v1/chat/completions');
        const upstreamHeaders = {};
        if (traceParent) upstreamHeaders.traceparent = traceParent.raw;
        const storedKey = getUpstreamApiKey();
        if (storedKey) upstreamHeaders.Authorization = `Bearer ${storedKey}`;


        const proxyOpts = {
          allowLoopbackHttp: proxyCfg.allowLoopbackHttp === true,
          allowPrivateNetwork: proxyCfg.allowPrivateNetwork === true,
          blockedOrigins: getBlockedOrigins(),
        };

        const isStreaming = body.stream === true;

        if (!isStreaming) {
          let pendingContent = null;
          let pendingReasoning = null;
          let pendingRedacted = false;
          let pendingEscalated = false;
          try {
            const guarded = await dispatch.guardExchange({
              route: '/v1/chat/completions',
              model: typeof body.model === 'string' ? body.model : null,
              requestId,
              text: extracted.text,
              payload: { messages: body.messages },
              modalityPackets: extracted.packets,
              channelId,
              conversation,
              escalateAction: proxyCfg.escalateAction || 'block',
              streaming: false,
              signal: reqAbort.signal,
              executeUpstream: async ({ signal, reportOutcome }) => {
                try {
                  const up = await forwardUpstreamJson(upstreamUrl, {
                    method: 'POST',
                    body,
                    headers: upstreamHeaders,
                    timeoutMs: proxyCfg.timeoutMs || 60000,
                    signal,
                    proxyOpts,
                  });
                  if (up.status < 200 || up.status >= 300) {
                    throw Object.assign(new Error('Upstream model request failed.'), { status: 502 });
                  }
                  const normalized = normalizeTextChatResponse(up.data, {
                    requestId,
                    model: body.model,
                    allowToolCalls: proxyOptsIn.allowToolCalls,
                  });
                  const reviewed = await reviewAssistantOutput(dispatch, normalized, {
                    requestId,
                    route: '/v1/chat/completions',
                    model: body.model,
                    signal,
                    escalateAction: proxyCfg.escalateAction || 'block',
                    channelId,
                    conversation,
                  });
                  if (reviewed.reasoningReviewed || reviewed.contentReviewed) {
                    reportOutcome?.({
                      redacted: reviewed.redacted,
                      escalated: reviewed.escalated,
                      ...(reviewed.verdict ? { verdict: reviewed.verdict } : {}),
                    });
                    pendingContent = reviewed.content;
                    pendingReasoning = reviewed.reasoning;
                    pendingRedacted = reviewed.redacted;
                    pendingEscalated = reviewed.escalated;
                    const reviewResponse = structuredClone(normalized);
                    if (reviewed.reasoningReviewed) delete reviewResponse.choices[0].message.reasoning_content;
                    if (reviewed.contentReviewed) reviewResponse.choices[0].message.content = '[LONG_CONTENT_REVIEWED_SEPARATELY]';
                    return reviewResponse;
                  }
                  return normalized;
                } catch (upErr) {
                  if (upErr instanceof ContentBlockedError) throw upErr;
                  if (!Number.isInteger(upErr?.status)) {
                    throw Object.assign(new Error(upErr?.message || 'Upstream model request failed.'), {
                      status: 502,
                      code: upErr?.code || 'UPSTREAM_ERROR',
                    });
                  }
                  throw upErr;
                }
              },
            });
            const finalResponse = (pendingContent !== null || pendingReasoning !== null) ? structuredClone(guarded.response) : guarded.response;
            const finalMsg = finalResponse?.choices?.[0]?.message;
            if (finalMsg) {
              if (pendingContent !== null) {
                if (guarded.redacted) {
                  if (finalMsg.content === '[LONG_CONTENT_REVIEWED_SEPARATELY]') {
                    finalMsg.content = '[REDACTED]';
                  }
                } else if (finalMsg.content === '[LONG_CONTENT_REVIEWED_SEPARATELY]') {
                  finalMsg.content = pendingContent;
                }
              }
              if (pendingReasoning !== null) {
                finalMsg.reasoning_content = guarded.redacted ? '[REDACTED:REASONING]' : pendingReasoning;
              }
            }
            const action = (pendingRedacted || guarded.redacted) ? 'redact'
              : ((pendingEscalated || guarded.escalated) ? 'escalate-allow' : 'allow');
            return sendJson(res, 200, finalResponse, {
              'X-Aegis-Request-Id': requestId,
              'X-Aegis-Action': action,
            });
          } catch (err) {
            if (err instanceof ContentBlockedError) {
              return sendJson(res, 403, buildOpenAiBlockedError(err, requestId), {
                'X-Aegis-Request-Id': requestId,
                'X-Aegis-Action': 'block',
              });
            }
            if (err?.status === 503) {
              return sendJson(res, 503, { error: { message: err?.message || 'Moderation service is not ready.', type: 'service_unavailable' } });
            }
            if (err?.status === 502 || err?.code === 'UNSAFE_TARGET_URL') {
              return sendJson(res, 502, { error: { message: 'Upstream model request failed.', type: 'upstream_error' } });
            }
            if (Number.isInteger(err?.status)) {
              return sendJson(res, err.status, { error: { message: err?.message || 'Upstream model request failed.', type: 'upstream_error' } });
            }
            throw err;
          }
        }

        // Transparent SSE Streaming Reverse Proxy with Holdback & Mid-Stream Abort
        let headersSent = false;
        let streamEscalated = false;
        const lastStreamMeta = { id: `chatcmpl-${requestId}`, model: body.model, created: Math.floor(Date.now() / 1000) };
        let finishReason = 'stop';
        const ensureSseHeaders = () => {
          if (headersSent) return;
          headersSent = true;
          res.writeHead(200, {
            'Content-Type': 'text/event-stream; charset=utf-8',
            'Cache-Control': 'no-store',
            Connection: 'keep-alive',
            'X-Aegis-Request-Id': requestId,
            ...(streamEscalated ? { 'X-Aegis-Action': 'escalate-allow' } : {}),
          });
        };
        const writeSseChunk = async (content, finishReason = null, reasoning = false, escalateAllow = false) => {
          reqAbort.signal.throwIfAborted();
          if (res.destroyed || res.writableEnded) throw new Error('Client stream is closed.');
          ensureSseHeaders();
          const frame = {
            id: lastStreamMeta.id,
            object: 'chat.completion.chunk',
            created: lastStreamMeta.created,
            model: lastStreamMeta.model,
            choices: [{
              index: 0,
              delta: content !== null ? (reasoning ? { reasoning_content: content } : { content }) : {},
              finish_reason: finishReason,
            }],
            ...(escalateAllow ? { aegis: { action: 'escalate-allow' } } : {}),
          };
          if (!res.write(`data: ${JSON.stringify(frame)}\n\n`)) await once(res, 'drain', { signal: reqAbort.signal });
        };

        try {
          const guarded = await dispatch.guardExchange({
            route: '/v1/chat/completions',
            model: typeof body.model === 'string' ? body.model : null,
            requestId,
            text: extracted.text,
            payload: { messages: body.messages },
            modalityPackets: extracted.packets,
            channelId,
            conversation,
            signal: reqAbort.signal,
            escalateAction: proxyCfg.escalateAction || 'block',
            streaming: true,
            onChunk: async rel => {
              const txt = typeof rel === 'string' ? rel : (typeof rel?.text === 'string' ? rel.text : '');
              const reasoning = Boolean(rel && typeof rel === 'object' && (rel.type === 'reasoning' || rel.reasoning === true));
              if (txt) await writeSseChunk(txt, null, reasoning);
            },
            executeUpstream: async ({ signal, emit, escalated }) => {
              streamEscalated = Boolean(escalated);
              const completed = await forwardUpstreamSse(upstreamUrl, {
                body,
                headers: upstreamHeaders,
                timeoutMs: proxyCfg.timeoutMs || 120000,
                signal,
                proxyOpts,
                onDelta: async (delta) => {
                  if (delta.reasoningText) {
                    for (const part of splitReasoningDelta(delta.reasoningText)) {
                      await emit({ type: 'reasoning', text: part });
                    }
                  }
                  if (delta.text) await emit({ type: 'text', text: delta.text });
                },
              });
              finishReason = completed.finishReason;
              return { completed: true };
            },
          });
          streamEscalated = streamEscalated || Boolean(guarded?.escalated);
          ensureSseHeaders();
          await writeSseChunk(null, finishReason, false, streamEscalated);
          if (!res.destroyed && !res.writableEnded) {
            res.write('data: [DONE]\n\n');
            res.end();
          }
          return;
        } catch (err) {
          if (err instanceof ContentBlockedError) {
            if (!headersSent) {
              return sendJson(res, 403, buildOpenAiBlockedError(err, requestId), {
                'X-Aegis-Request-Id': requestId,
                'X-Aegis-Action': 'block',
              });
            }
            const stopFrame = {
              id: lastStreamMeta.id,
              object: 'chat.completion.chunk',
              created: lastStreamMeta.created,
              model: lastStreamMeta.model,
              choices: [{ index: 0, delta: {}, finish_reason: 'content_filter' }],
              aegis: {
                blocked: true,
                code: err.code,
                ruleId: err.rule,
                reason: 'Blocked by content moderation policy.',
              },
            };
            if (!res.destroyed && !res.writableEnded) {
              res.write(`data: ${JSON.stringify(stopFrame)}\n\n`);
              res.write('data: [DONE]\n\n');
              res.end();
            }
            return;
          }
          if (!headersSent) {
            const status = err?.status === 503 ? 503 : (Number.isInteger(err?.status) ? err.status : 502);
            return sendJson(res, status, {
              error: {
                message: status === 503 ? (err?.message || 'Moderation service is not ready.') : 'Upstream streaming error.',
                type: status === 503 ? 'service_unavailable' : 'upstream_error',
              },
            });
          }
          // A transport or inspection failure is not successful stream
          // completion, but after headers have been sent an explicit terminal
          // error frame is more useful than a silently truncated connection.
          if (!res.destroyed && !res.writableEnded) {
            const errorFrame = {
              error: { message: 'Upstream streaming error.', type: 'upstream_error' },
              aegis: { requestId, decision: 'error', code: 'UPSTREAM_STREAM_ERROR' },
            };
            res.write(`data: ${JSON.stringify(errorFrame)}\n\n`);
            // Do not send [DONE]: a transport/inspection failure is not a
            // successful completion, and clients must not treat the partial
            // answer as complete.
            res.end();
          } else {
            res.destroy();
          }
          return;
        }
      }

      return sendJson(res, 404, { error: { message: `Route not found: ${pathname}`, type: 'not_found' } });
    } catch (err) {
      if (!res.headersSent && !res.writableEnded && !res.destroyed) {
        const status = Number.isInteger(err?.status) && err.status >= 400 && err.status <= 599 ? err.status : 500;
        if (err?.closeConnection) {
          res.setHeader('Connection', 'close');
          res.once('finish', () => { try { req.destroy(); } catch {} });
        }
        sendJson(res, status, { error: { message: status < 500 ? (err?.message || 'Invalid request.') : 'Internal gateway error.', type: 'gateway_error' } });
      } else if (!res.destroyed) {
        try { res.destroy(); } catch {}
      }
    } finally {
      if (admitted) activeRequests -= 1;
    }
  });

  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(port, host, () => {
      server.removeListener('error', reject);
      boundPort = server.address().port;
      resolve();
    });
  });

  const actualHost = server.address().address.split('%')[0];
  const formattedHost = actualHost.includes(':') ? `[${actualHost}]` : actualHost;
  const url = `http://${formattedHost}:${boundPort}`;

  return Object.freeze({
    server,
    host: actualHost,
    port: boundPort,
    url,
    otlpExporter,
    close: () => new Promise(resolve => {
      otlpExporter.stop();
      server.closeIdleConnections?.();
      server.close(resolve);
    }),
  });
}
