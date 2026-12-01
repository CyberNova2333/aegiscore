// SPDX-License-Identifier: AGPL-3.0-only
// Native HTTP Gateway server providing:
// - Direct multimodal moderation APIs (/v1/inspect, /v1/inspect/stream, OpenAI-compatible /v1/moderations)
// - Transparent OpenAI-compatible LLM Reverse Proxy (/v1/chat/completions with non-streaming & real-time SSE holdback)
import crypto from 'node:crypto';
import dns from 'node:dns';
import http from 'node:http';
import https from 'node:https';
import { StringDecoder } from 'node:string_decoder';
import {
  ContentBlockedError,
  assertSafeTargetUrl,
  classifyIpLiteral,
  extractConversationFromHeaders,
  extractOpenAiModalityPackets,
  normalizeConversationContext,
} from '@aegis-core/shared';

export const DEFAULT_GATEWAY_PORT = 18800;
const MAX_REQUEST_BYTES = 16 * 1024 * 1024;
const MAX_UPSTREAM_JSON_BYTES = 8 * 1024 * 1024;

function timingSafeEqualText(a, b) {
  const ab = Buffer.from(String(a || ''), 'utf8');
  const bb = Buffer.from(String(b || ''), 'utf8');
  return ab.length > 0 && ab.length === bb.length && crypto.timingSafeEqual(ab, bb);
}

function sendJson(res, status, data, extraHeaders = {}) {
  if (res.writableEnded) return;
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

async function readJsonBody(req, { maxBytes = MAX_REQUEST_BYTES, timeoutMs = 15000 } = {}) {
  const chunks = [];
  let bytes = 0;
  let timedOut = false;
  const timer = setTimeout(() => {
    timedOut = true;
    req.destroy();
  }, timeoutMs);
  timer.unref?.();
  try {
    for await (const chunk of req) {
      bytes += chunk.length;
      if (bytes > maxBytes) {
        const err = new Error('Request body exceeds maximum allowed size.');
        err.status = 413;
        throw err;
      }
      chunks.push(chunk);
    }
  } finally {
    clearTimeout(timer);
  }
  if (timedOut) {
    const err = new Error('Request body read timed out.');
    err.status = 408;
    throw err;
  }
  try {
    const parsed = JSON.parse(Buffer.concat(chunks).toString('utf8'));
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) throw new Error();
    return parsed;
  } catch {
    const err = new Error('Request body must be a valid JSON object.');
    err.status = 400;
    throw err;
  }
}

async function resolvePinnedUpstream(targetUrl, { allowLoopbackHttp, allowPrivateNetwork, blockedOrigins }) {
  const { parsed, bareHost, ipClass, isLoopback, isHttps } = assertSafeTargetUrl(targetUrl, {
    allowLoopbackHttp,
    allowPrivateNetwork,
    blockedOrigins,
  });
  if (ipClass !== 'domain') {
    return { parsed, address: bareHost, family: bareHost.includes(':') ? 6 : 4, servername: bareHost, isHttps };
  }
  if (isLoopback) {
    return { parsed, address: '127.0.0.1', family: 4, servername: 'localhost', isHttps };
  }
  const records = await dns.promises.lookup(bareHost, { all: true });
  const list = Array.isArray(records) ? records : [records];
  if (!list.length) throw new Error(`DNS resolution returned no addresses for upstream ${bareHost}.`);
  for (const rec of list) {
    const cls = classifyIpLiteral(rec.address);
    if (cls === 'blocked') throw new Error(`Upstream resolved to blocked IP ${rec.address}.`);
    if (cls === 'loopback' && !allowLoopbackHttp && !allowPrivateNetwork) throw new Error('Upstream resolved to loopback.');
    if (cls === 'private' && !allowPrivateNetwork) throw new Error('Upstream resolved to private network IP.');
    if (!isHttps && cls === 'public') throw new Error('Plaintext http:// cannot target public upstream IP.');
  }
  return { parsed, address: list[0].address, family: list[0].family === 6 ? 6 : 4, servername: bareHost, isHttps };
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
  const targetPort = pinned.parsed.port ? Number(pinned.parsed.port) : (pinned.isHttps ? 443 : 80);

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
      ...(pinned.isHttps ? { servername: pinned.servername, minVersion: 'TLSv1.2' } : {}),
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

async function forwardUpstreamSse(urlStr, { body, headers = {}, timeoutMs = 120000, signal, proxyOpts, onDelta, onMeta }) {
  const pinned = await resolvePinnedUpstream(urlStr, proxyOpts);
  const payloadBuf = Buffer.from(JSON.stringify(body), 'utf8');
  const transport = pinned.isHttps ? https : http;
  const targetPort = pinned.parsed.port ? Number(pinned.parsed.port) : (pinned.isHttps ? 443 : 80);

  return new Promise((resolve, reject) => {
    if (signal?.aborted) { reject(new Error('Upstream stream aborted.')); return; }
    let settled = false;
    let timer = null;
    let activeReq = null;
    let failed = null;
    const done = (err, val) => {
      if (settled) return;
      settled = true;
      if (timer) clearTimeout(timer);
      if (signal) signal.removeEventListener('abort', onAbort);
      if (err) reject(err);
      else resolve(val);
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
      ...(pinned.isHttps ? { servername: pinned.servername, minVersion: 'TLSv1.2' } : {}),
      headers: {
        Host: pinned.parsed.host,
        Accept: 'text/event-stream, application/json',
        'Content-Type': 'application/json',
        'Content-Length': String(payloadBuf.length),
        ...headers,
      },
      timeout: timeoutMs,
    }, async res => {
      if (res.statusCode < 200 || res.statusCode >= 300) {
        const chunks = [];
        for await (const c of res) chunks.push(c);
        const err = new Error(`Upstream returned HTTP ${res.statusCode}: ${Buffer.concat(chunks).toString('utf8').slice(0, 300)}`);
        err.status = res.statusCode || 502;
        done(err);
        return;
      }
      const decoder = new StringDecoder('utf8');
      let buf = '';
      let streamMeta = { id: `chatcmpl-${crypto.randomUUID().slice(0, 12)}`, model: body.model || 'unknown', created: Math.floor(Date.now() / 1000) };
      let chain = Promise.resolve();

      const handleBlock = block => {
        const dataLines = [];
        for (const line of block.split(/\r?\n/)) {
          if (line.startsWith('data:')) {
            const val = line.slice(5);
            dataLines.push(val.startsWith(' ') ? val.slice(1) : val);
          }
        }
        const raw = dataLines.join('\n').trim();
        if (!raw || raw === '[DONE]') return;
        let obj;
        try { obj = JSON.parse(raw); } catch { return; }
        if (obj.id) streamMeta.id = obj.id;
        if (obj.model) streamMeta.model = obj.model;
        if (obj.created) streamMeta.created = obj.created;
        onMeta?.(streamMeta);
        const deltaText = obj?.choices?.[0]?.delta?.content;
        if (typeof deltaText === 'string' && deltaText.length > 0) {
          chain = chain.then(async () => {
            if (failed) return;
            try {
              await onDelta(deltaText, streamMeta);
            } catch (err) {
              failed = err;
              try { activeReq.destroy(); } catch {}
              try { res.destroy(); } catch {}
              done(err);
            }
          });
        }
      };

      res.on('data', chunk => {
        if (failed) return;
        buf += decoder.write(chunk);
        let sep;
        while ((sep = /\r?\n\r?\n/.exec(buf)) !== null) {
          const block = buf.slice(0, sep.index);
          buf = buf.slice(sep.index + sep[0].length);
          handleBlock(block);
        }
      });
      res.on('end', () => {
        buf += decoder.end();
        if (buf.trim() && !failed) handleBlock(buf);
        chain.then(() => {
          if (failed) done(failed);
          else done(null, streamMeta);
        }, done);
      });
      res.on('error', err => {
        if (failed) done(failed);
        else done(err);
      });
    });

    timer = setTimeout(() => { try { activeReq.destroy(); } catch {} done(new Error(`Upstream stream timed out after ${timeoutMs}ms.`)); }, timeoutMs);
    timer.unref?.();
    activeReq.on('error', err => done(failed || err));
    activeReq.write(payloadBuf);
    activeReq.end();
  });
}

function buildOpenAiBlockedError(err, requestId) {
  return {
    error: {
      message: err.message || 'Blocked by AegisCore content moderation policy.',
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
  getModerationConfig,
  getUpstreamApiKey = () => null,
  getGatewayApiKey = () => null,
  getGatewayAdminApiKey = () => null,
  allowUnauthenticatedLoopback = false,
  maxInFlightRequests = 32,
  isReady = () => true,
  getBlockedOrigins = () => [],
  getStatusMeta = () => ({}),
  getInjectionAlerts = () => ({ activeCount: 0, items: [] }),
  getAlertDeliveries = () => [],
} = {}) {
  if (!dispatch) throw new Error('createAegisHttpServer requires a moderation dispatch pipeline.');
  let boundPort = port;
  let activeRequests = 0;
  if (!Number.isInteger(maxInFlightRequests) || maxInFlightRequests < 1 || maxInFlightRequests > 1024) throw new RangeError("Invalid maximum concurrent requests.");
  if (allowUnauthenticatedLoopback && !["127.0.0.1", "::1"].includes(host)) throw new Error("Unauthenticated preview is restricted to loopback.");

  function authorizeApiKey(req, admin = false) {
    const requiredKey = admin ? getGatewayAdminApiKey() : getGatewayApiKey();
    if (admin && requiredKey && timingSafeEqualText(requiredKey, getGatewayApiKey())) return false;
    if (!requiredKey) return allowUnauthenticatedLoopback && ["127.0.0.1", "::1"].includes(req.socket.remoteAddress) && (!admin || !getGatewayApiKey());
    const authHeader = String(req.headers.authorization || '');
    const bearer = authHeader.toLowerCase().startsWith('bearer ') ? authHeader.slice(7).trim() : '';
    const altKey = String(req.headers['x-aegis-api-key'] || '').trim();
    return timingSafeEqualText(bearer || altKey, requiredKey);
  }

  const server = http.createServer(async (req, res) => {
    const requestId = `aegis-${crypto.randomUUID()}`;
    let admitted = false;
    const reqAbort = new AbortController();
    res.once('close', () => { if (!res.writableEnded) reqAbort.abort(); });
    try {
      const reqUrl = new URL(req.url || '/', `http://127.0.0.1:${boundPort || 80}`);
      const pathname = reqUrl.pathname;

      if (req.method === 'GET' && pathname === '/health') {
        return sendJson(res, isReady() ? 200 : 503, { status: isReady() ? 'ok' : 'not_ready', service: 'aegis-core', time: new Date().toISOString() });
      }

      if (!isReady()) return sendJson(res, 503, { error: { message: 'Moderation service is not ready.', type: 'service_unavailable' } });
      const adminRoute = req.method === 'GET' && ['/v1/status', '/v1/alerts'].includes(pathname);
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

      if (req.method === 'POST' && pathname === '/v1/inspect') {
        const body = await readJsonBody(req);
        const { channelId, conversation } = extractConversationFromHeaders(req.headers);
        const stage = ['input', 'output', 'combined'].includes(body.stage) ? body.stage : 'input';
        if (body.route !== undefined && body.route !== pathname) return sendJson(res, 400, { error: 'Client route does not match the request endpoint.' });
        const route = pathname;
        const extracted = body.messages
          ? extractOpenAiModalityPackets(body.messages)
          : {
              text: typeof body.text === 'string' ? body.text : '',
              packets: Array.isArray(body.modalityPackets) ? body.modalityPackets : null,
            };
        const result = await dispatch.inspect({
          stage,
          route,
          model: typeof body.model === 'string' ? body.model : null,
          requestId,
          text: extracted.text,
          payload: body.payload ?? { text: extracted.text },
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
        if (body.route !== undefined && body.route !== pathname) return sendJson(res, 400, { error: 'Client route does not match the request endpoint.' });
        const out = await dispatch.inspectStream({
          route: pathname,
          model: typeof body.model === 'string' ? body.model : null,
          requestId,
          chunks: body.chunks,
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
        else if (proxyCfg.forwardAuthHeader && req.headers.authorization) headers.Authorization = String(req.headers.authorization);
        const upstreamRes = await forwardUpstreamJson(upstreamUrl, {
          method: 'GET',
          headers,
          timeoutMs: proxyCfg.timeoutMs || 15000,
          proxyOpts: {
            allowLoopbackHttp: proxyCfg.allowLoopbackHttp === true,
            allowPrivateNetwork: proxyCfg.allowPrivateNetwork === true,
            blockedOrigins: getBlockedOrigins(),
          },
        });
        return sendJson(res, upstreamRes.status, upstreamRes.data || { object: 'list', data: [] });
      }

      if (req.method === 'POST' && pathname === '/v1/chat/completions') {
        const body = await readJsonBody(req);
        const cfg = getModerationConfig?.();
        const proxyCfg = cfg?.upstreamProxy;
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
        const extracted = extractOpenAiModalityPackets(body.messages || []);
        const upstreamUrl = buildUpstreamUrl(proxyCfg.baseUrl, '/v1/chat/completions');
        const upstreamHeaders = {};
        const storedKey = getUpstreamApiKey();
        if (storedKey) upstreamHeaders.Authorization = `Bearer ${storedKey}`;
        else if (proxyCfg.forwardAuthHeader && req.headers.authorization) upstreamHeaders.Authorization = String(req.headers.authorization);

        const proxyOpts = {
          allowLoopbackHttp: proxyCfg.allowLoopbackHttp === true,
          allowPrivateNetwork: proxyCfg.allowPrivateNetwork === true,
          blockedOrigins: getBlockedOrigins(),
        };

        const isStreaming = body.stream === true;

        if (!isStreaming) {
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
              executeUpstream: async ({ signal }) => {
                const up = await forwardUpstreamJson(upstreamUrl, {
                  method: 'POST',
                  body,
                  headers: upstreamHeaders,
                  timeoutMs: proxyCfg.timeoutMs || 60000,
                  signal,
                  proxyOpts,
                });
                if (up.status < 200 || up.status >= 300) {
                  const err = new Error(up.data?.error?.message || `Upstream LLM returned HTTP ${up.status}.`);
                  err.status = up.status;
                  err.upstreamBody = up.data;
                  throw err;
                }
                return up.data;
              },
            });
            return sendJson(res, 200, guarded.response, {
              'X-Aegis-Request-Id': requestId,
              'X-Aegis-Action': guarded.redacted ? 'redact' : (guarded.escalated ? 'escalate-allow' : 'allow'),
            });
          } catch (err) {
            if (err instanceof ContentBlockedError) {
              return sendJson(res, 403, buildOpenAiBlockedError(err, requestId), {
                'X-Aegis-Request-Id': requestId,
                'X-Aegis-Action': 'block',
              });
            }
            if (Number.isInteger(err?.status)) {
              return sendJson(res, err.status, err.upstreamBody || { error: { message: err.message, type: 'upstream_error' } });
            }
            throw err;
          }
        }

        // Transparent SSE Streaming Reverse Proxy with Holdback & Mid-Stream Abort
        let headersSent = false;
        let lastStreamMeta = { id: `chatcmpl-${requestId.slice(0, 12)}`, model: body.model || 'unknown', created: Math.floor(Date.now() / 1000) };
        const ensureSseHeaders = () => {
          if (headersSent) return;
          headersSent = true;
          res.writeHead(200, {
            'Content-Type': 'text/event-stream; charset=utf-8',
            'Cache-Control': 'no-store',
            Connection: 'keep-alive',
            'X-Aegis-Request-Id': requestId,
          });
        };
        const writeSseChunk = (content, finishReason = null) => {
          ensureSseHeaders();
          const frame = {
            id: lastStreamMeta.id,
            object: 'chat.completion.chunk',
            created: lastStreamMeta.created,
            model: lastStreamMeta.model,
            choices: [{
              index: 0,
              delta: content !== null ? { content } : {},
              finish_reason: finishReason,
            }],
          };
          res.write(`data: ${JSON.stringify(frame)}\n\n`);
        };

        try {
          await dispatch.guardExchange({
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
              if (txt) writeSseChunk(txt, null);
            },
            executeUpstream: async ({ signal, emit }) => {
              await forwardUpstreamSse(upstreamUrl, {
                body,
                headers: upstreamHeaders,
                timeoutMs: proxyCfg.timeoutMs || 120000,
                signal,
                proxyOpts,
                onMeta: meta => { lastStreamMeta = meta; },
                onDelta: async (deltaText) => {
                  await emit({ type: 'text', text: deltaText });
                },
              });
              return { completed: true };
            },
          });
          ensureSseHeaders();
          writeSseChunk(null, 'stop');
          res.write('data: [DONE]\n\n');
          res.end();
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
                reason: err.message,
              },
            };
            res.write(`data: ${JSON.stringify(stopFrame)}\n\n`);
            res.write('data: [DONE]\n\n');
            res.end();
            return;
          }
          if (!headersSent) {
            return sendJson(res, Number.isInteger(err?.status) ? err.status : 502, {
              error: { message: err?.message || 'Upstream streaming error.', type: 'upstream_error' },
            });
          }
          res.write('data: [DONE]\n\n');
          res.end();
          return;
        }
      }

      return sendJson(res, 404, { error: { message: `Route not found: ${pathname}`, type: 'not_found' } });
    } catch (err) {
      if (!res.writableEnded && !res.destroyed) {
        const status = Number.isInteger(err?.status) && err.status >= 400 && err.status <= 599 ? err.status : 500;
        sendJson(res, status, { error: { message: status < 500 ? (err?.message || 'Invalid request.') : 'Internal gateway error.', type: 'gateway_error' } });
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

  const formattedHost = host.includes(':') && !host.startsWith('[') ? `[${host}]` : host;
  const url = `http://${formattedHost}:${boundPort}`;

  return Object.freeze({
    server,
    host,
    port: boundPort,
    url,
    close: () => new Promise(resolve => server.close(resolve)),
  });
}
