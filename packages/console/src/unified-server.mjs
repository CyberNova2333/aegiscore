// SPDX-License-Identifier: AGPL-3.0-only
// Single-Origin loopback HTTP console server (default 127.0.0.1:18897).
import crypto from 'node:crypto';
import http from 'node:http';
import os from 'node:os';
import {
  DEFAULT_ALERT_CONFIG,
  DEFAULT_FENCE_CONFIG,
  DEFAULT_MODERATION_CONFIG,
  extractOpenAiModalityPackets,
  normalizeConversationContext,
  normalizeModalityPackets,
  stripInternalInspectControlFields,
} from '@aegis-core/shared';
import {
  applySecurityHeaders,
  formatLoopbackOrigin,
  isLoopbackHost,
  parseCookieHeader,
  readBodyJson,
  redactErrorText,
  sendJson,
  verifyFetchSiteSameOriginOrNone,
  verifyHostForPort,
  verifyOriginForPort,
} from './http-security.mjs';
import { CONSOLE_PREVIEW_LOCKED_COOKIE, CONSOLE_SID_COOKIE } from './session-broker.mjs';
import { BRAND_ICON_SVG, loadBuiltAsset, renderConsoleHtml } from './html.mjs';
import { PASSKEY_ALGORITHM, toBase64Url, verifyAuthenticationResponse, verifyRegistrationResponse } from './webauthn.mjs';
import {
  enrollPasskeyAsync,
  publicWebUiAuthSummary,
  revokePasskeyAsync,
  setSessionPersistenceAsync,
  setStrongPasswordAsync,
  updatePasskeySignCountAsync,
  verifySetupTicketMatch,
  verifyStrongPasswordAsync,
} from './webui-auth.mjs';

const MAX_SSE_CLIENTS = 16;
const MAX_PLAYGROUND_STREAM_CHUNKS = 8192;
const MAX_INFLIGHT_SCRYPT = 2;
const PLAYGROUND_STREAM_CONTROL_KEYS = new Set([
  'blocked',
  'heldBack',
  'releaseChunks',
  'verdict',
  'redacted',
  'chunk',
  'code',
  'rule',
  'reason',
  'result',
  'streamHoldbackAppliedChars',
  'streamLookaheadTail',
  'lookaheadTailLength',
  'digestCacheId',
  'inputDigestRef',
]);

function sanitizePlaygroundStreamChunk(raw) {
  if (typeof raw === 'string') return { type: 'text', text: raw };
  if (raw && typeof raw === 'object' && !Array.isArray(raw)) {
    const clean = {};
    for (const [k, v] of Object.entries(raw)) {
      if (PLAYGROUND_STREAM_CONTROL_KEYS.has(k) || k === '__proto__' || k === 'constructor' || k === 'prototype') continue;
      clean[k] = v;
    }
    if (clean.type === undefined && typeof clean.text === 'string') clean.type = 'text';
    return clean;
  }
  throw Object.assign(new TypeError('Each stream chunk must be a string or a plain object.'), { status: 400 });
}

function safeUserLabel() {
  try { return os.userInfo().username || 'owner'; } catch { return 'owner'; }
}

function mapCredentialDescriptors(passkeys) {
  return passkeys.map(pk => ({
    type: 'public-key',
    id: pk.id,
    ...(Array.isArray(pk.transports) && pk.transports.length ? { transports: pk.transports } : {}),
  }));
}

export async function createUnifiedConsoleServer({
  host = '127.0.0.1',
  port = 18897,
  stateDir,
  requirePrivateState = true,
  broker,
  controlChannel,
  panelCollector,
  loadCurrentAuthRecord,
  refreshSnapshot,
  getLastSnapshot,
  getKernelSummary = () => ({ roots: [], units: [], rpmHash: null }),
  getInjectionAlerts = () => ({ activeCount: 0, items: [] }),
  getAlertDeliveries = () => [],
  readAlertConfig = () => DEFAULT_ALERT_CONFIG,
  writeAlertConfig = null,
  sendTestAlert = null,
  getRecentAuditLogs = () => [],
  getRecentChannelEvents = () => [],
  getPluginSecretsAdmin = () => null,
  getDispatch = () => null,
  getGatewayServer = () => null,
  readModerationConfig = () => DEFAULT_MODERATION_CONFIG,
  writeModerationConfig = null,
  readFenceConfig = () => DEFAULT_FENCE_CONFIG,
  writeFenceConfig = null,
  appendAuditLog = () => {},
  ollamaController = null,
  previewAutoSession = false,
}) {
  if (previewAutoSession && !isLoopbackHost(host)) {
    throw new Error('Preview auto-session mode is strictly restricted to loopback hosts.');
  }
  const sseClients = new Map();
  let actualPort = port;
  let activeScryptOps = 0;

  function reservePasswordAttempt(res) {
    if (activeScryptOps >= MAX_INFLIGHT_SCRYPT) {
      res.setHeader('Retry-After', '1');
      sendJson(res, 429, { error: 'Too many concurrent password verification attempts. Please retry shortly.' });
      return null;
    }
    const attempt = broker.reserveAuthAttempt();
    if (!attempt) {
      checkRateLimit(res, 1);
      return null;
    }
    activeScryptOps += 1;
    let finished = false;
    return {
      finish(result) {
        if (finished) return;
        finished = true;
        activeScryptOps -= 1;
        attempt.finish(result);
      },
    };
  }

  const getConsoleOrigin = () => formatLoopbackOrigin(host, actualPort);
  const isPreviewAutoEligible = authRecord => Boolean(
    previewAutoSession === true && isLoopbackHost(host) && authRecord && !authRecord.error && !authRecord.initialized,
  );

  function checkRateLimit(res, minimumRetrySec = 0) {
    const retrySec = Math.max(minimumRetrySec, broker.getAuthAttemptRetrySec());
    if (retrySec > 0) {
      res.setHeader('Retry-After', String(retrySec));
      sendJson(res, 429, { error: `Too many failed attempts. Retry in ${retrySec}s.`, retryAfterSec: retrySec });
      return false;
    }
    return true;
  }

  function formatAuthStatePayload(authRecord, session) {
    return {
      authenticated: Boolean(session),
      authMethod: session ? session.authMethod : null,
      previewMode: Boolean(session?.authMethod === 'preview'),
      previewAvailable: isPreviewAutoEligible(authRecord),
      consoleOrigin: getConsoleOrigin(),
      ...(session ? { csrfToken: session.csrfToken } : {}),
      lockedUntilMs: broker.getLockedUntilMs(),
      ...publicWebUiAuthSummary(authRecord, { includePrivateMeta: Boolean(session) }),
    };
  }

  function isSetupAuthorized(req, authRecord, bodySetupToken) {
    const session = broker.authenticateSession(req, authRecord);
    if (session && session.authMethod !== 'preview') return { ok: true, via: 'session', session };
    if (verifySetupTicketMatch(authRecord, bodySetupToken)) return { ok: true, via: 'ticket', session: null };
    return { ok: false };
  }

  function verifyPreAuthMutation(req) {
    return verifyOriginForPort(req, actualPort, host) && verifyFetchSiteSameOriginOrNone(req, false) && broker.verifyPreAuthCsrf(req);
  }

  function verifyAuthMutation(req, session) {
    return verifyOriginForPort(req, actualPort, host) && verifyFetchSiteSameOriginOrNone(req, false) && broker.verifyAuthenticatedCsrf(req, session);
  }

  async function readAuthenticatedJson(req, res, session) {
    const body = await readBodyJson(req);
    const freshAuth = loadCurrentAuthRecord();
    if (freshAuth.error) { sendJson(res, 403, { error: freshAuth.error, code: 'AUTH_CONFIG_ERROR' }); return null; }
    const live = broker.authenticateSession(req, freshAuth, true);
    if (!live || live !== session) {
      sendJson(res, 401, { error: 'Console authentication is required.', code: 'CONSOLE_AUTH_REQUIRED' });
      return null;
    }
    return { body, authRecord: freshAuth };
  }

  function enrichSnapshot(snap, panels) {
    const rawKernel = getKernelSummary() || {};
    const gw = getGatewayServer?.();
    const dispatch = getDispatch?.();
    return {
      ...snap,
      observedAt: new Date().toISOString(),
      consoleOrigin: getConsoleOrigin(),
      gateway: {
        running: Boolean(gw),
        url: gw?.url || null,
        port: gw?.port || null,
        telemetry: dispatch ? dispatch.getTelemetry() : null,
      },
      kernel: {
        roots: Array.isArray(rawKernel.roots) ? rawKernel.roots : [],
        units: Array.isArray(rawKernel.units) ? rawKernel.units : [],
        rpmHash: rawKernel.rpmHash || null,
      },
      injectionAlerts: getInjectionAlerts(),
      alertDeliveries: getAlertDeliveries(),
      auditLogs: getRecentAuditLogs(),
      channelEvents: getRecentChannelEvents(),
      panels: Array.isArray(panels) ? panels : [],
    };
  }

  function sendStreamFrame(client, req, authRecord, frame) {
    if (client.writableEnded || client.writableLength > 512 * 1024) {
      sseClients.delete(client);
      try { client.destroy(); } catch {}
      return;
    }
    if (broker.authenticateSession(req, authRecord, false)) client.write(frame);
    else { sseClients.delete(client); client.end(); }
  }

  function broadcastSnapshot(snap, panels, authRecord) {
    if (!sseClients.size) return;
    const frame = `event: status\ndata: ${JSON.stringify(enrichSnapshot(snap, panels))}\n\n`;
    for (const [client, req] of sseClients) sendStreamFrame(client, req, authRecord, frame);
  }

  function broadcastChannelEvent(event, authRecord) {
    if (!sseClients.size) return;
    const frame = `event: kernel\ndata: ${JSON.stringify(event)}\n\n`;
    for (const [client, req] of sseClients) sendStreamFrame(client, req, authRecord, frame);
  }

  function dropStreamsForSids(sids, all = false) {
    if (all) {
      for (const client of sseClients.keys()) client.end();
      sseClients.clear();
      return;
    }
    const targetSet = new Set(sids || []);
    for (const [client, req] of sseClients) {
      const sid = parseCookieHeader(req.headers.cookie).get(CONSOLE_SID_COOKIE);
      if (targetSet.has(sid)) { sseClients.delete(client); client.end(); }
    }
  }

  async function handlePreAuthRoute(req, res, pathname) {
    if (req.method === 'GET' && pathname === '/') {
      if (!verifyFetchSiteSameOriginOrNone(req, true)) return sendJson(res, 403, { error: 'Cross-site access denied.' }), true;
      const authRecord = loadCurrentAuthRecord();
      const session = broker.authenticateSession(req, authRecord);
      const headersToSet = [];
      let csrfToken;
      if (session) csrfToken = session.csrfToken;
      else {
        const pre = broker.ensurePreAuthCookie(req);
        csrfToken = pre.csrfToken;
        if (pre.setCookie) headersToSet.push(pre.setCookie);
      }
      applySecurityHeaders(res, 'text/html; charset=utf-8');
      if (headersToSet.length) res.setHeader('Set-Cookie', headersToSet);
      res.statusCode = 200;
      res.end(renderConsoleHtml({ csrfToken }));
      return true;
    }

    if (req.method === 'GET' && (pathname === '/console.css' || pathname === '/console.js')) {
      if (!verifyFetchSiteSameOriginOrNone(req, false)) return sendJson(res, 403, { error: 'Cross-site request rejected.' }), true;
      applySecurityHeaders(res, pathname.endsWith('.css') ? 'text/css; charset=utf-8' : 'application/javascript; charset=utf-8');
      res.statusCode = 200;
      res.end(loadBuiltAsset(pathname.slice(1)));
      return true;
    }

    if (req.method === 'GET' && (pathname === '/brand-icon.svg' || pathname === '/favicon.svg')) {
      if (!verifyFetchSiteSameOriginOrNone(req, false)) return sendJson(res, 403, { error: 'Cross-site request rejected.' }), true;
      applySecurityHeaders(res, 'image/svg+xml; charset=utf-8');
      res.statusCode = 200;
      res.end(BRAND_ICON_SVG);
      return true;
    }

    if (req.method === 'GET' && pathname === '/api/auth/state') {
      if (!verifyFetchSiteSameOriginOrNone(req, false)) return sendJson(res, 403, { error: 'Cross-site request rejected.' }), true;
      const authRecord = loadCurrentAuthRecord();
      const session = broker.authenticateSession(req, authRecord);
      if (session) return sendJson(res, 200, formatAuthStatePayload(authRecord, session)), true;
      const cookies = parseCookieHeader(req.headers.cookie);
      if (isPreviewAutoEligible(authRecord) && cookies.get(CONSOLE_PREVIEW_LOCKED_COOKIE) !== '1') {
        const previewSession = broker.createSession('preview', authRecord.authVersion || 0, authRecord.sessionPersistence || 'tab');
        return sendJson(res, 200, {
          ...formatAuthStatePayload(authRecord, previewSession),
          tabToken: previewSession.tabToken,
        }, { 'Set-Cookie': broker.loginCookies(previewSession.sid) }), true;
      }
      const pre = broker.ensurePreAuthCookie(req);
      const extra = pre.setCookie ? { 'Set-Cookie': pre.setCookie } : {};
      return sendJson(res, 200, { ...formatAuthStatePayload(authRecord, null), csrfToken: pre.csrfToken }, extra), true;
    }

    if (req.method === 'POST' && pathname === '/api/auth/preview') {
      if (!verifyPreAuthMutation(req)) return sendJson(res, 403, { error: 'CSRF validation failed.' }), true;
      await readBodyJson(req);
      const authRecord = loadCurrentAuthRecord();
      if (!isPreviewAutoEligible(authRecord)) {
        return sendJson(res, 403, { error: 'Local preview mode is disabled or real console credentials are configured.' }), true;
      }
      const previewSession = broker.createSession('preview', authRecord.authVersion || 0, authRecord.sessionPersistence || 'tab');
      return sendJson(res, 200, {
        ok: true,
        csrfToken: previewSession.csrfToken,
        tabToken: previewSession.tabToken,
        authState: formatAuthStatePayload(authRecord, previewSession),
      }, { 'Set-Cookie': broker.loginCookies(previewSession.sid) }), true;
    }

    if (req.method === 'POST' && pathname === '/api/auth/setup/password') {
      if (!verifyPreAuthMutation(req)) return sendJson(res, 403, { error: 'CSRF validation failed.' }), true;
      const body = await readBodyJson(req);
      const authRecord = loadCurrentAuthRecord();
      if (authRecord.error) return sendJson(res, 403, { error: authRecord.error }), true;
      if (!checkRateLimit(res)) return true;
      const authz = isSetupAuthorized(req, authRecord, body.setupToken);
      if (!authz.ok) {
        broker.recordAuthFailure();
        return sendJson(res, 401, { error: 'Invalid or expired setup code. Generate it with auth init using this console\'s --state-dir.' }), true;
      }
      const attempt = reservePasswordAttempt(res);
      if (!attempt) return true;
      let attemptFailed = false;
      try {
        const updated = await setStrongPasswordAsync(stateDir, {
          password: body.password,
          setupToken: body.setupToken,
          allowBypassTicket: authz.via === 'session',
          expectedAuthVersion: authRecord.authVersion,
          requirePrivateState,
        });
        broker.invalidateAllSessions();
        broker.clearAuthFailures();
        const newSession = broker.createSession('password', updated.authVersion, updated.sessionPersistence);
        appendAuditLog('console_auth', { outcome: 'password_configured' });
        return sendJson(res, 200, {
          ok: true,
          csrfToken: newSession.csrfToken,
          tabToken: newSession.tabToken,
          authState: formatAuthStatePayload(updated, newSession),
        }, { 'Set-Cookie': broker.loginCookies(newSession.sid) }), true;
      } catch (err) {
        const status = Number.isInteger(err?.status) && err.status >= 400 && err.status <= 599 ? err.status : 400;
        attemptFailed = status === 401;
        return sendJson(res, status, { error: err?.message || 'Cannot configure password.' }), true;
      } finally {
        attempt.finish({ failed: attemptFailed });
      }
    }

    if (req.method === 'POST' && pathname === '/api/auth/login/password') {
      if (!verifyPreAuthMutation(req)) return sendJson(res, 403, { error: 'CSRF validation failed.' }), true;
      if (!checkRateLimit(res)) return true;
      const body = await readBodyJson(req);
      if (!checkRateLimit(res)) return true;
      const authRecord = loadCurrentAuthRecord();
      if (authRecord.error) return sendJson(res, 403, { error: authRecord.error }), true;
      if (!authRecord.initialized || !authRecord.passwordHash) return sendJson(res, 401, { error: 'Password authentication not configured.' }), true;
      const attempt = reservePasswordAttempt(res);
      if (!attempt) return true;
      const expectedAuthVersion = authRecord.authVersion;
      const expectedHash = authRecord.passwordHash;
      let attemptFailed = false;
      try {
        const valid = await verifyStrongPasswordAsync(body.password, expectedHash);
        if (!valid) {
          attemptFailed = true;
          return sendJson(res, 401, { error: 'Invalid console password.' }), true;
        }
        const latestAuth = loadCurrentAuthRecord();
        if (
          latestAuth.error
          || !latestAuth.initialized
          || latestAuth.requirePasskey
          || latestAuth.passkeys.length > 0
          || !latestAuth.passwordHash
          || latestAuth.authVersion !== expectedAuthVersion
          || latestAuth.passwordHash !== expectedHash
        ) {
          return sendJson(res, 409, { error: 'Authentication configuration changed during login; please retry.' }), true;
        }
        broker.clearAuthFailures();
        const newSession = broker.createSession('password', latestAuth.authVersion, latestAuth.sessionPersistence);
        return sendJson(res, 200, {
          ok: true,
          csrfToken: newSession.csrfToken,
          tabToken: newSession.tabToken,
          authState: formatAuthStatePayload(latestAuth, newSession),
        }, { 'Set-Cookie': broker.loginCookies(newSession.sid) }), true;
      } finally {
        attempt.finish({ failed: attemptFailed });
      }
    }

    if (req.method === 'POST' && pathname === '/api/auth/setup/passkey/options') {
      if (!verifyPreAuthMutation(req)) return sendJson(res, 403, { error: 'CSRF validation failed.' }), true;
      const body = await readBodyJson(req);
      const authRecord = loadCurrentAuthRecord();
      if (authRecord.error) return sendJson(res, 403, { error: authRecord.error }), true;
      if (!checkRateLimit(res)) return true;
      const authz = isSetupAuthorized(req, authRecord, body.setupToken);
      if (!authz.ok) {
        broker.recordAuthFailure();
        return sendJson(res, 401, { error: 'Invalid or expired setup code. Generate it with auth init using this console\'s --state-dir.' }), true;
      }
      const { challengeId, challenge } = broker.issueWebAuthnChallenge('register', authz.session?.sid || null);
      return sendJson(res, 200, {
        challengeId,
        publicKey: {
          challenge,
          rp: { name: 'AegisCore Console', id: 'localhost' },
          user: {
            id: toBase64Url(crypto.createHash('sha256').update(String(stateDir || 'aegis')).digest().subarray(0, 16)),
            name: safeUserLabel(),
            displayName: 'AegisCore Owner',
          },
          pubKeyCredParams: [{ type: 'public-key', alg: PASSKEY_ALGORITHM }],
          timeout: 120000,
          attestation: 'none',
          authenticatorSelection: { userVerification: 'required', residentKey: 'preferred' },
          excludeCredentials: mapCredentialDescriptors(authRecord.passkeys),
        },
      }), true;
    }

    if (req.method === 'POST' && pathname === '/api/auth/setup/passkey/verify') {
      if (!verifyPreAuthMutation(req)) return sendJson(res, 403, { error: 'CSRF validation failed.' }), true;
      const body = await readBodyJson(req);
      const authRecord = loadCurrentAuthRecord();
      if (authRecord.error) return sendJson(res, 403, { error: authRecord.error }), true;
      if (!checkRateLimit(res)) return true;
      const authz = isSetupAuthorized(req, authRecord, body.setupToken);
      if (!authz.ok) {
        broker.recordAuthFailure();
        return sendJson(res, 401, { error: 'Invalid or expired setup code. Generate it with auth init using this console\'s --state-dir.' }), true;
      }
      try {
        const ch = broker.consumeWebAuthnChallenge(body.challengeId, 'register', authz.session?.sid || null);
        const verified = verifyRegistrationResponse({
          credential: body.credential,
          expectedChallenge: ch.challenge,
          expectedRpId: 'localhost',
          allowedOrigins: new Set([`http://localhost:${actualPort}`]),
        });
        const updated = await enrollPasskeyAsync(stateDir, { credential: verified, label: body.label || 'Local PassKey', requirePrivateState });
        broker.invalidateAllSessions();
        broker.clearAuthFailures();
        const newSession = broker.createSession('passkey', updated.authVersion, updated.sessionPersistence);
        appendAuditLog('console_auth', { outcome: 'passkey_enrolled' });
        return sendJson(res, 200, {
          ok: true,
          csrfToken: newSession.csrfToken,
          tabToken: newSession.tabToken,
          authState: formatAuthStatePayload(updated, newSession),
        }, { 'Set-Cookie': broker.loginCookies(newSession.sid) }), true;
      } catch (err) {
        broker.recordAuthFailure();
        return sendJson(res, 400, { error: err?.message || 'PassKey registration failed.' }), true;
      }
    }

    if (req.method === 'POST' && pathname === '/api/auth/passkey/login/options') {
      if (!verifyPreAuthMutation(req)) return sendJson(res, 403, { error: 'CSRF validation failed.' }), true;
      if (!checkRateLimit(res)) return true;
      await readBodyJson(req);
      if (!checkRateLimit(res)) return true;
      const authRecord = loadCurrentAuthRecord();
      if (authRecord.error) return sendJson(res, 403, { error: authRecord.error }), true;
      if (!authRecord.passkeys.length) return sendJson(res, 400, { error: 'No PassKey enrolled.' }), true;
      const { challengeId, challenge } = broker.issueWebAuthnChallenge('login');
      return sendJson(res, 200, {
        challengeId,
        publicKey: { challenge, rpId: 'localhost', timeout: 120000, userVerification: 'required', allowCredentials: mapCredentialDescriptors(authRecord.passkeys) },
      }), true;
    }

    if (req.method === 'POST' && pathname === '/api/auth/passkey/login/verify') {
      if (!verifyPreAuthMutation(req)) return sendJson(res, 403, { error: 'CSRF validation failed.' }), true;
      if (!checkRateLimit(res)) return true;
      const body = await readBodyJson(req);
      if (!checkRateLimit(res)) return true;
      const authRecord = loadCurrentAuthRecord();
      if (authRecord.error) return sendJson(res, 403, { error: authRecord.error }), true;
      try {
        const ch = broker.consumeWebAuthnChallenge(body.challengeId, 'login', null);
        const stored = authRecord.passkeys.find(pk => pk.id === body.credential?.id);
        if (!stored) throw new Error('Unknown PassKey credential.');
        const { newSignCount } = verifyAuthenticationResponse({
          credential: body.credential,
          storedPasskey: stored,
          expectedChallenge: ch.challenge,
          expectedRpId: 'localhost',
          allowedOrigins: new Set([`http://localhost:${actualPort}`]),
        });
        const refreshed = await updatePasskeySignCountAsync(stateDir, { credentialId: stored.id, newSignCount, requirePrivateState });
        broker.clearAuthFailures();
        const newSession = broker.createSession('passkey', refreshed.authVersion, refreshed.sessionPersistence);
        return sendJson(res, 200, {
          ok: true,
          csrfToken: newSession.csrfToken,
          tabToken: newSession.tabToken,
          authState: formatAuthStatePayload(refreshed, newSession),
        }, { 'Set-Cookie': broker.loginCookies(newSession.sid) }), true;
      } catch (err) {
        broker.recordAuthFailure();
        return sendJson(res, 401, { error: err?.message || 'PassKey login failed.' }), true;
      }
    }

    if (req.method === 'POST' && pathname === '/api/auth/logout') {
      const cookies = parseCookieHeader(req.headers.cookie);
      const sid = cookies.get(CONSOLE_SID_COOKIE);
      const activeSession = broker.getSessionBySid(sid);
      if (activeSession) {
        if (!verifyAuthMutation(req, activeSession)) return sendJson(res, 403, { error: 'CSRF validation failed.' }), true;
      } else if (!verifyPreAuthMutation(req)) {
        return sendJson(res, 403, { error: 'CSRF validation failed.' }), true;
      }
      await readBodyJson(req);
      if (sid) broker.revokeSession(sid);
      const lockPreview = previewAutoSession === true && !loadCurrentAuthRecord().initialized;
      const nextCsrf = broker.resetPreAuthCookies({ previewLocked: lockPreview });
      return sendJson(res, 200, { ok: true, csrfToken: nextCsrf.csrfToken }, { 'Set-Cookie': nextCsrf.setCookies }), true;
    }

    return false;
  }

  const server = http.createServer(async (req, res) => {
    try {
      if (!verifyHostForPort(req, actualPort, host)) return sendJson(res, 403, { error: 'Rejected untrusted Host header.' });
      if (!req.url || !req.url.startsWith('/') || req.url.startsWith('//')) return sendJson(res, 400, { error: 'Invalid request path.' });
      const reqUrl = new URL(req.url, `http://127.0.0.1:${actualPort}`);

      if (await handlePreAuthRoute(req, res, reqUrl.pathname)) return;

      const authRecord = loadCurrentAuthRecord();
      if (authRecord.error) return sendJson(res, 403, { error: authRecord.error, code: 'AUTH_CONFIG_ERROR' });
      const session = broker.authenticateSession(req, authRecord);
      if (!session) return sendJson(res, 401, { error: 'Console authentication is required.', code: 'CONSOLE_AUTH_REQUIRED' });

      if (req.method === 'GET' && reqUrl.pathname === '/api/status') {
        if (!verifyFetchSiteSameOriginOrNone(req, false)) return sendJson(res, 403, { error: 'Cross-site request rejected.' });
        const [snap, panels] = await Promise.all([
          refreshSnapshot({ force: false }),
          panelCollector.collectAll({ originRole: 'unified' }),
        ]);
        return sendJson(res, 200, enrichSnapshot(snap, panels));
      }

      if (req.method === 'GET' && reqUrl.pathname === '/api/panels') {
        if (!verifyFetchSiteSameOriginOrNone(req, false)) return sendJson(res, 403, { error: 'Cross-site request rejected.' });
        const panels = await panelCollector.collectAll({ originRole: 'unified' });
        return sendJson(res, 200, { ok: true, panels });
      }

      if (req.method === 'GET' && reqUrl.pathname === '/api/events') {
        if (!verifyFetchSiteSameOriginOrNone(req, false)) return sendJson(res, 403, { error: 'Cross-site event stream rejected.' });
        if (sseClients.size >= MAX_SSE_CLIENTS) return sendJson(res, 429, { error: 'Too many active monitoring streams.' });
        res.writeHead(200, {
          'Content-Type': 'text/event-stream; charset=utf-8',
          'Cache-Control': 'no-store',
          Connection: 'keep-alive',
          'X-Content-Type-Options': 'nosniff',
          'X-Frame-Options': 'DENY',
          'Referrer-Policy': 'no-referrer',
          'Content-Security-Policy': "default-src 'none'; frame-ancestors 'none'",
        });
        sseClients.set(res, req);
        const drop = () => sseClients.delete(res);
        req.on('close', drop);
        res.on('error', drop);
        res.on('close', drop);
        try {
          const cached = getLastSnapshot() || await refreshSnapshot({ force: false, broadcast: false });
          const panels = await panelCollector.collectAll({ originRole: 'unified' });
          if (!res.writableEnded && !res.destroyed) {
            sendStreamFrame(res, req, loadCurrentAuthRecord(), `event: status\ndata: ${JSON.stringify(enrichSnapshot(cached, panels))}\n\n`);
          }
        } catch (err) {
          drop();
          throw err;
        }
        return;
      }

      if (req.method === 'GET' && reqUrl.pathname === '/api/moderation/config') {
        if (!verifyFetchSiteSameOriginOrNone(req, false)) return sendJson(res, 403, { error: 'Cross-site request rejected.' });
        try {
          return sendJson(res, 200, { ok: true, config: readModerationConfig() });
        } catch (error) {
          // A semantically-invalid stored config must not lock the operator out
          // of the config page: show validated defaults plus the error so a
          // corrected save can replace the corrupt file.
          return sendJson(res, 200, {
            ok: true,
            config: DEFAULT_MODERATION_CONFIG,
            configError: error?.message || 'Stored moderation configuration is invalid.',
          });
        }
      }

      if (req.method === 'POST' && reqUrl.pathname === '/api/moderation/config') {
        if (!verifyAuthMutation(req, session)) return sendJson(res, 403, { error: 'CSRF validation failed.' });
        const parsed = await readAuthenticatedJson(req, res, session);
        if (!parsed) return;
        if (typeof writeModerationConfig !== 'function') return sendJson(res, 503, { error: 'Moderation config store unavailable.' });
        try {
          const payload = parsed.body?.config && typeof parsed.body.config === 'object' ? parsed.body.config : parsed.body;
          const updated = writeModerationConfig(payload);
          appendAuditLog('moderation_config_saved', { mode: updated.mode, policyProfile: updated.policyProfile, cloudOptIn: updated.cloudOptIn });
          controlChannel?.publish({ type: 'moderation.config_updated', mode: updated.mode, policyProfile: updated.policyProfile });
          await refreshSnapshot({ force: true }).catch(() => {});
          return sendJson(res, 200, { ok: true, config: updated });
        } catch (err) {
          return sendJson(res, 400, { error: redactErrorText(err?.message || 'Invalid moderation configuration.') });
        }
      }

      if (req.method === 'GET' && reqUrl.pathname === '/api/fence/config') {
        if (!verifyFetchSiteSameOriginOrNone(req, false)) return sendJson(res, 403, { error: 'Cross-site request rejected.' });
        try {
          const loaded = readFenceConfig();
          if (loaded && typeof loaded === 'object' && 'config' in loaded && 'validationError' in loaded) {
            return sendJson(res, 200, {
              ok: true,
              config: loaded.config,
              ...(loaded.validationError ? { validationError: redactErrorText(loaded.validationError) } : {}),
            });
          }
          return sendJson(res, 200, { ok: true, config: loaded });
        } catch (err) {
          return sendJson(res, 200, {
            ok: true,
            config: DEFAULT_FENCE_CONFIG,
            validationError: redactErrorText(err?.message || 'Stored rule-fence policy failed validation.'),
          });
        }
      }

      if (req.method === 'POST' && reqUrl.pathname === '/api/fence/config') {
        if (!verifyAuthMutation(req, session)) return sendJson(res, 403, { error: 'CSRF validation failed.' });
        const parsed = await readAuthenticatedJson(req, res, session);
        if (!parsed) return;
        if (typeof writeFenceConfig !== 'function') return sendJson(res, 503, { error: 'Rule-fence config store unavailable.' });
        try {
          const payload = parsed.body?.config && typeof parsed.body.config === 'object' ? parsed.body.config : parsed.body;
          const updated = await writeFenceConfig(payload);
          appendAuditLog('fence_config_saved', { enabled: updated.enabled });
          controlChannel?.publish({ type: 'fence.config_updated', enabled: updated.enabled });
          await refreshSnapshot({ force: true }).catch(() => {});
          return sendJson(res, 200, { ok: true, config: updated });
        } catch (err) {
          const status = Number.isInteger(err?.status) && err.status >= 400 && err.status <= 599 ? err.status : 400;
          return sendJson(res, status, { error: redactErrorText(err?.message || 'Invalid rule-fence configuration.') });
        }
      }

      if (req.method === 'POST' && reqUrl.pathname === '/api/playground/inspect') {
        if (!verifyAuthMutation(req, session)) return sendJson(res, 403, { error: 'CSRF validation failed.' });
        const parsed = await readAuthenticatedJson(req, res, session);
        if (!parsed) return;
        const dispatch = getDispatch();
        if (!dispatch) return sendJson(res, 503, { error: 'Moderation dispatch pipeline is unavailable.' });
        const body = parsed.body || {};
        try {
          const hasConversation = body.conversation !== undefined && body.conversation !== null;
          const normalizedConversation = hasConversation ? normalizeConversationContext(body.conversation) : null;
          if (hasConversation && !normalizedConversation) {
            return sendJson(res, 400, { error: 'Invalid playground conversation context.' });
          }
          let safeRoute = body.streaming === true ? '/console/playground/stream' : '/console/playground';
          if (body.route !== undefined && body.route !== null && body.route !== '') {
            const candidate = typeof body.route === 'string' ? body.route.trim() : '';
            if (!candidate.startsWith('/console/playground') || candidate.length > 128 || /[\r\n\0]/.test(candidate)) {
              return sendJson(res, 400, { error: 'Playground route must start with /console/playground.' });
            }
            safeRoute = candidate;
          }
          if (body.streaming === true) {
            if (!Array.isArray(body.chunks)) {
              return sendJson(res, 400, { error: 'Playground streaming requires a chunks array.' });
            }
            if (body.chunks.length > MAX_PLAYGROUND_STREAM_CHUNKS) {
              return sendJson(res, 400, { error: `Playground chunks length exceeds limit (${MAX_PLAYGROUND_STREAM_CHUNKS}).` });
            }
            const sanitizedChunks = body.chunks.map(sanitizePlaygroundStreamChunk);
            const out = await dispatch.inspectStream({
              route: safeRoute,
              chunks: sanitizedChunks,
              channelId: 'console-playground',
              conversation: normalizedConversation,
              skipAlerts: true,
            });
            await refreshSnapshot({ force: true }).catch(() => {});
            return sendJson(res, 200, { ok: true, mode: 'stream', result: out });
          }
          const stage = ['input', 'output', 'combined'].includes(body.stage) ? body.stage : 'input';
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
              normalizedPackets = [...normalizeModalityPackets(rawPackets)];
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
            extracted = { text: textParts.join('\n'), packets: mergedPackets };
          }
          const rawPayload = body.payload !== undefined ? stripInternalInspectControlFields(body.payload) : null;
          if (extracted.text && extracted.packets === null && rawPayload && typeof rawPayload === 'object' && rawPayload.text !== extracted.text) {
            extracted.packets = [{ modality: 'text', refKind: 'inline', inlineData: extracted.text }];
          }
          const result = await dispatch.inspect({
            stage,
            route: safeRoute,
            text: extracted.text,
            payload: rawPayload ?? { text: extracted.text },
            modalityPackets: extracted.packets,
            channelId: 'console-playground',
            conversation: normalizedConversation,
            skipAlerts: true,
          });
          await refreshSnapshot({ force: true }).catch(() => {});
          return sendJson(res, 200, { ok: true, mode: 'single', result });
        } catch (err) {
          const status = err?.name === 'ContentBlockedError' ? 403
            : (err?.status === 403 ? 403
              : (err?.status === 503 ? 503
                : (Number.isInteger(err?.status) && err.status >= 400 && err.status <= 599 ? err.status : 500)));
          return sendJson(res, status, {
            error: status >= 500 ? 'Playground inspection failed.' : redactErrorText(err?.message || 'Playground inspection failed.'),
          });
        }
      }

      if (req.method === 'GET' && reqUrl.pathname === '/api/plugin-secrets/meta') {
        if (!verifyFetchSiteSameOriginOrNone(req, false)) return sendJson(res, 403, { error: 'Cross-site request rejected.' });
        const admin = getPluginSecretsAdmin();
        if (!admin) return sendJson(res, 503, { error: 'Plugin secrets admin service is unavailable.' });
        return sendJson(res, 200, { ok: true, units: admin.listUnitsMeta() });
      }

      if (req.method === 'POST' && reqUrl.pathname === '/api/plugin-secrets/save') {
        if (!verifyAuthMutation(req, session)) return sendJson(res, 403, { error: 'CSRF validation failed.' });
        const admin = getPluginSecretsAdmin();
        if (!admin) return sendJson(res, 503, { error: 'Plugin secrets admin service is unavailable.' });
        const parsed = await readAuthenticatedJson(req, res, session);
        if (!parsed) return;
        try {
          const meta = admin.setSecrets(parsed.body?.unitId, parsed.body?.secrets, { replace: parsed.body?.replace === true });
          appendAuditLog('plugin_secret_saved', { unitId: meta.unitId, keyCount: meta.keys.length });
          controlChannel?.publish({ type: 'plugin.secrets_updated', unitId: meta.unitId });
          return sendJson(res, 200, { ok: true, meta });
        } catch (err) {
          return sendJson(res, 400, { error: redactErrorText(err?.message || 'Invalid plugin secret update.') });
        }
      }

      if (req.method === 'POST' && reqUrl.pathname === '/api/plugin-secrets/delete') {
        if (!verifyAuthMutation(req, session)) return sendJson(res, 403, { error: 'CSRF validation failed.' });
        const admin = getPluginSecretsAdmin();
        if (!admin) return sendJson(res, 503, { error: 'Plugin secrets admin service is unavailable.' });
        const parsed = await readAuthenticatedJson(req, res, session);
        if (!parsed) return;
        try {
          const out = admin.deleteSecret(parsed.body?.unitId, parsed.body?.key);
          appendAuditLog('plugin_secret_deleted', { unitId: out.meta.unitId });
          controlChannel?.publish({ type: 'plugin.secrets_updated', unitId: out.meta.unitId });
          return sendJson(res, 200, { ok: true, ...out });
        } catch (err) {
          return sendJson(res, 400, { error: redactErrorText(err?.message || 'Invalid plugin secret deletion.') });
        }
      }

      if (req.method === 'GET' && reqUrl.pathname === '/api/moderation/ollama/status') {
        if (!verifyFetchSiteSameOriginOrNone(req, false)) return sendJson(res, 403, { error: 'Cross-site request rejected.' });
        if (!ollamaController) return sendJson(res, 503, { error: 'Ollama controller is unavailable.' });
        const savedCfg = readModerationConfig();
        const qEndpoint = reqUrl.searchParams.get('endpoint');
        const qPrivate = reqUrl.searchParams.get('allowPrivateNetwork');
        const endpoint = qEndpoint !== null && qEndpoint.trim() ? qEndpoint.trim() : savedCfg.localGuard?.endpoint;
        const allowPrivateNetwork = qPrivate !== null ? (qPrivate === '1' || qPrivate === 'true') : Boolean(savedCfg.localGuard?.allowPrivateNetwork);
        try {
          return sendJson(res, 200, await ollamaController.status({ endpoint, allowPrivateNetwork }));
        } catch (err) {
          return sendJson(res, 400, { error: redactErrorText(err?.message || 'Failed to probe Ollama status.') });
        }
      }

      if (req.method === 'POST' && reqUrl.pathname === '/api/moderation/ollama/start') {
        if (!verifyAuthMutation(req, session)) return sendJson(res, 403, { error: 'CSRF validation failed.' });
        if (!ollamaController) return sendJson(res, 503, { error: 'Ollama controller is unavailable.' });
        const parsed = await readAuthenticatedJson(req, res, session);
        if (!parsed) return;
        try { return sendJson(res, 200, await ollamaController.start({ endpoint: parsed.body?.endpoint })); }
        catch (err) { return sendJson(res, 400, { error: redactErrorText(err?.message || 'Failed to start Ollama.') }); }
      }

      if (req.method === 'POST' && reqUrl.pathname === '/api/moderation/ollama/pull') {
        if (!verifyAuthMutation(req, session)) return sendJson(res, 403, { error: 'CSRF validation failed.' });
        if (!ollamaController) return sendJson(res, 503, { error: 'Ollama controller is unavailable.' });
        const parsed = await readAuthenticatedJson(req, res, session);
        if (!parsed) return;
        try {
          const out = await ollamaController.pull({
            endpoint: parsed.body?.endpoint,
            model: parsed.body?.model,
            allowPrivateNetwork: parsed.body?.allowPrivateNetwork === true,
          });
          return sendJson(res, out.job?.status === 'pulling' ? 202 : 200, out);
        } catch (err) { return sendJson(res, 400, { error: redactErrorText(err?.message || 'Failed to pull model.') }); }
      }

      if (req.method === 'POST' && reqUrl.pathname === '/api/moderation/ollama/test') {
        if (!verifyAuthMutation(req, session)) return sendJson(res, 403, { error: 'CSRF validation failed.' });
        if (!ollamaController) return sendJson(res, 503, { error: 'Ollama controller is unavailable.' });
        const parsed = await readAuthenticatedJson(req, res, session);
        if (!parsed) return;
        try {
          const out = await ollamaController.testModel({
            endpoint: parsed.body?.endpoint,
            model: parsed.body?.model,
            allowPrivateNetwork: parsed.body?.allowPrivateNetwork === true,
            think: parsed.body?.think === true,
          });
          return sendJson(res, 200, out);
        } catch (err) { return sendJson(res, 400, { error: redactErrorText(err?.message || 'Ollama inference test failed.') }); }
      }

      if (req.method === 'GET' && reqUrl.pathname === '/api/alerts/config') {
        if (!verifyFetchSiteSameOriginOrNone(req, false)) return sendJson(res, 403, { error: 'Cross-site request rejected.' });
        try {
          const loaded = readAlertConfig();
          if (loaded && typeof loaded === 'object' && 'config' in loaded && ('validationError' in loaded || 'configError' in loaded)) {
            const errMsg = loaded.validationError || loaded.configError || null;
            return sendJson(res, 200, {
              ok: true,
              config: loaded.config,
              ...(errMsg ? { validationError: redactErrorText(errMsg) } : {}),
            });
          }
          return sendJson(res, 200, { ok: true, config: loaded });
        } catch (err) {
          return sendJson(res, 200, {
            ok: true,
            config: DEFAULT_ALERT_CONFIG,
            validationError: redactErrorText(err?.message || 'Stored alert configuration failed validation.'),
          });
        }
      }

      if (req.method === 'POST' && reqUrl.pathname === '/api/alerts/config') {
        if (!verifyAuthMutation(req, session)) return sendJson(res, 403, { error: 'CSRF validation failed.' });
        const parsed = await readAuthenticatedJson(req, res, session);
        if (!parsed) return;
        if (typeof writeAlertConfig !== 'function') return sendJson(res, 503, { error: 'Alert config store unavailable.' });
        try {
          const payload = parsed.body?.config && typeof parsed.body.config === 'object' ? parsed.body.config : parsed.body;
          const updated = writeAlertConfig(payload);
          appendAuditLog('alert_config_saved', {
            enabled: updated.enabled,
            channelRules: updated.channelRules.length,
            conversationRules: updated.conversationRules.length,
            targets: updated.targets.length,
          });
          controlChannel?.publish({ type: 'alerts.config_updated', targets: updated.targets.length });
          await refreshSnapshot({ force: true }).catch(() => {});
          return sendJson(res, 200, { ok: true, config: updated });
        } catch (err) {
          return sendJson(res, 400, { error: redactErrorText(err?.message || 'Invalid alert configuration.') });
        }
      }

      if (req.method === 'GET' && reqUrl.pathname === '/api/alerts/deliveries') {
        if (!verifyFetchSiteSameOriginOrNone(req, false)) return sendJson(res, 403, { error: 'Cross-site request rejected.' });
        return sendJson(res, 200, { ok: true, deliveries: getAlertDeliveries() });
      }

      if (req.method === 'POST' && reqUrl.pathname === '/api/alerts/test') {
        if (!verifyAuthMutation(req, session)) return sendJson(res, 403, { error: 'CSRF validation failed.' });
        const parsed = await readAuthenticatedJson(req, res, session);
        if (!parsed) return;
        if (typeof sendTestAlert !== 'function') return sendJson(res, 503, { error: 'Alert notifier service is unavailable.' });
        try {
          const result = await sendTestAlert({ targetId: parsed.body?.targetId });
          await refreshSnapshot({ force: true }).catch(() => {});
          return sendJson(res, 200, { ok: true, result });
        } catch (err) {
          return sendJson(res, 400, { error: redactErrorText(err?.message || 'Test alert delivery failed.') });
        }
      }

      if (req.method === 'POST' && reqUrl.pathname === '/api/auth/settings') {
        if (!verifyAuthMutation(req, session)) return sendJson(res, 403, { error: 'CSRF validation failed.' });
        if (session.authMethod === 'preview') return sendJson(res, 400, { error: 'Preview mode does not persist session settings.' });
        const parsed = await readAuthenticatedJson(req, res, session);
        if (!parsed) return;
        const updated = await setSessionPersistenceAsync(stateDir, { sessionPersistence: parsed.body?.sessionPersistence, requirePrivateState });
        broker.invalidateAllSessions();
        const newSession = broker.createSession(session.authMethod, updated.authVersion, updated.sessionPersistence);
        appendAuditLog('console_auth', { outcome: 'session_persistence_updated', sessionPersistence: updated.sessionPersistence });
        return sendJson(res, 200, {
          ok: true,
          csrfToken: newSession.csrfToken,
          tabToken: newSession.tabToken,
          authState: formatAuthStatePayload(updated, newSession),
        }, { 'Set-Cookie': broker.loginCookies(newSession.sid) });
      }

      if (req.method === 'POST' && reqUrl.pathname === '/api/auth/passkey/revoke') {
        if (!verifyAuthMutation(req, session)) return sendJson(res, 403, { error: 'CSRF validation failed.' });
        if (session.authMethod === 'preview') return sendJson(res, 400, { error: 'Preview mode does not manage PassKeys.' });
        const parsed = await readAuthenticatedJson(req, res, session);
        if (!parsed) return;
        let result;
        try {
          result = await revokePasskeyAsync(stateDir, {
            credentialId: parsed.body?.credentialId,
            allowEmpty: false,
            requirePrivateState,
          });
        } catch (err) {
          return sendJson(res, 400, { error: redactErrorText(err?.message || 'PassKey revocation failed.') });
        }
        const updated = loadCurrentAuthRecord();
        broker.invalidateAllSessions();
        const newSession = broker.createSession(session.authMethod, updated.authVersion, updated.sessionPersistence);
        appendAuditLog('console_auth', { outcome: 'passkey_revoked', remainingPasskeys: result.remainingPasskeys });
        return sendJson(res, 200, {
          ok: true,
          revoked: result.revoked,
          credentialId: result.credentialId,
          remainingPasskeys: result.remainingPasskeys,
          csrfToken: newSession.csrfToken,
          tabToken: newSession.tabToken,
          authState: formatAuthStatePayload(updated, newSession),
        }, { 'Set-Cookie': broker.loginCookies(newSession.sid) });
      }

      return sendJson(res, 404, { error: 'Not found.' });
    } catch (err) {
      if (!res.headersSent && !res.writableEnded && !res.destroyed) {
        sendJson(res, Number.isInteger(err?.status) ? err.status : 500, { error: redactErrorText(err?.message || 'Internal console error.') });
      } else if (!res.destroyed) {
        try { res.destroy(); } catch {}
      }
    }
  });

  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(port, host, () => {
      server.removeListener('error', reject);
      actualPort = server.address().port;
      resolve();
    });
  });

  return Object.freeze({
    server,
    port: actualPort,
    url: getConsoleOrigin(),
    broadcastSnapshot,
    broadcastChannelEvent,
    dropStreamsForSids,
    close: async () => {
      dropStreamsForSids([], true);
      server.closeIdleConnections?.();
      await new Promise(resolve => server.close(resolve));
    },
  });
}
