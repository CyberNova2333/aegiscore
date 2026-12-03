// SPDX-License-Identifier: AGPL-3.0-only
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { isLoopbackHost } from '@aegis-core/shared';

export { isLoopbackHost };

export const MAX_JSON_BODY = 128 * 1024;
export const CSRF_HEADER = 'x-aegis-csrf';
export const TAB_AUTH_HEADER = 'x-aegis-tab-auth';

export function validTokenId(val) {
  return typeof val === 'string' && /^[A-Za-z0-9_-]{32,80}$/.test(val);
}

export function timingSafeEqualText(a, b) {
  const ab = Buffer.from(String(a || ''), 'utf8');
  const bb = Buffer.from(String(b || ''), 'utf8');
  return ab.length > 0 && ab.length === bb.length && crypto.timingSafeEqual(ab, bb);
}

export function parseCookieHeader(header = '') {
  const map = new Map();
  for (const part of String(header).split(';')) {
    const eq = part.indexOf('=');
    if (eq <= 0) continue;
    const key = part.slice(0, eq).trim();
    const val = part.slice(eq + 1).trim();
    if (key) map.set(key, val);
  }
  return map;
}

export function getCsrfHeader(req) {
  return String(req.headers[CSRF_HEADER] || '');
}

export function getTabAuthHeader(req) {
  return String(req.headers[TAB_AUTH_HEADER] || '');
}

export function allowedHostsForPort(boundPort, boundHost = null) {
  const allowed = new Set([`127.0.0.1:${boundPort}`, `localhost:${boundPort}`, `[::1]:${boundPort}`]);
  if (boundHost && isLoopbackHost(boundHost)) {
    allowed.add(new URL(formatLoopbackOrigin(boundHost, boundPort)).host.toLowerCase());
  }
  return allowed;
}

export function allowedOriginsForPort(boundPort, boundHost = null) {
  return new Set([...allowedHostsForPort(boundPort, boundHost)].map(host => `http://${host}`));
}

export function formatLoopbackOrigin(host, port) {
  const h = String(host || '127.0.0.1');
  const formattedHost = h.includes(':') && !h.startsWith('[') ? `[${h}]` : h;
  return `http://${formattedHost}:${port}`;
}

export function verifyHostForPort(req, boundPort, boundHost = null) {
  return allowedHostsForPort(boundPort, boundHost).has(String(req.headers.host || '').toLowerCase());
}

export function verifyOriginForPort(req, boundPort, boundHost = null) {
  return allowedOriginsForPort(boundPort, boundHost).has(String(req.headers.origin || '').toLowerCase());
}

export function verifyFetchSiteSameOriginOrNone(req, allowTopNavigation = false) {
  const site = req.headers['sec-fetch-site'];
  if (!site) return true;
  if (site === 'same-origin') return true;
  if (!allowTopNavigation) return false;
  if (site === 'none') return true;
  if (req.method === 'GET' && (site === 'same-site' || site === 'cross-site')) {
    const mode = req.headers['sec-fetch-mode'];
    const dest = req.headers['sec-fetch-dest'];
    if (!mode && !dest) return site === 'same-site';
    return mode === 'navigate' && dest === 'document';
  }
  return false;
}

export function applySecurityHeaders(res, contentType, extra = {}) {
  res.setHeader('Content-Type', contentType);
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('Cross-Origin-Resource-Policy', 'same-origin');
  res.setHeader('Cross-Origin-Opener-Policy', 'same-origin');
  res.setHeader('Cache-Control', 'no-store');
  res.setHeader(
    'Content-Security-Policy',
    "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
  );
  for (const [k, v] of Object.entries(extra)) res.setHeader(k, v);
}

export function sendJson(res, status, data, extraHeaders = {}) {
  if (res.headersSent || res.writableEnded || res.destroyed) return;
  applySecurityHeaders(res, 'application/json; charset=utf-8', extraHeaders);
  res.statusCode = status;
  res.end(JSON.stringify(data));
}

export async function readBodyJson(req, { maxBytes = MAX_JSON_BODY, timeoutMs = 10000 } = {}) {
  const contentType = String(req.headers['content-type'] || '').toLowerCase().trim();
  if (!/^application\/json(?:\s*;|$)/.test(contentType)) {
    const err = new Error('Content-Type must be application/json.');
    err.status = 415;
    throw err;
  }
  const chunks = [];
  let size = 0;
  let timedOut = false;
  const timer = setTimeout(() => {
    timedOut = true;
    req.destroy(Object.assign(new Error('Request body timeout.'), { status: 408 }));
  }, timeoutMs);
  timer.unref?.();
  try {
    for await (const chunk of req) {
      size += chunk.length;
      if (size > maxBytes) {
        const err = new Error('Request payload too large.');
        err.status = 413;
        throw err;
      }
      chunks.push(chunk);
    }
  } catch (err) {
    if (timedOut) { const e = new Error('Request body timeout.'); e.status = 408; throw e; }
    if (Number.isInteger(err?.status)) throw err;
    const aborted = new Error('Request body stream aborted.');
    aborted.status = 400;
    throw aborted;
  } finally {
    clearTimeout(timer);
  }
  try {
    const parsed = JSON.parse(Buffer.concat(chunks).toString('utf8'));
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) throw new Error();
    return parsed;
  } catch {
    const err = new Error('Invalid JSON payload.');
    err.status = 400;
    throw err;
  }
}

export function assertPlainLocalPath(targetPath) {
  if (typeof targetPath !== 'string' || !path.isAbsolute(targetPath) || targetPath.includes('\0')) {
    throw new Error('A local absolute path is required.');
  }
  const resolved = path.resolve(targetPath);
  if (process.platform === 'win32') return resolved;
  let cursor = resolved;
  while (true) {
    const stat = fs.lstatSync(cursor);
    if (stat.isSymbolicLink()) throw new Error('State paths must not contain symbolic links.');
    const parent = path.dirname(cursor);
    if (!parent || parent === cursor) break;
    cursor = parent;
  }
  return resolved;
}

export function validatePrivateStateDir(stateDir, requirePrivateState) {
  const resolved = path.resolve(stateDir);
  if (!requirePrivateState) return resolved;
  fs.mkdirSync(resolved, { recursive: true, mode: 0o700 });
  if (process.platform !== 'win32') {
    assertPlainLocalPath(resolved);
  }
  const stat = fs.lstatSync(resolved);
  if (stat.isSymbolicLink() || !stat.isDirectory()) {
    throw new Error('Private state must be an ordinary non-linked directory.');
  }
  if (process.platform !== 'win32') {
    if (typeof process.getuid === 'function' && stat.uid !== process.getuid()) {
      throw new Error('Private state directory has an untrusted owner.');
    }
    if ((stat.mode & 0o077) !== 0) {
      throw new Error('Private state directory permissions must restrict access to owner (0700).');
    }
  }
  return resolved;
}

export function validateExistingPrivateStateDir(stateDir, requirePrivateState) {
  const resolved = path.resolve(stateDir);
  if (!requirePrivateState) return resolved;
  if (process.platform !== 'win32') {
    assertPlainLocalPath(resolved);
  }
  const stat = fs.lstatSync(resolved);
  if (stat.isSymbolicLink() || !stat.isDirectory()) {
    throw new Error('Private state must be an ordinary non-linked directory.');
  }
  if (process.platform !== 'win32') {
    if (typeof process.getuid === 'function' && stat.uid !== process.getuid()) {
      throw new Error('Private state directory has an untrusted owner.');
    }
    if ((stat.mode & 0o077) !== 0) {
      throw new Error('Private state directory permissions must restrict access to owner (0700).');
    }
  }
  return resolved;
}

export function validatePrivateStateFile(filePath, requirePrivateState) {
  const resolved = path.resolve(filePath);
  const stat = fs.lstatSync(resolved);
  if (!stat.isFile() || stat.isSymbolicLink() || stat.nlink !== 1) {
    throw new Error('Console auth file must be a regular single-link file.');
  }
  if (!requirePrivateState || process.platform === 'win32') return resolved;
  assertPlainLocalPath(resolved);
  if (typeof process.getuid === 'function' && stat.uid !== process.getuid()) {
    throw new Error('Console auth file has an untrusted owner.');
  }
  if ((stat.mode & 0o077) !== 0) {
    throw new Error('Console auth file permissions must restrict access to owner (0600).');
  }
  return resolved;
}

export function redactErrorText(text) {
  return String(text || '')
    .replace(/\bAKIA[0-9A-Z]{16}\b/g, '[REDACTED]')
    .replace(/\bsk-[A-Za-z0-9_-]{12,}\b/g, '[REDACTED]')
    .replace(/\bghp_[A-Za-z0-9]{16,}\b/g, '[REDACTED]')
    .replace(/(Bearer\s+)[A-Za-z0-9._~+/=-]{8,}/gi, '$1[REDACTED]')
    .replace(/([?&](?:access_token|key|sign|secret)=)[^&\s"'<>)]+/gi, '$1[REDACTED]');
}
