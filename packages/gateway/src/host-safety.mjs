// SPDX-License-Identifier: AGPL-3.0-only
// Private state safety (0700 dirs, 0600 files, no symlinks/hardlinks), atomic JSON writes, and sanitized audit logging.
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { sanitizeAuditMetadata } from '@aegis-core/shared';

export function sha256Hex(value) {
  const text = Array.isArray(value) ? value.map(v => String(v ?? '')).join('\0') : String(value ?? '');
  return crypto.createHash('sha256').update(text, 'utf8').digest('hex');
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

export function assertPrivateState(stateDir, { requirePrivateState = true } = {}) {
  const resolved = path.resolve(stateDir);
  if (!requirePrivateState) return resolved;
  if (process.platform === 'win32') {
    const stat = fs.lstatSync(resolved);
    if (stat.isSymbolicLink() || !stat.isDirectory()) {
      throw new Error('Private state must be an ordinary non-linked directory.');
    }
    return resolved;
  }
  assertPlainLocalPath(resolved);
  const stat = fs.lstatSync(resolved);
  if (!stat.isDirectory()) throw new Error('Private state must be a directory.');
  if (typeof process.getuid === 'function' && stat.uid !== process.getuid()) {
    throw new Error('Private state directory has an untrusted owner.');
  }
  if ((stat.mode & 0o077) !== 0) {
    throw new Error('Private state directory permissions must restrict access to owner (0700).');
  }
  return resolved;
}

export function assertPrivateFile(filePath, { requirePrivateState = true } = {}) {
  const resolved = path.resolve(filePath);
  const stat = fs.lstatSync(resolved);
  if (!stat.isFile() || stat.isSymbolicLink() || stat.nlink !== 1) {
    throw new Error('Private file must be a regular single-link file.');
  }
  if (!requirePrivateState || process.platform === 'win32') return resolved;
  assertPlainLocalPath(resolved);
  if (typeof process.getuid === 'function' && stat.uid !== process.getuid()) {
    throw new Error('Private file has an untrusted owner.');
  }
  if ((stat.mode & 0o077) !== 0) {
    throw new Error('Private file permissions must restrict access to owner (0600).');
  }
  return resolved;
}

export function ensurePrivateDirSync(dirPath, { requirePrivateState = true } = {}) {
  const resolved = path.resolve(dirPath);
  fs.mkdirSync(resolved, { recursive: true, mode: 0o700 });
  if (process.platform !== 'win32') {
    try { fs.chmodSync(resolved, 0o700); } catch {}
  }
  if (requirePrivateState) assertPrivateState(resolved, { requirePrivateState });
  return resolved;
}

export function readBoundedPrivateJsonSync(filePath, { maxBytes = 256 * 1024, requirePrivateState = true } = {}) {
  const dir = path.dirname(filePath);
  if (requirePrivateState && fs.existsSync(dir)) {
    assertPrivateState(dir, { requirePrivateState });
  }
  const flags = fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0) | (fs.constants.O_NONBLOCK || 0);
  let fd;
  try {
    fd = fs.openSync(filePath, flags);
  } catch (error) {
    if (error?.code === 'ENOENT') return null;
    throw error;
  }
  try {
    const stat = fs.fstatSync(fd);
    if (!stat.isFile() || stat.nlink !== 1 || stat.size > maxBytes) {
      throw new Error('Private JSON file must be a regular single-link file within size limit.');
    }
    if (requirePrivateState) assertPrivateFile(filePath, { requirePrivateState });
    const text = fs.readFileSync(fd, 'utf8');
    if (!text.trim()) return null;
    const parsed = JSON.parse(text);
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      throw new Error('Corrupt private JSON object structure.');
    }
    return parsed;
  } finally {
    try { fs.closeSync(fd); } catch {}
  }
}

export function atomicWritePrivateJsonSync(targetPath, data, { requirePrivateState = true } = {}) {
  const dir = ensurePrivateDirSync(path.dirname(targetPath), { requirePrivateState });
  const tmpPath = path.join(dir, `.tmp-aegis-${crypto.randomUUID()}.json`);
  const flags = fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL | (fs.constants.O_NOFOLLOW || 0);
  let fd;
  try {
    fd = fs.openSync(tmpPath, flags, 0o600);
    fs.writeFileSync(fd, JSON.stringify(data, null, 2) + '\n', 'utf8');
    fs.fsyncSync(fd);
    fs.closeSync(fd);
    fd = undefined;
    if (process.platform !== 'win32') fs.chmodSync(tmpPath, 0o600);
    fs.renameSync(tmpPath, targetPath);
  } catch (error) {
    if (fd !== undefined) {
      try { fs.closeSync(fd); } catch {}
    }
    try { fs.rmSync(tmpPath, { force: true }); } catch {}
    throw error;
  }
}

export function appendSanitizedAuditLog(stateDir, event, fields = {}) {
  if (!stateDir) return;
  try {
    const logPath = path.join(path.resolve(stateDir), 'audit.jsonl');
    const safeFields = sanitizeAuditMetadata(fields);
    const fd = fs.openSync(
      logPath,
      fs.constants.O_WRONLY | fs.constants.O_APPEND | fs.constants.O_CREAT | (fs.constants.O_NOFOLLOW || 0),
      0o600,
    );
    try {
      fs.writeFileSync(fd, JSON.stringify({
        time: new Date().toISOString(),
        event: String(event || 'event').slice(0, 64),
        ...safeFields,
      }) + '\n', 'utf8');
    } finally {
      fs.closeSync(fd);
    }
  } catch {}
}

export function readRecentAuditLogsSync(stateDir, { limit = 50 } = {}) {
  if (!stateDir) return [];
  const logPath = path.join(path.resolve(stateDir), 'audit.jsonl');
  try {
    const raw = fs.readFileSync(logPath, 'utf8');
    const lines = raw.trim().split('\n').filter(Boolean);
    return lines.slice(-limit).reverse().map(line => {
      try { return JSON.parse(line); } catch { return null; }
    }).filter(Boolean);
  } catch {
    return [];
  }
}

export function redactSecretsFromText(text) {
  return String(text || '')
    .replace(/\bAKIA[0-9A-Z]{16}\b/g, '[REDACTED]')
    .replace(/\bsk-[A-Za-z0-9_-]{12,}\b/g, '[REDACTED]')
    .replace(/\bghp_[A-Za-z0-9]{16,}\b/g, '[REDACTED]')
    .replace(/(Bearer\s+)[A-Za-z0-9._~+/=-]{8,}/gi, '$1[REDACTED]');
}
