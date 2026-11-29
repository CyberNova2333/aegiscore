// SPDX-License-Identifier: AGPL-3.0-only
// Private 0600 console authentication store: PassKey (WebAuthn), scrypt strong password, single-use setup tickets.
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { validatePrivateStateDir } from './http-security.mjs';

export const WEBUI_AUTH_FILE = 'webui-auth.json';
const MIN_PASSWORD_LENGTH = 14;
const MAX_PASSWORD_LENGTH = 256;
const MAX_PASSKEYS = 16;

export function webuiAuthFilePath(stateDir) {
  return path.join(path.resolve(stateDir), WEBUI_AUTH_FILE);
}

function atomicWriteAuthSync(targetPath, data) {
  const dir = path.dirname(targetPath);
  const temp = path.join(dir, `.webui-auth-${crypto.randomUUID()}.tmp`);
  const fd = fs.openSync(temp, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL | (fs.constants.O_NOFOLLOW || 0), 0o600);
  try {
    fs.writeFileSync(fd, JSON.stringify(data, null, 2) + '\n', 'utf8');
    fs.fsyncSync(fd);
  } finally {
    fs.closeSync(fd);
  }
  try {
    if (process.platform !== 'win32') fs.chmodSync(temp, 0o600);
    fs.renameSync(temp, targetPath);
  } catch (error) {
    fs.rmSync(temp, { force: true });
    throw error;
  }
}

export function detectHostPasskeySupport({ platform = process.platform } = {}) {
  if (platform === 'darwin') {
    const major = Number(os.release().split('.')[0] || 0);
    if (fs.existsSync('/usr/bin/bioutil') || major >= 21) return { supported: true, reason: 'macos-platform-passkey' };
  }
  if (platform === 'win32') {
    const dll = path.join(process.env.SystemRoot || 'C:\\Windows', 'System32', 'webauthn.dll');
    if (fs.existsSync(dll)) return { supported: true, reason: 'windows-hello' };
  }
  if (platform === 'linux') {
    try {
      const fidoPrefix = Buffer.from([0x06, 0xd0, 0xf1]);
      for (const entry of fs.readdirSync('/sys/class/hidraw')) {
        try {
          const desc = fs.readFileSync(path.join('/sys/class/hidraw', entry, 'device', 'report_descriptor'));
          if (desc.includes(fidoPrefix)) return { supported: true, reason: 'linux-fido2-hid' };
        } catch {}
      }
    } catch {}
  }
  return { supported: false, reason: 'password-mode-available' };
}

export function validateStrongPassword(password) {
  if (typeof password !== 'string' || !password.isWellFormed()) return { valid: false, reason: 'Password must be a valid UTF-8 string.' };
  if (/[\x00-\x1f\x7f]/.test(password)) return { valid: false, reason: 'Password must not contain control characters.' };
  if (password.length < MIN_PASSWORD_LENGTH) return { valid: false, reason: `Strong password must be at least ${MIN_PASSWORD_LENGTH} characters.` };
  if (password.length > MAX_PASSWORD_LENGTH) return { valid: false, reason: `Password must not exceed ${MAX_PASSWORD_LENGTH} characters.` };
  if (/^\s|\s$/.test(password)) return { valid: false, reason: 'Password must not start or end with whitespace.' };
  if (!/[A-Z]/.test(password)) return { valid: false, reason: 'Strong password must include at least one uppercase letter (A-Z).' };
  if (!/[a-z]/.test(password)) return { valid: false, reason: 'Strong password must include at least one lowercase letter (a-z).' };
  if (!/[0-9]/.test(password)) return { valid: false, reason: 'Strong password must include at least one digit (0-9).' };
  if (!/[^A-Za-z0-9\s]/.test(password)) return { valid: false, reason: 'Strong password must include at least one symbol character.' };
  if (/(.)\1\1\1/.test(password)) return { valid: false, reason: 'Password must not repeat the same character 4 or more times.' };
  const lower = password.toLowerCase();
  for (const term of ['password', 'passw0rd', 'qwerty', '123456', 'admin', 'aegis-core']) {
    if (lower.includes(term)) return { valid: false, reason: 'Password must not contain common words or product identifiers.' };
  }
  return { valid: true };
}

export function hashStrongPassword(password) {
  const salt = crypto.randomBytes(16);
  const derived = crypto.scryptSync(password, salt, 64, { N: 16384, r: 8, p: 1 });
  return `scrypt$16384$8$1$${salt.toString('base64url')}$${derived.toString('base64url')}`;
}

export function verifyStrongPassword(password, storedHash) {
  if (typeof password !== 'string' || password.length > MAX_PASSWORD_LENGTH || typeof storedHash !== 'string') return false;
  const parts = storedHash.split('$');
  if (parts.length !== 6 || parts[0] !== 'scrypt') return false;
  const N = Number(parts[1]), r = Number(parts[2]), p = Number(parts[3]);
  if (N !== 16384 || r !== 8 || p !== 1) return false;
  let salt, expected;
  try {
    salt = Buffer.from(parts[4], 'base64url');
    expected = Buffer.from(parts[5], 'base64url');
  } catch { return false; }
  if (salt.length < 16 || expected.length !== 64) return false;
  const actual = crypto.scryptSync(password, salt, 64, { N, r, p });
  return crypto.timingSafeEqual(actual, expected);
}

function defaultAuthRecord(hostSupport) {
  return {
    version: 1,
    initialized: false,
    requirePasskey: false,
    passkeys: [],
    passwordHash: null,
    setupTicket: null,
    sessionPersistence: 'tab',
    authVersion: 1,
    updatedAt: null,
    hostPasskeySupported: hostSupport.supported,
    hostPasskeyReason: hostSupport.reason,
    error: null,
  };
}

export function readWebUiAuthSync(stateDir, { passkeyDetector = detectHostPasskeySupport } = {}) {
  const hostSupport = passkeyDetector();
  if (!stateDir) return defaultAuthRecord(hostSupport);
  const filePath = webuiAuthFilePath(stateDir);
  let fd;
  try {
    fd = fs.openSync(filePath, fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0));
  } catch (error) {
    if (error?.code === 'ENOENT') return defaultAuthRecord(hostSupport);
    return { ...defaultAuthRecord(hostSupport), error: 'Cannot inspect console auth configuration.' };
  }
  let rawText;
  try {
    const stat = fs.fstatSync(fd);
    if (!stat.isFile() || stat.nlink !== 1 || stat.size > 131072) {
      return { ...defaultAuthRecord(hostSupport), error: 'Console auth file must be a regular single-link file.' };
    }
    rawText = fs.readFileSync(fd, 'utf8');
  } finally {
    fs.closeSync(fd);
  }
  try {
    const parsed = JSON.parse(rawText);
    const passkeys = Array.isArray(parsed.passkeys) ? parsed.passkeys : [];
    const passwordHash = typeof parsed.passwordHash === 'string' ? parsed.passwordHash : null;
    const requirePasskey = Boolean(parsed.requirePasskey || passkeys.length > 0);
    const initialized = passkeys.length > 0 || Boolean(passwordHash && !requirePasskey);
    const setupTicket = parsed.setupTicket && typeof parsed.setupTicket.hash === 'string' && Number.isFinite(parsed.setupTicket.expiresAt)
      ? parsed.setupTicket
      : null;
    return {
      version: 1,
      initialized,
      requirePasskey,
      passkeys,
      passwordHash: requirePasskey ? null : passwordHash,
      setupTicket,
      sessionPersistence: parsed.sessionPersistence === 'browser' ? 'browser' : 'tab',
      authVersion: Number.isSafeInteger(parsed.authVersion) && parsed.authVersion > 0 ? parsed.authVersion : 1,
      updatedAt: typeof parsed.updatedAt === 'string' ? parsed.updatedAt : null,
      hostPasskeySupported: hostSupport.supported,
      hostPasskeyReason: hostSupport.reason,
      error: null,
    };
  } catch {
    return { ...defaultAuthRecord(hostSupport), error: 'Console auth configuration is corrupted.' };
  }
}

export function publicWebUiAuthSummary(record, { includePrivateMeta = true } = {}) {
  const mode = record.error ? 'error' : !record.initialized ? 'uninitialized' : (record.requirePasskey || record.passkeys.length > 0) ? 'passkey' : 'password';
  return {
    initialized: record.initialized,
    mode,
    passkeyRequired: Boolean(record.requirePasskey || record.passkeys.length > 0),
    passkeyCount: record.passkeys.length,
    ...(includePrivateMeta
      ? {
          passkeys: record.passkeys.map(pk => ({
            id: pk.id,
            idShort: pk.id.slice(0, 12),
            alg: pk.alg,
            label: pk.label || 'PassKey',
            createdAt: pk.createdAt || null,
            lastUsedAt: pk.lastUsedAt || null,
          })),
          hasActiveSetupTicket: Boolean(record.setupTicket && record.setupTicket.expiresAt > Date.now()),
        }
      : {}),
    hasPassword: Boolean(record.passwordHash),
    hostPasskeySupported: record.hostPasskeySupported,
    hostPasskeyReason: record.hostPasskeyReason,
    sessionPersistence: record.sessionPersistence === 'browser' ? 'browser' : 'tab',
    updatedAt: includePrivateMeta ? record.updatedAt : null,
    error: record.error,
  };
}

function saveAuthState(stateDir, next, { requirePrivateState = true } = {}) {
  const resolved = validatePrivateStateDir(stateDir, requirePrivateState);
  const filePath = webuiAuthFilePath(resolved);
  atomicWriteAuthSync(filePath, {
    version: 1,
    requirePasskey: Boolean(next.requirePasskey),
    passkeys: next.passkeys,
    passwordHash: next.passwordHash,
    setupTicket: next.setupTicket,
    sessionPersistence: next.sessionPersistence === 'browser' ? 'browser' : 'tab',
    authVersion: next.authVersion,
    updatedAt: new Date().toISOString(),
  });
}

export function verifySetupTicketMatch(record, providedTicket) {
  if (!record?.setupTicket || typeof providedTicket !== 'string' || !providedTicket.trim()) return false;
  if (record.setupTicket.expiresAt <= Date.now()) return false;
  const expected = Buffer.from(record.setupTicket.hash, 'hex');
  const actual = crypto.createHash('sha256').update(providedTicket.trim()).digest();
  return expected.length === 32 && crypto.timingSafeEqual(actual, expected);
}

export function issueSetupTicketSync(stateDir, { ttlMs = 10 * 60 * 1000, requirePrivateState = true } = {}) {
  const rec = readWebUiAuthSync(stateDir);
  const token = crypto.randomBytes(18).toString('base64url');
  const hash = crypto.createHash('sha256').update(token).digest('hex');
  const expiresAt = Date.now() + ttlMs;
  saveAuthState(stateDir, { ...rec, setupTicket: { hash, expiresAt } }, { requirePrivateState });
  return { setupToken: token, expiresAt };
}

export function setStrongPasswordSync(stateDir, { password, setupToken, allowBypassTicket = false, requirePrivateState = true } = {}) {
  const rec = readWebUiAuthSync(stateDir);
  if (rec.error) throw new Error(rec.error);
  if (rec.requirePasskey || rec.passkeys.length > 0) throw new Error('PassKey is active; remove PassKeys or switch mode explicitly.');
  if (!allowBypassTicket && !verifySetupTicketMatch(rec, setupToken)) {
    throw new Error('Valid single-use setup code is required.');
  }
  const check = validateStrongPassword(password);
  if (!check.valid) throw new Error(check.reason);
  const next = {
    ...rec,
    initialized: true,
    requirePasskey: false,
    passwordHash: hashStrongPassword(password),
    setupTicket: null,
    authVersion: (rec.authVersion || 1) + 1,
  };
  saveAuthState(stateDir, next, { requirePrivateState });
  return readWebUiAuthSync(stateDir);
}

export function enrollPasskeySync(stateDir, { credential, label = 'Local PassKey', requirePrivateState = true } = {}) {
  const rec = readWebUiAuthSync(stateDir);
  if (rec.error) throw new Error(rec.error);
  if (rec.passkeys.length >= MAX_PASSKEYS) throw new Error(`Maximum of ${MAX_PASSKEYS} PassKeys reached.`);
  const nextPasskeys = [
    ...rec.passkeys.filter(pk => pk.id !== credential.credentialId),
    {
      id: credential.credentialId,
      alg: credential.alg,
      publicKeyPem: credential.publicKeyPem,
      signCount: credential.signCount,
      transports: credential.transports || [],
      label: String(label || 'Local PassKey').trim().slice(0, 64),
      createdAt: new Date().toISOString(),
      lastUsedAt: null,
    },
  ];
  saveAuthState(stateDir, {
    ...rec,
    requirePasskey: true,
    passkeys: nextPasskeys,
    passwordHash: null,
    setupTicket: null,
    authVersion: (rec.authVersion || 1) + 1,
  }, { requirePrivateState });
  return readWebUiAuthSync(stateDir);
}

export function updatePasskeySignCountSync(stateDir, { credentialId, newSignCount, requirePrivateState = true } = {}) {
  const rec = readWebUiAuthSync(stateDir);
  const nextPasskeys = rec.passkeys.map(pk => (pk.id === credentialId ? { ...pk, signCount: newSignCount, lastUsedAt: new Date().toISOString() } : pk));
  saveAuthState(stateDir, { ...rec, passkeys: nextPasskeys }, { requirePrivateState });
  return readWebUiAuthSync(stateDir);
}

export function setSessionPersistenceSync(stateDir, { sessionPersistence, requirePrivateState = true } = {}) {
  const rec = readWebUiAuthSync(stateDir);
  const mode = sessionPersistence === 'browser' ? 'browser' : 'tab';
  saveAuthState(stateDir, { ...rec, sessionPersistence: mode, authVersion: (rec.authVersion || 1) + 1 }, { requirePrivateState });
  return readWebUiAuthSync(stateDir);
}
