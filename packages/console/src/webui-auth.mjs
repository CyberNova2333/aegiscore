// SPDX-License-Identifier: AGPL-3.0-only
// Private 0600 console authentication store: PassKey (WebAuthn), scrypt strong password, single-use setup tickets.
import { PASSKEY_ALGORITHM } from './webauthn.mjs';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {
  validateExistingPrivateStateDir,
  validatePrivateStateDir,
  validatePrivateStateFile,
} from './http-security.mjs';

export const WEBUI_AUTH_FILE = 'webui-auth.json';
const MIN_PASSWORD_LENGTH = 14;
const MAX_PASSWORD_LENGTH = 256;
const MAX_PASSKEYS = 16;
const MAX_AUTH_FILE_BYTES = 131072;
const PASSKEY_SUPPORT_CACHE_TTL_MS = 60_000;
const MAX_AUTH_CACHE_ENTRIES = 64;

const passkeySupportCache = new Map();
const authFileCache = new Map();
const authMutationQueues = new Map();

function withAuthStateLock(stateDir, fn) {
  const key = path.resolve(String(stateDir || ''));
  const prev = authMutationQueues.get(key) || Promise.resolve();
  const run = prev.then(fn, fn);
  const tail = run.catch(() => {});
  authMutationQueues.set(key, tail);
  tail.finally(() => {
    if (authMutationQueues.get(key) === tail) authMutationQueues.delete(key);
  });
  return run;
}

function statBigIntSig(st) {
  return `${st.dev}:${st.ino}:${st.size}:${st.mtimeNs}:${st.ctimeNs}:${st.mode}:${st.uid}:${st.nlink}`;
}

function authCacheSet(key, entry) {
  if (authFileCache.has(key)) authFileCache.delete(key);
  while (authFileCache.size >= MAX_AUTH_CACHE_ENTRIES) {
    const oldest = authFileCache.keys().next().value;
    authFileCache.delete(oldest);
  }
  authFileCache.set(key, entry);
}

function invalidateAuthFileCache(filePath) {
  const prefix = `${filePath}\0`;
  for (const key of [...authFileCache.keys()]) {
    if (key === filePath || key.startsWith(prefix)) authFileCache.delete(key);
  }
}

function statAuthCacheSignature(filePath, requirePrivateState) {
  const fileStat = fs.lstatSync(filePath, { bigint: true, throwIfNoEntry: false });
  if (!fileStat) return { exists: false, sig: null };
  if (
    !fileStat.isFile()
    || fileStat.isSymbolicLink()
    || fileStat.nlink !== 1n
    || fileStat.size > BigInt(MAX_AUTH_FILE_BYTES)
  ) {
    return { exists: true, sig: null };
  }
  if (requirePrivateState && process.platform !== 'win32') {
    const myUid = typeof process.getuid === 'function' ? BigInt(process.getuid()) : null;
    if (myUid !== null && fileStat.uid !== myUid) return { exists: true, sig: null };
    if ((fileStat.mode & 0o077n) !== 0n) return { exists: true, sig: null };

    const dir = path.dirname(filePath);
    const dirStat = fs.lstatSync(dir, { bigint: true, throwIfNoEntry: false });
    if (!dirStat || !dirStat.isDirectory() || dirStat.isSymbolicLink()) return { exists: true, sig: null };
    if (myUid !== null && dirStat.uid !== myUid) return { exists: true, sig: null };
    if ((dirStat.mode & 0o077n) !== 0n) return { exists: true, sig: null };

    const ancestorParts = [];
    let cursor = path.dirname(dir);
    while (cursor && cursor !== path.dirname(cursor)) {
      const anc = fs.lstatSync(cursor, { bigint: true, throwIfNoEntry: false });
      if (!anc || anc.isSymbolicLink() || !anc.isDirectory()) return { exists: true, sig: null };
      ancestorParts.push(`${anc.dev}:${anc.ino}`);
      cursor = path.dirname(cursor);
    }

    return {
      exists: true,
      sig: `${statBigIntSig(fileStat)}|${statBigIntSig(dirStat)}|${ancestorParts.join(',')}`,
    };
  }
  return {
    exists: true,
    sig: statBigIntSig(fileStat),
  };
}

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

export function detectHostPasskeySupport({ platform = process.platform, bypassCache = false } = {}) {
  const now = Date.now();
  if (!bypassCache) {
    const cached = passkeySupportCache.get(platform);
    if (cached && cached.expiresAt > now) return cached.value;
  }
  let result = { supported: false, reason: 'password-mode-available' };
  if (platform === 'darwin') {
    const major = Number(os.release().split('.')[0] || 0);
    if (fs.existsSync('/usr/bin/bioutil') || major >= 21) result = { supported: true, reason: 'macos-platform-passkey' };
  } else if (platform === 'win32') {
    const dll = path.join(process.env.SystemRoot || 'C:\\Windows', 'System32', 'webauthn.dll');
    if (fs.existsSync(dll)) result = { supported: true, reason: 'windows-hello' };
  } else if (platform === 'linux') {
    try {
      const fidoPrefix = Buffer.from([0x06, 0xd0, 0xf1]);
      for (const entry of fs.readdirSync('/sys/class/hidraw')) {
        try {
          const desc = fs.readFileSync(path.join('/sys/class/hidraw', entry, 'device', 'report_descriptor'));
          if (desc.includes(fidoPrefix)) {
            result = { supported: true, reason: 'linux-fido2-hid' };
            break;
          }
        } catch {}
      }
    } catch {}
  }
  passkeySupportCache.set(platform, { value: result, expiresAt: now + PASSKEY_SUPPORT_CACHE_TTL_MS });
  return result;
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

export async function hashStrongPasswordAsync(password) {
  const salt = crypto.randomBytes(16);
  const derived = await new Promise((resolve, reject) => {
    crypto.scrypt(password, salt, 64, { N: 16384, r: 8, p: 1 }, (err, key) => (err ? reject(err) : resolve(key)));
  });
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

export async function verifyStrongPasswordAsync(password, storedHash) {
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
  const actual = await new Promise((resolve, reject) => {
    crypto.scrypt(password, salt, 64, { N, r, p }, (err, key) => (err ? reject(err) : resolve(key)));
  });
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

export function readWebUiAuthSync(stateDir, { passkeyDetector = detectHostPasskeySupport, requirePrivateState = true } = {}) {
  const hostSupport = passkeyDetector();
  if (!stateDir) return defaultAuthRecord(hostSupport);
  const filePath = webuiAuthFilePath(stateDir);
  const cacheKey = `${filePath}\0${requirePrivateState ? '1' : '0'}`;
  const probe = statAuthCacheSignature(filePath, requirePrivateState);
  if (probe.exists && probe.sig) {
    const cached = authFileCache.get(cacheKey);
    if (cached && cached.sig === probe.sig) {
      return {
        ...cached.record,
        hostPasskeySupported: hostSupport.supported,
        hostPasskeyReason: hostSupport.reason,
      };
    }
  }
  const dir = path.dirname(filePath);
  if (requirePrivateState && fs.existsSync(dir)) {
    try {
      validateExistingPrivateStateDir(dir, requirePrivateState);
    } catch (err) {
      invalidateAuthFileCache(filePath);
      return { ...defaultAuthRecord(hostSupport), error: err?.message || 'Console state directory failed private state check.' };
    }
  }
  let fd;
  try {
    fd = fs.openSync(filePath, fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0));
  } catch (error) {
    invalidateAuthFileCache(filePath);
    if (error?.code === 'ENOENT') return defaultAuthRecord(hostSupport);
    return { ...defaultAuthRecord(hostSupport), error: 'Cannot inspect console auth configuration.' };
  }
  let rawText;
  try {
    const stat = fs.fstatSync(fd);
    if (!stat.isFile() || stat.nlink !== 1 || stat.size > MAX_AUTH_FILE_BYTES) {
      invalidateAuthFileCache(filePath);
      return { ...defaultAuthRecord(hostSupport), error: 'Console auth file must be a regular single-link file.' };
    }
    if (requirePrivateState) {
      try {
        validatePrivateStateFile(filePath, requirePrivateState);
      } catch (err) {
        invalidateAuthFileCache(filePath);
        return { ...defaultAuthRecord(hostSupport), error: err?.message || 'Console auth file failed private state check.' };
      }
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
    const baseRecord = {
      version: 1,
      initialized,
      requirePasskey,
      passkeys,
      passwordHash: requirePasskey ? null : passwordHash,
      setupTicket,
      sessionPersistence: parsed.sessionPersistence === 'browser' ? 'browser' : 'tab',
      authVersion: Number.isSafeInteger(parsed.authVersion) && parsed.authVersion > 0 ? parsed.authVersion : 1,
      updatedAt: typeof parsed.updatedAt === 'string' ? parsed.updatedAt : null,
      error: null,
    };
    const afterProbe = statAuthCacheSignature(filePath, requirePrivateState);
    if (afterProbe.exists && afterProbe.sig) {
      authCacheSet(cacheKey, { sig: afterProbe.sig, record: baseRecord });
    }
    return {
      ...baseRecord,
      hostPasskeySupported: hostSupport.supported,
      hostPasskeyReason: hostSupport.reason,
    };
  } catch {
    invalidateAuthFileCache(filePath);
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
  invalidateAuthFileCache(filePath);
}

export function verifySetupTicketMatch(record, providedTicket) {
  if (!record?.setupTicket || typeof providedTicket !== 'string' || !providedTicket.trim()) return false;
  if (record.setupTicket.expiresAt <= Date.now()) return false;
  const expected = Buffer.from(record.setupTicket.hash, 'hex');
  const actual = crypto.createHash('sha256').update(providedTicket.trim()).digest();
  return expected.length === 32 && crypto.timingSafeEqual(actual, expected);
}

export function issueSetupTicketSync(stateDir, { ttlMs = 10 * 60 * 1000, requirePrivateState = true } = {}) {
  const rec = readWebUiAuthSync(stateDir, { requirePrivateState });
  if (rec.error) throw new Error(rec.error);
  const token = crypto.randomBytes(18).toString('base64url');
  const hash = crypto.createHash('sha256').update(token).digest('hex');
  const expiresAt = Date.now() + ttlMs;
  saveAuthState(stateDir, { ...rec, setupTicket: { hash, expiresAt } }, { requirePrivateState });
  return { setupToken: token, expiresAt };
}

export function setStrongPasswordSync(stateDir, { password, setupToken, allowBypassTicket = false, requirePrivateState = true } = {}) {
  const rec = readWebUiAuthSync(stateDir, { requirePrivateState });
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
  return readWebUiAuthSync(stateDir, { requirePrivateState });
}

export async function setStrongPasswordAsync(stateDir, { password, setupToken, allowBypassTicket = false, expectedAuthVersion = null, requirePrivateState = true } = {}) {
  return withAuthStateLock(stateDir, async () => {
    const rec = readWebUiAuthSync(stateDir, { requirePrivateState });
    if (rec.error) throw Object.assign(new Error(rec.error), { status: 403 });
    if (expectedAuthVersion !== null && rec.authVersion !== expectedAuthVersion) {
      throw Object.assign(new Error('Console authentication authorization is no longer current; please retry.'), { status: 409 });
    }
    if (rec.requirePasskey || rec.passkeys.length > 0) {
      throw Object.assign(new Error('PassKey is active; remove PassKeys or switch mode explicitly.'), { status: 409 });
    }
    if (!allowBypassTicket && !verifySetupTicketMatch(rec, setupToken)) {
      throw Object.assign(new Error('Valid single-use setup code is required.'), { status: 401 });
    }
    const check = validateStrongPassword(password);
    if (!check.valid) throw Object.assign(new Error(check.reason), { status: 400 });

    const observedAuthVersion = rec.authVersion;
    let passwordHash = await hashStrongPasswordAsync(password);
    try {
      // Re-read latest disk state after async scrypt yield to eliminate TOCTOU races.
      const latest = readWebUiAuthSync(stateDir, { requirePrivateState });
      if (latest.error) throw Object.assign(new Error(latest.error), { status: 403 });
      if (latest.requirePasskey || latest.passkeys.length > 0) {
        throw Object.assign(new Error('PassKey is active; remove PassKeys or switch mode explicitly.'), { status: 409 });
      }
      if (latest.authVersion !== observedAuthVersion) {
        throw Object.assign(new Error('Console authentication state changed concurrently; please retry.'), { status: 409 });
      }
      if (!allowBypassTicket && !verifySetupTicketMatch(latest, setupToken)) {
        throw Object.assign(new Error('Valid single-use setup code is required.'), { status: 401 });
      }
      const next = {
        ...latest,
        initialized: true,
        requirePasskey: false,
        passwordHash,
        setupTicket: null,
        authVersion: (latest.authVersion || 1) + 1,
      };
      saveAuthState(stateDir, next, { requirePrivateState });
      return readWebUiAuthSync(stateDir, { requirePrivateState });
    } finally {
      passwordHash = null;
    }
  });
}

export function enrollPasskeySync(stateDir, { credential, label = 'Local PassKey', requirePrivateState = true } = {}) {
  if (credential?.alg !== PASSKEY_ALGORITHM || crypto.createPublicKey(credential.publicKeyPem).asymmetricKeyType !== 'ml-dsa-65') {
    throw new Error('New PassKeys require an ML-DSA-65 credential.');
  }
  const rec = readWebUiAuthSync(stateDir, { requirePrivateState });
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
  return readWebUiAuthSync(stateDir, { requirePrivateState });
}

export function updatePasskeySignCountSync(stateDir, { credentialId, newSignCount, requirePrivateState = true } = {}) {
  const rec = readWebUiAuthSync(stateDir, { requirePrivateState });
  if (rec.error) throw new Error(rec.error);
  const nextPasskeys = rec.passkeys.map(pk => (pk.id === credentialId ? { ...pk, signCount: newSignCount, lastUsedAt: new Date().toISOString() } : pk));
  saveAuthState(stateDir, { ...rec, passkeys: nextPasskeys }, { requirePrivateState });
  return readWebUiAuthSync(stateDir, { requirePrivateState });
}

export function revokePasskeySync(stateDir, { credentialId, allowEmpty = false, requirePrivateState = true } = {}) {
  const cleanId = typeof credentialId === 'string' ? credentialId.trim() : '';
  if (!cleanId) throw new Error('PassKey credential ID is required.');
  const rec = readWebUiAuthSync(stateDir, { requirePrivateState });
  if (rec.error) throw new Error(rec.error);
  if (!rec.passkeys.some(pk => pk.id === cleanId)) {
    throw new Error('PassKey credential not found.');
  }
  const nextPasskeys = rec.passkeys.filter(pk => pk.id !== cleanId);
  if (!allowEmpty && nextPasskeys.length === 0 && !rec.passwordHash) {
    throw new Error('Cannot revoke the last PassKey when no strong password is set. Enroll a replacement PassKey or set a strong password first.');
  }
  saveAuthState(stateDir, {
    ...rec,
    requirePasskey: nextPasskeys.length > 0 ? rec.requirePasskey : false,
    passkeys: nextPasskeys,
    authVersion: (rec.authVersion || 1) + 1,
  }, { requirePrivateState });
  return {
    revoked: true,
    credentialId: cleanId,
    remainingPasskeys: nextPasskeys.length,
    hasPassword: Boolean(rec.passwordHash),
  };
}

export function setSessionPersistenceSync(stateDir, { sessionPersistence, requirePrivateState = true } = {}) {
  const rec = readWebUiAuthSync(stateDir, { requirePrivateState });
  if (rec.error) throw new Error(rec.error);
  const mode = sessionPersistence === 'browser' ? 'browser' : 'tab';
  saveAuthState(stateDir, { ...rec, sessionPersistence: mode, authVersion: (rec.authVersion || 1) + 1 }, { requirePrivateState });
  return readWebUiAuthSync(stateDir, { requirePrivateState });
}

export async function enrollPasskeyAsync(stateDir, opts = {}) {
  return withAuthStateLock(stateDir, () => enrollPasskeySync(stateDir, opts));
}

export async function updatePasskeySignCountAsync(stateDir, opts = {}) {
  return withAuthStateLock(stateDir, () => updatePasskeySignCountSync(stateDir, opts));
}

export async function revokePasskeyAsync(stateDir, opts = {}) {
  return withAuthStateLock(stateDir, () => revokePasskeySync(stateDir, opts));
}

export async function setSessionPersistenceAsync(stateDir, opts = {}) {
  return withAuthStateLock(stateDir, () => setSessionPersistenceSync(stateDir, opts));
}
