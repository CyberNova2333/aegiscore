// SPDX-License-Identifier: AGPL-3.0-only
// Bounded 0600 storage helpers for moderation strategy and offline rule-fence configurations.
import fs from 'node:fs';
import path from 'node:path';
import {
  DEFAULT_ALERT_CONFIG,
  DEFAULT_FENCE_CONFIG,
  DEFAULT_MODERATION_CONFIG,
  validateAlertConfig,
  validateFenceConfig,
  validateModerationConfig,
} from '@aegis-core/shared';
import {
  atomicWritePrivateJsonSync,
  readBoundedPrivateJsonSync,
  validateStoreRootSync,
} from './host-safety.mjs';

const MAX_CONFIG_BYTES = 128 * 1024;
const MAX_CACHE_ENTRIES = 64;

const moderationCache = new Map();
const fenceCache = new Map();
const alertCache = new Map();

function normalizeBlockedKey(blockedOrigins) {
  if (!Array.isArray(blockedOrigins) || blockedOrigins.length === 0) return '';
  return [...new Set(blockedOrigins.filter(v => typeof v === 'string' && v.trim()).map(v => v.trim()))].sort().join('\0');
}

function statBigIntSig(st) {
  return `${st.dev}:${st.ino}:${st.size}:${st.mtimeNs}:${st.ctimeNs}:${st.mode}:${st.uid}:${st.nlink}`;
}

function statCacheSignature(filePath, stateDir, requirePrivateState) {
  const fileStat = fs.lstatSync(filePath, { bigint: true, throwIfNoEntry: false });
  if (!fileStat) return { exists: false, sig: null };
  if (
    !fileStat.isFile()
    || fileStat.isSymbolicLink()
    || fileStat.nlink !== 1n
    || fileStat.size > BigInt(MAX_CONFIG_BYTES)
  ) {
    return { exists: true, sig: null };
  }
  if (requirePrivateState && process.platform !== 'win32') {
    const myUid = typeof process.getuid === 'function' ? BigInt(process.getuid()) : null;
    if (myUid !== null && fileStat.uid !== myUid) return { exists: true, sig: null };
    if ((fileStat.mode & 0o077n) !== 0n) return { exists: true, sig: null };

    const dir = path.dirname(filePath);
    const resolvedState = path.resolve(stateDir);
    const dirStat = fs.lstatSync(dir, { bigint: true, throwIfNoEntry: false });
    if (!dirStat || !dirStat.isDirectory() || dirStat.isSymbolicLink()) return { exists: true, sig: null };
    if (myUid !== null && dirStat.uid !== myUid) return { exists: true, sig: null };
    if ((dirStat.mode & 0o077n) !== 0n) return { exists: true, sig: null };

    let stateSig = '';
    if (resolvedState !== dir) {
      const stateStat = fs.lstatSync(resolvedState, { bigint: true, throwIfNoEntry: false });
      if (!stateStat || !stateStat.isDirectory() || stateStat.isSymbolicLink()) return { exists: true, sig: null };
      if (myUid !== null && stateStat.uid !== myUid) return { exists: true, sig: null };
      if ((stateStat.mode & 0o077n) !== 0n) return { exists: true, sig: null };
      stateSig = `|${statBigIntSig(stateStat)}`;
    }

    // Verify all ancestor directories are non-symlinks and include their dev:ino in signature.
    const ancestorParts = [];
    let cursor = path.dirname(resolvedState);
    while (cursor && cursor !== path.dirname(cursor)) {
      const anc = fs.lstatSync(cursor, { bigint: true, throwIfNoEntry: false });
      if (!anc || anc.isSymbolicLink() || !anc.isDirectory()) return { exists: true, sig: null };
      ancestorParts.push(`${anc.dev}:${anc.ino}`);
      cursor = path.dirname(cursor);
    }

    return {
      exists: true,
      sig: `${statBigIntSig(fileStat)}|${statBigIntSig(dirStat)}${stateSig}|${ancestorParts.join(',')}`,
    };
  }
  return {
    exists: true,
    sig: statBigIntSig(fileStat),
  };
}

function cacheSet(map, key, value) {
  if (map.has(key)) map.delete(key);
  while (map.size >= MAX_CACHE_ENTRIES) {
    const oldest = map.keys().next().value;
    map.delete(oldest);
  }
  map.set(key, value);
}

function invalidatePathCache(map, filePath) {
  const prefix = `${filePath}\0`;
  for (const key of [...map.keys()]) {
    if (key === filePath || key.startsWith(prefix)) map.delete(key);
  }
}

export function moderationConfigFilePath(stateDir) {
  return path.join(path.resolve(stateDir), 'moderation', 'config.json');
}

export function fenceConfigFilePath(stateDir) {
  return path.join(path.resolve(stateDir), 'fence', 'policy.json');
}

export function alertConfigFilePath(stateDir) {
  return path.join(path.resolve(stateDir), 'alerts', 'config.json');
}

export function readModerationConfigSync(
  stateDir,
  { blockedOrigins = [], fallback = DEFAULT_MODERATION_CONFIG, requirePrivateState = true } = {},
) {
  if (!stateDir) return fallback;
  validateStoreRootSync(stateDir, { requirePrivateState });
  const filePath = moderationConfigFilePath(stateDir);
  const cacheKey = `${filePath}\0${requirePrivateState ? '1' : '0'}\0${normalizeBlockedKey(blockedOrigins)}`;
  const probe = statCacheSignature(filePath, stateDir, requirePrivateState);
  if (probe.exists && probe.sig) {
    const cached = moderationCache.get(cacheKey);
    if (cached && cached.sig === probe.sig) return cached.value;
  }
  const parsed = readBoundedPrivateJsonSync(filePath, {
    maxBytes: MAX_CONFIG_BYTES,
    requirePrivateState,
  });
  if (!parsed) {
    invalidatePathCache(moderationCache, filePath);
    return fallback;
  }
  const validated = validateModerationConfig(parsed, { blockedOrigins });
  const afterProbe = statCacheSignature(filePath, stateDir, requirePrivateState);
  if (afterProbe.exists && afterProbe.sig) {
    cacheSet(moderationCache, cacheKey, { sig: afterProbe.sig, value: validated });
  }
  return validated;
}

export function writeModerationConfigSync(
  stateDir,
  rawConfig,
  { blockedOrigins = [], requirePrivateState = true } = {},
) {
  validateStoreRootSync(stateDir, { requirePrivateState, create: true });
  const filePath = moderationConfigFilePath(stateDir);
  const validated = validateModerationConfig(rawConfig, { blockedOrigins });
  atomicWritePrivateJsonSync(filePath, validated, { requirePrivateState });
  invalidatePathCache(moderationCache, filePath);
  return validated;
}

export function readFenceConfigSync(
  stateDir,
  { fallback = DEFAULT_FENCE_CONFIG, requirePrivateState = true } = {},
) {
  if (!stateDir) return fallback;
  validateStoreRootSync(stateDir, { requirePrivateState });
  const filePath = fenceConfigFilePath(stateDir);
  const cacheKey = `${filePath}\0${requirePrivateState ? '1' : '0'}`;
  const probe = statCacheSignature(filePath, stateDir, requirePrivateState);
  if (probe.exists && probe.sig) {
    const cached = fenceCache.get(cacheKey);
    if (cached && cached.sig === probe.sig) return cached.value;
  }
  const parsed = readBoundedPrivateJsonSync(filePath, {
    maxBytes: MAX_CONFIG_BYTES,
    requirePrivateState,
  });
  if (!parsed) {
    invalidatePathCache(fenceCache, filePath);
    return fallback;
  }
  const validated = validateFenceConfig(parsed);
  const afterProbe = statCacheSignature(filePath, stateDir, requirePrivateState);
  if (afterProbe.exists && afterProbe.sig) {
    cacheSet(fenceCache, cacheKey, { sig: afterProbe.sig, value: validated });
  }
  return validated;
}

function buildFenceRecoveryDraft(raw, fallback = DEFAULT_FENCE_CONFIG) {
  const base = fallback && typeof fallback === 'object' ? fallback : DEFAULT_FENCE_CONFIG;
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    return JSON.parse(JSON.stringify(base));
  }
  const rawDetectors = raw.builtinDetectors && typeof raw.builtinDetectors === 'object' ? raw.builtinDetectors : {};
  const toStringArray = arr => (Array.isArray(arr) ? arr.filter(v => typeof v === 'string') : []);
  const toRedactArray = arr => (Array.isArray(arr)
    ? arr
        .map((item, idx) => {
          if (typeof item === 'string') return { pattern: item, replacement: '[REDACTED]', ruleId: `FENCE-REDACT-${idx + 1}` };
          if (item && typeof item === 'object' && typeof item.pattern === 'string') {
            return {
              pattern: item.pattern,
              replacement: typeof item.replacement === 'string' && item.replacement ? item.replacement : '[REDACTED]',
              ruleId: typeof item.ruleId === 'string' && item.ruleId ? item.ruleId : `FENCE-REDACT-${idx + 1}`,
            };
          }
          return null;
        })
        .filter(Boolean)
    : []);
  return {
    schemaVersion: base.schemaVersion,
    enabled: raw.enabled !== false,
    builtinDetectors: {
      secrets: rawDetectors.secrets !== false,
      pii: rawDetectors.pii !== false,
      promptInjection: rawDetectors.promptInjection !== false,
      destructiveCommands: rawDetectors.destructiveCommands !== false,
    },
    outputSecretAction: raw.outputSecretAction === 'block' ? 'block' : base.outputSecretAction,
    outputPiiAction: raw.outputPiiAction === 'block' ? 'block' : base.outputPiiAction,
    maxPayloadChars: Number.isInteger(raw.maxPayloadChars) && raw.maxPayloadChars >= 1024 ? raw.maxPayloadChars : base.maxPayloadChars,
    streaming: {
      holdbackChars: Number.isInteger(raw.streaming?.holdbackChars)
        && raw.streaming.holdbackChars >= 32 && raw.streaming.holdbackChars <= 2048
        ? raw.streaming.holdbackChars : (base.streaming?.holdbackChars ?? DEFAULT_FENCE_CONFIG.streaming.holdbackChars),
    },
    blockedKeywords: toStringArray(raw.blockedKeywords),
    forbiddenPatterns: toStringArray(raw.forbiddenPatterns),
    allowlistPatterns: toStringArray(raw.allowlistPatterns),
    redactPatterns: toRedactArray(raw.redactPatterns),
  };
}

export function readFenceConfigForConsoleSync(
  stateDir,
  { fallback = DEFAULT_FENCE_CONFIG, requirePrivateState = true } = {},
) {
  if (!stateDir) return { config: fallback, validationError: null };
  validateStoreRootSync(stateDir, { requirePrivateState });
  try {
    const config = readFenceConfigSync(stateDir, { fallback, requirePrivateState });
    return { config, validationError: null };
  } catch (err) {
    let raw = null;
    try {
      raw = readBoundedPrivateJsonSync(fenceConfigFilePath(stateDir), {
        maxBytes: MAX_CONFIG_BYTES,
        requirePrivateState,
      });
    } catch {}
    return {
      config: buildFenceRecoveryDraft(raw, fallback),
      validationError: err?.message || 'Stored rule-fence policy failed validation.',
    };
  }
}

export function writeFenceConfigSync(
  stateDir,
  rawConfig,
  { requirePrivateState = true } = {},
) {
  validateStoreRootSync(stateDir, { requirePrivateState, create: true });
  const filePath = fenceConfigFilePath(stateDir);
  const validated = validateFenceConfig(rawConfig);
  atomicWritePrivateJsonSync(filePath, validated, { requirePrivateState });
  invalidatePathCache(fenceCache, filePath);
  return validated;
}

export function readAlertConfigSync(
  stateDir,
  { blockedOrigins = [], fallback = DEFAULT_ALERT_CONFIG, requirePrivateState = true } = {},
) {
  if (!stateDir) return fallback;
  validateStoreRootSync(stateDir, { requirePrivateState });
  const filePath = alertConfigFilePath(stateDir);
  const cacheKey = `${filePath}\0${requirePrivateState ? '1' : '0'}\0${normalizeBlockedKey(blockedOrigins)}`;
  const probe = statCacheSignature(filePath, stateDir, requirePrivateState);
  if (probe.exists && probe.sig) {
    const cached = alertCache.get(cacheKey);
    if (cached && cached.sig === probe.sig) return cached.value;
  }
  const parsed = readBoundedPrivateJsonSync(filePath, {
    maxBytes: MAX_CONFIG_BYTES,
    requirePrivateState,
  });
  if (!parsed) {
    invalidatePathCache(alertCache, filePath);
    return fallback;
  }
  const validated = validateAlertConfig(parsed, { blockedOrigins });
  const afterProbe = statCacheSignature(filePath, stateDir, requirePrivateState);
  if (afterProbe.exists && afterProbe.sig) {
    cacheSet(alertCache, cacheKey, { sig: afterProbe.sig, value: validated });
  }
  return validated;
}

function buildAlertRecoveryDraft(raw, fallback = DEFAULT_ALERT_CONFIG) {
  const base = fallback && typeof fallback === 'object' ? JSON.parse(JSON.stringify(fallback)) : JSON.parse(JSON.stringify(DEFAULT_ALERT_CONFIG));
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return base;
  const pickRule = (candidate, defRule) => {
    if (!candidate || typeof candidate !== 'object' || Array.isArray(candidate)) return { ...defRule };
    return {
      ...defRule,
      ...(typeof candidate.id === 'string' && candidate.id.trim() ? { id: candidate.id.trim() } : {}),
      enabled: candidate.enabled !== false,
      threshold: Number.isInteger(candidate.threshold) && candidate.threshold >= 1 ? candidate.threshold : defRule.threshold,
      windowSeconds: Number.isInteger(candidate.windowSeconds) && candidate.windowSeconds >= 10 ? candidate.windowSeconds : defRule.windowSeconds,
      cooldownSeconds: Number.isInteger(candidate.cooldownSeconds) && candidate.cooldownSeconds >= 0 ? candidate.cooldownSeconds : defRule.cooldownSeconds,
      severity: typeof candidate.severity === 'string' && candidate.severity ? candidate.severity : defRule.severity,
      decisions: Array.isArray(candidate.decisions) && candidate.decisions.length ? candidate.decisions.filter(d => typeof d === 'string') : defRule.decisions,
      ...(Array.isArray(candidate.targetIds) ? { targetIds: candidate.targetIds.filter(t => typeof t === 'string') } : {}),
    };
  };
  return {
    schemaVersion: base.schemaVersion,
    enabled: raw.enabled !== false,
    includeTriggeredInDigest: raw.includeTriggeredInDigest !== false,
    globalRule: pickRule(raw.globalRule, base.globalRule),
    defaultChannelRule: pickRule(raw.defaultChannelRule, base.defaultChannelRule),
    defaultConversationRule: pickRule(raw.defaultConversationRule, base.defaultConversationRule),
    channelRules: Array.isArray(raw.channelRules)
      ? raw.channelRules.filter(r => r && typeof r === 'object' && !Array.isArray(r)).map(r => JSON.parse(JSON.stringify(r)))
      : [],
    conversationRules: Array.isArray(raw.conversationRules)
      ? raw.conversationRules.filter(r => r && typeof r === 'object' && !Array.isArray(r)).map(r => JSON.parse(JSON.stringify(r)))
      : [],
    targets: Array.isArray(raw.targets)
      ? raw.targets.filter(t => t && typeof t === 'object' && !Array.isArray(t)).map(t => JSON.parse(JSON.stringify(t)))
      : [],
  };
}

export function readAlertConfigForConsoleSync(
  stateDir,
  { blockedOrigins = [], fallback = DEFAULT_ALERT_CONFIG, requirePrivateState = true } = {},
) {
  if (!stateDir) return { config: fallback, validationError: null };
  validateStoreRootSync(stateDir, { requirePrivateState });
  try {
    const config = readAlertConfigSync(stateDir, { blockedOrigins, fallback, requirePrivateState });
    return { config, validationError: null };
  } catch (err) {
    let raw = null;
    try {
      raw = readBoundedPrivateJsonSync(alertConfigFilePath(stateDir), {
        maxBytes: MAX_CONFIG_BYTES,
        requirePrivateState,
      });
    } catch {}
    return {
      config: buildAlertRecoveryDraft(raw, fallback),
      validationError: err?.message || 'Stored alert configuration failed validation.',
    };
  }
}

export function writeAlertConfigSync(
  stateDir,
  rawConfig,
  { blockedOrigins = [], requirePrivateState = true } = {},
) {
  validateStoreRootSync(stateDir, { requirePrivateState, create: true });
  const filePath = alertConfigFilePath(stateDir);
  const validated = validateAlertConfig(rawConfig, { blockedOrigins });
  atomicWritePrivateJsonSync(filePath, validated, { requirePrivateState });
  invalidatePathCache(alertCache, filePath);
  return validated;
}
