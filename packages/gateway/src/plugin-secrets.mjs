// SPDX-License-Identifier: AGPL-3.0-only
// Namespaced extension & gateway secret store isolating API keys in 0600 files with write-only admin metadata.
import fs from 'node:fs';
import path from 'node:path';
import {
  MAX_PLUGIN_SECRET_KEYS,
  PLUGIN_SECRET_BINDER,
  PLUGIN_UNIT_ID_RE,
  SECRET_KEY_RE,
  assertValidPluginNamespace,
  assertValidPluginSecretKey,
  assertValidPluginSecretValue,
} from '@aegis-core/shared';
import {
  assertPrivateState,
  atomicWritePrivateJsonSync,
  readBoundedPrivateJsonSync,
  validateStoreRootSync,
} from './host-safety.mjs';

const RESERVED_CHILD_ENV = new Set([
  'PATH', 'NODE_OPTIONS', 'NODE_PATH', 'LD_PRELOAD', 'LD_LIBRARY_PATH',
  'PYTHONPATH', 'PYTHONSTARTUP', 'PYTHONHOME', 'AEGIS_MODERATION_SERVICE_TOKEN',
]);

const MAX_PLUGIN_SECRET_FILE_BYTES = 256 * 1024;
const MAX_RECORD_CACHE_ENTRIES = 64;
const PLUGIN_SECRETS_DIR = 'plugin-secrets';

function statBigIntSig(st) {
  return `${st.dev}:${st.ino}:${st.size}:${st.mtimeNs}:${st.ctimeNs}:${st.mode}:${st.uid}:${st.nlink}`;
}

export function createPluginSecretsStore({
  stateDir = null,
  requirePrivateState = true,
  onSecretsChanged = () => {},
} = {}) {
  const memoryStore = new Map();
  const scopedCache = new Map();
  const recordCache = new Map();
  const resolvedState = stateDir ? path.resolve(stateDir) : null;
  const secretsRoot = resolvedState ? path.join(resolvedState, PLUGIN_SECRETS_DIR) : null;

  function recordCacheSet(unitId, entry) {
    if (recordCache.has(unitId)) recordCache.delete(unitId);
    while (recordCache.size >= MAX_RECORD_CACHE_ENTRIES) {
      const oldest = recordCache.keys().next().value;
      recordCache.delete(oldest);
    }
    recordCache.set(unitId, entry);
  }

  function filePathForUnit(unitId) {
    assertValidPluginNamespace(unitId);
    if (!secretsRoot) return null;
    return path.join(secretsRoot, `${unitId}.secrets.json`);
  }

  function statDirAndAncestorsSig(dirPath) {
    if (!requirePrivateState || process.platform === 'win32') {
      const st = fs.lstatSync(dirPath, { bigint: true, throwIfNoEntry: false });
      return st ? statBigIntSig(st) : 'ENOENT';
    }
    const myUid = typeof process.getuid === 'function' ? BigInt(process.getuid()) : null;
    const dirStat = fs.lstatSync(dirPath, { bigint: true, throwIfNoEntry: false });
    if (dirStat) {
      if (!dirStat.isDirectory() || dirStat.isSymbolicLink()) return null;
      if (myUid !== null && dirStat.uid !== myUid) return null;
      if ((dirStat.mode & 0o077n) !== 0n) return null;
    }
    const stateStat = fs.lstatSync(resolvedState, { bigint: true, throwIfNoEntry: false });
    if (stateStat) {
      if (!stateStat.isDirectory() || stateStat.isSymbolicLink()) return null;
      if (myUid !== null && stateStat.uid !== myUid) return null;
      if ((stateStat.mode & 0o077n) !== 0n) return null;
    }
    const ancParts = [];
    let cursor = path.dirname(resolvedState);
    while (cursor && cursor !== path.dirname(cursor)) {
      const anc = fs.lstatSync(cursor, { bigint: true, throwIfNoEntry: false });
      if (!anc || anc.isSymbolicLink() || !anc.isDirectory()) return null;
      ancParts.push(`${anc.dev}:${anc.ino}`);
      cursor = path.dirname(cursor);
    }
    return `${dirStat ? statBigIntSig(dirStat) : 'ENOENT'}|${stateStat ? statBigIntSig(stateStat) : 'ENOENT'}|${ancParts.join(',')}`;
  }

  function statRecordSignature(filePath) {
    const fileStat = fs.lstatSync(filePath, { bigint: true, throwIfNoEntry: false });
    if (!fileStat) return { exists: false, sig: null };
    if (
      !fileStat.isFile()
      || fileStat.isSymbolicLink()
      || fileStat.nlink !== 1n
      || fileStat.size > BigInt(MAX_PLUGIN_SECRET_FILE_BYTES)
    ) {
      return { exists: true, sig: null };
    }
    if (requirePrivateState && process.platform !== 'win32') {
      const myUid = typeof process.getuid === 'function' ? BigInt(process.getuid()) : null;
      if (myUid !== null && fileStat.uid !== myUid) return { exists: true, sig: null };
      if ((fileStat.mode & 0o077n) !== 0n) return { exists: true, sig: null };
      const dirSig = statDirAndAncestorsSig(path.dirname(filePath));
      if (!dirSig) return { exists: true, sig: null };
      return {
        exists: true,
        sig: `${statBigIntSig(fileStat)}|${dirSig}`,
      };
    }
    return {
      exists: true,
      sig: statBigIntSig(fileStat),
    };
  }

  function loadUnitRecord(unitId) {
    assertValidPluginNamespace(unitId);
    const filePath = filePathForUnit(unitId);
    if (!filePath) {
      return memoryStore.get(unitId) ?? { version: 1, unitId, updatedAt: null, secrets: {} };
    }
    validateStoreRootSync(resolvedState, { requirePrivateState });
    const probe = statRecordSignature(filePath);
    if (!probe.exists) {
      const cached = recordCache.get(unitId);
      if (cached && cached.sig === 'ENOENT') {
        const dirSig = statDirAndAncestorsSig(path.dirname(filePath));
        if (dirSig && cached.dirSig === dirSig) return cached.record;
      }
    } else if (probe.sig) {
      const cached = recordCache.get(unitId);
      if (cached && cached.sig === probe.sig) return cached.record;
    }
    const existing = readBoundedPrivateJsonSync(filePath, {
      maxBytes: MAX_PLUGIN_SECRET_FILE_BYTES,
      requirePrivateState,
    });
    if (!existing) {
      const emptyRecord = { version: 1, unitId, updatedAt: null, secrets: {} };
      const dirSig = statDirAndAncestorsSig(path.dirname(filePath));
      if (dirSig) recordCacheSet(unitId, { sig: 'ENOENT', dirSig, record: emptyRecord });
      return emptyRecord;
    }
    const safeSecrets = {};
    for (const [k, v] of Object.entries(existing.secrets || {})) {
      try {
        assertValidPluginSecretKey(k);
        assertValidPluginSecretValue(v);
        safeSecrets[k] = v;
      } catch {}
    }
    const record = {
      version: 1,
      unitId,
      updatedAt: typeof existing.updatedAt === 'string' ? existing.updatedAt : null,
      secrets: safeSecrets,
    };
    const afterProbe = statRecordSignature(filePath);
    if (afterProbe.exists && afterProbe.sig) {
      recordCacheSet(unitId, { sig: afterProbe.sig, dirSig: null, record });
    }
    return record;
  }

  function saveUnitRecord(unitId, record) {
    const filePath = filePathForUnit(unitId);
    if (!filePath) {
      memoryStore.set(unitId, record);
      return;
    }
    validateStoreRootSync(resolvedState, { requirePrivateState, create: true });
    atomicWritePrivateJsonSync(filePath, record, { requirePrivateState });
    recordCache.delete(unitId);
  }

  function metaForRecord(record) {
    return Object.freeze({
      unitId: record.unitId,
      keys: Object.freeze(Object.keys(record.secrets).sort()),
      updatedAt: record.updatedAt,
    });
  }

  function notifyChanged(unitId) {
    try { onSecretsChanged(unitId); } catch {}
  }

  const GATEWAY_GRACE_KEY_GROUPS = Object.freeze({
    'gateway-upstream': Object.freeze({
      primary: 'GATEWAY_API_KEY',
      previous: 'GATEWAY_API_KEY_PREVIOUS',
      expiresAt: 'GATEWAY_API_KEY_PREVIOUS_EXPIRES_AT',
    }),
    'gateway-admin': Object.freeze({
      primary: 'GATEWAY_ADMIN_API_KEY',
      previous: 'GATEWAY_ADMIN_API_KEY_PREVIOUS',
      expiresAt: 'GATEWAY_ADMIN_API_KEY_PREVIOUS_EXPIRES_AT',
    }),
  });

  const adminView = Object.freeze({
    listUnitsMeta() {
      const units = [];
      if (!secretsRoot) {
        for (const [unitId, rec] of memoryStore.entries()) {
          if (PLUGIN_UNIT_ID_RE.test(unitId)) units.push(metaForRecord(rec));
        }
        return Object.freeze(units.sort((a, b) => a.unitId.localeCompare(b.unitId)));
      }
      validateStoreRootSync(resolvedState, { requirePrivateState });
      if (!fs.existsSync(secretsRoot)) return Object.freeze([]);
      if (requirePrivateState) assertPrivateState(secretsRoot, { requirePrivateState });
      for (const entry of fs.readdirSync(secretsRoot, { withFileTypes: true })) {
        if (!entry.isFile() || !entry.name.endsWith('.secrets.json')) continue;
        const unitId = entry.name.slice(0, -'.secrets.json'.length);
        if (!PLUGIN_UNIT_ID_RE.test(unitId)) continue;
        try { units.push(metaForRecord(loadUnitRecord(unitId))); } catch {}
      }
      return Object.freeze(units.sort((a, b) => a.unitId.localeCompare(b.unitId)));
    },

    getUnitSecretMeta(unitId) {
      return metaForRecord(loadUnitRecord(unitId));
    },

    setSecrets(unitId, entries, { replace = false } = {}) {
      assertValidPluginNamespace(unitId);
      if (!entries || typeof entries !== 'object' || Array.isArray(entries)) {
        throw new TypeError('Secret entries must be a plain key-value object.');
      }
      const rec = loadUnitRecord(unitId);
      const nextSecrets = replace ? {} : { ...rec.secrets };
      for (const [rawKey, rawVal] of Object.entries(entries)) {
        const key = assertValidPluginSecretKey(rawKey);
        if (rawVal === null || rawVal === '') {
          delete nextSecrets[key];
          continue;
        }
        nextSecrets[key] = assertValidPluginSecretValue(rawVal);
      }
      const group = GATEWAY_GRACE_KEY_GROUPS[unitId];
      if (group && Object.hasOwn(entries, group.primary) && !Object.hasOwn(entries, group.previous)) {
        // Direct primary overwrites/clears via Console/CLI invalidate any prior grace key
        // so it cannot resurrect later; explicit dual-key rotation supplies *_PREVIOUS.
        delete nextSecrets[group.previous];
        delete nextSecrets[group.expiresAt];
      }
      if (Object.keys(nextSecrets).length > MAX_PLUGIN_SECRET_KEYS) {
        throw new RangeError(`Extension unit ${unitId} cannot store more than ${MAX_PLUGIN_SECRET_KEYS} secret keys.`);
      }
      const nextRecord = {
        version: 1,
        unitId,
        updatedAt: new Date().toISOString(),
        secrets: nextSecrets,
      };
      saveUnitRecord(unitId, nextRecord);
      notifyChanged(unitId);
      return metaForRecord(nextRecord);
    },

    deleteSecret(unitId, key) {
      assertValidPluginNamespace(unitId);
      const cleanKey = assertValidPluginSecretKey(key);
      const rec = loadUnitRecord(unitId);
      const nextSecrets = { ...rec.secrets };
      const existed = Object.hasOwn(nextSecrets, cleanKey);
      delete nextSecrets[cleanKey];
      const group = GATEWAY_GRACE_KEY_GROUPS[unitId];
      if (group && group.primary === cleanKey) {
        delete nextSecrets[group.previous];
        delete nextSecrets[group.expiresAt];
      }
      const nextRecord = {
        version: 1,
        unitId,
        updatedAt: new Date().toISOString(),
        secrets: nextSecrets,
      };
      saveUnitRecord(unitId, nextRecord);
      notifyChanged(unitId);
      return Object.freeze({ deleted: existed, meta: metaForRecord(nextRecord) });
    },
  });

  function bindUnit(unitId) {
    const cleanUnit = assertValidPluginNamespace(unitId);
    if (scopedCache.has(cleanUnit)) return scopedCache.get(cleanUnit);
    const facade = Object.freeze({
      describeKeys() { return metaForRecord(loadUnitRecord(cleanUnit)).keys; },
      hasSecret(key) {
        const cleanKey = assertValidPluginSecretKey(key);
        return Object.hasOwn(loadUnitRecord(cleanUnit).secrets, cleanKey);
      },
      getSecret(key) {
        const cleanKey = assertValidPluginSecretKey(key);
        const rec = loadUnitRecord(cleanUnit);
        return Object.hasOwn(rec.secrets, cleanKey) ? rec.secrets[cleanKey] : null;
      },
      buildChildEnvBindings(mapping) {
        if (!mapping || typeof mapping !== 'object' || Array.isArray(mapping)) {
          throw new TypeError('buildChildEnvBindings expects an { ENV_VAR: SECRET_KEY } map.');
        }
        const rec = loadUnitRecord(cleanUnit);
        const env = Object.create(null);
        for (const [envName, secretKey] of Object.entries(mapping)) {
          if (typeof envName !== 'string' || !SECRET_KEY_RE.test(envName)
              || RESERVED_CHILD_ENV.has(envName.toUpperCase())) {
            throw new TypeError(`Invalid or reserved target env variable name: ${String(envName)}`);
          }
          const cleanKey = assertValidPluginSecretKey(secretKey);
          if (Object.hasOwn(rec.secrets, cleanKey)) env[envName] = rec.secrets[cleanKey];
        }
        return { ...env };
      },
    });
    scopedCache.set(cleanUnit, facade);
    return facade;
  }

  const binderService = Object.freeze({
    [PLUGIN_SECRET_BINDER]: bindUnit,
  });

  return Object.freeze({
    adminView,
    binderService,
    bindUnit,
  });
}
