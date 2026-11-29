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
} from './host-safety.mjs';

const MAX_PLUGIN_SECRET_FILE_BYTES = 256 * 1024;
const PLUGIN_SECRETS_DIR = 'plugin-secrets';

export function createPluginSecretsStore({
  stateDir = null,
  requirePrivateState = true,
  onSecretsChanged = () => {},
} = {}) {
  const memoryStore = new Map();
  const scopedCache = new Map();
  const resolvedState = stateDir ? path.resolve(stateDir) : null;
  const secretsRoot = resolvedState ? path.join(resolvedState, PLUGIN_SECRETS_DIR) : null;

  function filePathForUnit(unitId) {
    assertValidPluginNamespace(unitId);
    if (!secretsRoot) return null;
    return path.join(secretsRoot, `${unitId}.secrets.json`);
  }

  function loadUnitRecord(unitId) {
    assertValidPluginNamespace(unitId);
    const filePath = filePathForUnit(unitId);
    if (!filePath) {
      return memoryStore.get(unitId) ?? { version: 1, unitId, updatedAt: null, secrets: {} };
    }
    const existing = readBoundedPrivateJsonSync(filePath, {
      maxBytes: MAX_PLUGIN_SECRET_FILE_BYTES,
      requirePrivateState,
    });
    if (!existing) return { version: 1, unitId, updatedAt: null, secrets: {} };
    const safeSecrets = {};
    for (const [k, v] of Object.entries(existing.secrets || {})) {
      try {
        assertValidPluginSecretKey(k);
        assertValidPluginSecretValue(v);
        safeSecrets[k] = v;
      } catch {}
    }
    return {
      version: 1,
      unitId,
      updatedAt: typeof existing.updatedAt === 'string' ? existing.updatedAt : null,
      secrets: safeSecrets,
    };
  }

  function saveUnitRecord(unitId, record) {
    const filePath = filePathForUnit(unitId);
    if (!filePath) {
      memoryStore.set(unitId, record);
      return;
    }
    atomicWritePrivateJsonSync(filePath, record, { requirePrivateState });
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

  const adminView = Object.freeze({
    listUnitsMeta() {
      const units = [];
      if (!secretsRoot) {
        for (const [unitId, rec] of memoryStore.entries()) {
          if (PLUGIN_UNIT_ID_RE.test(unitId)) units.push(metaForRecord(rec));
        }
        return Object.freeze(units.sort((a, b) => a.unitId.localeCompare(b.unitId)));
      }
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
          if (typeof envName !== 'string' || !SECRET_KEY_RE.test(envName)) {
            throw new TypeError(`Invalid target env variable name: ${String(envName)}`);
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
