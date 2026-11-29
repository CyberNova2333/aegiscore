// SPDX-License-Identifier: AGPL-3.0-only
// Zero-Node configuration schema and validator for the offline deterministic rule-fence plugin (order: 10).

export const FENCE_CONFIG_VERSION = 1;
export const FENCE_OUTPUT_ACTIONS = Object.freeze(['redact', 'block']);

export const DEFAULT_FENCE_CONFIG = Object.freeze({
  schemaVersion: FENCE_CONFIG_VERSION,
  enabled: true,
  builtinDetectors: Object.freeze({
    secrets: true,
    pii: true,
    promptInjection: true,
    destructiveCommands: true,
  }),
  outputSecretAction: 'redact',
  outputPiiAction: 'redact',
  blockedKeywords: Object.freeze([]),
  forbiddenPatterns: Object.freeze([]),
  redactPatterns: Object.freeze([]),
  allowlistPatterns: Object.freeze([]),
  maxPayloadChars: 256 * 1024,
});

function normalizeStringList(raw, label, { maxItems = 64, maxLen = 256 } = {}) {
  if (raw === undefined || raw === null) return Object.freeze([]);
  if (!Array.isArray(raw)) throw new TypeError(`${label} must be an array of strings.`);
  if (raw.length > maxItems) throw new RangeError(`${label} cannot exceed ${maxItems} entries.`);
  const out = [];
  const seen = new Set();
  for (const item of raw) {
    if (typeof item !== 'string') throw new TypeError(`${label} entries must be strings.`);
    const trimmed = item.trim();
    if (!trimmed) continue;
    if (!trimmed.isWellFormed() || /[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/.test(trimmed)) {
      throw new TypeError(`${label} contains unsafe control characters.`);
    }
    if (trimmed.length > maxLen) {
      throw new RangeError(`${label} entry exceeds ${maxLen} character limit.`);
    }
    if (!seen.has(trimmed)) {
      seen.add(trimmed);
      out.push(trimmed);
    }
  }
  return Object.freeze(out);
}

function normalizeRedactPatterns(raw) {
  if (raw === undefined || raw === null) return Object.freeze([]);
  if (!Array.isArray(raw)) throw new TypeError('redactPatterns must be an array.');
  if (raw.length > 64) throw new RangeError('redactPatterns cannot exceed 64 entries.');
  const out = [];
  for (const item of raw) {
    if (typeof item === 'string') {
      const pattern = item.trim();
      if (!pattern) continue;
      if (pattern.length > 256) throw new RangeError('redactPatterns entry exceeds 256 characters.');
      out.push(Object.freeze({ pattern, replacement: '[REDACTED]', ruleId: 'FENCE-CUSTOM-REDACT' }));
      continue;
    }
    if (!item || typeof item !== 'object' || Array.isArray(item)) {
      throw new TypeError('redactPatterns entry must be a string or { pattern, replacement, ruleId } object.');
    }
    const pattern = typeof item.pattern === 'string' ? item.pattern.trim() : '';
    if (!pattern || pattern.length > 256 || /[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/.test(pattern)) {
      throw new TypeError('Invalid redactPatterns pattern string.');
    }
    const replacement = typeof item.replacement === 'string' && item.replacement.trim()
      ? item.replacement.trim().slice(0, 128)
      : '[REDACTED]';
    const ruleId = typeof item.ruleId === 'string' && /^[A-Za-z0-9._:-]{1,64}$/.test(item.ruleId.trim())
      ? item.ruleId.trim()
      : 'FENCE-CUSTOM-REDACT';
    out.push(Object.freeze({ pattern, replacement, ruleId }));
  }
  return Object.freeze(out);
}

export function validateFenceConfig(raw = {}) {
  if (raw === null || raw === undefined) raw = {};
  if (typeof raw !== 'object' || Array.isArray(raw)) {
    throw new TypeError('Rule fence config must be an object.');
  }
  const rawDet = raw.builtinDetectors && typeof raw.builtinDetectors === 'object' ? raw.builtinDetectors : {};
  const outputSecretAction = raw.outputSecretAction ?? DEFAULT_FENCE_CONFIG.outputSecretAction;
  if (!FENCE_OUTPUT_ACTIONS.includes(outputSecretAction)) {
    throw new Error(`Invalid outputSecretAction: ${String(outputSecretAction)}`);
  }
  const outputPiiAction = raw.outputPiiAction ?? DEFAULT_FENCE_CONFIG.outputPiiAction;
  if (!FENCE_OUTPUT_ACTIONS.includes(outputPiiAction)) {
    throw new Error(`Invalid outputPiiAction: ${String(outputPiiAction)}`);
  }
  const maxPayloadNum = Number(raw.maxPayloadChars);
  const maxPayloadChars = Number.isFinite(maxPayloadNum)
    ? Math.max(1024, Math.min(2 * 1024 * 1024, Math.trunc(maxPayloadNum)))
    : DEFAULT_FENCE_CONFIG.maxPayloadChars;

  return Object.freeze({
    schemaVersion: FENCE_CONFIG_VERSION,
    enabled: raw.enabled !== false,
    builtinDetectors: Object.freeze({
      secrets: rawDet.secrets !== false,
      pii: rawDet.pii !== false,
      promptInjection: rawDet.promptInjection !== false,
      destructiveCommands: rawDet.destructiveCommands !== false,
    }),
    outputSecretAction,
    outputPiiAction,
    blockedKeywords: normalizeStringList(raw.blockedKeywords, 'blockedKeywords', { maxItems: 128, maxLen: 128 }),
    forbiddenPatterns: normalizeStringList(raw.forbiddenPatterns, 'forbiddenPatterns', { maxItems: 64, maxLen: 256 }),
    redactPatterns: normalizeRedactPatterns(raw.redactPatterns),
    allowlistPatterns: normalizeStringList(raw.allowlistPatterns, 'allowlistPatterns', { maxItems: 64, maxLen: 256 }),
    maxPayloadChars,
  });
}
