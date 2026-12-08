// SPDX-License-Identifier: AGPL-3.0-only
// Zero-Node schema and validator for global / per-channel / per-conversation threshold alerting & outbound targets.
import { CONVERSATION_TYPES } from './conversation.mjs';
import { assertSafeEndpointUrl } from './network-policy.mjs';
import { SECRET_KEY_RE } from './plugin-secrets.mjs';

export const ALERT_CONFIG_VERSION = 1;
export const ALERT_SECRET_UNIT_ID = 'alert-notifier';
export const ALERT_SCOPES = Object.freeze(['global', 'channel', 'conversation']);
export const ALERT_DECISIONS = Object.freeze(['block', 'escalate', 'redact']);
export const ALERT_SEVERITIES = Object.freeze(['info', 'warn', 'high', 'critical']);
export const ALERT_TARGET_KINDS = Object.freeze(['webhook', 'feishu', 'dingtalk', 'wecom', 'slack']);

export const MIN_ALERT_WINDOW_SEC = 10;
export const MAX_ALERT_WINDOW_SEC = 86_400;
export const MIN_ALERT_COOLDOWN_SEC = 0;
export const MAX_ALERT_COOLDOWN_SEC = 86_400;
export const MAX_ALERT_THRESHOLD = 10_000;
export const MAX_TARGETED_ALERT_RULES = 64;
export const MAX_ALERT_TARGETS = 16;

const RULE_ID_RE = /^[a-zA-Z0-9._:-]{1,64}$/;
const TARGET_ID_RE = /^[a-zA-Z0-9._-]{1,64}$/;
const ENTITY_ID_RE = /^[a-zA-Z0-9._:@/-]{1,256}$/;

export const DEFAULT_ALERT_CONFIG = Object.freeze({
  schemaVersion: ALERT_CONFIG_VERSION,
  enabled: true,
  triggerOnDecisions: Object.freeze(['block', 'escalate']),
  globalRule: Object.freeze({
    enabled: true,
    threshold: 10,
    windowSeconds: 600,
    cooldownSeconds: 300,
    severity: 'high',
    targetIds: Object.freeze([]),
  }),
  defaultChannelRule: Object.freeze({
    enabled: true,
    threshold: 3,
    windowSeconds: 600,
    cooldownSeconds: 300,
    severity: 'high',
    targetIds: Object.freeze([]),
  }),
  defaultConversationRule: Object.freeze({
    enabled: true,
    threshold: 2,
    windowSeconds: 600,
    cooldownSeconds: 300,
    severity: 'warn',
    targetIds: Object.freeze([]),
  }),
  channelRules: Object.freeze([]),
  conversationRules: Object.freeze([]),
  targets: Object.freeze([]),
});

function requireIntRange(raw, fallback, min, max, label) {
  if (raw === undefined || raw === null || raw === '') return fallback;
  if (typeof raw === 'boolean') {
    throw new RangeError(`${label} must be an integer between ${min} and ${max}.`);
  }
  const num = Number(raw);
  if (!Number.isInteger(num) || num < min || num > max) {
    throw new RangeError(`${label} must be an integer between ${min} and ${max}.`);
  }
  return num;
}

function normalizeSeverity(raw, fallback, label) {
  const val = raw === undefined || raw === null || raw === '' ? fallback : String(raw).trim().toLowerCase();
  if (!ALERT_SEVERITIES.includes(val)) {
    throw new Error(`Invalid ${label}: ${String(raw)}`);
  }
  return val;
}

function normalizeTargetIdList(raw, knownTargetIds, label) {
  if (raw === undefined || raw === null) return Object.freeze([]);
  if (!Array.isArray(raw)) throw new TypeError(`${label} must be an array of target IDs.`);
  if (raw.length > MAX_ALERT_TARGETS) throw new RangeError(`${label} cannot exceed ${MAX_ALERT_TARGETS} entries.`);
  const out = [];
  const seen = new Set();
  for (const item of raw) {
    if (typeof item !== 'string' || !TARGET_ID_RE.test(item.trim())) {
      throw new TypeError(`Invalid target ID in ${label}: ${String(item)}`);
    }
    const id = item.trim();
    if (knownTargetIds && !knownTargetIds.has(id)) {
      throw new Error(`Unknown alert target ID in ${label}: ${id}`);
    }
    if (!seen.has(id)) {
      seen.add(id);
      out.push(id);
    }
  }
  return Object.freeze(out);
}

function normalizeSafeLabel(raw, fallback) {
  if (typeof raw !== 'string') return fallback;
  const trimmed = raw.trim();
  if (!trimmed) return fallback;
  if (!trimmed.isWellFormed() || /[\x00-\x1f\x7f]/.test(trimmed)) {
    throw new TypeError('Alert rule/target label contains unsafe control characters.');
  }
  return trimmed.slice(0, 80);
}

function normalizeBaseRule(raw, defaults, knownTargetIds, label) {
  if (raw === undefined || raw === null) return defaults;
  if (typeof raw !== 'object' || Array.isArray(raw)) {
    throw new TypeError(`${label} must be an object.`);
  }
  return Object.freeze({
    enabled: raw.enabled !== undefined ? Boolean(raw.enabled) : defaults.enabled,
    threshold: requireIntRange(raw.threshold, defaults.threshold, 1, MAX_ALERT_THRESHOLD, `${label}.threshold`),
    windowSeconds: requireIntRange(raw.windowSeconds, defaults.windowSeconds, MIN_ALERT_WINDOW_SEC, MAX_ALERT_WINDOW_SEC, `${label}.windowSeconds`),
    cooldownSeconds: requireIntRange(raw.cooldownSeconds, defaults.cooldownSeconds, MIN_ALERT_COOLDOWN_SEC, MAX_ALERT_COOLDOWN_SEC, `${label}.cooldownSeconds`),
    severity: normalizeSeverity(raw.severity, defaults.severity, `${label}.severity`),
    targetIds: normalizeTargetIdList(raw.targetIds, knownTargetIds, `${label}.targetIds`),
  });
}

function normalizeTargets(raw, { blockedOrigins = [] } = {}) {
  if (raw === undefined || raw === null) return Object.freeze([]);
  if (!Array.isArray(raw)) throw new TypeError('targets must be an array.');
  if (raw.length > MAX_ALERT_TARGETS) {
    throw new RangeError(`Alert targets cannot exceed ${MAX_ALERT_TARGETS} entries.`);
  }
  const seen = new Set();
  const out = [];
  for (let i = 0; i < raw.length; i += 1) {
    const item = raw[i];
    if (!item || typeof item !== 'object' || Array.isArray(item)) {
      throw new TypeError(`Alert target at index ${i} must be an object.`);
    }
    const id = typeof item.id === 'string' && TARGET_ID_RE.test(item.id.trim())
      ? item.id.trim()
      : `target-${i + 1}`;
    if (seen.has(id)) throw new Error(`Duplicate alert target id: ${id}`);
    seen.add(id);

    const kind = typeof item.kind === 'string' ? item.kind.trim().toLowerCase() : 'webhook';
    if (!ALERT_TARGET_KINDS.includes(kind)) {
      throw new Error(`Invalid alert target kind for ${id}: ${String(item.kind)}`);
    }
    const allowLoopbackHttp = item.allowLoopbackHttp === true;
    const allowPrivateNetwork = item.allowPrivateNetwork === true;
    const url = assertSafeEndpointUrl(item.url, {
      allowLoopbackHttp,
      allowPrivateNetwork,
      blockedOrigins,
      label: `alert target ${id}`,
    });
    let secretKey = null;
    if (item.secretKey !== undefined && item.secretKey !== null && item.secretKey !== '') {
      if (typeof item.secretKey !== 'string' || !SECRET_KEY_RE.test(item.secretKey.trim())) {
        throw new TypeError(`Invalid secretKey for alert target ${id}: must match UPPER_SNAKE_CASE.`);
      }
      secretKey = item.secretKey.trim();
    }
    const timeoutMs = requireIntRange(item.timeoutMs, 8000, 1000, 30_000, `targets.${id}.timeoutMs`);
    out.push(Object.freeze({
      id,
      name: normalizeSafeLabel(item.name, id),
      kind,
      enabled: item.enabled !== false,
      url,
      allowLoopbackHttp,
      allowPrivateNetwork,
      secretKey,
      timeoutMs,
    }));
  }
  return Object.freeze(out);
}

function normalizeChannelRules(raw, knownTargetIds) {
  if (raw === undefined || raw === null) return Object.freeze([]);
  if (!Array.isArray(raw)) throw new TypeError('channelRules must be an array.');
  if (raw.length > MAX_TARGETED_ALERT_RULES) {
    throw new RangeError(`channelRules cannot exceed ${MAX_TARGETED_ALERT_RULES} entries.`);
  }
  const seenIds = new Set();
  const out = [];
  for (let i = 0; i < raw.length; i += 1) {
    const item = raw[i];
    if (!item || typeof item !== 'object' || Array.isArray(item)) {
      throw new TypeError(`channelRules[${i}] must be an object.`);
    }
    const id = typeof item.id === 'string' && RULE_ID_RE.test(item.id.trim())
      ? item.id.trim()
      : `chan-rule-${i + 1}`;
    if (seenIds.has(id)) throw new Error(`Duplicate channel rule id: ${id}`);
    seenIds.add(id);

    const channelId = typeof item.channelId === 'string' ? item.channelId.trim() : '';
    if (!channelId || !ENTITY_ID_RE.test(channelId)) {
      throw new TypeError(`channelRules[${i}].channelId must be a valid non-empty channel identifier.`);
    }
    const base = normalizeBaseRule(item, DEFAULT_ALERT_CONFIG.defaultChannelRule, knownTargetIds, `channelRules.${id}`);
    out.push(Object.freeze({
      id,
      channelId,
      label: normalizeSafeLabel(item.label, channelId),
      ...base,
    }));
  }
  return Object.freeze(out);
}

function normalizeConversationRules(raw, knownTargetIds) {
  if (raw === undefined || raw === null) return Object.freeze([]);
  if (!Array.isArray(raw)) throw new TypeError('conversationRules must be an array.');
  if (raw.length > MAX_TARGETED_ALERT_RULES) {
    throw new RangeError(`conversationRules cannot exceed ${MAX_TARGETED_ALERT_RULES} entries.`);
  }
  const seenIds = new Set();
  const out = [];
  for (let i = 0; i < raw.length; i += 1) {
    const item = raw[i];
    if (!item || typeof item !== 'object' || Array.isArray(item)) {
      throw new TypeError(`conversationRules[${i}] must be an object.`);
    }
    const id = typeof item.id === 'string' && RULE_ID_RE.test(item.id.trim())
      ? item.id.trim()
      : `conv-rule-${i + 1}`;
    if (seenIds.has(id)) throw new Error(`Duplicate conversation rule id: ${id}`);
    seenIds.add(id);

    const rawType = item.conversationType === undefined || item.conversationType === null || item.conversationType === ''
      ? '*'
      : String(item.conversationType).trim().toLowerCase();
    if (rawType !== '*' && !CONVERSATION_TYPES.includes(rawType)) {
      throw new Error(`Invalid conversationRules.${id}.conversationType: ${String(item.conversationType)}`);
    }
    const conversationId = typeof item.conversationId === 'string' ? item.conversationId.trim() : '';
    if (!conversationId || !ENTITY_ID_RE.test(conversationId)) {
      throw new TypeError(`conversationRules[${i}].conversationId must be a valid non-empty conversation identifier.`);
    }
    let channelId = null;
    if (item.channelId !== undefined && item.channelId !== null && item.channelId !== '') {
      const cleanChan = typeof item.channelId === 'string' ? item.channelId.trim() : '';
      if (!ENTITY_ID_RE.test(cleanChan)) {
        throw new TypeError(`Invalid channelId filter in conversationRules.${id}.`);
      }
      channelId = cleanChan;
    }
    const base = normalizeBaseRule(item, DEFAULT_ALERT_CONFIG.defaultConversationRule, knownTargetIds, `conversationRules.${id}`);
    out.push(Object.freeze({
      id,
      channelId,
      conversationType: rawType,
      conversationId,
      label: normalizeSafeLabel(item.label, `${rawType === '*' ? 'any' : rawType}:${conversationId}`),
      ...base,
    }));
  }
  return Object.freeze(out);
}

export function validateAlertConfig(raw = {}, { blockedOrigins = [] } = {}) {
  if (raw === null || raw === undefined) raw = {};
  if (typeof raw !== 'object' || Array.isArray(raw)) {
    throw new TypeError('Alert config must be an object.');
  }
  const rawDecisions = raw.triggerOnDecisions === undefined
    ? DEFAULT_ALERT_CONFIG.triggerOnDecisions
    : raw.triggerOnDecisions;
  if (!Array.isArray(rawDecisions) || rawDecisions.length === 0) {
    throw new TypeError('triggerOnDecisions must be a non-empty array of decisions.');
  }
  const triggerOnDecisions = [];
  for (const d of rawDecisions) {
    if (typeof d !== 'string' || !ALERT_DECISIONS.includes(d)) {
      throw new Error(`Invalid triggerOnDecisions entry: ${String(d)}`);
    }
    if (!triggerOnDecisions.includes(d)) triggerOnDecisions.push(d);
  }

  const targets = normalizeTargets(raw.targets, { blockedOrigins });
  const knownTargetIds = new Set(targets.map(t => t.id));

  const globalRule = normalizeBaseRule(raw.globalRule, DEFAULT_ALERT_CONFIG.globalRule, knownTargetIds, 'globalRule');
  const defaultChannelRule = normalizeBaseRule(raw.defaultChannelRule, DEFAULT_ALERT_CONFIG.defaultChannelRule, knownTargetIds, 'defaultChannelRule');
  const defaultConversationRule = normalizeBaseRule(raw.defaultConversationRule, DEFAULT_ALERT_CONFIG.defaultConversationRule, knownTargetIds, 'defaultConversationRule');
  const channelRules = normalizeChannelRules(raw.channelRules, knownTargetIds);
  const conversationRules = normalizeConversationRules(raw.conversationRules, knownTargetIds);

  return Object.freeze({
    schemaVersion: ALERT_CONFIG_VERSION,
    enabled: raw.enabled !== false,
    triggerOnDecisions: Object.freeze(triggerOnDecisions),
    globalRule,
    defaultChannelRule,
    defaultConversationRule,
    channelRules,
    conversationRules,
    targets,
  });
}

export function matchTargetedChannelRules(alertConfig, rawChannelId) {
  if (!rawChannelId || !Array.isArray(alertConfig?.channelRules)) return [];
  const clean = String(rawChannelId).trim();
  return alertConfig.channelRules.filter(r => r.enabled && r.channelId === clean);
}

export function matchTargetedConversationRules(alertConfig, { channelId = null, conversation = null } = {}) {
  if (!conversation || typeof conversation !== 'object' || !Array.isArray(alertConfig?.conversationRules)) return [];
  const cType = String(conversation.type || '').trim().toLowerCase();
  const cId = String(conversation.id || '').trim();
  const cleanChan = channelId ? String(channelId).trim() : null;
  if (!cId) return [];
  return alertConfig.conversationRules.filter(r => {
    if (!r.enabled) return false;
    if (r.conversationId !== cId) return false;
    if (r.conversationType !== '*' && r.conversationType !== cType) return false;
    if (r.channelId && r.channelId !== cleanChan) return false;
    return true;
  });
}
