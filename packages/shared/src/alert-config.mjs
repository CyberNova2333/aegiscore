// SPDX-License-Identifier: AGPL-3.0-only
// Zero-Node schema and validator for global / per-channel / per-conversation threshold alerting & outbound targets.
import { CONVERSATION_TYPES } from './conversation.mjs';
import {
  assertSafeEndpointUrl,
  assertValidHostname,
  classifyIpLiteral,
  isBlockedSmtpTarget,
  isIpLiteralVersion,
  isLoopbackHost,
} from './network-policy.mjs';
import { SECRET_KEY_RE } from './plugin-secrets.mjs';

export const ALERT_CONFIG_VERSION = 1;
export const ALERT_SECRET_UNIT_ID = 'alert-notifier';
export const ALERT_SCOPES = Object.freeze(['global', 'channel', 'conversation']);
export const ALERT_DECISIONS = Object.freeze(['block', 'escalate', 'redact']);
export const ALERT_SEVERITIES = Object.freeze(['info', 'warn', 'high', 'critical']);
export const ALERT_TARGET_KINDS = Object.freeze(['webhook', 'feishu', 'dingtalk', 'wecom', 'slack', 'smtp']);
export const SMTP_SECURITY_MODES = Object.freeze(['smtps', 'starttls', 'plain']);
export const MAX_SMTP_RECIPIENTS = 16;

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
const EMAIL_LOCAL_RE = /^[a-zA-Z0-9.!#$%&'*+/=?^_`{|}~-]{1,64}$/;
const EMAIL_DOMAIN_RE = /^(?:localhost|[a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)+)$/;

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

function normalizeEmailAddress(raw, label) {
  if (typeof raw !== 'string') {
    throw new TypeError(`${label} must be a valid email address string.`);
  }
  const trimmed = raw.trim();
  if (!trimmed || trimmed.length > 254 || !trimmed.isWellFormed()) {
    throw new TypeError(`${label} must be a valid non-empty email address (<= 254 chars).`);
  }
  if (/[\x00-\x1f\x7f\s<>,;\\]/.test(trimmed)) {
    throw new TypeError(`${label} contains unsafe whitespace or control characters.`);
  }
  const atIdx = trimmed.indexOf('@');
  if (atIdx <= 0 || atIdx !== trimmed.lastIndexOf('@')) {
    throw new TypeError(`${label} must be a valid email address (local@domain).`);
  }
  const local = trimmed.slice(0, atIdx);
  const domain = trimmed.slice(atIdx + 1).toLowerCase();
  if (
    !EMAIL_LOCAL_RE.test(local)
    || local.startsWith('.')
    || local.endsWith('.')
    || local.includes('..')
  ) {
    throw new TypeError(`${label} has an invalid email local-part.`);
  }
  if (
    !EMAIL_DOMAIN_RE.test(domain)
    || domain.split('.').some(seg => !seg || seg.startsWith('-') || seg.endsWith('-'))
  ) {
    throw new TypeError(`${label} has an invalid email domain.`);
  }
  return `${local}@${domain}`;
}

function normalizeSmtpHost(rawHost, label) {
  if (typeof rawHost !== 'string') {
    throw new TypeError(`${label} must be a valid hostname or IP literal string.`);
  }
  const trimmed = rawHost.trim();
  if (!trimmed || trimmed.length > 253 || !trimmed.isWellFormed()) {
    throw new TypeError(`${label} must be a valid non-empty hostname or IP address.`);
  }
  if (/[\x00-\x1f\x7f\s/?#@%\\]/.test(trimmed)) {
    throw new TypeError(`${label} contains invalid characters.`);
  }
  if ((trimmed.includes('[') || trimmed.includes(']')) && !(trimmed.startsWith('[') && trimmed.endsWith(']'))) {
    throw new TypeError(`${label} has malformed IPv6 brackets.`);
  }
  const bareHost = assertValidHostname(trimmed, label);
  const ipVer = isIpLiteralVersion(bareHost);
  if (bareHost.includes(':')) {
    if (ipVer !== 6) {
      throw new TypeError(`${label} must be a valid IPv6 literal or hostname without a port suffix.`);
    }
  } else if (/^\d+(?:\.\d+)*$/.test(bareHost)) {
    if (ipVer !== 4) {
      throw new TypeError(`${label} must be a valid IPv4 address.`);
    }
  } else if (
    !/^[a-z0-9-]+(?:\.[a-z0-9-]+)*$/i.test(bareHost)
    || bareHost.split('.').some(seg => !seg || seg.startsWith('-') || seg.endsWith('-'))
  ) {
    throw new TypeError(`${label} must be a valid DNS hostname or IP address.`);
  }
  return bareHost;
}

function isSmtpOriginBlocked({ bareHost, port, security, blockedOrigins = [] }) {
  return isBlockedSmtpTarget({ address: bareHost, port, security, blockedOrigins });
}

function normalizeSmtpConfig(rawSmtp, { id, allowLoopbackHttp, allowPrivateNetwork, blockedOrigins = [] } = {}) {
  if (!rawSmtp || typeof rawSmtp !== 'object' || Array.isArray(rawSmtp)) {
    throw new TypeError(`targets.${id}.smtp must be an object for smtp alert targets.`);
  }
  const security = rawSmtp.security === undefined || rawSmtp.security === null || rawSmtp.security === ''
    ? 'smtps'
    : String(rawSmtp.security).trim().toLowerCase();
  if (!SMTP_SECURITY_MODES.includes(security)) {
    throw new Error(`Invalid targets.${id}.smtp.security: ${String(rawSmtp.security)} (expected ${SMTP_SECURITY_MODES.join(', ')}).`);
  }

  const host = normalizeSmtpHost(rawSmtp.host, `targets.${id}.smtp.host`);
  const defaultPort = security === 'smtps' ? 465 : (security === 'starttls' ? 587 : 25);
  const port = requireIntRange(rawSmtp.port, defaultPort, 1, 65535, `targets.${id}.smtp.port`);

  const ipClass = classifyIpLiteral(host);
  const loopback = isLoopbackHost(host) || ipClass === 'loopback';
  if (ipClass === 'blocked') {
    throw new Error(`alert target ${id} targets a blocked link-local, multicast, or unspecified IP.`);
  }
  if (loopback && !allowLoopbackHttp) {
    throw new Error(`alert target ${id} targets a loopback address; enable allowLoopbackHttp explicitly if intended.`);
  }
  if (ipClass === 'private' && !allowPrivateNetwork) {
    throw new Error(`alert target ${id} targets a private network IP; enable allowPrivateNetwork explicitly if intended.`);
  }
  if (isSmtpOriginBlocked({ bareHost: host, port, security, blockedOrigins })) {
    throw new Error(`alert target ${id} origin is in the blockedOrigins exclusion list.`);
  }
  if (security === 'plain' && !(allowLoopbackHttp && loopback)) {
    throw new Error(
      `SMTP security "plain" on target ${id} is only permitted for loopback targets with allowLoopbackHttp enabled; use "smtps" (port 465) or "starttls" (port 587) with TLS 1.3 + X25519MLKEM768.`,
    );
  }

  let username = null;
  if (rawSmtp.username !== undefined && rawSmtp.username !== null && rawSmtp.username !== '') {
    if (typeof rawSmtp.username !== 'string') {
      throw new TypeError(`targets.${id}.smtp.username must be a string.`);
    }
    const cleanUser = rawSmtp.username.trim();
    if (cleanUser) {
      if (cleanUser.length > 254 || !cleanUser.isWellFormed() || /[\x00-\x1f\x7f]/.test(cleanUser)) {
        throw new TypeError(`targets.${id}.smtp.username contains unsafe control characters or exceeds 254 chars.`);
      }
      username = cleanUser;
    }
  }

  const from = normalizeEmailAddress(rawSmtp.from, `targets.${id}.smtp.from`);
  if (!Array.isArray(rawSmtp.to) || rawSmtp.to.length === 0) {
    throw new TypeError(`targets.${id}.smtp.to must be a non-empty array of recipient email addresses.`);
  }
  if (rawSmtp.to.length > MAX_SMTP_RECIPIENTS) {
    throw new RangeError(`targets.${id}.smtp.to cannot exceed ${MAX_SMTP_RECIPIENTS} recipients.`);
  }
  const toList = [];
  const toSeen = new Set();
  for (let idx = 0; idx < rawSmtp.to.length; idx += 1) {
    const email = normalizeEmailAddress(rawSmtp.to[idx], `targets.${id}.smtp.to[${idx}]`);
    const dedupKey = email.toLowerCase();
    if (!toSeen.has(dedupKey)) {
      toSeen.add(dedupKey);
      toList.push(email);
    }
  }

  let subjectPrefix = null;
  if (rawSmtp.subjectPrefix !== undefined && rawSmtp.subjectPrefix !== null && rawSmtp.subjectPrefix !== '') {
    if (typeof rawSmtp.subjectPrefix !== 'string') {
      throw new TypeError(`targets.${id}.smtp.subjectPrefix must be a string.`);
    }
    const cleanPrefix = rawSmtp.subjectPrefix.trim();
    if (cleanPrefix) {
      if (cleanPrefix.length > 64 || !cleanPrefix.isWellFormed() || /[\x00-\x1f\x7f]/.test(cleanPrefix)) {
        throw new TypeError(`targets.${id}.smtp.subjectPrefix contains unsafe control characters or exceeds 64 chars.`);
      }
      subjectPrefix = cleanPrefix;
    }
  }

  return Object.freeze({
    host,
    port,
    security,
    username,
    from,
    to: Object.freeze(toList),
    subjectPrefix,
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
    let secretKey = null;
    if (item.secretKey !== undefined && item.secretKey !== null && item.secretKey !== '') {
      if (typeof item.secretKey !== 'string' || !SECRET_KEY_RE.test(item.secretKey.trim())) {
        throw new TypeError(`Invalid secretKey for alert target ${id}: must match UPPER_SNAKE_CASE.`);
      }
      secretKey = item.secretKey.trim();
    }
    const timeoutMs = requireIntRange(item.timeoutMs, 8000, 1000, 30_000, `targets.${id}.timeoutMs`);

    if (kind === 'smtp') {
      const smtp = normalizeSmtpConfig(item.smtp, {
        id,
        allowLoopbackHttp,
        allowPrivateNetwork,
        blockedOrigins,
      });
      const formattedHost = smtp.host.includes(':') ? `[${smtp.host}]` : smtp.host;
      const url = `${smtp.security === 'smtps' ? 'smtps' : 'smtp'}://${formattedHost}:${smtp.port}`;
      if (!secretKey && smtp.username) {
        secretKey = 'ALERT_SMTP_PASSWORD';
      }
      out.push(Object.freeze({
        id,
        name: normalizeSafeLabel(item.name, id),
        kind,
        enabled: item.enabled !== false,
        url,
        smtp,
        allowLoopbackHttp,
        allowPrivateNetwork,
        secretKey,
        timeoutMs,
      }));
      continue;
    }

    const url = assertSafeEndpointUrl(item.url, {
      allowLoopbackHttp,
      allowPrivateNetwork,
      blockedOrigins,
      label: `alert target ${id}`,
    });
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
