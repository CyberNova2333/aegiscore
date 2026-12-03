// SPDX-License-Identifier: AGPL-3.0-only
// In-memory policy drafts survive re-renders without persisting sensitive text.
const clone = value => JSON.parse(JSON.stringify(value));
const lines = raw => String(raw || '').split('\n').map(line => line.trim()).filter(Boolean);

export function createFenceEditorDraft(config) {
  return {
    config: clone(config),
    keywordsText: (config.blockedKeywords || []).join('\n'),
    forbiddenText: (config.forbiddenPatterns || []).join('\n'),
    allowlistText: (config.allowlistPatterns || []).join('\n'),
    redactPatterns: (config.redactPatterns || []).map(item => typeof item === 'string'
      ? { pattern: item, replacement: '[REDACTED]', ruleId: '' }
      : { pattern: item.pattern, replacement: item.replacement ?? '[REDACTED]', ruleId: item.ruleId || '' }),
  };
}

export function buildFenceEditorConfig(draft) {
  return {
    ...clone(draft.config),
    blockedKeywords: lines(draft.keywordsText),
    forbiddenPatterns: lines(draft.forbiddenText),
    allowlistPatterns: lines(draft.allowlistText),
    redactPatterns: draft.redactPatterns.map(row => ({
      pattern: row.pattern,
      replacement: row.replacement,
      ...(row.ruleId.trim() ? { ruleId: row.ruleId.trim() } : {}),
    })),
  };
}

export function createModerationEditorDraft(config) {
  return {
    config: clone(config),
    routes: Object.entries(config.perRouteOverrides || {}).map(([route, policy]) => ({ route, policy: clone(policy) })),
  };
}

export function buildModerationEditorConfig(draft) {
  const routes = Object.create(null);
  for (const row of draft.routes) {
    const route = row.route.trim();
    if (!route || ['__proto__', 'constructor', 'prototype'].includes(route)) throw new Error('路由名称不能为空或使用保留名称。');
    if (Object.hasOwn(routes, route)) throw new Error(`路由重复：${route}`);
    routes[route] = clone(row.policy);
  }
  return { ...clone(draft.config), perRouteOverrides: routes };
}
