// SPDX-License-Identifier: AGPL-3.0-only
// Configuration resolver and per-route moderation policy helper for @aegis-core/plugin-llm-guard.
import path from 'node:path';
import { DEFAULT_MODERATION_CONFIG, validateModerationConfig } from '@aegis-core/shared';

export function moderationConfigFilePath(stateDir) {
  return path.join(path.resolve(stateDir), 'moderation', 'config.json');
}

export function loadEffectiveModerationConfig({
  stateDir = null,
  inlineConfig = null,
  readStoredConfig = null,
  blockedOrigins = [],
  preferInlineConfig = false,
} = {}) {
  if (preferInlineConfig && inlineConfig && typeof inlineConfig === 'object') {
    return validateModerationConfig(inlineConfig, { blockedOrigins });
  }
  if (stateDir && typeof readStoredConfig !== 'function') {
    throw new Error('A protected configuration reader is required for persistent moderation policy.');
  }
  const diskConfig = readStoredConfig?.();
  if (diskConfig) return diskConfig;
  if (inlineConfig && typeof inlineConfig === 'object') {
    return validateModerationConfig(inlineConfig, { blockedOrigins });
  }
  return DEFAULT_MODERATION_CONFIG;
}

export function resolveRouteModerationPolicy(config, route) {
  const safeRoute = typeof route === 'string' ? route : 'default';
  const exempt = Array.isArray(config?.exemptRoutes) && config.exemptRoutes.includes(safeRoute);
  const override = safeRoute && config?.perRouteOverrides && Object.hasOwn(config.perRouteOverrides, safeRoute)
    ? config.perRouteOverrides[safeRoute]
    : null;
  const enabled = config?.enabled !== false && (!override || override.enabled !== false);
  const scope = override?.scope ?? config?.defaultScope ?? DEFAULT_MODERATION_CONFIG.defaultScope;
  const mode = override?.mode ?? config?.mode ?? DEFAULT_MODERATION_CONFIG.mode;
  const policyProfile = override?.policyProfile ?? config?.policyProfile ?? DEFAULT_MODERATION_CONFIG.policyProfile;
  return Object.freeze({
    enabled,
    exempt,
    scope,
    mode,
    policyProfile,
    ...(override && Number.isInteger(override.holdbackChars) ? { holdbackChars: override.holdbackChars } : {}),
  });
}
