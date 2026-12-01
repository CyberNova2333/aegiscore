// SPDX-License-Identifier: AGPL-3.0-only
// Bounded 0600 storage helpers for moderation strategy and offline rule-fence configurations.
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
} from './host-safety.mjs';

const MAX_CONFIG_BYTES = 128 * 1024;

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
  const parsed = readBoundedPrivateJsonSync(moderationConfigFilePath(stateDir), {
    maxBytes: MAX_CONFIG_BYTES,
    requirePrivateState,
  });
  if (!parsed) return fallback;
  return validateModerationConfig(parsed, { blockedOrigins });
}

export function writeModerationConfigSync(
  stateDir,
  rawConfig,
  { blockedOrigins = [], requirePrivateState = true } = {},
) {
  const validated = validateModerationConfig(rawConfig, { blockedOrigins });
  atomicWritePrivateJsonSync(moderationConfigFilePath(stateDir), validated, { requirePrivateState });
  return validated;
}

export function readFenceConfigSync(
  stateDir,
  { fallback = DEFAULT_FENCE_CONFIG, requirePrivateState = true } = {},
) {
  if (!stateDir) return fallback;
  const parsed = readBoundedPrivateJsonSync(fenceConfigFilePath(stateDir), {
    maxBytes: MAX_CONFIG_BYTES,
    requirePrivateState,
  });
  if (!parsed) return fallback;
  return validateFenceConfig(parsed);
}

export function writeFenceConfigSync(
  stateDir,
  rawConfig,
  { requirePrivateState = true } = {},
) {
  const validated = validateFenceConfig(rawConfig);
  atomicWritePrivateJsonSync(fenceConfigFilePath(stateDir), validated, { requirePrivateState });
  return validated;
}

export function readAlertConfigSync(
  stateDir,
  { blockedOrigins = [], fallback = DEFAULT_ALERT_CONFIG, requirePrivateState = true } = {},
) {
  if (!stateDir) return fallback;
  const parsed = readBoundedPrivateJsonSync(alertConfigFilePath(stateDir), {
    maxBytes: MAX_CONFIG_BYTES,
    requirePrivateState,
  });
  if (!parsed) return fallback;
  return validateAlertConfig(parsed, { blockedOrigins });
}

export function writeAlertConfigSync(
  stateDir,
  rawConfig,
  { blockedOrigins = [], requirePrivateState = true } = {},
) {
  const validated = validateAlertConfig(rawConfig, { blockedOrigins });
  atomicWritePrivateJsonSync(alertConfigFilePath(stateDir), validated, { requirePrivateState });
  return validated;
}
