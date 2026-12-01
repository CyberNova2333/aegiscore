// SPDX-License-Identifier: AGPL-3.0-only
// Unified daemon launcher: verifies frozen RPM, boots Cordis 4 kernel, mounts out-of-process rule-fence & llm-guard plugins.
import fs from 'node:fs/promises';
import { constants } from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import {
  ALERT_SECRET_UNIT_ID,
  DEFAULT_ALERT_CONFIG,
  PLUGIN_SECRETS_ADMIN_SERVICE,
  validateAlertConfig,
  validateModerationConfig,
} from '@aegis-core/shared';
import {
  buildWorkspaceRpm,
  createAegisKernel,
  loadWorkspaceRootRefs,
  verifyWorkspaceRpm,
} from '@aegis-core/kernel';
import { createAlertNotifier } from './alert-notifier.mjs';
import { createInjectionAlertStore } from './injection-alerts.mjs';
import { createOllamaController } from './ollama.mjs';
import {
  readAlertConfigSync,
  readFenceConfigSync,
  readModerationConfigSync,
  writeAlertConfigSync,
  writeFenceConfigSync,
  writeModerationConfigSync,
} from './config-stores.mjs';
import { appendSanitizedAuditLog, readRecentAuditLogsSync } from './host-safety.mjs';

const MAX_RPM_FILE_BYTES = 2 * 1024 * 1024;

async function loadOrBuildFrozenRpm(resolvedRoot, explicitRpm, requireFrozenRpm) {
  if (explicitRpm) return explicitRpm;
  const frozenFile = path.join(resolvedRoot, 'rpm.json');
  let handle;
  try {
    handle = await fs.open(frozenFile, constants.O_RDONLY | (constants.O_NOFOLLOW || 0) | (constants.O_NONBLOCK || 0));
    const stat = await handle.stat();
    if (!stat.isFile() || stat.nlink !== 1 || stat.size > MAX_RPM_FILE_BYTES) {
      throw new Error('Frozen RPM manifest must be a regular single-link file within size limit.');
    }
    const buf = Buffer.allocUnsafe(stat.size);
    let total = 0;
    while (total < buf.length) {
      const { bytesRead } = await handle.read(buf, total, buf.length - total, total);
      if (bytesRead === 0) break;
      total += bytesRead;
    }
    const parsed = JSON.parse(buf.subarray(0, total).toString('utf8'));
    await verifyWorkspaceRpm(resolvedRoot, parsed);
    return parsed;
  } catch (error) {
    if (!requireFrozenRpm && error?.code === 'ENOENT') {
      return (await buildWorkspaceRpm(resolvedRoot)).rpm;
    }
    throw error;
  } finally {
    if (handle) await handle.close().catch(() => {});
  }
}

export async function startAegisDaemon({
  rootDir = path.resolve(import.meta.dirname, '../../..'),
  rpm = null,
  requireFrozenRpm = false,
  stateDir = null,
  requirePrivateState = true,
  gatewayHost = '127.0.0.1',
  gatewayPort = 18800,
  enableGatewayHttp = true,
  gatewayApiKey = null,
  gatewayAdminApiKey = null,
  allowUnauthenticatedLoopback = false,
  maxInFlightRequests = 32,
  upstreamApiKey = null,
  inlineModerationConfig = null,
  inlineFenceConfig = null,
  inlineAlertConfig = null,
  enableRuleFence = true,
  ruleFence = null,
  enableLlmGuard = true,
  llmGuard = null,
  consoleConfig = null,
  blockedOrigins = [],
  record = () => {},
  timeoutMs,
} = {}) {
  const resolvedRoot = path.resolve(rootDir);
  const frozenRpm = await loadOrBuildFrozenRpm(resolvedRoot, rpm, requireFrozenRpm);

  let kernelControl = null;
  let moderationReady = false;
  let gatewayServerUrl = null;
  let consoleServerUrl = null;
  let alertSecretsFacade = null;

  const getEffectiveBlockedOrigins = () => [
    ...new Set([
      gatewayServerUrl,
      consoleServerUrl,
      ...(Array.isArray(blockedOrigins) ? blockedOrigins : []),
    ].filter(Boolean)),
  ];

  const validatedInlineAlert = inlineAlertConfig
    ? validateAlertConfig(inlineAlertConfig, { blockedOrigins })
    : null;

  const getEffectiveAlertConfig = () => {
    if (validatedInlineAlert) return validatedInlineAlert;
    const stored = readAlertConfigSync(stateDir, {
      blockedOrigins: getEffectiveBlockedOrigins(),
      fallback: null,
      requirePrivateState,
    });
    if (stored) return stored;
    const modCfg = inlineModerationConfig
      ? validateModerationConfig(inlineModerationConfig, { blockedOrigins: getEffectiveBlockedOrigins() })
      : readModerationConfigSync(stateDir, { blockedOrigins: getEffectiveBlockedOrigins(), requirePrivateState });
    const legacy = modCfg?.injectionAlerts;
    if (!legacy) return DEFAULT_ALERT_CONFIG;
    return validateAlertConfig({
      ...DEFAULT_ALERT_CONFIG,
      globalRule: { ...DEFAULT_ALERT_CONFIG.globalRule, threshold: legacy.globalThreshold },
      defaultChannelRule: { ...DEFAULT_ALERT_CONFIG.defaultChannelRule, threshold: legacy.channelThreshold },
      defaultConversationRule: { ...DEFAULT_ALERT_CONFIG.defaultConversationRule, threshold: legacy.conversationThreshold },
    }, { blockedOrigins: getEffectiveBlockedOrigins() });
  };

  let alertNotifier = null;
  const injectionAlerts = createInjectionAlertStore({
    stateDir,
    requirePrivateState,
    onAlertTriggered: alert => {
      appendSanitizedAuditLog(stateDir, 'alert_triggered', {
        alertId: alert.alertId,
        scope: alert.scope,
        ruleId: alert.ruleId,
        severity: alert.severity,
        hitCount: alert.hitCount,
        threshold: alert.threshold,
        windowSeconds: alert.windowSeconds,
      });
      if (alertNotifier) {
        void alertNotifier.dispatchAlert(alert).catch(() => {});
      }
    },
  });

  alertNotifier = createAlertNotifier({
    getAlertConfig: getEffectiveAlertConfig,
    getSecret: key => (alertSecretsFacade ? alertSecretsFacade.getSecret(key) : null),
    getBlockedOrigins: getEffectiveBlockedOrigins,
    onDeliveryRecord: entry => {
      try { injectionAlerts.recordDelivery(entry); } catch {}
      appendSanitizedAuditLog(stateDir, 'alert_delivery', {
        alertId: entry.alertId,
        ruleId: entry.ruleId,
        scope: entry.scope,
        targetId: entry.targetId,
        targetKind: entry.targetKind,
        status: entry.status,
        httpStatus: entry.httpStatus,
        latencyMs: entry.latencyMs,
      });
    },
    onNotifyEvent: ev => {
      try { kernelControl?.getService('console:loopback')?.publishEvent?.(ev); } catch {}
    },
  });

  const recordAlertHitSafe = (event, overrideLimits = null) => {
    try {
      const cfg = getEffectiveAlertConfig();
      const effectiveCfg = overrideLimits && !validatedInlineAlert && !readAlertConfigSync(stateDir, { fallback: null, requirePrivateState })
        ? overrideLimits
        : cfg;
      injectionAlerts.record(event, effectiveCfg);
    } catch {
      appendSanitizedAuditLog(stateDir, 'injection_alert_store_failed', { outcome: 'write_failed' });
    }
  };

  const ollamaController = createOllamaController({ getBlockedOrigins: getEffectiveBlockedOrigins });

  const effectiveConsoleConfig = consoleConfig
    ? {
        enabled: true,
        stateDir,
        requirePrivateState,
        runtimeRoot: resolvedRoot,
        ollamaController,
        getKernelSummary: () => ({
          roots: kernelControl ? kernelControl.roots() : [],
          units: kernelControl ? kernelControl.units() : [],
          rpmHash: kernelControl ? kernelControl.rpm.manifestHash : null,
        }),
        getPluginSecretsAdmin: () => (kernelControl ? kernelControl.getService(PLUGIN_SECRETS_ADMIN_SERVICE) : null),
        getDispatch: () => (kernelControl ? kernelControl.getService('gateway:dispatch') : null),
        getGatewayServer: () => (kernelControl ? kernelControl.getService('gateway:server') : null),
        getInjectionAlerts: () => injectionAlerts.list(),
        getAlertDeliveries: () => injectionAlerts.listDeliveries({ limit: 50 }),
        readAlertConfig: () => getEffectiveAlertConfig(),
        writeAlertConfig: raw => writeAlertConfigSync(stateDir, raw, {
          blockedOrigins: getEffectiveBlockedOrigins(),
          requirePrivateState,
        }),
        sendTestAlert: opts => alertNotifier.sendTestAlert(opts),
        getRecentAuditLogs: () => readRecentAuditLogsSync(stateDir, { limit: 40 }),
        readModerationConfig: () => readModerationConfigSync(stateDir, {
          blockedOrigins: getEffectiveBlockedOrigins(),
          requirePrivateState,
        }),
        writeModerationConfig: raw => writeModerationConfigSync(stateDir, raw, {
          blockedOrigins: getEffectiveBlockedOrigins(),
          requirePrivateState,
        }),
        readFenceConfig: () => readFenceConfigSync(stateDir, { requirePrivateState }),
        writeFenceConfig: raw => writeFenceConfigSync(stateDir, raw, { requirePrivateState }),
        appendAuditLog: (event, fields) => appendSanitizedAuditLog(stateDir, event, fields),
        ...consoleConfig,
      }
    : {};

  const roots = await loadWorkspaceRootRefs(resolvedRoot, {
    configs: {
      gateway: {
        stateDir,
        requirePrivateState,
        host: gatewayHost,
        port: gatewayPort,
        enableHttpServer: enableGatewayHttp,
        gatewayApiKey,
        gatewayAdminApiKey,
        allowUnauthenticatedLoopback,
        maxInFlightRequests,
        isReady: () => moderationReady,
        upstreamApiKey,
        inlineModerationConfig: inlineModerationConfig ? validateModerationConfig(inlineModerationConfig, { blockedOrigins }) : null,
        getBlockedOrigins: getEffectiveBlockedOrigins,
        getStatusMeta: () => ({
          roots: kernelControl ? kernelControl.roots().map(r => r.id) : [],
          plugins: kernelControl ? kernelControl.units().map(u => u.id) : [],
        }),
        getInjectionAlerts: () => injectionAlerts.list(),
        getAlertDeliveries: () => injectionAlerts.listDeliveries({ limit: 30 }),
        onModerationAlert: event => recordAlertHitSafe(event),
        record,
      },
      console: effectiveConsoleConfig,
    },
  });

  const { control } = await createAegisKernel({
    rpm: frozenRpm,
    roots,
    ...(timeoutMs !== undefined ? { timeoutMs } : {}),
  });
  kernelControl = control;

  try {
    const gwPlatform = control.getService('gateway:platform');
    alertSecretsFacade = gwPlatform?.secretsStore?.bindUnit(ALERT_SECRET_UNIT_ID) || null;
    const gwServer = control.getService('gateway:server');
    const consoleSvc = control.getService('console:loopback');
    gatewayServerUrl = gwServer?.url || null;
    consoleServerUrl = consoleSvc?.url || null;

    const recordInjectionSafe = (event, limits) => recordAlertHitSafe(event, limits);

    if (enableRuleFence) {
      const fenceContractPath = path.join(resolvedRoot, 'plugins/rule-fence/src/contract.mjs');
      const fenceEntryPath = path.join(resolvedRoot, 'plugins/rule-fence/src/index.mjs');
      const { contract: fenceContract } = await import(pathToFileURL(fenceContractPath).href);
      await control.mountExtensionUnit({
        contract: fenceContract,
        load: () => import(pathToFileURL(fenceEntryPath).href),
        config: {
          stateDir,
          inlineConfig: inlineFenceConfig,
          preferInlineConfig: Boolean(inlineFenceConfig),
          readStoredConfig: () => readFenceConfigSync(stateDir, { fallback: null, requirePrivateState }),
          recordInjection: event => recordInjectionSafe(event, readModerationConfigSync(stateDir, { requirePrivateState }).injectionAlerts),
          ...(ruleFence && typeof ruleFence === 'object' ? ruleFence : {}),
        },
        trust: { signed: true, trustLevel: 'official', autoApproveTrusted: true },
      });
    }

    if (enableLlmGuard) {
      const guardContractPath = path.join(resolvedRoot, 'plugins/llm-guard/src/contract.mjs');
      const guardEntryPath = path.join(resolvedRoot, 'plugins/llm-guard/src/index.mjs');
      const { contract: guardContract } = await import(pathToFileURL(guardContractPath).href);
      await control.mountExtensionUnit({
        contract: guardContract,
        load: () => import(pathToFileURL(guardEntryPath).href),
        config: {
          stateDir,
          blockedOrigins: getEffectiveBlockedOrigins(),
          inlineConfig: inlineModerationConfig,
          preferInlineConfig: Boolean(inlineModerationConfig),
          readStoredConfig: () => readModerationConfigSync(stateDir, {
            blockedOrigins: getEffectiveBlockedOrigins(),
            fallback: null,
            requirePrivateState,
          }),
          recordInjection: recordInjectionSafe,
          ...(llmGuard && typeof llmGuard === 'object' ? llmGuard : {}),
        },
        trust: { signed: true, trustLevel: 'official', autoApproveTrusted: true },
      });
    }
  } catch (error) {
    injectionAlerts.close();
    await control.stop().catch(() => {});
    throw error;
  }

  moderationReady = true;
  return Object.freeze({
    control,
    dispatch: control.getService('gateway:dispatch'),
    gatewayServer: control.getService('gateway:server'),
    consoleService: control.getService('console:loopback'),
    injectionAlerts,
    alertNotifier,
    ollamaController,
    stop: async () => {
      moderationReady = false;
      try { await control.stop(); }
      finally {
        await alertNotifier.drain().catch(() => {});
        injectionAlerts.close();
      }
    },
  });
}
