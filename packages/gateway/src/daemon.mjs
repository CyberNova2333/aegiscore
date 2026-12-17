// SPDX-License-Identifier: AGPL-3.0-only
// Unified daemon launcher: verifies frozen RPM, boots Cordis 4 kernel, mounts out-of-process rule-fence & llm-guard plugins.
import fs from 'node:fs/promises';
import { constants } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import {
  ALERT_SECRET_UNIT_ID,
  DEFAULT_ALERT_CONFIG,
  PLUGIN_SECRETS_ADMIN_SERVICE,
  parseIpv6Hextets,
  validateAlertConfig,
  validateFenceConfig,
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
  readAlertConfigForConsoleSync,
  readAlertConfigSync,
  readFenceConfigForConsoleSync,
  readFenceConfigSync,
  readModerationConfigSync,
  writeAlertConfigSync,
  writeFenceConfigSync,
  writeModerationConfigSync,
} from './config-stores.mjs';
import { appendSanitizedAuditLog, readRecentAuditLogsSync } from './host-safety.mjs';
import { outboundTlsOptions } from './outbound-tls.mjs';

const MAX_RPM_FILE_BYTES = 2 * 1024 * 1024;

export function collectWorkerMetrics(providers) {
  return Object.fromEntries([...providers.entries()].map(([name, provider]) => {
    try { return [name, provider()]; }
    catch { return [name, { available: false, running: false }]; }
  }));
}

export function expandBoundOrigin(rawUrl) {
  if (typeof rawUrl !== 'string' || !rawUrl.trim()) return [];
  let parsed;
  try {
    // URL does not accept IPv6 scope identifiers, including encoded %25zone.
    // Scope selects the interface; it does not change the origin's IP identity.
    parsed = new URL(rawUrl.trim().replace(/(\[[^\]]*?)%[^\]]*(\])/g, '$1$2'));
  } catch {
    return [];
  }
  const origins = new Set([parsed.origin]);
  const bareHost = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, '');
  const h = parseIpv6Hextets(bareHost);
  const isWildcard = bareHost === '0.0.0.0' || Boolean(h
    && h.slice(0, 5).every(v => v === 0)
    && (h[5] === 0 || h[5] === 0xffff) && h[6] === 0 && h[7] === 0);
  if (!isWildcard) return [...origins];

  const proto = parsed.protocol.toLowerCase();
  const portSuffix = parsed.port ? `:${parsed.port}` : '';
  origins.add(`${proto}//127.0.0.1${portSuffix}`);
  origins.add(`${proto}//localhost${portSuffix}`);
  origins.add(`${proto}//[::1]${portSuffix}`);
  try {
    const ifaces = os.networkInterfaces();
    for (const entries of Object.values(ifaces || {})) {
      if (!Array.isArray(entries)) continue;
      for (const info of entries) {
        if (!info || typeof info.address !== 'string' || !info.address) continue;
        const cleanAddr = info.address.split('%')[0].trim();
        if (!cleanAddr) continue;
        const isV6 = info.family === 'IPv6' || info.family === 6 || cleanAddr.includes(':');
        const hostPart = isV6 ? `[${cleanAddr}]` : cleanAddr;
        origins.add(`${proto}//${hostPart}${portSuffix}`);
      }
    }
  } catch {}
  return [...origins];
}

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
  // Fail before binding any socket when the runtime cannot satisfy the
  // mandatory outbound TLS profile; a lazy first-request failure would turn
  // every model call into a 502 after startup appeared healthy.
  outboundTlsOptions();
  const frozenRpm = await loadOrBuildFrozenRpm(resolvedRoot, rpm, requireFrozenRpm);

  let kernelControl = null;
  let moderationReady = false;
  let gatewayServerUrl = null;
  let consoleServerUrl = null;
  let alertSecretsFacade = null;
  let validateRuleFenceRegexes = null;
  const workerMetricsProviders = new Map();

  const getEffectiveBlockedOrigins = () => [
    ...new Set([
      ...expandBoundOrigin(gatewayServerUrl),
      ...expandBoundOrigin(consoleServerUrl),
      ...(Array.isArray(blockedOrigins) ? blockedOrigins.flatMap(expandBoundOrigin) : []),
    ].filter(Boolean)),
  ];

  let cachedInlineAlertKey = null;
  let cachedInlineAlertVal = null;
  const getValidatedInlineAlert = () => {
    if (!inlineAlertConfig) return null;
    const origins = getEffectiveBlockedOrigins();
    const key = origins.join('\0');
    if (cachedInlineAlertVal && cachedInlineAlertKey === key) return cachedInlineAlertVal;
    cachedInlineAlertVal = validateAlertConfig(inlineAlertConfig, { blockedOrigins: origins });
    cachedInlineAlertKey = key;
    return cachedInlineAlertVal;
  };

  let cachedInlineModKey = null;
  let cachedInlineModVal = null;
  const getValidatedInlineModeration = () => {
    if (!inlineModerationConfig) return null;
    const origins = getEffectiveBlockedOrigins();
    const key = origins.join('\0');
    if (cachedInlineModVal && cachedInlineModKey === key) return cachedInlineModVal;
    cachedInlineModVal = validateModerationConfig(inlineModerationConfig, { blockedOrigins: origins });
    cachedInlineModKey = key;
    return cachedInlineModVal;
  };

  // Fail fast on syntactically invalid inline configurations before booting kernel servers.
  getValidatedInlineAlert();
  getValidatedInlineModeration();

  const getEffectiveAlertConfig = () => {
    const inlineAlert = getValidatedInlineAlert();
    if (inlineAlert) return inlineAlert;
    const origins = getEffectiveBlockedOrigins();
    const stored = readAlertConfigSync(stateDir, {
      blockedOrigins: origins,
      fallback: null,
      requirePrivateState,
    });
    if (stored) return stored;
    const modCfg = inlineModerationConfig
      ? getValidatedInlineModeration()
      : readModerationConfigSync(stateDir, { blockedOrigins: origins, requirePrivateState });
    const legacy = modCfg?.injectionAlerts;
    if (!legacy) return DEFAULT_ALERT_CONFIG;
    return validateAlertConfig({
      ...DEFAULT_ALERT_CONFIG,
      globalRule: { ...DEFAULT_ALERT_CONFIG.globalRule, threshold: legacy.globalThreshold },
      defaultChannelRule: { ...DEFAULT_ALERT_CONFIG.defaultChannelRule, threshold: legacy.channelThreshold },
      defaultConversationRule: { ...DEFAULT_ALERT_CONFIG.defaultConversationRule, threshold: legacy.conversationThreshold },
    }, { blockedOrigins: origins });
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
        try {
          void alertNotifier.dispatchAlert(alert).catch(() => {});
        } catch {}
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

  const recordAlertHitSafe = event => {
    let cfg = DEFAULT_ALERT_CONFIG;
    try {
      cfg = getEffectiveAlertConfig();
    } catch (err) {
      appendSanitizedAuditLog(stateDir, 'alert_config_invalid_fallback', {
        outcome: 'fallback_default',
        detail: String(err?.message || 'Alert configuration failed validation; using default rules.'),
      });
    }
    try {
      injectionAlerts.record(event, cfg);
    } catch {
      appendSanitizedAuditLog(stateDir, 'injection_alert_store_failed', { outcome: 'write_failed' });
    }
  };

  let fenceWriteQueue = Promise.resolve();
  const extractFenceRegexList = cfgObj => {
    if (!cfgObj || typeof cfgObj !== 'object') return [];
    return [
      ...(Array.isArray(cfgObj.forbiddenPatterns) ? cfgObj.forbiddenPatterns : []),
      ...(Array.isArray(cfgObj.allowlistPatterns) ? cfgObj.allowlistPatterns : []),
      ...(Array.isArray(cfgObj.redactPatterns)
        ? cfgObj.redactPatterns.map(entry => (typeof entry === 'string' ? entry : entry?.pattern || ''))
        : []),
    ];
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
        readAlertConfig: () => {
          try {
            return { config: getEffectiveAlertConfig(), validationError: null };
          } catch {
            return readAlertConfigForConsoleSync(stateDir, {
              blockedOrigins: getEffectiveBlockedOrigins(),
              fallback: DEFAULT_ALERT_CONFIG,
              requirePrivateState,
            });
          }
        },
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
        readFenceConfig: () => readFenceConfigForConsoleSync(stateDir, { requirePrivateState }),
        writeFenceConfig: raw => {
          const run = async () => {
            const validated = validateFenceConfig(raw);
            const allPatterns = extractFenceRegexList(validated);
            if (allPatterns.length > 0) {
              let skipEngineValidation = false;
              if (validated.enabled === false) {
                try {
                  const current = readFenceConfigForConsoleSync(stateDir, { requirePrivateState });
                  const curPatterns = extractFenceRegexList(current?.config);
                  if (
                    curPatterns.length === allPatterns.length
                    && curPatterns.every((pat, idx) => pat === allPatterns[idx])
                  ) {
                    skipEngineValidation = true;
                  }
                } catch {}
              }
              if (!skipEngineValidation) {
                if (typeof validateRuleFenceRegexes !== 'function') {
                  throw Object.assign(
                    new Error('Rule-fence regex validator is unavailable because the rule-fence plugin is not active.'),
                    { status: 503 },
                  );
                }
                await validateRuleFenceRegexes(allPatterns);
              }
            }
            return writeFenceConfigSync(stateDir, validated, { requirePrivateState });
          };
          const next = fenceWriteQueue.then(run, run);
          fenceWriteQueue = next.catch(() => {});
          return next;
        },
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
        inlineModerationConfig: inlineModerationConfig ? getValidatedInlineModeration() : null,
        getInlineModerationConfig: inlineModerationConfig ? getValidatedInlineModeration : null,
        getBlockedOrigins: getEffectiveBlockedOrigins,
        getStatusMeta: () => ({
          roots: kernelControl ? kernelControl.roots().map(r => r.id) : [],
          plugins: kernelControl ? kernelControl.units().map(u => u.id) : [],
        }),
        getInjectionAlerts: () => injectionAlerts.list(),
        getAlertDeliveries: () => injectionAlerts.listDeliveries({ limit: 30 }),
        getWorkerMetrics: () => collectWorkerMetrics(workerMetricsProviders),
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

    // Re-validate inline configs now that dynamic gateway & console loopback URLs are bound.
    getValidatedInlineAlert();
    getValidatedInlineModeration();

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
          onRegisterRegexValidator: fn => {
            validateRuleFenceRegexes = typeof fn === 'function' ? fn : null;
          },
          onRegisterMetricsProvider: fn => {
            if (typeof fn === 'function') workerMetricsProviders.set('rule-fence', fn);
            else workerMetricsProviders.delete('rule-fence');
          },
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
          onRegisterMetricsProvider: fn => {
            if (typeof fn === 'function') workerMetricsProviders.set('llm-guard', fn);
            else workerMetricsProviders.delete('llm-guard');
          },
          ...(llmGuard && typeof llmGuard === 'object' ? llmGuard : {}),
          getBlockedOrigins: getEffectiveBlockedOrigins,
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
