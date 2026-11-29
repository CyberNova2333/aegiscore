// SPDX-License-Identifier: AGPL-3.0-only
// Unified daemon launcher: verifies frozen RPM, boots Cordis 4 kernel, mounts out-of-process rule-fence & llm-guard plugins.
import fs from 'node:fs/promises';
import { constants } from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { PLUGIN_SECRETS_ADMIN_SERVICE, validateModerationConfig } from '@aegis-core/shared';
import {
  buildWorkspaceRpm,
  createAegisKernel,
  loadWorkspaceRootRefs,
  verifyWorkspaceRpm,
} from '@aegis-core/kernel';
import { createInjectionAlertStore } from './injection-alerts.mjs';
import { createOllamaController } from './ollama.mjs';
import { readFenceConfigSync, readModerationConfigSync, writeFenceConfigSync, writeModerationConfigSync } from './config-stores.mjs';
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
  upstreamApiKey = null,
  inlineModerationConfig = null,
  inlineFenceConfig = null,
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
  const injectionAlerts = createInjectionAlertStore({ stateDir, requirePrivateState });

  let kernelControl = null;
  let gatewayServerUrl = null;
  let consoleServerUrl = null;

  const getEffectiveBlockedOrigins = () => [
    ...new Set([
      gatewayServerUrl,
      consoleServerUrl,
      ...(Array.isArray(blockedOrigins) ? blockedOrigins : []),
    ].filter(Boolean)),
  ];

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
        upstreamApiKey,
        inlineModerationConfig: inlineModerationConfig ? validateModerationConfig(inlineModerationConfig, { blockedOrigins }) : null,
        getBlockedOrigins: getEffectiveBlockedOrigins,
        getStatusMeta: () => ({
          roots: kernelControl ? kernelControl.roots().map(r => r.id) : [],
          plugins: kernelControl ? kernelControl.units().map(u => u.id) : [],
        }),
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
    const gwServer = control.getService('gateway:server');
    const consoleSvc = control.getService('console:loopback');
    gatewayServerUrl = gwServer?.url || null;
    consoleServerUrl = consoleSvc?.url || null;

    const recordInjectionSafe = (event, limits) => {
      try { injectionAlerts.record(event, limits); }
      catch { appendSanitizedAuditLog(stateDir, 'injection_alert_store_failed', { outcome: 'write_failed' }); }
    };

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

  return Object.freeze({
    control,
    dispatch: control.getService('gateway:dispatch'),
    gatewayServer: control.getService('gateway:server'),
    consoleService: control.getService('console:loopback'),
    injectionAlerts,
    ollamaController,
    stop: async () => {
      try { await control.stop(); }
      finally { injectionAlerts.close(); }
    },
  });
}
