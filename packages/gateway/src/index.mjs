// SPDX-License-Identifier: AGPL-3.0-only
// Root plugin entry for @aegis-core/gateway and public Node.js SDK exports.
import {
  PLUGIN_SECRETS_ADMIN_SERVICE,
  PLUGIN_SECRETS_SLOT,
  validateModerationConfig,
} from '@aegis-core/shared';
import { createModerationDispatchPipeline } from './pipeline.mjs';
import { createAegisHttpServer, DEFAULT_GATEWAY_PORT } from './http-server.mjs';
import { createPluginSecretsStore } from './plugin-secrets.mjs';
import { readModerationConfigSync } from './config-stores.mjs';
import { appendSanitizedAuditLog } from './host-safety.mjs';

export { contract } from './contract.mjs';
export { startAegisDaemon } from './daemon.mjs';
export { createModerationDispatchPipeline, ContentBlockedError, sanitizeRawStreamChunk } from './pipeline.mjs';
export { createAegisHttpServer, DEFAULT_GATEWAY_PORT, resolvePinnedUpstream } from './http-server.mjs';
export { outboundTlsOptions } from './outbound-tls.mjs';
export { createPluginSecretsStore } from './plugin-secrets.mjs';
export { createInjectionAlertStore } from './injection-alerts.mjs';
export { createAlertNotifier, buildSanitizedAlertEnvelope, formatAlertPayloadForTarget } from './alert-notifier.mjs';
export { createOllamaController, DEFAULT_OLLAMA_ORIGIN, OLLAMA_RECOMMENDED_MODELS } from './ollama.mjs';
export {
  moderationConfigFilePath,
  fenceConfigFilePath,
  alertConfigFilePath,
  readModerationConfigSync,
  writeModerationConfigSync,
  readFenceConfigSync,
  readFenceConfigForConsoleSync,
  writeFenceConfigSync,
  readAlertConfigSync,
  readAlertConfigForConsoleSync,
  writeAlertConfigSync,
} from './config-stores.mjs';
export {
  sha256Hex,
  assertPrivateState,
  assertPrivateFile,
  ensurePrivateDirSync,
  readBoundedPrivateJsonSync,
  atomicWritePrivateJsonSync,
  appendSanitizedAuditLog,
  readRecentAuditLogsSync,
  redactSecretsFromText,
} from './host-safety.mjs';

export const name = 'gateway';

function readActivePreviousSecret(facade, primaryKey, secretKey, expiresKey) {
  const primary = facade.getSecret(primaryKey);
  if (typeof primary !== 'string' || !primary.trim()) return null;
  const prev = facade.getSecret(secretKey);
  if (typeof prev !== 'string' || !prev) return null;
  const rawExpires = facade.getSecret(expiresKey);
  const expiresMs = typeof rawExpires === 'string' && rawExpires.trim() ? Number(rawExpires.trim()) : Number.NaN;
  if (!Number.isFinite(expiresMs) || expiresMs <= Date.now()) return null;
  return prev;
}

export async function apply(ctx, config = {}) {
  const slots = {
    contentInspect: ctx.get('content:inspect@1'),
    contentStream: ctx.get('content:stream@1'),
    policyRule: ctx.get('policy:rule@1'),
    gatewayIngress: ctx.get('gateway:ingress@1'),
    consolePanel: ctx.get('console:panel@1'),
  };

  const secretsStore = createPluginSecretsStore({
    stateDir: config.stateDir || null,
    requirePrivateState: config.requirePrivateState !== false,
    onSecretsChanged: unitId => {
      appendSanitizedAuditLog(config.stateDir, 'plugin_secret_changed', { unitId });
    },
  });

  ctx.provide(PLUGIN_SECRETS_ADMIN_SERVICE, secretsStore.adminView);
  ctx.provide(PLUGIN_SECRETS_SLOT, secretsStore.binderService);

  const dispatch = createModerationDispatchPipeline({
    slots,
    record: (event, fields) => {
      appendSanitizedAuditLog(config.stateDir, event, fields);
      config.record?.(event, fields);
    },
    onModerationAlert: config.onModerationAlert || null,
    isReady: config.isReady,
  });

  ctx.provide('gateway:dispatch', dispatch);

  const gatewaySecrets = secretsStore.bindUnit('gateway-upstream');
  const adminSecrets = secretsStore.bindUnit('gateway-admin');
  const observabilitySecrets = secretsStore.bindUnit('gateway-observability');
  let httpServer = null;
  if (config.enableHttpServer !== false) {
    httpServer = await createAegisHttpServer({
      host: config.host || '127.0.0.1',
      port: config.port !== undefined ? config.port : DEFAULT_GATEWAY_PORT,
      dispatch,
      getModerationConfig: () => {
        if (typeof config.getInlineModerationConfig === 'function') return config.getInlineModerationConfig();
        if (config.inlineModerationConfig) {
          return validateModerationConfig(config.inlineModerationConfig, {
            blockedOrigins: config.getBlockedOrigins?.() || [],
          });
        }
        return readModerationConfigSync(config.stateDir, {
          blockedOrigins: config.getBlockedOrigins?.() || [],
          requirePrivateState: config.requirePrivateState !== false,
        });
      },
      getUpstreamApiKey: () => config.upstreamApiKey || gatewaySecrets.getSecret('UPSTREAM_API_KEY') || null,
      // OTLP collector auth tokens live in the 0600 plugin-secrets vault under
      // the dedicated gateway-observability unit, never in config files.
      getObservabilitySecrets: () => observabilitySecrets,
      getGatewayApiKey: () => config.gatewayApiKey || gatewaySecrets.getSecret('GATEWAY_API_KEY') || null,
      getGatewayApiKeyPrevious: () => (
        config.gatewayApiKey
          ? null
          : readActivePreviousSecret(
              gatewaySecrets,
              'GATEWAY_API_KEY',
              'GATEWAY_API_KEY_PREVIOUS',
              'GATEWAY_API_KEY_PREVIOUS_EXPIRES_AT',
            )
      ),
      getGatewayAdminApiKey: () => config.gatewayAdminApiKey || adminSecrets.getSecret('GATEWAY_ADMIN_API_KEY') || null,
      getGatewayAdminApiKeyPrevious: () => (
        config.gatewayAdminApiKey
          ? null
          : readActivePreviousSecret(
              adminSecrets,
              'GATEWAY_ADMIN_API_KEY',
              'GATEWAY_ADMIN_API_KEY_PREVIOUS',
              'GATEWAY_ADMIN_API_KEY_PREVIOUS_EXPIRES_AT',
            )
      ),
      allowUnauthenticatedLoopback: config.allowUnauthenticatedLoopback === true,
      maxInFlightRequests: config.maxInFlightRequests,
      isReady: config.isReady,
      getBlockedOrigins: () => config.getBlockedOrigins?.() || [],
      getStatusMeta: () => config.getStatusMeta?.() || {},
      getInjectionAlerts: () => config.getInjectionAlerts?.() || { activeCount: 0, items: [] },
      getAlertDeliveries: () => config.getAlertDeliveries?.() || [],
      getWorkerMetrics: () => config.getWorkerMetrics?.() || {},
    });
  }

  ctx.effect(() => async () => {
    dispatch.abortAll();
    if (httpServer) await httpServer.close();
  }, 'gateway:close');

  ctx.provide('gateway:server', httpServer);
  ctx.provide('gateway:platform', Object.freeze({
    dispatch,
    server: httpServer,
    secretsStore,
  }));
}
