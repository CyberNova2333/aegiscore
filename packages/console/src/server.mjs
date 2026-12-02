// SPDX-License-Identifier: AGPL-3.0-only
// Orchestrates the Single-Origin loopback console server (default 127.0.0.1:18897).
import crypto from 'node:crypto';
import path from 'node:path';
import { isLoopbackHost } from '@aegis-core/shared';
import { validatePrivateStateDir } from './http-security.mjs';
import { createConsoleSessionBroker } from './session-broker.mjs';
import { createControlChannel } from './control-channel.mjs';
import { createConsolePanelCollector } from './panel-registry.mjs';
import { createUnifiedConsoleServer } from './unified-server.mjs';
import { detectHostPasskeySupport, readWebUiAuthSync } from './webui-auth.mjs';

export const DEFAULT_CONSOLE_PORT = 18897;

export async function startUnifiedConsole({
  stateDir,
  host = '127.0.0.1',
  consolePort,
  port,
  requirePrivateState = true,
  pollIntervalMs = 5000,
  enableControlSocket = true,
  controlSocketPath = null,
  controlChannel: externalChannel = null,
  panelSlot = null,
  staticPanels = [],
  passkeyDetector = detectHostPasskeySupport,
  getKernelSummary,
  getInjectionAlerts,
  getAlertDeliveries,
  readAlertConfig,
  writeAlertConfig,
  sendTestAlert,
  getRecentAuditLogs,
  getPluginSecretsAdmin,
  getDispatch,
  getGatewayServer,
  readModerationConfig,
  writeModerationConfig,
  readFenceConfig,
  writeFenceConfig,
  appendAuditLog,
  ollamaController = null,
  previewAutoSession = false,
} = {}) {
  if (!isLoopbackHost(host)) {
    throw new Error('AegisCore Console must bind strictly to a loopback interface (127.0.0.1, localhost, or ::1).');
  }
  const listenPort = consolePort !== undefined ? consolePort : (port !== undefined ? port : DEFAULT_CONSOLE_PORT);
  const resolvedState = stateDir ? validatePrivateStateDir(stateDir, requirePrivateState) : null;

  const ownsChannel = !externalChannel;
  const controlChannel = externalChannel ?? createControlChannel({
    socketPath: enableControlSocket && resolvedState ? (controlSocketPath || path.join(resolvedState, 'control.sock')) : null,
  });
  const panelCollector = createConsolePanelCollector({ panelSlot, staticPanels });

  let consoleServer = null;
  let lastSnapshot = null;
  let lastDigest = '';

  const broker = createConsoleSessionBroker({
    allowPreviewSession: previewAutoSession === true,
    onSessionsRevoked({ sids, all }) {
      if (all) consoleServer?.dropStreamsForSids([], true);
      else if (sids?.length) consoleServer?.dropStreamsForSids(sids, false);
    },
  });

  const loadCurrentAuthRecord = () => readWebUiAuthSync(resolvedState, { passkeyDetector, requirePrivateState });

  async function refreshSnapshot({ force = false, broadcast = true } = {}) {
    const snap = { status: 'ok' };
    const panels = await panelCollector.collectAll({ originRole: 'unified' });
    const digest = crypto.createHash('sha256').update(JSON.stringify({
      panels: panels.map(p => ({ ...p, updatedAt: undefined })),
      alerts: getInjectionAlerts?.()?.activeCount || 0,
      total: getDispatch?.()?.getTelemetry?.()?.totalRequests || 0,
    })).digest('hex');
    lastSnapshot = snap;
    if (broadcast && (force || digest !== lastDigest)) {
      lastDigest = digest;
      consoleServer?.broadcastSnapshot(snap, panels, loadCurrentAuthRecord());
    }
    return snap;
  }

  let startedSocket = false;
  if (enableControlSocket && resolvedState && !controlChannel.getSocketPath?.()) {
    const bound = await controlChannel.startSocketServer(controlSocketPath || path.join(resolvedState, 'control.sock')).catch(() => null);
    startedSocket = Boolean(bound);
  }

  const unsubChannel = controlChannel.subscribe(event => {
    consoleServer?.broadcastChannelEvent(event, loadCurrentAuthRecord());
  });

  try {
    consoleServer = await createUnifiedConsoleServer({
      host,
      port: listenPort,
      stateDir: resolvedState,
      requirePrivateState,
      broker,
      controlChannel,
      panelCollector,
      loadCurrentAuthRecord,
      refreshSnapshot,
      getLastSnapshot: () => lastSnapshot,
      getKernelSummary,
      getInjectionAlerts,
      getAlertDeliveries,
      readAlertConfig,
      writeAlertConfig,
      sendTestAlert,
      getRecentAuditLogs,
      getRecentChannelEvents: () => controlChannel.recent(),
      getPluginSecretsAdmin,
      getDispatch,
      getGatewayServer,
      readModerationConfig,
      writeModerationConfig,
      readFenceConfig,
      writeFenceConfig,
      appendAuditLog,
      ollamaController,
      previewAutoSession: previewAutoSession === true,
    });
  } catch (err) {
    unsubChannel();
    broker.clearAll();
    if (ownsChannel || startedSocket) {
      await controlChannel.close().catch(() => {});
    }
    throw err;
  }

  const pollTimer = pollIntervalMs > 0
    ? setInterval(() => { void refreshSnapshot({ force: false, broadcast: true }).catch(() => {}); }, pollIntervalMs)
    : null;
  pollTimer?.unref?.();

  return Object.freeze({
    url: consoleServer.url,
    port: consoleServer.port,
    host,
    controlChannel,
    panelCollector,
    close: async () => {
      if (pollTimer) clearInterval(pollTimer);
      unsubChannel();
      broker.clearAll();
      await consoleServer.close();
      if (ownsChannel || startedSocket) await controlChannel.close();
    },
  });
}
