// SPDX-License-Identifier: AGPL-3.0-only
import path from 'node:path';
import { startUnifiedConsole } from './server.mjs';
import { createControlChannel } from './control-channel.mjs';
import { createConsolePanelCollector } from './panel-registry.mjs';

export { contract } from './contract.mjs';
export { createControlChannel } from './control-channel.mjs';
export { createConsolePanelCollector } from './panel-registry.mjs';
export { createConsoleSessionBroker } from './session-broker.mjs';
export { DEFAULT_CONSOLE_PORT, startUnifiedConsole } from './server.mjs';
export {
  hashStrongPassword,
  hashStrongPasswordAsync,
  issueSetupTicketSync,
  readWebUiAuthSync,
  revokePasskeySync,
  setStrongPasswordAsync,
  setStrongPasswordSync,
  validateStrongPassword,
  verifyStrongPassword,
  verifyStrongPasswordAsync,
  publicWebUiAuthSummary,
} from './webui-auth.mjs';

export const name = 'console';

export async function apply(ctx, config = {}) {
  const panelSlot = ctx.get('console:panel@1');
  const defaultSocketPath = config.enableControlSocket !== false && config.stateDir
    ? (config.controlSocketPath || path.join(config.stateDir, 'control.sock'))
    : null;
  const controlChannel = config.controlChannel ?? createControlChannel({ socketPath: defaultSocketPath });
  const panelCollector = createConsolePanelCollector({ panelSlot, staticPanels: config.staticPanels ?? [] });

  let instance = null;
  if (config.enabled === true) {
    instance = await startUnifiedConsole({
      ...config,
      panelSlot,
      controlChannel,
    });
  } else if (!config.controlChannel && defaultSocketPath) {
    await controlChannel.startSocketServer(defaultSocketPath).catch(() => null);
  }

  ctx.effect(() => async () => {
    if (instance) await instance.close();
    if (!config.controlChannel) await controlChannel.close();
  }, 'console:close');

  ctx.provide('console:loopback', Object.freeze({
    status: instance ? 'listening' : 'standby',
    url: instance?.url ?? null,
    port: instance?.port ?? null,
    controlChannel,
    panelCollector,
    publishEvent: event => controlChannel.publish(event),
    close: async () => {
      if (instance) await instance.close();
      else if (!config.controlChannel) await controlChannel.close();
    },
  }));
}
