// SPDX-License-Identifier: AGPL-3.0-only
import {
  PLUGIN_SECRETS_ADMIN_SERVICE,
  PLUGIN_SECRETS_SLOT,
  validateContractDecl,
} from '@aegis-core/shared';

export const contract = validateContractDecl({
  schemaVersion: 1,
  id: 'gateway',
  kind: 'root-plugin',
  version: '1.0.0-alpha.0',
  executionBoundary: 'in-process-root',
  provides: [
    'gateway:dispatch',
    'gateway:server',
    'gateway:platform',
    PLUGIN_SECRETS_ADMIN_SERVICE,
    PLUGIN_SECRETS_SLOT,
  ],
  consumes: ['content:inspect@1', 'content:stream@1', 'policy:rule@1', 'gateway:ingress@1', 'console:panel@1'],
});
