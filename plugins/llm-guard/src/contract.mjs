// SPDX-License-Identifier: AGPL-3.0-only
import { PLUGIN_SECRETS_SLOT, validateContractDecl } from '@aegis-core/shared';

export const contract = validateContractDecl({
  schemaVersion: 1,
  id: 'llm-guard',
  kind: 'extension-plugin',
  version: '1.0.0-alpha.0',
  executionBoundary: 'out-of-process',
  provides: ['policy:llm-guard'],
  consumes: ['content:inspect@1', 'content:stream@1', 'console:panel@1', PLUGIN_SECRETS_SLOT],
  registers: [
    { slot: 'console:panel@1', name: 'llm-guard' },
  ],
  writes: {
    hooks: [
      { slot: 'content:inspect@1', phase: 'before' },
      { slot: 'content:inspect@1', phase: 'after' },
      { slot: 'content:stream@1', phase: 'before' },
      { slot: 'content:stream@1', phase: 'after' },
    ],
    intercepts: [],
    isolateProvides: [],
  },
});
