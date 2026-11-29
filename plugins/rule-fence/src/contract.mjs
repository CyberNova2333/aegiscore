// SPDX-License-Identifier: AGPL-3.0-only
import { validateContractDecl } from '@aegis-core/shared';

export const contract = validateContractDecl({
  schemaVersion: 1,
  id: 'rule-fence',
  kind: 'extension-plugin',
  version: '1.0.0-alpha.0',
  executionBoundary: 'out-of-process',
  provides: ['policy:rule-fence'],
  consumes: ['content:inspect@1', 'content:stream@1', 'console:panel@1'],
  registers: [
    { slot: 'console:panel@1', name: 'rule-fence' },
  ],
  writes: {
    hooks: [
      { slot: 'content:inspect@1', phase: 'before' },
      { slot: 'content:inspect@1', phase: 'after' },
      { slot: 'content:stream@1', phase: 'after' },
    ],
    intercepts: [],
    isolateProvides: [],
  },
});
