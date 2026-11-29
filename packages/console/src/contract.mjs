// SPDX-License-Identifier: AGPL-3.0-only
import { validateContractDecl } from '@aegis-core/shared';

export const contract = validateContractDecl({
  schemaVersion: 1,
  id: 'console',
  kind: 'root-plugin',
  version: '1.0.0-alpha.0',
  executionBoundary: 'in-process-root',
  provides: ['console:loopback'],
  consumes: ['console:panel@1'],
});
