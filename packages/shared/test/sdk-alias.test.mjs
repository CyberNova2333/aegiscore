// SPDX-License-Identifier: AGPL-3.0-only
import test from 'node:test';
import assert from 'node:assert/strict';
import * as publicSdk from '@aegis/shared';
import * as internalSdk from '@aegis-core/shared';
import * as publicEvents from '@aegis/shared/stream-events';
import * as internalEvents from '@aegis-core/shared/stream-events';

test('public plugin SDK aliases the same module identities and validation state', () => {
  assert.deepEqual(Object.keys(publicSdk), Object.keys(internalSdk));
  for (const key of Object.keys(publicSdk)) assert.equal(publicSdk[key], internalSdk[key], key);
  for (const key of Object.keys(publicEvents)) assert.equal(publicEvents[key], internalEvents[key], key);
  const config = publicSdk.validateFenceConfig({});
  assert.equal(internalSdk.isValidatedFenceConfig(config), true);
  assert.equal(Symbol.keyFor(publicSdk.PLUGIN_SECRET_BINDER), 'aegis.plugin.secrets.binder');
});
