// SPDX-License-Identifier: AGPL-3.0-only
import assert from 'node:assert/strict';
import test from 'node:test';
import { assertSafeIntegrationOrigin, isBlockedResolvedTarget } from '../src/network-policy.mjs';

test('blockedOrigins compares NAT64 and 6to4 aliases in either direction', () => {
  const hosts = ['10.20.30.40', '::ffff:a14:1e28', '64:ff9b::a14:1e28', '2002:a14:1e28::1'];
  const origin = host => `https://${host.includes(':') ? `[${host}]` : host}:18800`;
  for (const blocked of hosts) {
    for (const target of hosts) {
      assert.equal(isBlockedResolvedTarget({ protocol: 'https:', address: target, port: 18800, blockedOrigins: [origin(blocked)] }), true, `${target} aliases ${blocked}`);
      assert.throws(() => assertSafeIntegrationOrigin(origin(target), { allowPrivateNetwork: true, blockedOrigins: [origin(blocked)] }), /blockedOrigins/);
      assert.equal(isBlockedResolvedTarget({ protocol: 'https:', address: target, port: 18801, blockedOrigins: [origin(blocked)] }), false);
    }
  }
  assert.equal(isBlockedResolvedTarget({ protocol: 'https:', address: '64:ff9b::a14:1e29', port: 18800, blockedOrigins: [origin(hosts[0])] }), false);
  assert.equal(isBlockedResolvedTarget({ protocol: 'http:', address: hosts[0], port: 18800, blockedOrigins: [origin(hosts[0])] }), false);
});
