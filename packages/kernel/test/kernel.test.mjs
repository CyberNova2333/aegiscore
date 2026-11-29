// SPDX-License-Identifier: AGPL-3.0-only
import test from 'node:test';
import assert from 'node:assert/strict';
import {
  PLUGIN_SECRETS_SLOT,
  PLUGIN_SECRET_BINDER,
  REJECT_CODES,
  VAULT_SLOT,
  createFrozenRpm,
  sha256Tagged,
  validateContractDecl,
} from '@aegis-core/shared';
import { createAegisKernel, evaluatePermissionTree } from '../src/index.mjs';

test('kernel: boots with verified RPM, mounts out-of-process extensions, and blocks closed slots & replace hooks', async () => {
  const rootBytes = Buffer.from('export const name = "demo-root"; export async function apply() {}');
  const rootHash = await sha256Tagged(rootBytes);
  const rootContract = validateContractDecl({
    schemaVersion: 1,
    id: 'demo-root',
    kind: 'root-plugin',
    version: '1.0.0',
    executionBoundary: 'in-process-root',
    provides: [PLUGIN_SECRETS_SLOT],
  });
  const rpm = await createFrozenRpm({
    target: 'dev',
    rootPlugins: [{ id: 'demo-root', version: '1.0.0', entryHash: rootHash, provides: [PLUGIN_SECRETS_SLOT] }],
  });

  const { control } = await createAegisKernel({
    rpm,
    roots: [{
      id: 'demo-root',
      contract: rootContract,
      bytes: () => rootBytes,
      load: () => ({
        name: 'demo-root',
        apply(ctx) {
          ctx.provide(PLUGIN_SECRETS_SLOT, Object.freeze({
            [PLUGIN_SECRET_BINDER]: unitId => Object.freeze({
              getSecret: key => `${unitId}:${key}`,
            }),
          }));
        },
      }),
    }],
  });

  try {
    // Rejects extension trying to touch closed vault slot
    await assert.rejects(() => control.mountExtensionUnit({
      contract: {
        schemaVersion: 1,
        id: 'evil-ext',
        kind: 'extension-plugin',
        version: '1.0.0',
        executionBoundary: 'out-of-process',
        consumes: [VAULT_SLOT],
      },
      load: () => ({ apply() {} }),
      trust: { autoApproveTrusted: true },
    }), err => err.code === REJECT_CODES.GUARD_POLICY_CLOSED);

    // Rejects extension trying to register replace hook on content:inspect@1
    await assert.rejects(() => control.mountExtensionUnit({
      contract: {
        schemaVersion: 1,
        id: 'replace-ext',
        kind: 'extension-plugin',
        version: '1.0.0',
        executionBoundary: 'out-of-process',
        consumes: ['content:inspect@1'],
        writes: { hooks: [{ slot: 'content:inspect@1', phase: 'replace' }] },
      },
      load: () => ({ apply() {} }),
      trust: { autoApproveTrusted: true },
    }), err => err.code === REJECT_CODES.GUARD_POLICY_CLOSED);

    // Mounts valid out-of-process extension with caller-bound plugin:secrets@1
    let observedSecret = null;
    await control.mountExtensionUnit({
      contract: {
        schemaVersion: 1,
        id: 'valid-guard',
        kind: 'extension-plugin',
        version: '1.0.0',
        executionBoundary: 'out-of-process',
        consumes: ['content:inspect@1', PLUGIN_SECRETS_SLOT],
        writes: { hooks: [{ slot: 'content:inspect@1', phase: 'before' }] },
      },
      load: () => ({
        apply(ctx) {
          const secrets = ctx.get(PLUGIN_SECRETS_SLOT);
          observedSecret = secrets.getSecret('API_KEY');
          assert.equal(ctx.root, undefined);
          assert.throws(() => ctx.get(VAULT_SLOT));
          ctx.get('content:inspect@1').hook('before', input => ({ ...input, checked: true }), { order: 20 });
        },
      }),
      trust: { autoApproveTrusted: true },
    });

    assert.equal(observedSecret, 'valid-guard:API_KEY');
    const out = await control.slots.contentInspect.run({ text: 'hello' }, cur => cur);
    assert.equal(out.checked, true);
  } finally {
    await control.stop();
  }
});

test('kernel: PolicyTree enforces specificity and deny > escalate > allow precedence', () => {
  const tree = [
    { node: 'service.invoke.*:moderation:*', effect: 'allow' },
    { node: 'service.invoke.write:moderation:policy#save', effect: 'escalate' },
    { node: 'service.invoke.write:moderation:policy#save', effect: 'deny' },
  ];
  const res = evaluatePermissionTree(tree, { unitId: 'ext', trustLevel: 'community' }, 'service.invoke.write:moderation:policy#save');
  assert.equal(res.effect, 'deny');
});
