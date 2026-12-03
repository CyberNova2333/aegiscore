// SPDX-License-Identifier: AGPL-3.0-only
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { REJECT_CODES, sha256Tagged } from '@aegis-core/shared';
import { buildWorkspaceRpm, loadWorkspaceRootRefs, verifyWorkspaceRpm } from '../src/rpm-builder.mjs';

test('frozen RPM covers nested source files, their names and executable contracts', async t => {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), 'aegis-rpm-tree-'));
  t.after(() => fs.rm(root, { recursive: true, force: true }));
  await fs.mkdir(path.join(root, 'src/security'), { recursive: true });
  const specs = [{ id: 'test-root', entryPath: 'src/index.mjs', contractPath: 'src/contract.mjs' }];
  const contract = 'export const contract = ' + JSON.stringify({
    schemaVersion: 1, id: 'test-root', kind: 'root-plugin', version: '1.0.0',
    executionBoundary: 'in-process-root', provides: [],
  }) + ';\n';
  await fs.writeFile(path.join(root, 'src/contract.mjs'), contract);
  await fs.writeFile(path.join(root, 'src/index.mjs'), 'export async function apply() {}\n');
  await fs.writeFile(path.join(root, 'src/security/check.mjs'), 'export const enforce = true;\n');
  const { rpm } = await buildWorkspaceRpm(root, { specs });
  assert.equal(await verifyWorkspaceRpm(root, rpm, { specs }), true);
  const [ref] = await loadWorkspaceRootRefs(root, { specs });
  assert.equal(await sha256Tagged(await ref.bytes()), rpm.rootPlugins[0].entryHash, 'boot verifies the same full source inventory');
  assert.equal((await buildWorkspaceRpm(root, { specs })).rpm.manifestHash, rpm.manifestHash);

  const rejected = () => assert.rejects(verifyWorkspaceRpm(root, rpm, { specs }), err => err.code === REJECT_CODES.GUARD_ROOT_HASH_MISMATCH);
  await fs.writeFile(path.join(root, 'src/security/check.mjs'), 'export const enforce = false;\n');
  await rejected();
  await fs.writeFile(path.join(root, 'src/security/check.mjs'), 'export const enforce = true;\n');
  await fs.rename(path.join(root, 'src/security/check.mjs'), path.join(root, 'src/security/renamed.mjs'));
  await rejected();
  await fs.rename(path.join(root, 'src/security/renamed.mjs'), path.join(root, 'src/security/check.mjs'));
  await fs.writeFile(path.join(root, 'src/added.mjs'), 'export const extra = 1;');
  await rejected();
  await fs.unlink(path.join(root, 'src/added.mjs'));
  await fs.writeFile(path.join(root, 'src/contract.mjs'), contract + 'throw new Error("must not execute changed contract");\n');
  await rejected();
});
