// SPDX-License-Identifier: AGPL-3.0-only
import fs from 'node:fs/promises';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import {
  REJECT_CODES,
  computeManifestHash,
  createFrozenRpm,
  isRpmShape,
  sha256Tagged,
  validateContractDecl,
} from '@aegis-core/shared';
import { StartupRejectedError } from './boot.mjs';

export const DEFAULT_ROOT_PLUGIN_SPECS = Object.freeze([
  Object.freeze({
    id: 'gateway',
    contractPath: 'packages/gateway/src/contract.mjs',
    entryPath: 'packages/gateway/src/index.mjs',
  }),
  Object.freeze({
    id: 'console',
    contractPath: 'packages/console/src/contract.mjs',
    entryPath: 'packages/console/src/index.mjs',
  }),
]);

// The executable unit is the complete source tree, not the entry facade alone.
// Paths and content digests are serialized together so renames/additions/deletions
// change the same entryHash checked by both workspace verification and boot.
async function readRootSourceManifest(rootDir, spec) {
  const sourceRoot = path.resolve(rootDir, spec.sourcePath || path.dirname(spec.entryPath));
  const files = new Set();
  const visit = async dir => {
    const stat = await fs.lstat(dir);
    if (!stat.isDirectory() || stat.isSymbolicLink()) {
      throw new Error('Root plugin source directory must not be a symbolic link.');
    }
    const entries = await fs.readdir(dir, { withFileTypes: true });
    for (const entry of entries) {
      const abs = path.join(dir, entry.name);
      if (entry.isSymbolicLink()) throw new Error('Root plugin source must not contain symbolic links.');
      if (entry.isDirectory()) await visit(abs);
      else if (entry.isFile()) files.add(abs);
      else throw new Error('Root plugin source must contain only regular files and directories.');
    }
  };
  await visit(sourceRoot);
  files.add(path.resolve(rootDir, spec.contractPath));
  files.add(path.resolve(rootDir, spec.entryPath));
  const manifest = [];
  const orderedFiles = [...files].map(file => [path.relative(rootDir, file).split(path.sep).join('/'), file])
    .sort(([a], [b]) => a < b ? -1 : a > b ? 1 : 0);
  for (const [relativePath, file] of orderedFiles) {
    const stat = await fs.lstat(file);
    if (!stat.isFile() || stat.isSymbolicLink()) throw new Error('Root plugin source must be a regular file.');
    manifest.push([relativePath, await sha256Tagged(await fs.readFile(file))]);
  }
  return Buffer.from(JSON.stringify({ format: 'aegis-root-source-v1', files: manifest }), 'utf8');
}

export async function buildWorkspaceRpm(
  rootDir,
  { specs = DEFAULT_ROOT_PLUGIN_SPECS, target = 'runtime' } = {},
) {
  const resolvedRoot = path.resolve(rootDir);
  const rootPlugins = [];
  const entries = [];

  for (const spec of specs) {
    const absContract = path.join(resolvedRoot, spec.contractPath);
    const absEntry = path.join(resolvedRoot, spec.entryPath);
    const contractMod = await import(pathToFileURL(absContract).href);
    const contract = validateContractDecl(contractMod.contract);
    if (contract.id !== spec.id || contract.kind !== 'root-plugin') {
      throw new StartupRejectedError(REJECT_CODES.GUARD_CONTRACT_MISMATCH, spec.id);
    }
    const bytes = await readRootSourceManifest(resolvedRoot, spec);
    const entryHash = await sha256Tagged(bytes);
    rootPlugins.push({
      id: contract.id,
      version: contract.version,
      entryHash,
      provides: [...contract.provides],
    });
    entries.push({
      id: contract.id,
      contract,
      entryPath: spec.entryPath,
      absEntry,
      entryHash,
    });
  }

  const rpm = await createFrozenRpm({ target, rootPlugins });
  return { rpm, entries };
}

export async function verifyWorkspaceRpm(
  rootDir,
  rpm,
  { specs = DEFAULT_ROOT_PLUGIN_SPECS } = {},
) {
  if (!isRpmShape(rpm)) {
    throw new StartupRejectedError(REJECT_CODES.GUARD_RPM_INVALID_SHAPE, 'rpm');
  }
  const expectedHash = await computeManifestHash(rpm);
  if (expectedHash !== rpm.manifestHash) {
    throw new StartupRejectedError(REJECT_CODES.GUARD_RPM_HASH_MISMATCH, 'rpm');
  }

  const resolvedRoot = path.resolve(rootDir);
  const specMap = new Map(specs.map(spec => [spec.id, spec]));
  if (specMap.size !== rpm.rootPlugins.length) {
    throw new StartupRejectedError(REJECT_CODES.GUARD_ROOT_ENTRY_MISMATCH, 'rpm', 'Root plugin inventory size mismatch.');
  }

  for (const entry of rpm.rootPlugins) {
    const spec = specMap.get(entry.id);
    if (!spec) {
      throw new StartupRejectedError(REJECT_CODES.GUARD_ROOT_ENTRY_MISMATCH, entry.id);
    }
    const absContract = path.join(resolvedRoot, spec.contractPath);
    // Verify every source file before evaluating even the contract module.
    const actualHash = await sha256Tagged(await readRootSourceManifest(resolvedRoot, spec));
    if (actualHash !== entry.entryHash) {
      throw new StartupRejectedError(REJECT_CODES.GUARD_ROOT_HASH_MISMATCH, entry.id);
    }
    const contractMod = await import(pathToFileURL(absContract).href);
    const contract = validateContractDecl(contractMod.contract);
    const sameProvides = Array.isArray(entry.provides)
      && contract.provides.length === entry.provides.length
      && [...contract.provides].sort().every((val, idx) => val === [...entry.provides].sort()[idx]);
    if (
      contract.id !== entry.id
      || contract.version !== entry.version
      || contract.kind !== 'root-plugin'
      || !sameProvides
    ) {
      throw new StartupRejectedError(REJECT_CODES.GUARD_CONTRACT_MISMATCH, entry.id);
    }
  }
  return true;
}

export async function loadWorkspaceRootRefs(
  rootDir,
  { specs = DEFAULT_ROOT_PLUGIN_SPECS, configs = {} } = {},
) {
  const resolvedRoot = path.resolve(rootDir);
  const refs = [];
  for (const spec of specs) {
    const absContract = path.join(resolvedRoot, spec.contractPath);
    const absEntry = path.join(resolvedRoot, spec.entryPath);
    const contractMod = await import(pathToFileURL(absContract).href);
    const contract = validateContractDecl(contractMod.contract);
    refs.push({
      id: contract.id,
      contract,
      config: configs[contract.id],
      bytes: () => readRootSourceManifest(resolvedRoot, spec),
      load: () => import(pathToFileURL(absEntry).href),
    });
  }
  return refs;
}
