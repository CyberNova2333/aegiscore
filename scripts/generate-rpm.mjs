#!/usr/bin/env node
// SPDX-License-Identifier: AGPL-3.0-only
// Build and verify the frozen Root Plugin Manifest (rpm.json) for AegisCore.
import fs from 'node:fs/promises';
import path from 'node:path';
import { buildWorkspaceRpm, verifyWorkspaceRpm } from '@aegis-core/kernel';

const ROOT_DIR = path.resolve(import.meta.dirname, '..');

async function main() {
  const verifyOnly = process.argv.includes('--verify');
  const outIdx = process.argv.indexOf('--out');
  const outputPath = outIdx >= 0 && process.argv[outIdx + 1]
    ? path.resolve(process.argv[outIdx + 1])
    : path.join(ROOT_DIR, 'rpm.json');

  if (verifyOnly) {
    const raw = await fs.readFile(outputPath, 'utf8');
    const parsed = JSON.parse(raw);
    await verifyWorkspaceRpm(ROOT_DIR, parsed);
    console.log(JSON.stringify({
      ok: true,
      mode: 'verify',
      file: outputPath,
      manifestHash: parsed.manifestHash,
      rootPlugins: parsed.rootPlugins.map(p => p.id),
    }, null, 2));
    return;
  }

  const { rpm } = await buildWorkspaceRpm(ROOT_DIR);
  await verifyWorkspaceRpm(ROOT_DIR, rpm);
  await fs.writeFile(outputPath, JSON.stringify(rpm, null, 2) + '\n', 'utf8');
  console.log(JSON.stringify({
    ok: true,
    mode: 'generate',
    file: outputPath,
    manifestHash: rpm.manifestHash,
    rootPlugins: rpm.rootPlugins.map(p => p.id),
  }, null, 2));
}

main().catch(err => {
  console.error(err?.message || err);
  process.exitCode = 1;
});
