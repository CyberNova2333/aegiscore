// SPDX-License-Identifier: AGPL-3.0-only
// Offline zero-CDN asset builder for @aegis-core/console.
import fs from 'node:fs/promises';
import path from 'node:path';
import esbuild from 'esbuild';

const PKG_ROOT = path.resolve(import.meta.dirname, '..');
const REPO_ROOT = path.resolve(PKG_ROOT, '..', '..');
const WEB_DIR = path.join(PKG_ROOT, 'web');
const DIST_DIR = path.join(PKG_ROOT, 'dist');

async function build() {
  await fs.mkdir(DIST_DIR, { recursive: true });
  await Promise.all([
    esbuild.build({
      entryPoints: [path.join(WEB_DIR, 'console', 'main.mjs')],
      absWorkingDir: REPO_ROOT,
      bundle: true,
      format: 'iife',
      platform: 'browser',
      target: ['es2022'],
      minify: false,
      legalComments: 'none',
      outfile: path.join(DIST_DIR, 'console.js'),
    }),
    esbuild.build({
      entryPoints: [path.join(WEB_DIR, 'console', 'console.css')],
      absWorkingDir: REPO_ROOT,
      bundle: true,
      minify: false,
      outfile: path.join(DIST_DIR, 'console.css'),
    }),
  ]);
  const built = await fs.readdir(DIST_DIR);
  console.log(`Built @aegis-core/console offline assets: ${built.sort().join(', ')}`);
}

build().catch(err => {
  console.error(err);
  process.exitCode = 1;
});
