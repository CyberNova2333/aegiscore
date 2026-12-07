// SPDX-License-Identifier: AGPL-3.0-only
import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import path from 'node:path';
import test from 'node:test';
import { promisify } from 'node:util';

const execFileAsync = promisify(execFile);
const ROOT_DIR = path.resolve(import.meta.dirname, '../..');
const BENCH_PATH = path.join(ROOT_DIR, 'scripts', 'bench-gateway.mjs');

test('bench-gateway runs concurrent inspect and stream benchmark cleanly', { timeout: 25_000 }, async () => {
  const { stdout } = await execFileAsync(
    process.execPath,
    [BENCH_PATH, '--requests', '8', '--concurrency', '4', '--stream-requests', '4', '--json'],
    { encoding: 'utf8', cwd: ROOT_DIR },
  );
  const report = JSON.parse(stdout);
  assert.equal(report.ok, true);
  assert.equal(report.inspect.completed, 8);
  assert.equal(report.inspect.errors, 0);
  assert.equal(report.stream.completed, 4);
  assert.equal(report.stream.errors, 0);
  assert.equal(report.workers['rule-fence']?.running, true);
  assert.equal(report.workers['llm-guard']?.running, true);
});
