// SPDX-License-Identifier: AGPL-3.0-only
import assert from 'node:assert/strict';
import { execFile, execFileSync, spawnSync } from 'node:child_process';
import { promisify } from 'node:util';
const execFileAsync = promisify(execFile);
import { generateKeyPairSync } from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { setStrongPasswordSync } from '@aegis-core/console';
import { enrollPasskeySync } from '@aegis-core/console/webui-auth';
import { appendSanitizedAuditLog, startAegisDaemon, writeFenceConfigSync } from '@aegis-core/gateway';

const ROOT_DIR = path.resolve(import.meta.dirname, '../..');
const CLI_PATH = path.join(ROOT_DIR, 'scripts', 'aegis-cli.mjs');

function makeTempStateDir(prefix = 'aegis-cli-test-') {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  if (process.platform !== 'win32') fs.chmodSync(dir, 0o700);
  return dir;
}

function runCli(args, { cwd = ROOT_DIR, env = null, input = undefined } = {}) {
  const res = spawnSync(process.execPath, [CLI_PATH, ...args], {
    cwd,
    encoding: 'utf8',
    input,
    env: env || process.env,
    timeout: 15000,
  });
  return res;
}

test('aegis-cli help documents management subcommands and runs doctor cleanly from /tmp', () => {
  const helpOut = execFileSync(process.execPath, [CLI_PATH, '--help'], { encoding: 'utf8' });
  for (const needle of ['doctor', 'status', 'metrics', 'alerts', 'inspect', 'secrets', 'config', 'auth', 'AEGIS_PYTHON_PATH', '/v1/metrics']) {
    assert.match(helpOut, new RegExp(needle.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')));
  }

  const stateDir = makeTempStateDir('aegis-doctor-');
  try {
    // Run from /tmp to guarantee zero CWD reliance
    const res = runCli(['--json', 'doctor', '--state-dir', stateDir], { cwd: os.tmpdir() });
    assert.equal(res.status, 0, res.stderr || res.stdout);
    const parsed = JSON.parse(res.stdout);
    assert.equal(parsed.ok, true);
    const byId = Object.fromEntries(parsed.checks.map(c => [c.id, c]));
    assert.equal(byId.node_tls_pqc.status, 'pass');
    assert.equal(byId.node_mldsa65.status, 'pass');
    assert.equal(byId.console_bundle.status, 'pass');
    assert.equal(byId.state_dir.status, 'pass');
  } finally {
    fs.rmSync(stateDir, { recursive: true, force: true });
  }
});

test('aegis-cli secrets, config, and auth subcommands manage private state without leaking secrets', async () => {
  const stateDir = makeTempStateDir('aegis-mgmt-');
  try {
    // 1. Rotate gateway and admin keys (no plaintext in default JSON output)
    const rotGw = JSON.parse(execFileSync(process.execPath, [CLI_PATH, 'secrets', 'rotate', '--target', 'gateway', '--state-dir', stateDir], { encoding: 'utf8' }));
    assert.equal(rotGw.ok, true);
    assert.equal(rotGw.secretRedacted, true);
    assert.equal(rotGw.secret, undefined);

    const rotAdm = JSON.parse(execFileSync(process.execPath, [CLI_PATH, 'secrets', 'rotate', '--target', 'admin', '--print-once', '--state-dir', stateDir], { encoding: 'utf8' }));
    assert.equal(rotAdm.ok, true);
    assert.equal(typeof rotAdm.secret, 'string');
    assert.ok(rotAdm.secret.length >= 32);

    // 2. Dry-run set and real set via stdin, plus list & delete
    const drySet = JSON.parse(execFileSync(process.execPath, [CLI_PATH, 'secrets', 'set', '--unit', 'gateway-upstream', '--key', 'UPSTREAM_API_KEY', '--value-stdin', '--dry-run', '--state-dir', stateDir], {
      encoding: 'utf8',
      input: 'sk-test-secret-do-not-leak\n',
    }));
    assert.equal(drySet.dryRun, true);

    const realSet = JSON.parse(execFileSync(process.execPath, [CLI_PATH, 'secrets', 'set', '--unit', 'gateway-upstream', '--key', 'UPSTREAM_API_KEY', '--value-stdin', '--state-dir', stateDir], {
      encoding: 'utf8',
      input: 'sk-test-secret-do-not-leak\n',
    }));
    assert.equal(realSet.dryRun, false);
    assert.ok(realSet.meta.keys.includes('UPSTREAM_API_KEY'));
    assert.ok(realSet.meta.keys.includes('GATEWAY_API_KEY'));

    const listed = execFileSync(process.execPath, [CLI_PATH, 'secrets', 'list', '--state-dir', stateDir], { encoding: 'utf8' });
    assert.equal(listed.includes('sk-test-secret-do-not-leak'), false);
    assert.equal(listed.includes(rotAdm.secret), false);

    // 3. Config validate & show
    writeFenceConfigSync(stateDir, { enabled: true, streaming: { holdbackChars: 120 } }, { requirePrivateState: true });
    const cfgVal = JSON.parse(execFileSync(process.execPath, [CLI_PATH, 'config', 'validate', '--state-dir', stateDir], { encoding: 'utf8' }));
    assert.equal(cfgVal.ok, true);
    assert.equal(cfgVal.configs.fence.exists, true);
    const cfgShow = JSON.parse(execFileSync(process.execPath, [CLI_PATH, 'config', 'show', '--kind', 'fence', '--state-dir', stateDir], { encoding: 'utf8' }));
    assert.equal(cfgShow.configs.fence.config.streaming.holdbackChars, 120);

    // 4. Auth init, list, and revoke (with lockout protection)
    const initOut = JSON.parse(execFileSync(process.execPath, [CLI_PATH, 'auth', 'init', '--state-dir', stateDir], { encoding: 'utf8' }));
    assert.equal(initOut.ok, true);
    assert.ok(initOut.setupToken);

    const mlPub = generateKeyPairSync('ml-dsa-65').publicKey.export({ type: 'spki', format: 'pem' });
    enrollPasskeySync(stateDir, { credential: { credentialId: 'cli-pk-1', alg: -49, publicKeyPem: mlPub, signCount: 0 }, label: 'Hardware' });
    const listOut = JSON.parse(execFileSync(process.execPath, [CLI_PATH, 'auth', 'list', '--state-dir', stateDir], { encoding: 'utf8' }));
    assert.equal(listOut.passkeyCount, 1);
    assert.equal(listOut.passkeys[0].isMlDsa65, true);

    const blockedRevoke = runCli(['--json', 'auth', 'revoke', '--id', 'cli-pk-1', '--state-dir', stateDir]);
    assert.equal(blockedRevoke.status, 1);
    const errEnv = JSON.parse(blockedRevoke.stderr);
    assert.equal(errEnv.ok, false);
    assert.match(errEnv.error.message, /Cannot revoke the last PassKey/);

    enrollPasskeySync(stateDir, { credential: { credentialId: 'cli-pk-2', alg: -49, publicKeyPem: mlPub, signCount: 0 }, label: 'Backup' });
    const cleanRevoke = JSON.parse(execFileSync(process.execPath, [CLI_PATH, 'auth', 'revoke', '--id', 'cli-pk-1', '--state-dir', stateDir], { encoding: 'utf8' }));
    assert.equal(cleanRevoke.revoked, true);
    assert.equal(cleanRevoke.remainingPasskeys, 1);

    const forcedRevoke = JSON.parse(execFileSync(process.execPath, [CLI_PATH, 'auth', 'revoke', '--id', 'cli-pk-2', '--force', '--state-dir', stateDir], { encoding: 'utf8' }));
    assert.equal(forcedRevoke.revoked, true);
    assert.equal(forcedRevoke.remainingPasskeys, 0);

    setStrongPasswordSync(stateDir, { password: 'SuperStrong!Pass1234', allowBypassTicket: true });
    const listPwd = JSON.parse(execFileSync(process.execPath, [CLI_PATH, 'auth', 'list', '--state-dir', stateDir], { encoding: 'utf8' }));
    assert.equal(listPwd.hasPassword, true);
    assert.equal(listPwd.mode, 'password');
  } finally {
    fs.rmSync(stateDir, { recursive: true, force: true });
  }
});

test('aegis-cli status, metrics (json & prometheus), alerts, and inspect query a live gateway using vault keys', { timeout: 25_000 }, async () => {
  const stateDir = makeTempStateDir('aegis-live-cli-');
  const daemon = await startAegisDaemon({
    rootDir: ROOT_DIR,
    stateDir,
    requirePrivateState: true,
    gatewayHost: '127.0.0.1',
    gatewayPort: 0,
    gatewayApiKey: 'cli-user-token-123456',
    gatewayAdminApiKey: 'cli-admin-token-654321',
    enableRuleFence: true,
    enableLlmGuard: true,
    consoleConfig: null,
    inlineFenceConfig: { enabled: true },
    inlineModerationConfig: { mode: 'local-only', policyProfile: 'balanced' },
  });
  const cliAsync = async (args, opts = {}) => (await execFileAsync(process.execPath, [CLI_PATH, ...args], { encoding: 'utf8', ...opts })).stdout;
  try {
    // Store keys inside 0600 vault to test automatic credential discovery by CLI
    execFileSync(process.execPath, [CLI_PATH, 'secrets', 'set', '--unit', 'gateway-upstream', '--key', 'GATEWAY_API_KEY', '--value-stdin', '--state-dir', stateDir], {
      input: 'cli-user-token-123456',
    });
    execFileSync(process.execPath, [CLI_PATH, 'secrets', 'set', '--unit', 'gateway-admin', '--key', 'GATEWAY_ADMIN_API_KEY', '--value-stdin', '--state-dir', stateDir], {
      input: 'cli-admin-token-654321',
    });

    const url = daemon.gatewayServer.url;
    const inspectOut = JSON.parse(await cliAsync(['inspect', '--gateway-url', url, '--state-dir', stateDir, '--stage', 'input', '--text', 'hello safe world']));
    assert.equal(inspectOut.ok, true);
    assert.equal(inspectOut.decision, 'allow');

    const statusOut = JSON.parse(await cliAsync(['status', '--gateway-url', url, '--state-dir', stateDir]));
    assert.equal(statusOut.ok, true);
    assert.equal(statusOut.health.status, 'ok');
    assert.ok(statusOut.status.telemetry.totalRequests >= 1);

    const metricsJson = JSON.parse(await cliAsync(['metrics', '--gateway-url', url, '--state-dir', stateDir]));
    assert.equal(metricsJson.ok, true);
    assert.ok(metricsJson.telemetry.latencyMs.samples >= 1);

    const metricsProm = await cliAsync(['metrics', '--format', 'prometheus', '--gateway-url', url, '--state-dir', stateDir]);
    assert.match(metricsProm, /aegis_moderation_requests_total [1-9]\d*/);

    const alertsOut = JSON.parse(await cliAsync(['alerts', '--gateway-url', url, '--state-dir', stateDir]));
    assert.equal(alertsOut.ok, true);

    // Non-loopback plaintext http:// is rejected with redacted --json error
    const badUrl = await execFileAsync(process.execPath, [CLI_PATH, '--json', 'status', '--gateway-url', 'http://example.com:18800'], { encoding: 'utf8' })
      .then(() => ({ status: 0, stderr: '' }), err => ({ status: err.code ?? 1, stderr: err.stderr || '' }));
    assert.equal(badUrl.status, 1);
    assert.equal(JSON.parse(badUrl.stderr).error.code, 'INSECURE_GATEWAY_URL');
  } finally {
    await daemon.stop();
    fs.rmSync(stateDir, { recursive: true, force: true });
  }
});

test('aegis-cli secrets rotate supports --grace-seconds dual-key window and validation', () => {
  const stateDir = makeTempStateDir('aegis-cli-grace-');
  try {
    const first = JSON.parse(execFileSync(
      process.execPath,
      [CLI_PATH, 'secrets', 'rotate', '--target', 'gateway', '--grace-seconds', '120', '--print-once', '--state-dir', stateDir],
      { encoding: 'utf8' },
    ));
    assert.equal(first.graceSeconds, 120);
    assert.equal(first.graceActive, false);
    assert.equal(first.previousExpiresAt, null);

    const second = JSON.parse(execFileSync(
      process.execPath,
      [CLI_PATH, 'secrets', 'rotate', '--target', 'gateway', '--grace-seconds', '120', '--print-once', '--state-dir', stateDir],
      { encoding: 'utf8' },
    ));
    assert.equal(second.graceSeconds, 120);
    assert.equal(second.graceActive, true);
    assert.ok(Date.parse(second.previousExpiresAt) > Date.now());
    assert.notEqual(second.secret, first.secret);
    assert.ok(second.meta.keys.includes('GATEWAY_API_KEY'));
    assert.ok(second.meta.keys.includes('GATEWAY_API_KEY_PREVIOUS'));
    assert.ok(second.meta.keys.includes('GATEWAY_API_KEY_PREVIOUS_EXPIRES_AT'));

    const third = JSON.parse(execFileSync(
      process.execPath,
      [CLI_PATH, 'secrets', 'rotate', '--target', 'gateway', '--grace-seconds', '0', '--state-dir', stateDir],
      { encoding: 'utf8' },
    ));
    assert.equal(third.graceActive, false);
    assert.equal(third.previousExpiresAt, null);
    assert.equal(third.meta.keys.includes('GATEWAY_API_KEY_PREVIOUS'), false);
    assert.equal(third.meta.keys.includes('GATEWAY_API_KEY_PREVIOUS_EXPIRES_AT'), false);

    const invalid = runCli(['--json', 'secrets', 'rotate', '--target', 'gateway', '--grace-seconds', '90000', '--state-dir', stateDir]);
    assert.equal(invalid.status, 1);
    assert.equal(JSON.parse(invalid.stderr).error.code, 'INVALID_GRACE_SECONDS');
  } finally {
    fs.rmSync(stateDir, { recursive: true, force: true });
  }
});

test('aegis-cli logs filters sanitized audit entries by event, decision, rule, since, and limit', () => {
  const stateDir = makeTempStateDir('aegis-cli-logs-');
  try {
    appendSanitizedAuditLog(stateDir, 'moderation_decision', {
      decision: 'allow',
      route: '/v1/inspect',
    });
    appendSanitizedAuditLog(stateDir, 'moderation_decision', {
      decision: 'block',
      ruleId: 'rule.secret.aws',
      route: '/v1/inspect',
    });
    appendSanitizedAuditLog(stateDir, 'alert_triggered', {
      scope: 'conversation',
      ruleId: 'conv-rule-1',
    });

    const byDecisionRule = JSON.parse(execFileSync(
      process.execPath,
      [CLI_PATH, 'logs', '--decision', 'block', '--rule', 'rule.secret.aws', '--state-dir', stateDir],
      { encoding: 'utf8' },
    ));
    assert.equal(byDecisionRule.ok, true);
    assert.equal(byDecisionRule.count, 1);
    assert.equal(byDecisionRule.items[0].decision, 'block');
    assert.equal(byDecisionRule.items[0].ruleId, 'rule.secret.aws');

    const byEvent = JSON.parse(execFileSync(
      process.execPath,
      [CLI_PATH, 'logs', '--event', 'alert_triggered', '--state-dir', stateDir],
      { encoding: 'utf8' },
    ));
    assert.equal(byEvent.count, 1);
    assert.equal(byEvent.items[0].scope, 'conversation');

    const recentLimited = JSON.parse(execFileSync(
      process.execPath,
      [CLI_PATH, 'logs', '--since', '10m', '--limit', '2', '--state-dir', stateDir],
      { encoding: 'utf8' },
    ));
    assert.equal(recentLimited.totalMatched, 3);
    assert.equal(recentLimited.count, 2);
    assert.equal(recentLimited.items[0].event, 'alert_triggered');

    const badSince = runCli(['--json', 'logs', '--since', 'not-a-duration', '--state-dir', stateDir]);
    assert.equal(badSince.status, 1);
    assert.equal(JSON.parse(badSince.stderr).error.code, 'INVALID_SINCE');
  } finally {
    fs.rmSync(stateDir, { recursive: true, force: true });
  }
});
