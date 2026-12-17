// SPDX-License-Identifier: AGPL-3.0-only
import assert from 'node:assert/strict';
import { execFile, execFileSync, spawnSync } from 'node:child_process';
import { promisify } from 'node:util';
const execFileAsync = promisify(execFile);
import crypto, { generateKeyPairSync } from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import https from 'node:https';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { setStrongPasswordSync } from '@aegis-core/console';
import { enrollPasskeySync } from '@aegis-core/console/webui-auth';
import {
  appendSanitizedAuditLog,
  createPluginSecretsStore,
  startAegisDaemon,
  writeFenceConfigSync,
} from '@aegis-core/gateway';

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

function createCliTestMlDsa65Cert() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ml-dsa-65');
  const spki = publicKey.export({ type: 'spki', format: 'der' });
  const keyPem = privateKey.export({ type: 'pkcs8', format: 'pem' });
  const derLen = n => {
    if (n < 128) return Buffer.from([n]);
    const bytes = [];
    for (let x = n; x > 0; x >>= 8) bytes.unshift(x & 0xff);
    return Buffer.from([0x80 | bytes.length, ...bytes]);
  };
  const derTlv = (tag, ...parts) => {
    const body = Buffer.concat(parts);
    return Buffer.concat([Buffer.from([tag]), derLen(body.length), body]);
  };
  const utcTime = date => {
    const p = n => String(n).padStart(2, '0');
    return Buffer.from(
      `${p(date.getUTCFullYear() % 100)}${p(date.getUTCMonth() + 1)}${p(date.getUTCDate())}`
      + `${p(date.getUTCHours())}${p(date.getUTCMinutes())}${p(date.getUTCSeconds())}Z`,
    );
  };
  const algId = derTlv(0x30, Buffer.from('0609608648016503040312', 'hex'));
  const name = derTlv(0x30, derTlv(0x31, derTlv(0x30, Buffer.from('0603550403', 'hex'), derTlv(0x0c, Buffer.from('localhost')))));
  const now = Date.now();
  const validity = derTlv(0x30, derTlv(0x17, utcTime(new Date(now - 60_000))), derTlv(0x17, utcTime(new Date(now + 86_400_000))));
  const sanVal = derTlv(0x30, derTlv(0x82, Buffer.from('localhost')), derTlv(0x87, Buffer.from([127, 0, 0, 1])));
  const sanExt = derTlv(0x30, Buffer.from('0603551d11', 'hex'), derTlv(0x04, sanVal));
  const bcExt = derTlv(0x30, Buffer.from('0603551d13', 'hex'), Buffer.from('0101ff', 'hex'), derTlv(0x04, derTlv(0x30, Buffer.from('0101ff', 'hex'))));
  const tbs = derTlv(0x30, derTlv(0xa0, derTlv(0x02, Buffer.from([2]))), derTlv(0x02, Buffer.from([1])), algId, name, validity, name, spki, derTlv(0xa3, derTlv(0x30, bcExt, sanExt)));
  const sig = crypto.sign(null, tbs, privateKey);
  const der = derTlv(0x30, tbs, algId, derTlv(0x03, Buffer.concat([Buffer.from([0]), sig])));
  return {
    certPem: `-----BEGIN CERTIFICATE-----\n${der.toString('base64').match(/.{1,64}/g).join('\n')}\n-----END CERTIFICATE-----\n`,
    keyPem,
  };
}

test('aegis-cli enforces PQC HTTPS, rejects embedded credentials & redirects, cleans grace artifacts on delete, checks doctor overlap, and preserves empty --text', async () => {
  const stateDir = makeTempStateDir('aegis-cli-hardening-');
  const cliAsync = (args, env = process.env) => execFileAsync(process.execPath, [CLI_PATH, ...args], { encoding: 'utf8', env });
  const { certPem, keyPem } = createCliTestMlDsa65Cert();
  const caFile = path.join(stateDir, 'pqc-ca.pem');
  fs.writeFileSync(caFile, certPem, { mode: 0o600 });

  // 1. Embedded credentials rejected
  const credUrl = runCli(['--json', 'status', '--gateway-url', 'https://user:pass@localhost:18800']);
  assert.equal(credUrl.status, 1);
  assert.equal(JSON.parse(credUrl.stderr).error.code, 'INVALID_GATEWAY_URL');

  // 2. delete GATEWAY_API_KEY cleans up *_PREVIOUS & *_EXPIRES_AT, and doctor detects grace overlap
  execFileSync(process.execPath, [CLI_PATH, 'secrets', 'rotate', '--target', 'gateway', '--grace-seconds', '120', '--state-dir', stateDir]);
  execFileSync(process.execPath, [CLI_PATH, 'secrets', 'rotate', '--target', 'gateway', '--grace-seconds', '120', '--state-dir', stateDir]);
  const delOut = JSON.parse(execFileSync(process.execPath, [CLI_PATH, 'secrets', 'delete', '--unit', 'gateway-upstream', '--key', 'GATEWAY_API_KEY', '--state-dir', stateDir], { encoding: 'utf8' }));
  assert.equal(delOut.deleted, true);
  assert.equal(delOut.meta.keys.includes('GATEWAY_API_KEY_PREVIOUS'), false);
  assert.equal(delOut.meta.keys.includes('GATEWAY_API_KEY_PREVIOUS_EXPIRES_AT'), false);

  const store = createPluginSecretsStore({ stateDir, requirePrivateState: true });
  store.adminView.setSecrets('gateway-upstream', {
    GATEWAY_API_KEY: 'gw-primary-unique',
    GATEWAY_API_KEY_PREVIOUS: 'shared-overlap-secret',
    GATEWAY_API_KEY_PREVIOUS_EXPIRES_AT: String(Date.now() + 60_000),
  });
  store.adminView.setSecrets('gateway-admin', {
    GATEWAY_ADMIN_API_KEY: 'shared-overlap-secret',
  });
  const docOverlap = runCli(['--json', 'doctor', '--state-dir', stateDir]);
  assert.equal(docOverlap.status, 1);
  const docJson = JSON.parse(docOverlap.stdout);
  assert.equal(docJson.checks.find(c => c.id === 'credentials').status, 'fail');

  // 3. HTTP redirect rejected & empty --text preserved
  let capturedInspectBody = null;
  const redirServer = http.createServer(async (req, res) => {
    if (req.url === '/v1/status') {
      res.writeHead(302, { Location: 'http://127.0.0.1:1/steal' });
      res.end();
      return;
    }
    if (req.url === '/health') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ status: 'ok' }));
      return;
    }
    if (req.url === '/v1/inspect') {
      const chunks = [];
      for await (const c of req) chunks.push(c);
      capturedInspectBody = JSON.parse(Buffer.concat(chunks).toString('utf8'));
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ decision: 'allow' }));
      return;
    }
    res.writeHead(404);
    res.end();
  });

  // 4. HTTPS PQC (X25519MLKEM768 succeeds, classical X25519 fails)
  const pqcHttps = https.createServer({
    key: keyPem,
    cert: certPem,
    minVersion: 'TLSv1.3',
    maxVersion: 'TLSv1.3',
    ecdhCurve: 'X25519MLKEM768',
  }, (req, res) => {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ status: 'ok' }));
  });
  const classicalHttps = https.createServer({
    key: keyPem,
    cert: certPem,
    minVersion: 'TLSv1.3',
    maxVersion: 'TLSv1.3',
    ecdhCurve: 'X25519',
  }, (_req, res) => {
    res.writeHead(200);
    res.end('{}');
  });

  try {
    await Promise.all([
      new Promise(r => redirServer.listen(0, '127.0.0.1', r)),
      new Promise(r => pqcHttps.listen(0, '127.0.0.1', r)),
      new Promise(r => classicalHttps.listen(0, '127.0.0.1', r)),
    ]);

    const redirUrl = `http://127.0.0.1:${redirServer.address().port}`;
    const redirErr = await cliAsync(['--json', 'status', '--gateway-url', redirUrl, '--state-dir', stateDir])
      .then(() => null, e => JSON.parse(e.stderr));
    assert.equal(redirErr.error.code, 'HTTP_REDIRECT_REJECTED');

    const emptyInspect = JSON.parse((await cliAsync(['inspect', '--gateway-url', redirUrl, '--state-dir', stateDir, '--stage', 'input', '--text', ''])).stdout);
    assert.equal(emptyInspect.decision, 'allow');
    assert.equal(capturedInspectBody.text, '');

    const extraCaEnv = { ...process.env, NODE_EXTRA_CA_CERTS: caFile };
    const pqcRes = await cliAsync(['--json', 'alerts', '--gateway-url', `https://127.0.0.1:${pqcHttps.address().port}`, '--state-dir', stateDir], extraCaEnv);
    assert.equal(JSON.parse(pqcRes.stdout).ok, true);

    const classicalFail = await cliAsync(['--json', 'alerts', '--gateway-url', `https://127.0.0.1:${classicalHttps.address().port}`, '--state-dir', stateDir], extraCaEnv)
      .then(() => false, () => true);
    assert.equal(classicalFail, true);
  } finally {
    redirServer.closeAllConnections?.();
    pqcHttps.closeAllConnections?.();
    classicalHttps.closeAllConnections?.();
    await Promise.all([
      new Promise(r => redirServer.close(r)),
      new Promise(r => pqcHttps.close(r)),
      new Promise(r => classicalHttps.close(r)),
    ]);
    fs.rmSync(stateDir, { recursive: true, force: true });
  }
});

test('aegis-cli validates ports, dry-run deletes, skips grace on peer collision, and redacts JSON leaves without corrupting syntax', () => {
  const stateDir = makeTempStateDir('aegis-cli-r2-');
  try {
    // 1. Invalid port rejected before startup
    const badPort = runCli(['--json', 'start', '--state-dir', stateDir, '--gateway-port', 'abc']);
    assert.notEqual(badPort.status, 0);
    assert.equal(JSON.parse(badPort.stderr).error.code, 'INVALID_PORT');

    // 2. secrets delete --dry-run validates unitId and key
    const badDryDel = runCli(['--json', 'secrets', 'delete', '--state-dir', stateDir, '--unit', '../bad', '--key', 'GATEWAY_API_KEY', '--dry-run']);
    assert.notEqual(badDryDel.status, 0);

    // 3. secrets rotate skips grace window if existing key collides with peer role
    const colliding = 'shared-colliding-secret-123456';
    const secrets = createPluginSecretsStore({ stateDir, requirePrivateState: true });
    secrets.adminView.setSecrets('gateway-upstream', { GATEWAY_API_KEY: colliding });
    secrets.adminView.setSecrets('gateway-admin', { GATEWAY_ADMIN_API_KEY: colliding });
    const rotOut = runCli(['--json', 'secrets', 'rotate', '--target', 'admin', '--grace-seconds', '300', '--state-dir', stateDir]);
    assert.equal(rotOut.status, 0, rotOut.stderr);
    const rotParsed = JSON.parse(rotOut.stdout);
    assert.equal(rotParsed.graceActive, false);
    assert.equal(rotParsed.graceSkippedReason, 'existing_key_collides_with_peer');
    assert.equal(secrets.bindUnit('gateway-admin').getSecret('GATEWAY_ADMIN_API_KEY_PREVIOUS'), null);

    // 4. config show and logs handle embedded quotes near URL query secret patterns without JSON.parse failures
    writeFenceConfigSync(stateDir, {
      enabled: true,
      forbiddenPatterns: ['https://example\\.com\\?key=([^"&]+)"quoted'],
    });
    appendSanitizedAuditLog(stateDir, 'blocked', {
      decision: 'block',
      ruleId: 'R-QUOTE',
      detail: 'url=https://example.com?key=topsecret"after',
    });
    const cfgOut = runCli(['--json', 'config', 'show', '--kind', 'fence', '--state-dir', stateDir]);
    assert.equal(cfgOut.status, 0, cfgOut.stderr);
    const cfgParsed = JSON.parse(cfgOut.stdout);
    assert.equal(cfgParsed.ok, true);
    assert.match(cfgParsed.configs.fence.config.forbiddenPatterns[0], /\[REDACTED\]/);
    const logsOut = runCli(['--json', 'logs', '--state-dir', stateDir]);
    assert.equal(logsOut.status, 0, logsOut.stderr);
    const logsParsed = JSON.parse(logsOut.stdout);
    assert.equal(logsParsed.count, 1);
    assert.doesNotMatch(logsParsed.items[0].detail, /topsecret/);
  } finally {
    fs.rmSync(stateDir, { recursive: true, force: true });
  }
});

test('install-cli manages global aegiscore/aegis-core wrappers, guards unmanaged files, and runs from tmpdir', () => {
  const repoRoot = path.resolve(import.meta.dirname, '..', '..');
  const installerPath = path.join(repoRoot, 'scripts', 'install-cli.mjs');
  const sandbox = fs.mkdtempSync(path.join(os.tmpdir(), 'aegiscore-install-cli-'));
  const binDir = path.join(sandbox, 'bin');
  const primaryPath = path.join(binDir, 'aegiscore');
  const aliasPath = path.join(binDir, 'aegis-core');

  const runInstaller = (args, extraEnv = {}) => spawnSync(process.execPath, [installerPath, ...args], {
    cwd: os.tmpdir(),
    encoding: 'utf8',
    timeout: 15_000,
    env: { ...process.env, ...extraEnv },
  });

  try {
    // 1. Dry-run makes no filesystem changes
    const dry = runInstaller(['--bin-dir', binDir, '--dry-run', '--json']);
    assert.equal(dry.status, 0, dry.stderr);
    const dryJson = JSON.parse(dry.stdout);
    assert.equal(dryJson.ok, true);
    assert.equal(dryJson.dryRun, true);
    assert.equal(fs.existsSync(binDir), false);
    assert.deepEqual(dryJson.entries.map(e => [e.command, e.action]), [
      ['aegiscore', 'would_install'],
      ['aegis-core', 'would_install'],
    ]);

    // 2. Real install into temp binDir and verify PATH detection
    const testPath = `${binDir}${path.delimiter}${process.env.PATH || ''}`;
    const inst = runInstaller(['--bin-dir', binDir, '--json'], { PATH: testPath });
    assert.equal(inst.status, 0, inst.stderr);
    const instJson = JSON.parse(inst.stdout);
    assert.equal(instJson.ok, true);
    assert.equal(instJson.inPath, true);
    assert.equal((fs.statSync(primaryPath).mode & 0o111) !== 0, true);
    assert.equal(fs.lstatSync(aliasPath).isSymbolicLink(), true);
    assert.equal(fs.readlinkSync(aliasPath), 'aegiscore');

    // 3. Direct invocation from os.tmpdir() works for both command and alias
    const helpPrimary = spawnSync('aegiscore', ['--help'], {
      cwd: os.tmpdir(),
      encoding: 'utf8',
      timeout: 15_000,
      env: { ...process.env, PATH: testPath },
    });
    assert.equal(helpPrimary.status, 0, helpPrimary.stderr);
    assert.match(helpPrimary.stdout, /aegiscore start/);

    const helpAlias = spawnSync('aegis-core', ['--help'], {
      cwd: os.tmpdir(),
      encoding: 'utf8',
      timeout: 15_000,
      env: { ...process.env, PATH: testPath },
    });
    assert.equal(helpAlias.status, 0, helpAlias.stderr);
    assert.match(helpAlias.stdout, /aegiscore start/);

    // 4. Re-install updates idempotently, then uninstall removes managed entries
    const reinst = runInstaller(['--bin-dir', binDir, '--json']);
    assert.equal(reinst.status, 0, reinst.stderr);
    assert.deepEqual(JSON.parse(reinst.stdout).entries.map(e => e.action), ['updated', 'updated']);

    const uninst = runInstaller(['--bin-dir', binDir, '--uninstall', '--json']);
    assert.equal(uninst.status, 0, uninst.stderr);
    assert.equal(fs.existsSync(primaryPath), false);
    assert.equal(fs.existsSync(aliasPath), false);

    // 5. Unmanaged collision guard + selective uninstall + --force override
    fs.mkdirSync(binDir, { recursive: true, mode: 0o755 });
    const customMarker = '#!/bin/sh\necho unmanaged-custom\n';
    fs.writeFileSync(primaryPath, customMarker, { mode: 0o755 });
    fs.writeFileSync(aliasPath, customMarker, { mode: 0o755 });

    const refused = runInstaller(['--bin-dir', binDir, '--json']);
    assert.notEqual(refused.status, 0);
    assert.equal(JSON.parse(refused.stderr).error.code, 'UNMANAGED_TARGET');
    assert.equal(fs.readFileSync(primaryPath, 'utf8'), customMarker);

    const forceNoAlias = runInstaller(['--bin-dir', binDir, '--no-alias', '--force', '--json']);
    assert.equal(forceNoAlias.status, 0, forceNoAlias.stderr);

    const selectiveUninst = runInstaller(['--bin-dir', binDir, '--uninstall', '--json']);
    assert.equal(selectiveUninst.status, 0, selectiveUninst.stderr);
    const selJson = JSON.parse(selectiveUninst.stdout);
    assert.deepEqual(selJson.entries.map(e => [e.command, e.action]), [
      ['aegis-core', 'skipped_unmanaged'],
      ['aegiscore', 'removed'],
    ]);
    assert.equal(fs.existsSync(primaryPath), false);
    assert.equal(fs.readFileSync(aliasPath, 'utf8'), customMarker);

    const forced = runInstaller(['--bin-dir', binDir, '--force', '--json']);
    assert.equal(forced.status, 0, forced.stderr);
    assert.equal(fs.lstatSync(aliasPath).isSymbolicLink(), true);

    const finalUninst = runInstaller(['--bin-dir', binDir, '--uninstall', '--json']);
    assert.equal(finalUninst.status, 0, finalUninst.stderr);
    assert.equal(fs.existsSync(primaryPath), false);
    assert.equal(fs.existsSync(aliasPath), false);

    // 6. Legacy deploy.sh wrapper migration, FALLBACK_NODE priority over shadowed node, and empty --state-dir rejection
    const cliPath = path.join(repoRoot, 'scripts', 'aegis-cli.mjs');
    const q = v => `'${v.replace(/'/g, "'\\''")}'`;
    const legacyWrapper = `#!/usr/bin/env bash\nset -euo pipefail\nexec ${q(process.execPath)} ${q(cliPath)} "$@"\n`;
    fs.mkdirSync(binDir, { recursive: true, mode: 0o755 });
    fs.writeFileSync(aliasPath, legacyWrapper, { mode: 0o755 });
    const migrated = runInstaller(['--bin-dir', binDir, '--json']);
    assert.equal(migrated.status, 0, migrated.stderr);
    assert.equal(fs.lstatSync(aliasPath).isSymbolicLink(), true);

    const shadowDir = path.join(sandbox, 'shadow');
    fs.mkdirSync(shadowDir, { recursive: true, mode: 0o755 });
    fs.writeFileSync(path.join(shadowDir, 'node'), '#!/bin/sh\necho SHADOW_HIJACKED >&2\nexit 99\n', { mode: 0o755 });
    const unhijacked = spawnSync(primaryPath, ['--help'], {
      cwd: os.tmpdir(),
      encoding: 'utf8',
      timeout: 15_000,
      env: { ...process.env, PATH: `${shadowDir}${path.delimiter}${process.env.PATH || ''}` },
    });
    assert.equal(unhijacked.status, 0, unhijacked.stderr);
    assert.match(unhijacked.stdout, /aegiscore start/);

    const emptyStateCli = runCli(['--json', 'doctor', '--state-dir', '   ']);
    assert.notEqual(emptyStateCli.status, 0);
    assert.equal(JSON.parse(emptyStateCli.stderr).error.code, 'INVALID_STATE_DIR');

    const deployEmpty = spawnSync('bash', [path.join(repoRoot, 'scripts', 'deploy.sh'), '--state-dir', '', '--dry-run'], {
      cwd: os.tmpdir(),
      encoding: 'utf8',
      timeout: 15_000,
    });
    assert.equal(deployEmpty.status, 2);
    assert.match(deployEmpty.stderr, /--state-dir cannot be empty/);

    const valueWarnState = makeTempStateDir('aegis-cli-warn-');
    try {
      const valueSet = runCli(['secrets', 'set', '--unit', 'gateway-upstream', '--key', 'UPSTREAM_API_KEY', '--value', 'cli-arg-secret-test', '--dry-run', '--state-dir', valueWarnState]);
      assert.equal(valueSet.status, 0);
      assert.match(valueSet.stderr, /--value exposes secret/i);
    } finally {
      fs.rmSync(valueWarnState, { recursive: true, force: true });
    }
  } finally {
    fs.rmSync(sandbox, { recursive: true, force: true });
  }
});
