#!/usr/bin/env node
// SPDX-License-Identifier: AGPL-3.0-only
// AegisCore unified CLI: start, preview, auth init, ollama, generate-rpm, eval.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawn } from 'node:child_process';
import {
  DEFAULT_GATEWAY_PORT,
  createOllamaController,
  startAegisDaemon,
} from '@aegis-core/gateway';
import { DEFAULT_CONSOLE_PORT, issueSetupTicketSync } from '@aegis-core/console';
import { buildWorkspaceRpm, verifyWorkspaceRpm } from '@aegis-core/kernel';

const ROOT_DIR = path.resolve(import.meta.dirname, '..');

function defaultStateDir() {
  if (process.env.AEGIS_STATE_DIR) return path.resolve(process.env.AEGIS_STATE_DIR);
  return path.join(os.homedir(), '.aegis-core');
}

function getFlag(args, name, fallback = null) {
  const idx = args.indexOf(name);
  if (idx < 0 || !args[idx + 1]) return fallback;
  return args[idx + 1];
}

function hasFlag(args, name) {
  return args.includes(name);
}

function ensurePrivateDir(dirPath) {
  fs.mkdirSync(dirPath, { recursive: true, mode: 0o700 });
  if (process.platform !== 'win32') {
    try { fs.chmodSync(dirPath, 0o700); } catch {}
  }
}

function printHelp() {
  console.log(`AegisCore CLI — 生成式 LLM 审查过滤网关

用法:
  aegis-core start [options]       启动完整网关 + 双进程外审查插件 + 环回控制台
    --state-dir <path>             私有状态目录 (默认 ~/.aegis-core, 权限 0700)
    --gateway-host <host>          网关监听地址 (默认 127.0.0.1)
    --gateway-port <port>          网关监听端口 (默认 ${DEFAULT_GATEWAY_PORT})
    --console-port <port>          控制台环回端口 (默认 ${DEFAULT_CONSOLE_PORT})
    --no-console                   禁用本地 Web 控制台 (无头模式可通过环境变量注入 API 密钥)
    --no-rule-fence                禁用 Stage 1 离线规则围栏
    --no-llm-guard                 禁用 Stage 2 多模态 LLM 审查引擎
    --require-frozen-rpm           强制校验根目录下冻结的 rpm.json

  无头模式 / 环境变量（优先于本地密钥库，不落盘）:
    AEGIS_STATE_DIR                默认状态目录
    AEGIS_GATEWAY_API_KEY          网关普通调用鉴权密钥 (Authorization: Bearer ...)
    AEGIS_GATEWAY_ADMIN_API_KEY    管理查询接口鉴权密钥 (/v1/status, /v1/alerts，须与普通密钥不同)
    AEGIS_UPSTREAM_API_KEY         转发至上游 LLM 的 Bearer 密钥

  aegis-core auth init             签发一次性控制台初始化配置码 (10 分钟有效)
    --state-dir <path>

  aegis-core ollama <subcmd>       本机 / 局域网 Ollama 模型管理
    status [--endpoint URL] [--allow-private]
    start  [--endpoint URL]
    pull   --model <tag> [--endpoint URL] [--allow-private] [--no-wait]
                                   默认阻塞等待拉取完成并在 stderr 输出进度与最终错误
    test   --model <tag> [--endpoint URL] [--allow-private]

  aegis-core generate-rpm [--verify] [--out <path>]
                                   生成或校验冻结的 rpm.json

  aegis-core eval [args...]        运行离线 JSONL 基准对比评测器 (eval_runner)
`);
}

async function cmdStart(args) {
  const stateDir = path.resolve(getFlag(args, '--state-dir', defaultStateDir()));
  ensurePrivateDir(stateDir);
  const gatewayHost = getFlag(args, '--gateway-host', '127.0.0.1');
  const gatewayPort = Number(getFlag(args, '--gateway-port', String(DEFAULT_GATEWAY_PORT)));
  const consolePort = Number(getFlag(args, '--console-port', String(DEFAULT_CONSOLE_PORT)));
  const noConsole = hasFlag(args, '--no-console');
  const gatewayApiKey = process.env.AEGIS_GATEWAY_API_KEY?.trim() || null;
  const gatewayAdminApiKey = process.env.AEGIS_GATEWAY_ADMIN_API_KEY?.trim() || null;
  const upstreamApiKey = process.env.AEGIS_UPSTREAM_API_KEY?.trim() || null;

  const daemon = await startAegisDaemon({
    rootDir: ROOT_DIR,
    stateDir,
    requirePrivateState: true,
    requireFrozenRpm: hasFlag(args, '--require-frozen-rpm'),
    gatewayHost,
    gatewayPort,
    enableGatewayHttp: true,
    gatewayApiKey,
    gatewayAdminApiKey,
    upstreamApiKey,
    enableRuleFence: !hasFlag(args, '--no-rule-fence'),
    enableLlmGuard: !hasFlag(args, '--no-llm-guard'),
    consoleConfig: noConsole ? null : { host: '127.0.0.1', port: consolePort },
  });

  console.log(JSON.stringify({
    ok: true,
    stateDir,
    gatewayUrl: daemon.gatewayServer?.url || null,
    consoleUrl: daemon.consoleService?.url || null,
    rpmHash: daemon.control.rpm.manifestHash,
    roots: daemon.control.roots().map(r => r.id),
    units: daemon.control.units().map(u => u.id),
  }, null, 2));

  let stopping = false;
  const shutdown = async () => {
    if (stopping) return;
    stopping = true;
    await daemon.stop().catch(() => {});
    process.exit(0);
  };
  process.on('SIGINT', () => { void shutdown(); });
  process.on('SIGTERM', () => { void shutdown(); });
}

function cmdAuth(args) {
  const sub = args[0];
  if (sub !== 'init') {
    throw new Error('Unknown auth subcommand. Use: aegis-core auth init [--state-dir <path>]');
  }
  const stateDir = path.resolve(getFlag(args.slice(1), '--state-dir', defaultStateDir()));
  ensurePrivateDir(stateDir);
  const ticket = issueSetupTicketSync(stateDir, { requirePrivateState: true });
  console.log(JSON.stringify({
    ok: true,
    stateDir,
    setupToken: ticket.setupToken,
    expiresAt: new Date(ticket.expiresAt).toISOString(),
    hint: 'Paste setupToken in Console -> 首次初始化 / 绑定 within 10 minutes.',
  }, null, 2));
}

async function cmdOllama(args) {
  const sub = args[0] || 'status';
  const rest = args.slice(1);
  const endpoint = getFlag(rest, '--endpoint', 'http://127.0.0.1:11434');
  const model = getFlag(rest, '--model', null);
  const allowPrivateNetwork = hasFlag(rest, '--allow-private');
  const ctrl = createOllamaController();

  if (sub === 'status') {
    console.log(JSON.stringify(await ctrl.status({ endpoint, allowPrivateNetwork }), null, 2));
    return;
  }
  if (sub === 'start') {
    console.log(JSON.stringify(await ctrl.start({ endpoint }), null, 2));
    return;
  }
  if (sub === 'pull') {
    if (!model) throw new Error('--model <tag> is required.');
    const wait = !hasFlag(rest, '--no-wait');
    let lastStage = '';
    let lastPercent = -1;
    if (wait) {
      console.error(`[ollama pull] 正在从 ${endpoint} 拉取模型 ${model}，请稍候…`);
    }
    const res = await ctrl.pull({
      endpoint,
      model,
      allowPrivateNetwork,
      wait,
      onProgress: wait
        ? job => {
            const pct = Number.isFinite(job.percent) ? job.percent : -1;
            if (job.stage !== lastStage || (pct >= 0 && pct !== lastPercent && (pct === 100 || pct - lastPercent >= 10))) {
              lastStage = job.stage;
              lastPercent = pct;
              const pctLabel = pct >= 0 ? ` (${pct}%)` : '';
              console.error(`[ollama pull] ${job.model}: ${job.stage}${pctLabel}`);
            }
          }
        : null,
    });
    console.log(JSON.stringify(
      wait ? res : { ...res, hint: '已以 --no-wait 异步发起拉取请求；若 CLI 立即退出将中断未完成连接，建议省略 --no-wait。' },
      null,
      2,
    ));
    return;
  }
  if (sub === 'test') {
    if (!model) throw new Error('--model <tag> is required.');
    console.log(JSON.stringify(await ctrl.testModel({ endpoint, model, allowPrivateNetwork }), null, 2));
    return;
  }
  throw new Error(`Unknown ollama subcommand: ${sub}`);
}

async function cmdRpm(args) {
  const outPath = path.resolve(getFlag(args, '--out', path.join(ROOT_DIR, 'rpm.json')));
  if (hasFlag(args, '--verify')) {
    const parsed = JSON.parse(fs.readFileSync(outPath, 'utf8'));
    await verifyWorkspaceRpm(ROOT_DIR, parsed);
    console.log(JSON.stringify({
      ok: true,
      mode: 'verify',
      manifestHash: parsed.manifestHash,
      rootPlugins: parsed.rootPlugins.map(p => p.id),
    }, null, 2));
    return;
  }
  const { rpm } = await buildWorkspaceRpm(ROOT_DIR);
  await verifyWorkspaceRpm(ROOT_DIR, rpm);
  fs.writeFileSync(outPath, JSON.stringify(rpm, null, 2) + '\n', 'utf8');
  console.log(JSON.stringify({ ok: true, mode: 'generate', file: outPath, manifestHash: rpm.manifestHash }, null, 2));
}

async function cmdEval(args) {
  const pluginDir = path.join(ROOT_DIR, 'plugins', 'llm-guard');
  const defaultDataset = path.join(pluginDir, 'test', 'fixtures', 'offline-policy.jsonl');
  const defaultBaseline = path.join(pluginDir, 'test', 'fixtures', 'offline-baseline.json');
  const pyArgs = args.length > 0
    ? ['-B', '-m', 'engine.eval_runner', ...args]
    : ['-B', '-m', 'engine.eval_runner', '--dataset', defaultDataset, '--baseline', defaultBaseline];
  const exitCode = await new Promise((resolve, reject) => {
    const child = spawn(process.platform === 'win32' ? 'python' : 'python3', pyArgs, {
      cwd: pluginDir,
      stdio: 'inherit',
      env: { ...process.env, PYTHONUTF8: '1', PYTHONDONTWRITEBYTECODE: '1' },
    });
    child.on('error', reject);
    child.on('exit', code => resolve(code ?? 1));
  });
  process.exitCode = exitCode;
}

async function main() {
  const rawArgs = process.argv.slice(2);
  const args = rawArgs[0] === '--' ? rawArgs.slice(1) : rawArgs;
  const [cmd, ...rest] = args;
  if (!cmd || cmd === '-h' || cmd === '--help' || cmd === 'help') {
    printHelp();
    return;
  }
  switch (cmd) {
    case 'start': await cmdStart(rest); break;
    case 'auth': cmdAuth(rest); break;
    case 'ollama': await cmdOllama(rest); break;
    case 'generate-rpm': await cmdRpm(rest); break;
    case 'eval': await cmdEval(rest); break;
    default:
      console.error(`Unknown command: ${cmd}`);
      printHelp();
      process.exitCode = 1;
  }
}

main().catch(err => {
  console.error(err?.message || err);
  process.exitCode = 1;
});
