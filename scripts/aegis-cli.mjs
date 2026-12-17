#!/usr/bin/env node
// SPDX-License-Identifier: AGPL-3.0-only
// AegisCore unified management & runtime CLI.
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import https from 'node:https';
import os from 'node:os';
import path from 'node:path';
import { spawn, spawnSync } from 'node:child_process';
import {
  DEFAULT_GATEWAY_PORT,
  alertConfigFilePath,
  assertPrivateState,
  createOllamaController,
  createPluginSecretsStore,
  fenceConfigFilePath,
  moderationConfigFilePath,
  outboundTlsOptions,
  readAlertConfigSync,
  readFenceConfigSync,
  readModerationConfigSync,
  readRecentAuditLogsSync,
  redactSecretsFromText,
  startAegisDaemon,
} from '@aegis-core/gateway';
import {
  DEFAULT_CONSOLE_PORT,
  issueSetupTicketSync,
  publicWebUiAuthSummary,
  readWebUiAuthSync,
  revokePasskeySync,
} from '@aegis-core/console';
import { buildWorkspaceRpm, verifyWorkspaceRpm } from '@aegis-core/kernel';
import { isIpLiteralVersion, isLoopbackHost } from '@aegis-core/shared';

const ROOT_DIR = path.resolve(import.meta.dirname, '..');
const MAX_CLI_RESPONSE_BYTES = 4 * 1024 * 1024;
const extraSecretsToRedact = [];

function defaultStateDir() {
  if (typeof process.env.AEGIS_STATE_DIR === 'string' && process.env.AEGIS_STATE_DIR.trim()) {
    return path.resolve(process.env.AEGIS_STATE_DIR.trim());
  }
  return path.join(os.homedir(), '.aegis-core');
}

function getFlag(args, name, fallback = null) {
  const idx = args.indexOf(name);
  if (idx < 0 || idx + 1 >= args.length) return fallback;
  return args[idx + 1];
}

function resolveStateDirFlag(args) {
  const eqArg = args.find(a => typeof a === 'string' && a.startsWith('--state-dir='));
  if (eqArg !== undefined) {
    const rawEq = eqArg.slice('--state-dir='.length).trim();
    if (!rawEq) throw makeCliError('INVALID_STATE_DIR', '--state-dir cannot be empty.');
    return path.resolve(rawEq);
  }
  const idx = args.indexOf('--state-dir');
  if (idx < 0) return defaultStateDir();
  if (idx + 1 >= args.length) {
    throw makeCliError('INVALID_STATE_DIR', '--state-dir requires a non-empty path value.');
  }
  const raw = String(args[idx + 1] ?? '').trim();
  if (!raw) throw makeCliError('INVALID_STATE_DIR', '--state-dir cannot be empty.');
  return path.resolve(raw);
}

function hasFlag(args, name) {
  return args.includes(name);
}

function stripFlag(args, name, takesValue = false) {
  const out = [];
  for (let i = 0; i < args.length; i += 1) {
    if (args[i] === name) {
      if (takesValue && i + 1 < args.length) i += 1;
      continue;
    }
    out.push(args[i]);
  }
  return out;
}

function ensurePrivateDir(dirPath) {
  fs.mkdirSync(dirPath, { recursive: true, mode: 0o700 });
  if (process.platform !== 'win32') {
    try { fs.chmodSync(dirPath, 0o700); } catch {}
  }
}

function makeCliError(code, message) {
  const err = new Error(message);
  err.code = code;
  return err;
}

function parsePortFlag(raw, label) {
  const trimmed = String(raw ?? '').trim();
  const num = Number(trimmed);
  if (!trimmed || !Number.isInteger(num) || num < 0 || num > 65535) {
    throw makeCliError('INVALID_PORT', `${label} must be an integer between 0 and 65535.`);
  }
  return num;
}

function redactJsonValues(value) {
  if (typeof value === 'string') return redactSecretsFromText(value);
  if (Array.isArray(value)) return value.map(redactJsonValues);
  if (value && typeof value === 'object') {
    const out = {};
    for (const [k, v] of Object.entries(value)) {
      out[k] = redactJsonValues(v);
    }
    return out;
  }
  return value;
}

function parseGatewayUrl(raw) {
  const candidate = String(raw || `http://127.0.0.1:${DEFAULT_GATEWAY_PORT}`).trim();
  let parsed;
  try {
    parsed = new URL(candidate);
  } catch {
    throw makeCliError('INVALID_GATEWAY_URL', `Invalid gateway URL: ${candidate}`);
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw makeCliError('INVALID_GATEWAY_URL', `Unsupported gateway protocol: ${parsed.protocol}`);
  }
  if (parsed.username || parsed.password) {
    throw makeCliError('INVALID_GATEWAY_URL', 'Gateway URL must not include embedded credentials.');
  }
  if (parsed.protocol === 'http:' && !isLoopbackHost(parsed.hostname)) {
    throw makeCliError('INSECURE_GATEWAY_URL', 'Plaintext http:// gateway URLs are restricted to loopback hosts; use https:// for remote hosts.');
  }
  return parsed.origin;
}

function readSecretInput(args, extraSecretsToRedact) {
  if (hasFlag(args, '--value-stdin')) {
    const raw = fs.readFileSync(0, 'utf8').replace(/\r?\n$/, '');
    extraSecretsToRedact.push(raw);
    return raw;
  }
  const envVar = getFlag(args, '--from-env', null);
  if (envVar) {
    if (!Object.hasOwn(process.env, envVar) || !process.env[envVar]) {
      throw makeCliError('MISSING_ENV_SECRET', `Environment variable ${envVar} is not set or is empty.`);
    }
    extraSecretsToRedact.push(process.env[envVar]);
    return process.env[envVar];
  }
  const direct = getFlag(args, '--value', null);
  if (direct !== null) {
    console.error('Warning: --value exposes secret arguments in process lists; prefer --value-stdin or --from-env.');
    extraSecretsToRedact.push(direct);
    return direct;
  }
  throw makeCliError('MISSING_SECRET_VALUE', 'Provide a secret value using --value-stdin, --from-env <ENV_VAR>, or --value <VALUE>.');
}

function redactText(raw, extraSecrets = []) {
  let msg = redactSecretsFromText(String(raw ?? ''));
  for (const s of extraSecrets) {
    if (typeof s === 'string' && s.length >= 6) {
      msg = msg.split(s).join('[REDACTED]');
    }
  }
  return msg;
}

function resolveToken(stateDir, { envKey, unitId, secretKey }) {
  const fromEnv = envKey ? process.env[envKey]?.trim() : '';
  if (fromEnv) return { token: fromEnv, source: 'env' };
  try {
    if (stateDir && fs.existsSync(stateDir)) {
      const store = createPluginSecretsStore({ stateDir, requirePrivateState: true });
      const facade = store.bindUnit(unitId);
      if (facade.hasSecret(secretKey)) {
        const val = facade.getSecret(secretKey);
        if (typeof val === 'string' && val.trim()) {
          return { token: val.trim(), source: 'vault' };
        }
      }
    }
  } catch {}
  return { token: null, source: 'missing' };
}

function resolveActivePreviousVaultToken(stateDir, { primarySource, unitId, prevSecretKey, expiresKey }) {
  if (!stateDir || primarySource !== 'vault' || !fs.existsSync(stateDir)) return null;
  try {
    const store = createPluginSecretsStore({ stateDir, requirePrivateState: true });
    const facade = store.bindUnit(unitId);
    const prev = facade.getSecret(prevSecretKey);
    if (typeof prev !== 'string' || !prev.trim()) return null;
    const rawExpires = facade.getSecret(expiresKey);
    const expiresMs = typeof rawExpires === 'string' && rawExpires.trim() ? Number(rawExpires.trim()) : Number.NaN;
    if (!Number.isFinite(expiresMs) || expiresMs <= Date.now()) return null;
    return prev.trim();
  } catch {
    return null;
  }
}

function inspectPythonCapabilities(pythonBin) {
  const probeScript = [
    'import json, ssl, sys',
    'out = {"pythonVersion": ".".join(map(str, sys.version_info[:3])), "opensslVersion": ssl.OPENSSL_VERSION, "x25519mlkem768": False, "pillow": False, "pypdf": False, "re2": False}',
    'try:',
    '    ctx = ssl.create_default_context()',
    '    ctx.set_groups("X25519MLKEM768")',
    '    out["x25519mlkem768"] = True',
    'except Exception as exc:',
    '    out["tlsError"] = str(exc)',
    'for mod, key in (("PIL.Image", "pillow"), ("pypdf", "pypdf"), ("re2", "re2")):',
    '    try:',
    '        __import__(mod)',
    '        out[key] = True',
    '    except Exception:',
    '        out[key] = False',
    'print(json.dumps(out))',
  ].join('\n');
  const res = spawnSync(pythonBin, ['-B', '-c', probeScript], {
    encoding: 'utf8',
    timeout: 5000,
    env: { ...process.env, PYTHONUTF8: '1', PYTHONDONTWRITEBYTECODE: '1' },
  });
  if (res.error || res.status !== 0) {
    return {
      ok: false,
      pythonBin,
      error: res.error?.message || res.stderr?.trim() || `Exited with status ${res.status}`,
    };
  }
  try {
    return { ok: true, pythonBin, ...JSON.parse(String(res.stdout || '').trim()) };
  } catch (err) {
    return { ok: false, pythonBin, error: err?.message || 'Invalid probe JSON output' };
  }
}

function printHelp() {
  console.log(`AegisCore CLI — 生成式 LLM 审查过滤网关与管理工具

用法:
  aegiscore start [options]       启动完整网关 + 双进程外审查插件 + 环回控制台
    --state-dir <path>             私有状态目录 (默认 ~/.aegis-core, 权限 0700)
    --gateway-host <host>          网关监听地址 (默认 127.0.0.1)
    --gateway-port <port>          网关监听端口 (默认 ${DEFAULT_GATEWAY_PORT})
    --console-port <port>          控制台环回端口 (默认 ${DEFAULT_CONSOLE_PORT})
    --no-console                   禁用本地 Web 控制台 (无头模式可通过环境变量注入 API 密钥)
    --no-rule-fence                禁用 Stage 1 离线规则围栏
    --no-llm-guard                 禁用 Stage 2 多模态 LLM 审查引擎
    --require-frozen-rpm           强制校验根目录下冻结的 rpm.json

  aegiscore doctor [options]      诊断 Node/Python PQC 支持、可选依赖、目录权限与 RPM 状态
    --state-dir <path>             要检查的状态目录
    --python <path>                显式指定要探测的 Python 解释器
    --gateway-url <url>            可选：顺带探测运行中网关的 /health 状态

  aegiscore status [options]      查询运行中网关的 /health 与 /v1/status
  aegiscore metrics [options]     查询运行中网关的 /v1/metrics (--format json|prometheus)
  aegiscore alerts [options]      查询运行中网关的 /v1/alerts 告警列表与投递记录
  aegiscore inspect [options]     调用运行中网关 /v1/inspect 执行单次审查
    --stage <input|output|combined> --text <str> | --stdin
    --gateway-url <url>            网关地址 (默认 http://127.0.0.1:${DEFAULT_GATEWAY_PORT})

  aegiscore secrets <subcmd>      管理 0600 插件密钥库 (默认仅输出键名与时间戳，不回显明文)
    list   [--unit <id>] [--state-dir <path>]
    set    --unit <id> --key <KEY> (--value-stdin | --from-env <VAR> | --value <VAL>) [--dry-run]
    delete --unit <id> --key <KEY> [--dry-run]
    rotate --target <gateway|admin> [--grace-seconds <0..86400>] [--dry-run] [--print-once]
                                   标准单元: gateway-upstream (UPSTREAM_API_KEY/GATEWAY_API_KEY)
                                             gateway-admin (GATEWAY_ADMIN_API_KEY)
                                             gateway-observability (OTLP_AUTH_TOKEN 等 OTLP 导出 Bearer 令牌)
                                             alert-notifier (webhook/飞书/钉钉签名密钥与 SMTP 邮件密码)

  aegiscore config <show|validate> [--kind all|fence|moderation|alert] [--state-dir <path>]
                                   查看（脱敏）或校验已持久化策略配置

  aegiscore logs [options]        按条件检索 0600 脱敏审计日志 (audit.jsonl)
    --limit <1..500>               返回最近条数 (默认 50)
    --event <name>                 按事件名过滤 (如 moderation_decision / alert_triggered)
    --decision <allow|block|redact|escalate>
    --rule <ruleId>                按命中的规则 ID 过滤
    --since <ISO|10m|2h|1d>        过滤时间窗口起点 (ISO-8601 或相对时长 s/m/h/d)
    --state-dir <path>             要查询的状态目录

  aegiscore auth <subcmd>         控制台身份与 PassKey 管理
    init   [--state-dir <path>]    签发一次性控制台初始化配置码 (10 分钟有效)
    list   [--state-dir <path>]    列出当前密码状态及已登记 PassKey (含 ML-DSA-65 标识)
    revoke --id <credId> [--force] [--state-dir <path>]
                                   吊销指定 PassKey (默认禁止删除最后一个无口令兜底的凭据)

  aegiscore ollama <subcmd>       本机 / 局域网 Ollama 模型管理
    status [--endpoint URL] [--allow-private]
    start  [--endpoint URL]
    pull   --model <tag> [--endpoint URL] [--allow-private] [--no-wait]
    test   --model <tag> [--endpoint URL] [--allow-private]

  aegiscore generate-rpm [--verify] [--out <path>]
                                   生成或校验冻结的 rpm.json

  aegiscore eval [args...]        运行 60 样本离线 JSONL 基准对比评测器 (eval_runner)

  全局参数:
    --json                         强制以结构化脱敏 JSON 输出结果与错误

  核心环境变量:
    AEGIS_STATE_DIR                默认状态目录
    AEGIS_GATEWAY_API_KEY          网关业务调用鉴权密钥 (Authorization: Bearer ...)
    AEGIS_GATEWAY_ADMIN_API_KEY    管理员端点密钥 (/v1/status, /v1/alerts, /v1/metrics，须与业务密钥不同)
    AEGIS_UPSTREAM_API_KEY         转发至上游 LLM 的 Bearer 密钥
    AEGIS_PYTHON_PATH              指定链接支持 X25519MLKEM768 的 OpenSSL 3.5+ 的 Python 解释器路径
    AEGIS_ALIYUN_TLS_MODE          阿里云审核出站 TLS 例外：required（默认，混合组）或 x25519
                                   （仅限公网 green-cip.<region>.aliyuncs.com；见 docs/reviews/2026-12-09-aliyun-tls-exception.md）
    AEGIS_WORKER_MAX_RSS_MB        Worker 进程 RSS 看门狗阈值 (默认 512，0 表示关闭)
    AEGIS_WORKER_POOL_SIZE         每插件进程外 Worker 实例数 (默认 1，上限 8；按 streamId 亲和分片，仅对本地 spawn 生效)
    AEGIS_FENCE_USE_RE2            设为 1 启用可选 google-re2 线性正则后端 (需安装 .[regex])
    AEGIS_SANDBOX_PDF_EXTRACT      设为 1 启用受限 -B -I 子进程纯文本 PDF 沙箱 (需安装 .[pdf])
    (观测配置)                     OTLP 导出与 W3C traceparent 传播经 moderation 策略文件 observability 段开启
                                   (控制台「LLM 审查策略」可编辑)；OTLP Bearer 令牌存 gateway-observability 密钥库单元
`);
}

async function cmdStart(args) {
  const stateDir = resolveStateDirFlag(args);
  ensurePrivateDir(stateDir);
  const gatewayHost = getFlag(args, '--gateway-host', '127.0.0.1');
  const gatewayPort = parsePortFlag(getFlag(args, '--gateway-port', String(DEFAULT_GATEWAY_PORT)), '--gateway-port');
  const noConsole = hasFlag(args, '--no-console');
  const consolePort = noConsole
    ? DEFAULT_CONSOLE_PORT
    : parsePortFlag(getFlag(args, '--console-port', String(DEFAULT_CONSOLE_PORT)), '--console-port');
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

async function cmdDoctor(args) {
  const stateDir = resolveStateDirFlag(args);
  const pythonBin = getFlag(args, '--python', null)
    || process.env.AEGIS_PYTHON_PATH?.trim()
    || (process.platform === 'win32' ? 'python' : 'python3');
  const gatewayUrlArg = getFlag(args, '--gateway-url', null);
  const checks = [];

  const nodeMajor = Number(String(process.versions.node || '').split('.')[0]);
  checks.push({
    id: 'node_version',
    status: Number.isInteger(nodeMajor) && nodeMajor >= 24 ? 'pass' : 'fail',
    detail: `Node.js v${process.versions.node}`,
    ...(nodeMajor < 24 ? { hint: 'Upgrade to Node.js >= 24.' } : {}),
  });

  try {
    const tls = outboundTlsOptions();
    checks.push({
      id: 'node_tls_pqc',
      status: 'pass',
      detail: `${tls.minVersion} (${tls.ecdhCurve}) supported by Node`,
    });
  } catch (err) {
    checks.push({
      id: 'node_tls_pqc',
      status: 'fail',
      detail: err?.message || 'Node TLS 1.3 X25519MLKEM768 unsupported',
      hint: 'Use a Node.js >= 24 build linked against OpenSSL 3.5+ with X25519MLKEM768.',
    });
  }

  try {
    crypto.generateKeyPairSync('ml-dsa-65');
    checks.push({
      id: 'node_mldsa65',
      status: 'pass',
      detail: 'ML-DSA-65 AKP PassKey cryptography supported',
    });
  } catch (err) {
    checks.push({
      id: 'node_mldsa65',
      status: 'fail',
      detail: err?.message || 'ML-DSA-65 unsupported by Node runtime',
      hint: 'Upgrade Node.js/OpenSSL so crypto supports ml-dsa-65 and AKP JWK import.',
    });
  }

  const pyProbe = inspectPythonCapabilities(pythonBin);
  if (!pyProbe.ok) {
    checks.push({
      id: 'python_runtime',
      status: 'fail',
      detail: `Failed to execute ${pythonBin}: ${pyProbe.error}`,
      hint: 'Install Python >= 3.10 or set AEGIS_PYTHON_PATH / --python.',
    });
  } else {
    const parts = pyProbe.pythonVersion.split('.').map(Number);
    const pyOk = parts[0] > 3 || (parts[0] === 3 && parts[1] >= 10);
    checks.push({
      id: 'python_runtime',
      status: pyOk ? 'pass' : 'fail',
      detail: `Python ${pyProbe.pythonVersion} (${pyProbe.opensslVersion}) via ${pythonBin}`,
      ...(pyOk ? {} : { hint: 'Python >= 3.10 is required.' }),
    });
    checks.push({
      id: 'python_tls_pqc',
      status: pyProbe.x25519mlkem768 ? 'pass' : 'warn',
      detail: pyProbe.x25519mlkem768
        ? `X25519MLKEM768 enabled (${pyProbe.opensslVersion})`
        : `X25519MLKEM768 unsupported by ${pyProbe.opensslVersion} (outbound cloud/remote HTTPS will fail closed; offline mode still works)`,
      ...(pyProbe.x25519mlkem768 ? {} : { hint: 'Set AEGIS_PYTHON_PATH to a Python built against OpenSSL 3.5+ before enabling cloud moderation or remote HTTPS endpoints.' }),
    });
    const missingExtras = [];
    if (!pyProbe.pillow) missingExtras.push('Pillow (.[media])');
    if (!pyProbe.pypdf) missingExtras.push('pypdf (.[pdf])');
    if (!pyProbe.re2) missingExtras.push('google-re2 (.[regex])');
    checks.push({
      id: 'python_extras',
      status: missingExtras.length === 0 ? 'pass' : 'warn',
      detail: missingExtras.length === 0
        ? 'All optional Python extras installed (Pillow, pypdf, google-re2)'
        : `Optional Python extras missing: ${missingExtras.join(', ')}`,
      ...(missingExtras.length > 0 ? { hint: 'Install optional extras with: pip install -e ".[all]"' } : {}),
    });
  }

  const consoleDistPath = path.join(ROOT_DIR, 'packages', 'console', 'dist', 'console.js');
  const hasConsoleDist = fs.existsSync(consoleDistPath);
  checks.push({
    id: 'console_bundle',
    status: hasConsoleDist ? 'pass' : 'fail',
    detail: hasConsoleDist ? 'Offline console bundle present' : 'Missing packages/console/dist/console.js',
    ...(hasConsoleDist ? {} : { hint: 'Run: pnpm run build:console' }),
  });

  const rpmPath = path.join(ROOT_DIR, 'rpm.json');
  if (!fs.existsSync(rpmPath)) {
    checks.push({
      id: 'rpm_manifest',
      status: 'warn',
      detail: 'rpm.json not found (required only for --require-frozen-rpm)',
      hint: 'Generate with: pnpm run generate:rpm',
    });
  } else {
    try {
      const parsedRpm = JSON.parse(fs.readFileSync(rpmPath, 'utf8'));
      await verifyWorkspaceRpm(ROOT_DIR, parsedRpm);
      checks.push({
        id: 'rpm_manifest',
        status: 'pass',
        detail: `rpm.json verified (${parsedRpm.manifestHash})`,
      });
    } catch (err) {
      checks.push({
        id: 'rpm_manifest',
        status: 'fail',
        detail: `rpm.json invalid or stale: ${err?.message || 'verification error'}`,
        hint: 'Regenerate from trusted source with: pnpm run generate:rpm',
      });
    }
  }

  let stateDirOk = false;
  if (!fs.existsSync(stateDir)) {
    checks.push({
      id: 'state_dir',
      status: 'warn',
      detail: `State directory does not exist yet: ${stateDir}`,
      hint: 'Run deploy.sh or aegiscore auth init / secrets rotate to initialize with 0700.',
    });
  } else {
    const st = fs.lstatSync(stateDir);
    if (st.isSymbolicLink() || !st.isDirectory()) {
      checks.push({ id: 'state_dir', status: 'fail', detail: `State path must be a regular directory: ${stateDir}` });
    } else if (process.platform !== 'win32' && (st.mode & 0o077) !== 0) {
      checks.push({
        id: 'state_dir',
        status: 'fail',
        detail: `State directory permissions too permissive (${(st.mode & 0o777).toString(8)}): ${stateDir}`,
        hint: `Restrict permissions with: chmod 700 ${stateDir}`,
      });
    } else {
      stateDirOk = true;
      checks.push({ id: 'state_dir', status: 'pass', detail: `Private directory ready: ${stateDir}` });
    }
  }

  const gwTok = resolveToken(stateDirOk ? stateDir : null, {
    envKey: 'AEGIS_GATEWAY_API_KEY',
    unitId: 'gateway-upstream',
    secretKey: 'GATEWAY_API_KEY',
  });
  const admTok = resolveToken(stateDirOk ? stateDir : null, {
    envKey: 'AEGIS_GATEWAY_ADMIN_API_KEY',
    unitId: 'gateway-admin',
    secretKey: 'GATEWAY_ADMIN_API_KEY',
  });
  const upTok = resolveToken(stateDirOk ? stateDir : null, {
    envKey: 'AEGIS_UPSTREAM_API_KEY',
    unitId: 'gateway-upstream',
    secretKey: 'UPSTREAM_API_KEY',
  });
  const gwPrevTok = resolveActivePreviousVaultToken(stateDirOk ? stateDir : null, {
    primarySource: gwTok.source,
    unitId: 'gateway-upstream',
    prevSecretKey: 'GATEWAY_API_KEY_PREVIOUS',
    expiresKey: 'GATEWAY_API_KEY_PREVIOUS_EXPIRES_AT',
  });
  const admPrevTok = resolveActivePreviousVaultToken(stateDirOk ? stateDir : null, {
    primarySource: admTok.source,
    unitId: 'gateway-admin',
    prevSecretKey: 'GATEWAY_ADMIN_API_KEY_PREVIOUS',
    expiresKey: 'GATEWAY_ADMIN_API_KEY_PREVIOUS_EXPIRES_AT',
  });
  for (const s of [gwTok.token, admTok.token, upTok.token, gwPrevTok, admPrevTok]) {
    if (s) extraSecretsToRedact.push(s);
  }
  const gwKeys = [gwTok.token, gwPrevTok].filter(Boolean);
  const admKeys = [admTok.token, admPrevTok].filter(Boolean);
  const distinctOk = !gwKeys.some(gk => admKeys.includes(gk));
  checks.push({
    id: 'credentials',
    status: !distinctOk ? 'fail' : (gwTok.token && admTok.token ? 'pass' : 'warn'),
    detail: `GATEWAY_API_KEY=${gwTok.source}, GATEWAY_ADMIN_API_KEY=${admTok.source}, UPSTREAM_API_KEY=${upTok.source}`,
    ...(!distinctOk
      ? { hint: 'GATEWAY_ADMIN_API_KEY and GATEWAY_API_KEY (including active grace keys) must differ. Rotate one with: aegiscore secrets rotate --target admin' }
      : (!(gwTok.token && admTok.token)
          ? { hint: 'Initialize production keys with: aegiscore secrets rotate --target gateway && aegiscore secrets rotate --target admin' }
          : {})),
  });

  if (gatewayUrlArg) {
    const origin = parseGatewayUrl(gatewayUrlArg);
    try {
      const resp = await requestGateway(origin, '/health', { timeoutMs: 2500 });
      let body = null;
      try { body = JSON.parse(resp.text); } catch {}
      checks.push({
        id: 'gateway_live',
        status: resp.ok ? 'pass' : 'fail',
        detail: `HTTP ${resp.status} ${body?.status || ''}`.trim(),
      });
    } catch (err) {
      checks.push({
        id: 'gateway_live',
        status: 'fail',
        detail: redactText(`Unable to reach ${origin}/health: ${err?.message || 'network error'}`, extraSecretsToRedact),
      });
    }
  }

  const hasFail = checks.some(c => c.status === 'fail');
  if (hasFail) process.exitCode = 1;
  console.log(JSON.stringify({ ok: !hasFail, stateDir, checks }, null, 2));
}

async function requestGateway(origin, pathname, { method = 'GET', token = null, body = undefined, timeoutMs = 10000 } = {}) {
  const parsed = new URL(`${origin}${pathname}`);
  const isHttps = parsed.protocol === 'https:';
  const bareHost = parsed.hostname.replace(/^\[(.*)\]$/, '$1');
  const tlsOpts = isHttps ? outboundTlsOptions(isIpLiteralVersion(bareHost) ? undefined : bareHost) : {};
  const transport = isHttps ? https : http;
  const payloadBuf = body !== undefined ? Buffer.from(JSON.stringify(body), 'utf8') : null;
  const headers = { Accept: 'application/json, text/plain;version=0.0.4' };
  if (token) headers.Authorization = `Bearer ${token}`;
  if (payloadBuf) {
    headers['Content-Type'] = 'application/json';
    headers['Content-Length'] = String(payloadBuf.length);
  }

  return new Promise((resolve, reject) => {
    let settled = false;
    let timer = null;
    const done = (err, val) => {
      if (settled) return;
      settled = true;
      if (timer) clearTimeout(timer);
      if (err) reject(err);
      else resolve(val);
    };

    const req = transport.request({
      hostname: bareHost,
      port: parsed.port ? Number(parsed.port) : (isHttps ? 443 : 80),
      path: parsed.pathname + parsed.search,
      method,
      ...tlsOpts,
      headers,
      timeout: timeoutMs,
    }, res => {
      const status = res.statusCode || 0;
      if (status >= 300 && status < 400) {
        res.resume();
        done(makeCliError('HTTP_REDIRECT_REJECTED', `Gateway ${method} ${pathname} attempted redirect HTTP ${status}, which is rejected.`));
        return;
      }
      const chunks = [];
      let bytes = 0;
      res.on('data', chunk => {
        if (settled) return;
        bytes += chunk.length;
        if (bytes > MAX_CLI_RESPONSE_BYTES) {
          req.destroy();
          done(makeCliError('RESPONSE_TOO_LARGE', `Gateway response exceeded ${MAX_CLI_RESPONSE_BYTES} byte limit.`));
          return;
        }
        chunks.push(chunk);
      });
      res.on('end', () => {
        if (settled) return;
        done(null, {
          status,
          ok: status >= 200 && status < 300,
          contentType: String(res.headers['content-type'] || ''),
          text: Buffer.concat(chunks).toString('utf8'),
        });
      });
      res.on('error', err => done(err));
    });

    timer = setTimeout(() => {
      req.destroy();
      done(makeCliError('GATEWAY_TIMEOUT', `Gateway request timed out after ${timeoutMs}ms.`));
    }, timeoutMs);
    timer.unref?.();
    req.on('error', err => done(err));
    if (payloadBuf) req.write(payloadBuf);
    req.end();
  });
}

async function fetchGatewayEndpoint(origin, pathname, { method = 'GET', token = null, body = undefined } = {}) {
  const resp = await requestGateway(origin, pathname, { method, token, body, timeoutMs: 10000 });
  if (!resp.ok) {
    let parsedErr = resp.text;
    try {
      const j = JSON.parse(resp.text);
      parsedErr = j?.error?.message || j?.error || resp.text;
    } catch {}
    throw makeCliError(`HTTP_${resp.status}`, `Gateway ${method} ${pathname} returned HTTP ${resp.status}: ${parsedErr}`);
  }
  return {
    status: resp.status,
    contentType: resp.contentType,
    text: resp.text,
  };
}

async function cmdStatus(args) {
  const origin = parseGatewayUrl(getFlag(args, '--gateway-url', null));
  const stateDir = resolveStateDirFlag(args);
  const { token, source } = resolveToken(stateDir, {
    envKey: 'AEGIS_GATEWAY_ADMIN_API_KEY',
    unitId: 'gateway-admin',
    secretKey: 'GATEWAY_ADMIN_API_KEY',
  });
  if (token) extraSecretsToRedact.push(token);
  const healthRes = await fetchGatewayEndpoint(origin, '/health');
  const statusRes = await fetchGatewayEndpoint(origin, '/v1/status', { token });
  console.log(JSON.stringify({
    ok: true,
    gatewayUrl: origin,
    authSource: source,
    health: JSON.parse(healthRes.text),
    status: JSON.parse(statusRes.text),
  }, null, 2));
}

async function cmdMetrics(args, { jsonOutput }) {
  const origin = parseGatewayUrl(getFlag(args, '--gateway-url', null));
  const stateDir = resolveStateDirFlag(args);
  const format = getFlag(args, '--format', 'json');
  if (format !== 'json' && format !== 'prometheus') {
    throw makeCliError('INVALID_FORMAT', '--format must be json or prometheus.');
  }
  const { token, source } = resolveToken(stateDir, {
    envKey: 'AEGIS_GATEWAY_ADMIN_API_KEY',
    unitId: 'gateway-admin',
    secretKey: 'GATEWAY_ADMIN_API_KEY',
  });
  if (token) extraSecretsToRedact.push(token);
  const suffix = format === 'prometheus' ? '?format=prometheus' : '';
  const res = await fetchGatewayEndpoint(origin, `/v1/metrics${suffix}`, { token });
  if (format === 'prometheus') {
    if (jsonOutput) {
      console.log(JSON.stringify({ ok: true, gatewayUrl: origin, authSource: source, format, metricsText: res.text }, null, 2));
    } else {
      process.stdout.write(res.text);
    }
    return;
  }
  console.log(JSON.stringify({ ok: true, gatewayUrl: origin, authSource: source, ...JSON.parse(res.text) }, null, 2));
}

async function cmdAlerts(args) {
  const origin = parseGatewayUrl(getFlag(args, '--gateway-url', null));
  const stateDir = resolveStateDirFlag(args);
  const { token, source } = resolveToken(stateDir, {
    envKey: 'AEGIS_GATEWAY_ADMIN_API_KEY',
    unitId: 'gateway-admin',
    secretKey: 'GATEWAY_ADMIN_API_KEY',
  });
  if (token) extraSecretsToRedact.push(token);
  const res = await fetchGatewayEndpoint(origin, '/v1/alerts', { token });
  console.log(JSON.stringify({ ok: true, gatewayUrl: origin, authSource: source, ...JSON.parse(res.text) }, null, 2));
}

async function cmdInspect(args) {
  const origin = parseGatewayUrl(getFlag(args, '--gateway-url', null));
  const stateDir = resolveStateDirFlag(args);
  const stage = getFlag(args, '--stage', 'input');
  if (!['input', 'output', 'combined'].includes(stage)) {
    throw makeCliError('INVALID_STAGE', '--stage must be input, output, or combined.');
  }
  const text = hasFlag(args, '--stdin')
    ? fs.readFileSync(0, 'utf8')
    : getFlag(args, '--text', null);
  if (typeof text !== 'string') {
    throw makeCliError('MISSING_INPUT', 'Provide --text <string> or --stdin for inspect.');
  }
  const { token, source } = resolveToken(stateDir, {
    envKey: 'AEGIS_GATEWAY_API_KEY',
    unitId: 'gateway-upstream',
    secretKey: 'GATEWAY_API_KEY',
  });
  if (token) extraSecretsToRedact.push(token);
  const res = await fetchGatewayEndpoint(origin, '/v1/inspect', {
    method: 'POST',
    token,
    body: { stage, text },
  });
  console.log(JSON.stringify({ ok: true, gatewayUrl: origin, authSource: source, ...JSON.parse(res.text) }, null, 2));
}

function cmdSecrets(args, extraSecretsToRedact) {
  const sub = args[0];
  const rest = args.slice(1);
  const stateDir = resolveStateDirFlag(rest);
  const dryRun = hasFlag(rest, '--dry-run');

  if (sub === 'list') {
    const unitId = getFlag(rest, '--unit', null);
    if (!fs.existsSync(stateDir)) {
      console.log(JSON.stringify({ ok: true, stateDir, exists: false, units: [] }, null, 2));
      return;
    }
    const store = createPluginSecretsStore({ stateDir, requirePrivateState: true });
    if (unitId) {
      const meta = store.adminView.getUnitSecretMeta(unitId);
      console.log(JSON.stringify({ ok: true, stateDir, units: [meta] }, null, 2));
      return;
    }
    const units = store.adminView.listUnitsMeta();
    console.log(JSON.stringify({ ok: true, stateDir, units }, null, 2));
    return;
  }

  if (sub === 'set') {
    const unitId = getFlag(rest, '--unit', null);
    const key = getFlag(rest, '--key', null);
    if (!unitId || !key) throw makeCliError('MISSING_ARGS', 'Usage: aegiscore secrets set --unit <id> --key <KEY> (--value-stdin | --from-env <VAR> | --value <VAL>)');
    const value = readSecretInput(rest, extraSecretsToRedact);
    if (dryRun) {
      const memStore = createPluginSecretsStore({ stateDir: null, requirePrivateState: false });
      const meta = memStore.adminView.setSecrets(unitId, { [key]: value });
      console.log(JSON.stringify({ ok: true, dryRun: true, stateDir, meta }, null, 2));
      return;
    }
    ensurePrivateDir(stateDir);
    const store = createPluginSecretsStore({ stateDir, requirePrivateState: true });
    const meta = store.adminView.setSecrets(unitId, { [key]: value });
    console.log(JSON.stringify({ ok: true, dryRun: false, stateDir, meta }, null, 2));
    return;
  }

  if (sub === 'delete') {
    const unitId = getFlag(rest, '--unit', null);
    const key = getFlag(rest, '--key', null);
    if (!unitId || !key) throw makeCliError('MISSING_ARGS', 'Usage: aegiscore secrets delete --unit <id> --key <KEY>');
    if (dryRun) {
      const memStore = createPluginSecretsStore({ stateDir: null, requirePrivateState: false });
      const dryOut = memStore.adminView.deleteSecret(unitId, key);
      console.log(JSON.stringify({ ok: true, dryRun: true, stateDir, unitId: dryOut.meta.unitId, key }, null, 2));
      return;
    }
    const store = createPluginSecretsStore({ stateDir, requirePrivateState: true });
    const out = store.adminView.deleteSecret(unitId, key);
    console.log(JSON.stringify({ ok: true, dryRun: false, stateDir, ...out }, null, 2));
    return;
  }

  if (sub === 'rotate') {
    const target = getFlag(rest, '--target', null);
    const printOnce = hasFlag(rest, '--print-once');
    const graceRaw = getFlag(rest, '--grace-seconds', '0');
    const graceSeconds = Number(graceRaw);
    if (target !== 'gateway' && target !== 'admin') {
      throw makeCliError('INVALID_TARGET', 'Usage: aegiscore secrets rotate --target <gateway|admin> [--grace-seconds <0..86400>] [--dry-run] [--print-once]');
    }
    if (String(graceRaw).trim() === '' || !Number.isInteger(graceSeconds) || graceSeconds < 0 || graceSeconds > 86400) {
      throw makeCliError('INVALID_GRACE_SECONDS', '--grace-seconds must be an integer between 0 and 86400.');
    }
    const spec = target === 'gateway'
      ? {
          unitId: 'gateway-upstream',
          key: 'GATEWAY_API_KEY',
          prevKey: 'GATEWAY_API_KEY_PREVIOUS',
          prevExpiresKey: 'GATEWAY_API_KEY_PREVIOUS_EXPIRES_AT',
          peerUnit: 'gateway-admin',
          peerKey: 'GATEWAY_ADMIN_API_KEY',
          peerPrevKey: 'GATEWAY_ADMIN_API_KEY_PREVIOUS',
          peerEnv: 'AEGIS_GATEWAY_ADMIN_API_KEY',
        }
      : {
          unitId: 'gateway-admin',
          key: 'GATEWAY_ADMIN_API_KEY',
          prevKey: 'GATEWAY_ADMIN_API_KEY_PREVIOUS',
          prevExpiresKey: 'GATEWAY_ADMIN_API_KEY_PREVIOUS_EXPIRES_AT',
          peerUnit: 'gateway-upstream',
          peerKey: 'GATEWAY_API_KEY',
          peerPrevKey: 'GATEWAY_API_KEY_PREVIOUS',
          peerEnv: 'AEGIS_GATEWAY_API_KEY',
        };
    const peerTok = resolveToken(fs.existsSync(stateDir) ? stateDir : null, {
      envKey: spec.peerEnv,
      unitId: spec.peerUnit,
      secretKey: spec.peerKey,
    });
    const peerPrevTok = resolveToken(fs.existsSync(stateDir) ? stateDir : null, {
      envKey: null,
      unitId: spec.peerUnit,
      secretKey: spec.peerPrevKey,
    });
    const existingTok = resolveToken(fs.existsSync(stateDir) ? stateDir : null, {
      envKey: null,
      unitId: spec.unitId,
      secretKey: spec.key,
    });
    const existingPrimary = existingTok.token || null;
    if (existingPrimary) extraSecretsToRedact.push(existingPrimary);

    let generated = crypto.randomBytes(32).toString('base64url');
    while (
      (peerTok.token && generated === peerTok.token)
      || (peerPrevTok.token && generated === peerPrevTok.token)
      || (existingPrimary && generated === existingPrimary)
    ) {
      generated = crypto.randomBytes(32).toString('base64url');
    }
    if (!printOnce) extraSecretsToRedact.push(generated);

    const existingCollidesPeer = Boolean(
      existingPrimary
      && (
        (peerTok.token && existingPrimary === peerTok.token)
        || (peerPrevTok.token && existingPrimary === peerPrevTok.token)
      ),
    );
    const graceActive = graceSeconds > 0 && Boolean(existingPrimary) && !existingCollidesPeer;
    const expiresAtMs = graceActive ? Date.now() + graceSeconds * 1000 : null;
    const previousExpiresAt = expiresAtMs ? new Date(expiresAtMs).toISOString() : null;
    const graceSkippedMeta = existingCollidesPeer && graceSeconds > 0
      ? { graceSkippedReason: 'existing_key_collides_with_peer' }
      : {};

    if (dryRun) {
      console.log(JSON.stringify({
        ok: true,
        dryRun: true,
        target,
        unitId: spec.unitId,
        key: spec.key,
        stateDir,
        graceSeconds,
        graceActive,
        previousExpiresAt,
        ...graceSkippedMeta,
        secretRedacted: true,
      }, null, 2));
      return;
    }
    ensurePrivateDir(stateDir);
    const store = createPluginSecretsStore({ stateDir, requirePrivateState: true });
    const meta = store.adminView.setSecrets(spec.unitId, {
      [spec.key]: generated,
      [spec.prevKey]: graceActive ? existingPrimary : null,
      [spec.prevExpiresKey]: graceActive ? String(expiresAtMs) : null,
    });
    console.log(JSON.stringify({
      ok: true,
      dryRun: false,
      target,
      stateDir,
      graceSeconds,
      graceActive,
      previousExpiresAt,
      ...graceSkippedMeta,
      meta,
      ...(printOnce ? { secret: generated } : { secretRedacted: true }),
    }, null, 2));
    return;
  }

  throw makeCliError('UNKNOWN_SUBCOMMAND', 'Unknown secrets subcommand. Use: aegiscore secrets <list|set|delete|rotate>');
}

function summarizeStoredConfig(_kind, rawConfig) {
  return redactJsonValues(rawConfig);
}

function cmdConfig(args) {
  const sub = args[0] || 'show';
  const rest = args.slice(1);
  if (sub !== 'show' && sub !== 'validate') {
    throw makeCliError('UNKNOWN_SUBCOMMAND', 'Unknown config subcommand. Use: aegiscore config <show|validate> [--kind all|fence|moderation|alert]');
  }
  const stateDir = resolveStateDirFlag(rest);
  const kind = getFlag(rest, '--kind', 'all');
  if (!['all', 'fence', 'moderation', 'alert'].includes(kind)) {
    throw makeCliError('INVALID_KIND', '--kind must be all, fence, moderation, or alert.');
  }
  const kinds = kind === 'all' ? ['fence', 'moderation', 'alert'] : [kind];
  const stateExists = fs.existsSync(stateDir);
  const results = {};
  let allValid = true;

  for (const k of kinds) {
    const filePath = k === 'fence'
      ? fenceConfigFilePath(stateDir)
      : k === 'moderation'
        ? moderationConfigFilePath(stateDir)
        : alertConfigFilePath(stateDir);
    const exists = stateExists && fs.existsSync(filePath);
    try {
      const cfg = k === 'fence'
        ? (stateExists ? readFenceConfigSync(stateDir, { requirePrivateState: true }) : readFenceConfigSync(null))
        : k === 'moderation'
          ? (stateExists ? readModerationConfigSync(stateDir, { requirePrivateState: true }) : readModerationConfigSync(null))
          : (stateExists ? readAlertConfigSync(stateDir, { requirePrivateState: true }) : readAlertConfigSync(null));
      results[k] = {
        exists,
        valid: true,
        schemaVersion: cfg?.schemaVersion ?? null,
        ...(sub === 'show' ? { config: summarizeStoredConfig(k, cfg) } : {}),
      };
    } catch (err) {
      allValid = false;
      results[k] = {
        exists,
        valid: false,
        error: redactSecretsFromText(err?.message || 'Config validation failed.'),
      };
    }
  }

  if (!allValid) process.exitCode = 1;
  console.log(JSON.stringify({ ok: allValid, mode: sub, stateDir, configs: results }, null, 2));
}

function cmdAuth(args) {
  const sub = args[0];
  const rest = args.slice(1);
  const stateDir = resolveStateDirFlag(rest);

  if (sub === 'init') {
    ensurePrivateDir(stateDir);
    const ticket = issueSetupTicketSync(stateDir, { requirePrivateState: true });
    console.log(JSON.stringify({
      ok: true,
      stateDir,
      setupToken: ticket.setupToken,
      expiresAt: new Date(ticket.expiresAt).toISOString(),
      hint: 'Paste setupToken in Console -> 首次初始化 / 绑定 within 10 minutes. This token is scoped to stateDir; the console must run with the same --state-dir or it will be rejected.',
    }, null, 2));
    return;
  }

  if (sub === 'list') {
    if (!fs.existsSync(stateDir)) {
      console.log(JSON.stringify({ ok: true, stateDir, initialized: false, hasPassword: false, passkeyCount: 0, passkeys: [] }, null, 2));
      return;
    }
    const rec = readWebUiAuthSync(stateDir, { requirePrivateState: true });
    const summary = publicWebUiAuthSummary(rec, { includePrivateMeta: true });
    const passkeys = (summary.passkeys || []).map(pk => ({
      ...pk,
      isMlDsa65: pk.alg === -49,
    }));
    console.log(JSON.stringify({ ok: !summary.error, stateDir, ...summary, passkeys }, null, 2));
    if (summary.error) process.exitCode = 1;
    return;
  }

  if (sub === 'revoke') {
    const credentialId = getFlag(rest, '--id', null);
    const force = hasFlag(rest, '--force');
    const result = revokePasskeySync(stateDir, {
      credentialId,
      allowEmpty: force,
      requirePrivateState: true,
    });
    console.log(JSON.stringify({ ok: true, stateDir, ...result }, null, 2));
    return;
  }

  throw makeCliError('UNKNOWN_SUBCOMMAND', 'Unknown auth subcommand. Use: aegiscore auth <init|list|revoke> [--state-dir <path>]');
}

function parseSinceArg(raw) {
  if (raw === null || raw === undefined) return null;
  const text = String(raw).trim();
  const rel = /^(\d+)([smhd])$/i.exec(text);
  if (rel) {
    const qty = Number(rel[1]);
    if (!Number.isFinite(qty) || qty <= 0) {
      throw makeCliError('INVALID_SINCE', '--since relative duration must be positive (e.g. 10m, 2h, 1d).');
    }
    const unit = rel[2].toLowerCase();
    const mult = unit === 's' ? 1000 : unit === 'm' ? 60_000 : unit === 'h' ? 3_600_000 : 86_400_000;
    return Date.now() - qty * mult;
  }
  if (/[-T:]/.test(text)) {
    const parsed = Date.parse(text);
    if (Number.isFinite(parsed)) return parsed;
  }
  throw makeCliError('INVALID_SINCE', '--since must be an ISO-8601 timestamp or relative duration (e.g. 10m, 2h, 1d).');
}

function cmdLogs(args) {
  const stateDir = resolveStateDirFlag(args);
  const limitRaw = getFlag(args, '--limit', '50');
  const limit = Number(limitRaw);
  if (String(limitRaw).trim() === '' || !Number.isInteger(limit) || limit < 1 || limit > 500) {
    throw makeCliError('INVALID_LIMIT', '--limit must be an integer between 1 and 500.');
  }
  const eventFilter = getFlag(args, '--event', null);
  const decisionFilter = getFlag(args, '--decision', null);
  if (decisionFilter && !['allow', 'block', 'redact', 'escalate'].includes(decisionFilter)) {
    throw makeCliError('INVALID_DECISION', '--decision must be one of allow, block, redact, escalate.');
  }
  const ruleFilter = getFlag(args, '--rule', null);
  const sinceRaw = getFlag(args, '--since', null);
  const sinceMs = parseSinceArg(sinceRaw);

  const filters = {
    limit,
    event: eventFilter || null,
    decision: decisionFilter || null,
    rule: ruleFilter || null,
    since: sinceMs !== null ? new Date(sinceMs).toISOString() : null,
  };

  if (!fs.existsSync(stateDir)) {
    console.log(JSON.stringify({ ok: true, stateDir, totalMatched: 0, count: 0, filters, items: [] }, null, 2));
    return;
  }
  assertPrivateState(stateDir, { requirePrivateState: true });
  const recent = readRecentAuditLogsSync(stateDir, { limit: 500 });
  const matched = recent.filter(entry => {
    if (eventFilter && entry?.event !== eventFilter) return false;
    if (decisionFilter && entry?.decision !== decisionFilter) return false;
    if (ruleFilter && (entry?.ruleId || entry?.rule) !== ruleFilter) return false;
    if (sinceMs !== null) {
      const ts = Date.parse(entry?.time || '');
      if (!Number.isFinite(ts) || ts < sinceMs) return false;
    }
    return true;
  });
  const sliced = matched.slice(0, limit);
  const items = redactJsonValues(sliced);
  console.log(JSON.stringify({
    ok: true,
    stateDir,
    totalMatched: matched.length,
    count: items.length,
    filters,
    items,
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
    if (!model) throw makeCliError('MISSING_MODEL', '--model <tag> is required.');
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
    if (!model) throw makeCliError('MISSING_MODEL', '--model <tag> is required.');
    console.log(JSON.stringify(await ctrl.testModel({ endpoint, model, allowPrivateNetwork }), null, 2));
    return;
  }
  throw makeCliError('UNKNOWN_SUBCOMMAND', `Unknown ollama subcommand: ${sub}`);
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
  const pythonBin = process.env.AEGIS_PYTHON_PATH?.trim() || (process.platform === 'win32' ? 'python' : 'python3');
  const defaultDataset = path.join(pluginDir, 'test', 'fixtures', 'offline-policy.jsonl');
  const defaultBaseline = path.join(pluginDir, 'test', 'fixtures', 'offline-baseline.json');
  const pyArgs = args.length > 0
    ? ['-B', '-m', 'engine.eval_runner', ...args]
    : ['-B', '-m', 'engine.eval_runner', '--dataset', defaultDataset, '--baseline', defaultBaseline];
  const exitCode = await new Promise((resolve, reject) => {
    const child = spawn(pythonBin, pyArgs, {
      cwd: pluginDir,
      stdio: 'inherit',
      env: { ...process.env, PYTHONUTF8: '1', PYTHONDONTWRITEBYTECODE: '1' },
    });
    child.on('error', reject);
    child.on('exit', code => resolve(code ?? 1));
  });
  process.exitCode = exitCode;
}

const rawArgv = process.argv.slice(2);
const jsonOutput = hasFlag(rawArgv, '--json');

async function main() {
  const withoutJson = stripFlag(rawArgv[0] === '--' ? rawArgv.slice(1) : rawArgv, '--json', false);
  const [cmd, ...rest] = withoutJson;
  if (!cmd || cmd === '-h' || cmd === '--help' || cmd === 'help') {
    printHelp();
    return;
  }
  switch (cmd) {
    case 'start': await cmdStart(rest); break;
    case 'doctor': await cmdDoctor(rest); break;
    case 'status': await cmdStatus(rest); break;
    case 'metrics': await cmdMetrics(rest, { jsonOutput }); break;
    case 'alerts': await cmdAlerts(rest); break;
    case 'inspect': await cmdInspect(rest); break;
    case 'secrets': cmdSecrets(rest, extraSecretsToRedact); break;
    case 'config': cmdConfig(rest); break;
    case 'auth': cmdAuth(rest); break;
    case 'logs': cmdLogs(rest); break;
    case 'ollama': await cmdOllama(rest); break;
    case 'generate-rpm': await cmdRpm(rest); break;
    case 'eval': await cmdEval(rest); break;
    default:
      throw makeCliError('UNKNOWN_COMMAND', `Unknown command: ${cmd}`);
  }
}

main().catch(err => {
  const safeMsg = redactText(err?.message || err, extraSecretsToRedact);
  if (jsonOutput) {
    console.error(JSON.stringify({
      ok: false,
      error: { code: err?.code || 'CLI_ERROR', message: safeMsg },
    }, null, 2));
  } else {
    console.error(safeMsg);
  }
  process.exitCode = 1;
});
