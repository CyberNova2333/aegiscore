#!/usr/bin/env node
// SPDX-License-Identifier: AGPL-3.0-only
// Install or uninstall global CLI wrapper commands (aegiscore and compatibility alias aegis-core) into a directory on PATH.
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

const ROOT_DIR = path.resolve(import.meta.dirname, '..');
const CLI_PATH = path.join(ROOT_DIR, 'scripts', 'aegis-cli.mjs');
const PRIMARY_CMD = 'aegiscore';
const ALIAS_CMD = 'aegis-core';
const MANAGED_MARKER = '# Managed by AegisCore scripts/install-cli.mjs';

class CliInstallError extends Error {
  constructor(code, message, details = undefined) {
    super(message);
    this.code = code;
    this.details = details;
  }
}

function expandHome(rawPath) {
  const s = String(rawPath || '').trim();
  if (s === '~') return os.homedir();
  if (s.startsWith('~/') || s.startsWith('~\\')) {
    return path.join(os.homedir(), s.slice(2));
  }
  return s;
}

function assertNoControlChars(value, label) {
  if (/[\r\n\0]/.test(value)) {
    throw new CliInstallError('INVALID_PATH', `${label} must not contain newline or NUL characters.`);
  }
}

function shellSingleQuote(value) {
  assertNoControlChars(value, 'Shell argument');
  return `'${String(value).replace(/'/g, "'\\''")}'`;
}

function printHelp() {
  console.log(`AegisCore Global CLI Installer

Usage:
  node scripts/install-cli.mjs [options]
  pnpm run install:cli [-- [options]]
  pnpm run uninstall:cli [-- [options]]

Options:
  --bin-dir <path>   Target bin directory (default: ~/.local/bin)
  --node <path>      Preferred Node.js executable fallback (default: current node binary)
  --no-alias         Skip creating compatibility symlink '${ALIAS_CMD}' -> '${PRIMARY_CMD}'
  --force            Overwrite unmanaged existing files or symlinks at target paths
  --uninstall        Remove managed wrappers/symlinks from --bin-dir
  --dry-run          Print planned operations without modifying the filesystem
  --json             Emit structured JSON output
  -h, --help         Show this help message
`);
}

function parseArgs(argv) {
  const opts = {
    binDir: path.join(os.homedir(), '.local', 'bin'),
    nodeBin: process.execPath,
    explicitNode: false,
    noAlias: false,
    force: false,
    uninstall: false,
    dryRun: false,
    json: false,
    help: false,
  };

  const takeValue = (flag, idx) => {
    const raw = argv[idx];
    const eqIdx = raw.indexOf('=');
    if (eqIdx !== -1) {
      return { value: raw.slice(eqIdx + 1), consumed: 0 };
    }
    const next = argv[idx + 1];
    if (next === undefined || next === '') {
      throw new CliInstallError('MISSING_VALUE', `Missing value for ${flag}.`);
    }
    return { value: next, consumed: 1 };
  };

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--') continue;
    if (arg === '-h' || arg === '--help') {
      opts.help = true;
      continue;
    }
    if (arg === '--no-alias') {
      opts.noAlias = true;
      continue;
    }
    if (arg === '--force') {
      opts.force = true;
      continue;
    }
    if (arg === '--uninstall') {
      opts.uninstall = true;
      continue;
    }
    if (arg === '--dry-run') {
      opts.dryRun = true;
      continue;
    }
    if (arg === '--json') {
      opts.json = true;
      continue;
    }
    if (arg === '--bin-dir' || arg.startsWith('--bin-dir=')) {
      const { value, consumed } = takeValue('--bin-dir', i);
      i += consumed;
      assertNoControlChars(value, '--bin-dir');
      const expanded = expandHome(value);
      if (!expanded) throw new CliInstallError('INVALID_PATH', '--bin-dir cannot be empty.');
      opts.binDir = path.resolve(expanded);
      continue;
    }
    if (arg === '--node' || arg.startsWith('--node=')) {
      const { value, consumed } = takeValue('--node', i);
      i += consumed;
      assertNoControlChars(value, '--node');
      const expanded = expandHome(value);
      if (!expanded) throw new CliInstallError('INVALID_PATH', '--node cannot be empty.');
      opts.nodeBin = expanded.includes(path.sep) || expanded.startsWith('.')
        ? path.resolve(expanded)
        : expanded;
      opts.explicitNode = true;
      continue;
    }
    throw new CliInstallError('UNKNOWN_OPTION', `Unknown option: ${arg}`);
  }

  return opts;
}

function lstatOrNull(targetPath) {
  try {
    return fs.lstatSync(targetPath);
  } catch (err) {
    if (err && err.code === 'ENOENT') return null;
    throw err;
  }
}

function realpathOrNull(targetPath) {
  try {
    return fs.realpathSync(targetPath);
  } catch {
    return null;
  }
}

function isManagedWrapperFile(targetPath, st) {
  if (!st || !st.isFile()) return false;
  try {
    const content = fs.readFileSync(targetPath, 'utf8');
    return content.includes(MANAGED_MARKER);
  } catch {
    return false;
  }
}

function unquoteSingleShellToken(token) {
  if (!token || token.length < 2 || !token.startsWith("'") || !token.endsWith("'")) return null;
  return token.slice(1, -1).replace(/'\\''/g, "'");
}

function isLegacyDeployWrapper(targetPath, st) {
  if (!st || !st.isFile() || st.size > 8192) return false;
  try {
    const lines = fs.readFileSync(targetPath, 'utf8').replace(/\r\n/g, '\n').trimEnd().split('\n');
    if (lines.length !== 3) return false;
    if (lines[0] !== '#!/usr/bin/env bash' || lines[1] !== 'set -euo pipefail') return false;
    const match = /^exec ('(?:[^']|'\\'')+') ('(?:[^']|'\\'')+') "\$@"$/u.exec(lines[2]);
    if (!match) return false;
    const targetCli = unquoteSingleShellToken(match[2]);
    if (!targetCli) return false;
    if (targetCli === CLI_PATH) return true;
    const expectedReal = realpathOrNull(CLI_PATH);
    const actualReal = realpathOrNull(targetCli);
    return Boolean(expectedReal && actualReal && expectedReal === actualReal);
  } catch {
    return false;
  }
}

function isManagedAliasEntry(aliasPath, primaryPath, st) {
  if (!st) return false;
  if (st.isSymbolicLink()) {
    try {
      const linkTarget = fs.readlinkSync(aliasPath);
      if (linkTarget === PRIMARY_CMD) return true;
      const resolved = path.resolve(path.dirname(aliasPath), linkTarget);
      if (resolved === primaryPath) return true;
      const primaryReal = realpathOrNull(primaryPath);
      const aliasReal = realpathOrNull(aliasPath);
      return Boolean(primaryReal && aliasReal && primaryReal === aliasReal);
    } catch {
      return false;
    }
  }
  return isManagedWrapperFile(aliasPath, st) || isLegacyDeployWrapper(aliasPath, st);
}

function renderWrapper({ nodeBin, cliPath }) {
  const quotedNode = shellSingleQuote(nodeBin);
  const quotedCli = shellSingleQuote(cliPath);
  return [
    '#!/usr/bin/env bash',
    MANAGED_MARKER,
    'set -euo pipefail',
    `FALLBACK_NODE=${quotedNode}`,
    'if [[ -n "${AEGIS_NODE_BIN:-}" ]]; then',
    '  NODE_BIN="$AEGIS_NODE_BIN"',
    'elif [[ -x "$FALLBACK_NODE" ]]; then',
    '  NODE_BIN="$FALLBACK_NODE"',
    'elif NODE_FROM_PATH="$(command -v node 2>/dev/null || true)" && [[ -n "$NODE_FROM_PATH" ]]; then',
    '  NODE_BIN="$NODE_FROM_PATH"',
    'else',
    '  echo "Error: Node.js runtime not found for AegisCore CLI." >&2',
    '  exit 127',
    'fi',
    `exec "$NODE_BIN" ${quotedCli} "$@"`,
    '',
  ].join('\n');
}

function writeExecutableAtomically(targetPath, content) {
  const dir = path.dirname(targetPath);
  const tmpPath = path.join(dir, `.${path.basename(targetPath)}.tmp-${crypto.randomUUID()}`);
  const flags = fs.constants.O_WRONLY
    | fs.constants.O_CREAT
    | fs.constants.O_EXCL
    | (fs.constants.O_NOFOLLOW || 0);
  let fd = null;
  try {
    fd = fs.openSync(tmpPath, flags, 0o755);
    const st = fs.fstatSync(fd);
    if (!st.isFile()) {
      throw new CliInstallError('INVALID_TARGET', `Refusing non-regular temp file at ${tmpPath}`);
    }
    fs.writeFileSync(fd, content, 'utf8');
    fs.fchmodSync(fd, 0o755);
    fs.closeSync(fd);
    fd = null;
    fs.renameSync(tmpPath, targetPath);
  } catch (err) {
    if (fd !== null) {
      try { fs.closeSync(fd); } catch {}
    }
    try {
      fs.rmSync(tmpPath, { force: true });
    } catch {
      // ignore cleanup errors
    }
    throw err;
  }
}

function inspectPathStatus(binDir, commandNames) {
  const rawPath = String(process.env.PATH || '');
  const parts = rawPath.split(path.delimiter).filter(Boolean);
  const resolvedBinDir = path.resolve(binDir);
  const realBinDir = realpathOrNull(resolvedBinDir);

  let inPath = false;
  let binDirIndex = -1;
  for (let i = 0; i < parts.length; i += 1) {
    const candidate = path.resolve(expandHome(parts[i]));
    const candidateReal = realpathOrNull(candidate);
    if (candidate === resolvedBinDir || (realBinDir && candidateReal && realBinDir === candidateReal)) {
      inPath = true;
      binDirIndex = i;
      break;
    }
  }

  const shadowedBy = [];
  const limit = binDirIndex >= 0 ? binDirIndex : parts.length;
  for (const cmd of commandNames) {
    for (let i = 0; i < limit; i += 1) {
      const dir = path.resolve(expandHome(parts[i]));
      const candidate = path.join(dir, cmd);
      try {
        fs.accessSync(candidate, fs.constants.X_OK);
        const st = fs.statSync(candidate);
        if (st.isFile()) {
          shadowedBy.push({ command: cmd, path: candidate });
          break;
        }
      } catch {
        // not executable in this PATH directory
      }
    }
  }

  return { inPath, shadowedBy };
}

function runInstall(opts) {
  assertNoControlChars(CLI_PATH, 'CLI target path');
  assertNoControlChars(opts.binDir, '--bin-dir');
  assertNoControlChars(opts.nodeBin, '--node');

  const cliStat = lstatOrNull(CLI_PATH);
  if (!cliStat || !cliStat.isFile()) {
    throw new CliInstallError('CLI_MISSING', `CLI entrypoint not found: ${CLI_PATH}`);
  }

  const primaryPath = path.join(opts.binDir, PRIMARY_CMD);
  const aliasPath = path.join(opts.binDir, ALIAS_CMD);
  const wrapperBody = renderWrapper({
    nodeBin: opts.nodeBin,
    cliPath: CLI_PATH,
  });

  const primaryStat = lstatOrNull(primaryPath);
  const primaryManaged = isManagedWrapperFile(primaryPath, primaryStat);
  if (primaryStat) {
    if (primaryStat.isDirectory()) {
      throw new CliInstallError('TARGET_IS_DIRECTORY', `Cannot replace directory at ${primaryPath}`);
    }
    if (!primaryManaged && !opts.force) {
      throw new CliInstallError(
        'UNMANAGED_TARGET',
        `Refusing to overwrite unmanaged file/symlink at ${primaryPath}. Pass --force to replace.`,
        { target: primaryPath },
      );
    }
  }

  let aliasStat = null;
  let aliasManaged = false;
  if (!opts.noAlias) {
    aliasStat = lstatOrNull(aliasPath);
    aliasManaged = isManagedAliasEntry(aliasPath, primaryPath, aliasStat);
    if (aliasStat) {
      if (aliasStat.isDirectory()) {
        throw new CliInstallError('TARGET_IS_DIRECTORY', `Cannot replace directory at ${aliasPath}`);
      }
      if (!aliasManaged && !opts.force) {
        throw new CliInstallError(
          'UNMANAGED_TARGET',
          `Refusing to overwrite unmanaged file/symlink at ${aliasPath}. Pass --force to replace.`,
          { target: aliasPath },
        );
      }
    }
  }

  const entries = [];
  if (!opts.dryRun) {
    const binStat = lstatOrNull(opts.binDir);
    if (binStat && !binStat.isDirectory()) {
      throw new CliInstallError('INVALID_BIN_DIR', `--bin-dir is not a directory: ${opts.binDir}`);
    }
    if (!binStat) {
      fs.mkdirSync(opts.binDir, { recursive: true, mode: 0o755 });
    }
    if (primaryStat && primaryStat.isSymbolicLink()) {
      fs.unlinkSync(primaryPath);
    }
    writeExecutableAtomically(primaryPath, wrapperBody);
    entries.push({
      command: PRIMARY_CMD,
      path: primaryPath,
      kind: 'wrapper',
      action: primaryStat ? 'updated' : 'installed',
    });

    if (!opts.noAlias) {
      if (aliasStat) {
        fs.unlinkSync(aliasPath);
      }
      fs.symlinkSync(PRIMARY_CMD, aliasPath);
      entries.push({
        command: ALIAS_CMD,
        path: aliasPath,
        kind: 'symlink',
        target: PRIMARY_CMD,
        action: aliasStat ? 'updated' : 'installed',
      });
    }
  } else {
    entries.push({
      command: PRIMARY_CMD,
      path: primaryPath,
      kind: 'wrapper',
      action: primaryStat ? 'would_update' : 'would_install',
    });
    if (!opts.noAlias) {
      entries.push({
        command: ALIAS_CMD,
        path: aliasPath,
        kind: 'symlink',
        target: PRIMARY_CMD,
        action: aliasStat ? 'would_update' : 'would_install',
      });
    }
  }

  const activeCommands = opts.noAlias ? [PRIMARY_CMD] : [PRIMARY_CMD, ALIAS_CMD];
  const pathInfo = inspectPathStatus(opts.binDir, activeCommands);
  return {
    ok: true,
    action: 'install',
    dryRun: opts.dryRun,
    binDir: opts.binDir,
    nodeBin: opts.nodeBin,
    cliPath: CLI_PATH,
    inPath: pathInfo.inPath,
    shadowedBy: pathInfo.shadowedBy,
    entries,
  };
}

function runUninstall(opts) {
  const primaryPath = path.join(opts.binDir, PRIMARY_CMD);
  const aliasPath = path.join(opts.binDir, ALIAS_CMD);
  const entries = [];

  if (!opts.noAlias) {
    const aliasStat = lstatOrNull(aliasPath);
    if (!aliasStat) {
      entries.push({ command: ALIAS_CMD, path: aliasPath, kind: 'symlink', action: 'absent' });
    } else if (isManagedAliasEntry(aliasPath, primaryPath, aliasStat)) {
      if (!opts.dryRun) fs.unlinkSync(aliasPath);
      entries.push({
        command: ALIAS_CMD,
        path: aliasPath,
        kind: 'symlink',
        action: opts.dryRun ? 'would_remove' : 'removed',
      });
    } else {
      entries.push({ command: ALIAS_CMD, path: aliasPath, kind: 'unknown', action: 'skipped_unmanaged' });
    }
  }

  const primaryStat = lstatOrNull(primaryPath);
  if (!primaryStat) {
    entries.push({ command: PRIMARY_CMD, path: primaryPath, kind: 'wrapper', action: 'absent' });
  } else if (isManagedWrapperFile(primaryPath, primaryStat)) {
    if (!opts.dryRun) fs.unlinkSync(primaryPath);
    entries.push({
      command: PRIMARY_CMD,
      path: primaryPath,
      kind: 'wrapper',
      action: opts.dryRun ? 'would_remove' : 'removed',
    });
  } else {
    entries.push({ command: PRIMARY_CMD, path: primaryPath, kind: 'unknown', action: 'skipped_unmanaged' });
  }

  const pathInfo = inspectPathStatus(opts.binDir, []);
  return {
    ok: true,
    action: 'uninstall',
    dryRun: opts.dryRun,
    binDir: opts.binDir,
    inPath: pathInfo.inPath,
    entries,
  };
}

function formatHumanReport(result) {
  const lines = [];
  const prefix = result.dryRun ? '[install-cli][dry-run]' : '[install-cli]';
  for (const entry of result.entries) {
    if (entry.action === 'installed' || entry.action === 'updated' || entry.action === 'would_install' || entry.action === 'would_update') {
      const targetNote = entry.target ? ` -> ${entry.target}` : '';
      lines.push(`${prefix} ${entry.action}: ${entry.command} (${entry.path}${targetNote})`);
    } else if (entry.action === 'removed' || entry.action === 'would_remove') {
      lines.push(`${prefix} ${entry.action}: ${entry.command} (${entry.path})`);
    } else if (entry.action === 'skipped_unmanaged') {
      lines.push(`${prefix} skipped unmanaged entry (left untouched): ${entry.path}`);
    } else {
      lines.push(`${prefix} absent: ${entry.path}`);
    }
  }

  if (result.action === 'install') {
    if (!result.inPath) {
      lines.push(`[install-cli] WARNING: ${result.binDir} is not currently in $PATH.`);
      lines.push(`[install-cli] Add it to your shell profile: export PATH="${result.binDir}:$PATH"`);
    } else {
      lines.push(`[install-cli] Verified: ${result.binDir} is on $PATH. Run '${PRIMARY_CMD} --help' from any directory.`);
    }
    for (const s of result.shadowedBy || []) {
      lines.push(`[install-cli] WARNING: '${s.command}' is shadowed earlier on $PATH by ${s.path}`);
    }
  }
  return lines.join('\n');
}

function main() {
  const rawArgv = process.argv.slice(2);
  const wantJson = rawArgv.includes('--json');
  try {
    const opts = parseArgs(rawArgv);
    if (opts.help) {
      printHelp();
      return;
    }
    const result = opts.uninstall ? runUninstall(opts) : runInstall(opts);
    if (opts.json) {
      console.log(JSON.stringify(result, null, 2));
    } else {
      console.log(formatHumanReport(result));
    }
  } catch (err) {
    const code = err instanceof CliInstallError ? err.code : 'INSTALL_FAILED';
    const message = err instanceof Error ? err.message : String(err);
    if (wantJson) {
      console.error(JSON.stringify({ ok: false, error: { code, message, ...(err?.details ? { details: err.details } : {}) } }, null, 2));
    } else {
      console.error(`Error [${code}]: ${message}`);
    }
    process.exitCode = code === 'UNKNOWN_OPTION' ? 2 : 1;
  }
}

main();
