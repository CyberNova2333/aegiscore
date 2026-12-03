// SPDX-License-Identifier: AGPL-3.0-only
// Mechanical static layering boundary guard for the AegisCore monorepo.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import module from 'node:module';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { validateContractDecl } from '@aegis-core/shared';

const REPO_ROOT = path.resolve(import.meta.dirname, '../../..');
const NODE_BUILTINS = new Set(
  module.builtinModules.flatMap(name => [name, name.replace(/^node:/, ''), `node:${name.replace(/^node:/, '')}`]),
);

function isPackageImport(spec, packageName) {
  if (spec === packageName) return true;
  if (!spec.startsWith(packageName + '/')) return false;
  const subpath = spec.slice(packageName.length + 1);
  return /^[a-zA-Z0-9._/-]+$/.test(subpath)
    && subpath.split('/').every(segment => segment && segment !== '.' && segment !== '..');
}

function isAllowedPluginPlatformImport(spec, ownName) {
  return ['@aegis/shared', '@aegis-core/shared', '@aegis/plugin-' + ownName, '@aegis-core/plugin-' + ownName]
    .some(packageName => isPackageImport(spec, packageName));
}

function walkSourceFiles(dir) {
  if (!fs.existsSync(dir)) return [];
  const out = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    if (entry.name === 'node_modules' || entry.name === 'test' || entry.name === 'dist') continue;
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) out.push(...walkSourceFiles(full));
    else if (/\.(?:mjs|cjs|js|ts|mts|cts)$/.test(entry.name)) out.push(full);
  }
  return out;
}

const REGEX_PRECEDING_KEYWORDS = new Set([
  'return', 'throw', 'case', 'delete', 'void', 'typeof', 'yield',
  'await', 'in', 'instanceof', 'new', 'else', 'do',
]);
const DYNAMIC_BUILTIN_LOADER_RE = /\bprocess\s*(?:\?\.|\.)\s*getBuiltinModule\b|\bcreateRequire\b/;

function scanTokens(source) {
  const tokens = [];
  const codeChunks = [];
  const len = source.length;
  let i = 0;
  let regexAllowed = true;

  if (source.startsWith('#!')) {
    while (i < len && source[i] !== '\n') i++;
  }

  while (i < len) {
    const ch = source[i];
    if (ch === '/' && source[i + 1] === '/') {
      i += 2;
      while (i < len && source[i] !== '\n' && source[i] !== '\r') i++;
      codeChunks.push(' ');
      continue;
    }
    if (ch === '/' && source[i + 1] === '*') {
      i += 2;
      while (i < len && !(source[i] === '*' && source[i + 1] === '/')) i++;
      if (i < len) i += 2;
      codeChunks.push(' ');
      continue;
    }
    if (ch === '\'' || ch === '"') {
      const quote = ch;
      let val = '';
      i++;
      while (i < len) {
        const c = source[i++];
        if (c === '\\') {
          if (i < len) val += source[i++];
          continue;
        }
        if (c === quote) break;
        val += c;
      }
      tokens.push({ kind: 'string', value: val });
      codeChunks.push('""');
      regexAllowed = false;
      continue;
    }
    if (ch === '`') {
      let val = '';
      let interpolated = false;
      i++;
      while (i < len) {
        const c = source[i++];
        if (c === '\\') {
          if (i < len) val += source[i++];
          continue;
        }
        if (c === '`') break;
        if (c === '$' && source[i] === '{') {
          interpolated = true;
          i++;
          let depth = 1;
          while (i < len && depth > 0) {
            if (source[i] === '{') depth++;
            else if (source[i] === '}') depth--;
            i++;
          }
          continue;
        }
        val += c;
      }
      if (!interpolated) tokens.push({ kind: 'template', value: val });
      codeChunks.push('``');
      regexAllowed = false;
      continue;
    }
    if (ch === '/' && regexAllowed) {
      i++;
      let inClass = false;
      while (i < len) {
        const c = source[i++];
        if (c === '\\') { i++; continue; }
        if (c === '[') inClass = true;
        else if (c === ']') inClass = false;
        else if (c === '/' && !inClass) break;
        else if (c === '\n') break;
      }
      while (i < len && /[a-z]/i.test(source[i])) i++;
      tokens.push({ kind: 'regex', value: '/re/' });
      codeChunks.push('/re/');
      regexAllowed = false;
      continue;
    }
    if (/[A-Za-z_$]/.test(ch)) {
      const start = i;
      while (i < len && /[A-Za-z0-9_$]/.test(source[i])) i++;
      const word = source.slice(start, i);
      tokens.push({ kind: 'ident', value: word });
      codeChunks.push(word);
      regexAllowed = REGEX_PRECEDING_KEYWORDS.has(word);
      continue;
    }
    if (/\s/.test(ch)) {
      codeChunks.push(ch);
      i++;
      continue;
    }
    if (ch === '?' && source[i + 1] === '.') {
      tokens.push({ kind: 'punct', value: '?.' });
      codeChunks.push('?.');
      i += 2;
      regexAllowed = false;
      continue;
    }
    tokens.push({ kind: 'punct', value: ch });
    codeChunks.push(ch);
    regexAllowed = '([{,;?:!~+-*%&|^<>=/'.includes(ch);
    i++;
  }
  return { code: codeChunks.join(''), tokens };
}

function parseImportSpecifiersFromSource(source) {
  const { tokens } = scanTokens(source);
  const specs = [];
  for (let i = 0; i < tokens.length; i++) {
    const tok = tokens[i];
    const prev = i > 0 ? tokens[i - 1] : null;
    if (tok.kind !== 'ident') continue;
    const isMember = prev?.kind === 'punct' && (prev.value === '.' || prev.value === '?.');
    if (isMember) continue;

    if (tok.value === 'import') {
      const next = tokens[i + 1];
      if (!next) continue;
      if (next.kind === 'string') {
        specs.push({ spec: next.value });
        continue;
      }
      if (next.kind === 'punct' && next.value === '(') {
        const arg = tokens[i + 2];
        if (arg && (arg.kind === 'string' || arg.kind === 'template')) {
          specs.push({ spec: arg.value });
        }
        continue;
      }
      if (next.kind === 'punct' && (next.value === '.' || next.value === '?.')) continue;
      let j = i + 1;
      let braceDepth = 0;
      while (j < tokens.length) {
        const cur = tokens[j];
        if (cur.kind === 'punct' && cur.value === '{') braceDepth++;
        else if (cur.kind === 'punct' && cur.value === '}') braceDepth = Math.max(0, braceDepth - 1);
        else if (braceDepth === 0 && cur.kind === 'punct' && cur.value === ';') break;
        else if (braceDepth === 0 && cur.kind === 'ident' && cur.value === 'from' && tokens[j + 1]?.kind === 'string') {
          specs.push({ spec: tokens[j + 1].value });
          i = j + 1;
          break;
        }
        j++;
      }
    } else if (tok.value === 'export') {
      const next = tokens[i + 1];
      if (!next || next.kind !== 'punct' || (next.value !== '*' && next.value !== '{')) continue;
      let j = i + 1;
      let braceDepth = 0;
      while (j < tokens.length) {
        const cur = tokens[j];
        if (cur.kind === 'punct' && cur.value === '{') braceDepth++;
        else if (cur.kind === 'punct' && cur.value === '}') braceDepth = Math.max(0, braceDepth - 1);
        else if (braceDepth === 0 && cur.kind === 'punct' && cur.value === ';') break;
        else if (braceDepth === 0 && cur.kind === 'ident' && cur.value === 'from' && tokens[j + 1]?.kind === 'string') {
          specs.push({ spec: tokens[j + 1].value });
          i = j + 1;
          break;
        }
        j++;
      }
    } else if (tok.value === 'require' || tok.value === 'getBuiltinModule') {
      let openIdx = i + 1;
      if (tokens[openIdx]?.kind === 'punct' && tokens[openIdx].value === '?.') openIdx++;
      if (tokens[openIdx]?.kind === 'punct' && tokens[openIdx].value === '(') {
        const arg = tokens[openIdx + 1];
        if (arg && (arg.kind === 'string' || arg.kind === 'template')) {
          specs.push({ spec: tok.value === 'getBuiltinModule' ? `node:${arg.value.replace(/^node:/, '')}` : arg.value });
        }
      }
    }
  }
  return specs;
}

function rel(filePath) {
  return path.relative(REPO_ROOT, filePath).split(path.sep).join('/');
}

test('layering: @aegis-core/shared has zero Node/host/cordis/kernel/plugin imports', () => {
  const sharedSrcDir = path.join(REPO_ROOT, 'packages/shared/src');
  const sharedFiles = walkSourceFiles(sharedSrcDir);
  assert.ok(sharedFiles.length > 0);
  const violations = [];
  for (const file of sharedFiles) {
    const raw = fs.readFileSync(file, 'utf8');
    const { code } = scanTokens(raw);
    if (DYNAMIC_BUILTIN_LOADER_RE.test(code)) {
      violations.push(`${rel(file)} -> uses dynamic Node builtin loader`);
    }
    for (const imp of parseImportSpecifiersFromSource(raw)) {
      const spec = imp.spec;
      if (NODE_BUILTINS.has(spec) || spec.startsWith('node:')) {
        violations.push(`${rel(file)} -> ${spec} (Node builtin forbidden in @aegis-core/shared)`);
        continue;
      }
      if (spec.startsWith('.')) {
        const resolved = path.resolve(path.dirname(file), spec);
        const relToShared = path.relative(sharedSrcDir, resolved);
        if (relToShared.startsWith('..') || path.isAbsolute(relToShared)) {
          violations.push(`${rel(file)} -> ${spec} (exits packages/shared/src)`);
        }
        continue;
      }
      if (spec !== '@aegis-core/shared') {
        violations.push(`${rel(file)} -> ${spec} (external dependency forbidden in @aegis-core/shared)`);
      }
    }
  }
  assert.deepEqual(violations, []);
});

test('layering: only @aegis-core/kernel imports cordis and no cross-package relative or cross-plugin imports exist', () => {
  const packagesDir = path.join(REPO_ROOT, 'packages');
  const pluginsDir = path.join(REPO_ROOT, 'plugins');
  const violations = [];

  for (const [groupName, groupDir] of [['packages', packagesDir], ['plugins', pluginsDir]]) {
    if (!fs.existsSync(groupDir)) continue;
    for (const entry of fs.readdirSync(groupDir, { withFileTypes: true })) {
      if (!entry.isDirectory()) continue;
      const ownName = entry.name;
      const pkgJsonPath = path.join(groupDir, ownName, 'package.json');
      if (fs.existsSync(pkgJsonPath)) {
        const pkgJson = JSON.parse(fs.readFileSync(pkgJsonPath, 'utf8'));
        const deps = { ...pkgJson.dependencies, ...pkgJson.optionalDependencies };
        if (!(groupName === 'packages' && ownName === 'kernel') && Object.hasOwn(deps, 'cordis')) {
          violations.push(`${rel(pkgJsonPath)} -> dependency on cordis is restricted to @aegis-core/kernel`);
        }
        if (groupName === 'plugins') {
          for (const depName of Object.keys(deps)) {
            if ((depName.startsWith('@aegis-core/') || depName.startsWith('@aegis/'))
                && depName !== '@aegis-core/shared' && depName !== '@aegis/shared') {
              violations.push(`${rel(pkgJsonPath)} -> plugin cannot depend on ${depName}`);
            }
          }
        }
      }
      const srcDir = path.join(groupDir, ownName, 'src');
      for (const file of walkSourceFiles(srcDir)) {
        const raw = fs.readFileSync(file, 'utf8');
        for (const imp of parseImportSpecifiersFromSource(raw)) {
          if (!(groupName === 'packages' && ownName === 'kernel') && /^cordis(?:\/|$)/.test(imp.spec)) {
            violations.push(`${rel(file)} -> ${imp.spec} (only @aegis-core/kernel may import cordis)`);
          }
          if (imp.spec.startsWith('.')) {
            const target = rel(path.resolve(path.dirname(file), imp.spec));
            const parts = target.split('/');
            if ((parts[0] === 'packages' || parts[0] === 'plugins') && (parts[0] !== groupName || parts[1] !== ownName)) {
              violations.push(`${rel(file)} -> ${imp.spec} (cross-package relative import)`);
            }
            if (groupName === 'plugins' && parts[0] !== 'plugins') {
              violations.push(`${rel(file)} -> ${imp.spec} (plugin relative import outside plugin boundary)`);
            }
          }
          if (groupName === 'plugins') {
            if (
              /^@(?:aegis-core|aegis)\//.test(imp.spec)
              && !isAllowedPluginPlatformImport(imp.spec, ownName)
            ) {
              violations.push(`${rel(file)} -> ${imp.spec} (plugins may only import the shared SDK or their own package)`);
            }
          }
        }
      }
    }
  }
  assert.deepEqual(violations, []);
});

test('layering: public SDK subpaths preserve host and cross-plugin boundaries', () => {
  for (const spec of [
    '@aegis/shared', '@aegis/shared/stream-events', '@aegis-core/shared/contracts',
    '@aegis/plugin-rule-fence', '@aegis/plugin-rule-fence/runtime', '@aegis-core/plugin-rule-fence/contract',
  ]) assert.equal(isAllowedPluginPlatformImport(spec, 'rule-fence'), true, spec);
  for (const spec of [
    '@aegis/kernel', '@aegis/gateway', '@aegis/console', '@aegis-core/kernel',
    '@aegis/plugin-llm-guard', '@aegis-core/plugin-llm-guard', '@aegis-core/plugin-llm-guard/contract',
    '@aegis/shared-extra', '@aegis/shared/../kernel', '@aegis/shared/',
    '@aegis/shared//contracts', '@aegis/shared/./contracts', '@aegis/shared?query',
  ]) assert.equal(isAllowedPluginPlatformImport(spec, 'rule-fence'), false, spec);
});

test('layering: every workspace root package and extension plugin declares a valid contract', async () => {
  const rootsDir = path.join(REPO_ROOT, 'packages');
  const pluginsDir = path.join(REPO_ROOT, 'plugins');
  const checked = [];

  for (const [groupName, groupDir] of [['packages', rootsDir], ['plugins', pluginsDir]]) {
    if (!fs.existsSync(groupDir)) continue;
    for (const entry of fs.readdirSync(groupDir, { withFileTypes: true })) {
      if (!entry.isDirectory()) continue;
      if (groupName === 'packages' && (entry.name === 'shared' || entry.name === 'kernel')) continue;
      const contractPath = path.join(groupDir, entry.name, 'src/contract.mjs');
      assert.equal(fs.existsSync(contractPath), true, `Missing contract: ${rel(contractPath)}`);
      const mod = await import(pathToFileURL(contractPath).href);
      const decl = validateContractDecl(mod.contract);
      if (groupName === 'plugins') {
        assert.equal(decl.kind, 'extension-plugin');
        assert.equal(decl.executionBoundary, 'out-of-process', `Plugin ${decl.id} must declare out-of-process executionBoundary`);
      } else {
        assert.equal(decl.kind, 'root-plugin');
      }
      checked.push(decl.id);
    }
  }
  assert.ok(checked.length >= 4, `Expected at least 4 declared packages/plugins, got ${checked.length}`);
});

test('layering scanner: blocks comment/string/regex obfuscation without false positives', () => {
  const bypass = 'const s = "/*"; import "node:fs"; const e = "*/"; const r = /a\\/b/; import "cordis";';
  assert.deepEqual(parseImportSpecifiersFromSource(bypass).map(x => x.spec), ['node:fs', 'cordis']);
  const benign = '// import "node:fs";\n/* export * from "cordis"; */\nconst doc = "import x from \'node:os\';";';
  assert.deepEqual(parseImportSpecifiersFromSource(benign), []);
});
