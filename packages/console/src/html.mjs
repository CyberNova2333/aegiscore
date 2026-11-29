// SPDX-License-Identifier: AGPL-3.0-only
import fs from 'node:fs';
import path from 'node:path';

const DIST_DIR = path.resolve(import.meta.dirname, '..', 'dist');
const ALLOWED_ASSETS = new Set(['console.css', 'console.js']);
const assetCache = new Map();

function escapeHtmlAttr(value) {
  return String(value ?? '')
    .replaceAll('&', '&amp;')
    .replaceAll('"', '&quot;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;');
}

// Original geometric Prism Shield emblem for AegisCore
export const BRAND_ICON_SVG = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 128 128" fill="none" role="img" aria-label="AegisCore">
  <defs>
    <linearGradient id="ag-shell" x1="16" y1="10" x2="112" y2="118" gradientUnits="userSpaceOnUse">
      <stop offset="0%" stop-color="#0f172a" />
      <stop offset="100%" stop-color="#172554" />
    </linearGradient>
    <linearGradient id="ag-prism" x1="64" y1="22" x2="64" y2="104" gradientUnits="userSpaceOnUse">
      <stop offset="0%" stop-color="#60a5fa" />
      <stop offset="100%" stop-color="#1d4ed8" />
    </linearGradient>
  </defs>
  <polygon points="64,8 112,30 104,88 64,120 24,88 16,30" fill="url(#ag-shell)" stroke="#3b82f6" stroke-width="3" />
  <polygon points="64,22 96,42 88,82 64,102 40,82 32,42" fill="#0b1220" stroke="#1e3a8a" stroke-width="2" />
  <polygon points="64,30 88,78 40,78" fill="none" stroke="url(#ag-prism)" stroke-width="5.5" stroke-linejoin="round" />
  <line x1="24" y1="62" x2="52" y2="62" stroke="#93c5fd" stroke-width="4" stroke-linecap="round" />
  <line x1="76" y1="54" x2="104" y2="48" stroke="#34d399" stroke-width="3.5" stroke-linecap="round" />
  <line x1="76" y1="62" x2="104" y2="62" stroke="#60a5fa" stroke-width="3.5" stroke-linecap="round" />
  <line x1="76" y1="70" x2="104" y2="76" stroke="#f59e0b" stroke-width="3.5" stroke-linecap="round" />
  <circle cx="64" cy="62" r="5" fill="#eff6ff" />
</svg>
`;

export function loadBuiltAsset(fileName) {
  if (!ALLOWED_ASSETS.has(fileName)) throw new Error(`Unknown console asset: ${String(fileName)}`);
  if (assetCache.has(fileName)) return assetCache.get(fileName);
  const fullPath = path.join(DIST_DIR, fileName);
  const content = fs.readFileSync(fullPath, 'utf8');
  assetCache.set(fileName, content);
  return content;
}

export function clearAssetCache() {
  assetCache.clear();
}

export function renderConsoleHtml({ csrfToken }) {
  return `<!DOCTYPE html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <meta name="aegis-csrf" content="${escapeHtmlAttr(csrfToken)}" />
  <title>AegisCore · 生成式 LLM 审查过滤网关控制台</title>
  <link rel="icon" type="image/svg+xml" href="/brand-icon.svg" />
  <link rel="stylesheet" href="/console.css" />
  <script defer src="/console.js"></script>
</head>
<body>
  <div id="app" class="ag-root">
    <noscript>AegisCore 控制面板需要启用本地 JavaScript（零外部 CDN、严格同源 CSP）。</noscript>
  </div>
</body>
</html>`;
}
