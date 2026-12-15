// SPDX-License-Identifier: AGPL-3.0-only
// Zero-dependency browser helper: safe DOM construction, CSRF/Tab-Auth same-origin fetch, SSE, theme, WebAuthn codecs.

const THEME_STORAGE_KEY = 'aegis-theme';
const TAB_TOKEN_STORAGE_KEY = 'aegis_console_tab_token';

export function clearNode(node) {
  while (node.firstChild) node.removeChild(node.firstChild);
}

export function el(tag, attrs = {}, ...children) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v === undefined || v === null || v === false) continue;
    if (k === 'className') { node.className = String(v); continue; }
    if (k === 'dataset' && typeof v === 'object') {
      for (const [dk, dv] of Object.entries(v)) {
        if (dv !== undefined && dv !== null) node.dataset[dk] = String(dv);
      }
      continue;
    }
    if (k === 'style' && typeof v === 'object') {
      Object.assign(node.style, v);
      continue;
    }
    if (k.startsWith('on') && typeof v === 'function') {
      node.addEventListener(k.slice(2).toLowerCase(), v);
      continue;
    }
    if (k in node && typeof v === 'boolean') {
      node[k] = v;
      continue;
    }
    if (k === 'value' && ('value' in node)) {
      node.value = String(v);
      continue;
    }
    if (v === true) node.setAttribute(k, '');
    else node.setAttribute(k, String(v));
  }
  const appendItem = item => {
    if (item === undefined || item === null || item === false) return;
    if (Array.isArray(item)) { for (const sub of item) appendItem(sub); return; }
    if (item instanceof Node) node.appendChild(item);
    else node.appendChild(document.createTextNode(String(item)));
  };
  for (const child of children) appendItem(child);
  return node;
}

export function svgEl(tag, attrs = {}, children = []) {
  const node = typeof document.createElementNS === 'function'
    ? document.createElementNS('http://www.w3.org/2000/svg', tag)
    : document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v === undefined || v === null || v === false) continue;
    const attrName = k === 'className' ? 'class' : k;
    node.setAttribute(attrName, v === true ? '' : String(v));
  }
  const appendItem = item => {
    if (item === undefined || item === null || item === false) return;
    if (Array.isArray(item)) { for (const sub of item) appendItem(sub); return; }
    if (item instanceof Node) node.appendChild(item);
    else node.appendChild(document.createTextNode(String(item)));
  };
  if (Array.isArray(children)) {
    for (const child of children) appendItem(child);
  } else {
    appendItem(children);
  }
  return node;
}

export function formatIsoTime(iso) {
  if (!iso) return '—';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return String(iso);
  return d.toLocaleTimeString('zh-CN', { hour12: false, hour: '2-digit', minute: '2-digit', second: '2-digit' });
}

export function formatBytes(bytes) {
  const n = Number(bytes);
  if (!Number.isFinite(n) || n <= 0) return '0 B';
  if (n < 1024) return `${Math.round(n)} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  if (n < 1024 * 1024 * 1024) return `${(n / (1024 * 1024)).toFixed(1)} MB`;
  return `${(n / (1024 * 1024 * 1024)).toFixed(2)} GB`;
}

export function readInitialCsrf() {
  const meta = document.querySelector('meta[name="aegis-csrf"]');
  return meta ? String(meta.getAttribute('content') || '') : '';
}

export function createOriginClient({ onUnauthorized = () => {} } = {}) {
  let csrfToken = readInitialCsrf();
  let tabToken = '';
  try {
    tabToken = sessionStorage.getItem(TAB_TOKEN_STORAGE_KEY) || '';
  } catch {}

  function setCsrfToken(next) {
    if (typeof next === 'string' && next.trim()) {
      csrfToken = next.trim();
      const meta = document.querySelector('meta[name="aegis-csrf"]');
      if (meta) meta.setAttribute('content', csrfToken);
    }
  }

  function setTabToken(next) {
    tabToken = typeof next === 'string' ? next.trim() : '';
    try {
      if (tabToken) sessionStorage.setItem(TAB_TOKEN_STORAGE_KEY, tabToken);
      else sessionStorage.removeItem(TAB_TOKEN_STORAGE_KEY);
    } catch {}
  }

  function clearTabToken() {
    setTabToken('');
  }

  async function request(pathname, { method = 'GET', body = undefined, skipUnauthorizedHook = false } = {}) {
    const headers = { Accept: 'application/json' };
    if (tabToken) headers['X-Aegis-Tab-Auth'] = tabToken;
    let payload;
    if (method !== 'GET' && method !== 'HEAD') {
      headers['Content-Type'] = 'application/json';
      if (csrfToken) headers['X-Aegis-CSRF'] = csrfToken;
      payload = JSON.stringify(body === undefined ? {} : body);
    }
    const res = await fetch(pathname, {
      method,
      credentials: 'same-origin',
      cache: 'no-store',
      headers,
      body: payload,
    });
    const text = await res.text();
    let data = {};
    try { data = text ? JSON.parse(text) : {}; } catch { data = { error: text || `HTTP ${res.status}` }; }
    if (typeof data?.csrfToken === 'string') setCsrfToken(data.csrfToken);
    if (typeof data?.tabToken === 'string') setTabToken(data.tabToken);
    if (res.status === 401 && !skipUnauthorizedHook) {
      onUnauthorized(data);
    }
    if (!res.ok) {
      const err = new Error(data?.error || `请求失败 (HTTP ${res.status})`);
      err.status = res.status;
      err.code = data?.code || null;
      err.data = data;
      throw err;
    }
    return data;
  }

  function connectSse(pathname, { onStatus, onKernel, onError } = {}) {
    let closed = false;
    let controller = null;
    let retryTimer = null;

    const scheduleRetry = () => {
      if (closed || retryTimer) return;
      retryTimer = setTimeout(() => {
        retryTimer = null;
        void open();
      }, 4000);
    };

    const open = async () => {
      if (closed) return;
      controller = new AbortController();
      const headers = { Accept: 'text/event-stream' };
      if (tabToken) headers['X-Aegis-Tab-Auth'] = tabToken;
      try {
        const res = await fetch(pathname, {
          method: 'GET',
          credentials: 'same-origin',
          cache: 'no-store',
          headers,
          signal: controller.signal,
        });
        if (res.status === 401) {
          onUnauthorized({ error: 'Session expired' });
          return;
        }
        if (!res.ok || !res.body) {
          onError?.(new Error(`SSE HTTP ${res.status}`));
          scheduleRetry();
          return;
        }
        const reader = res.body.getReader();
        const decoder = new TextDecoder('utf-8');
        let buf = '';
        let eventName = 'message';
        let dataLines = [];

        const flushFrame = () => {
          if (!dataLines.length) { eventName = 'message'; return; }
          const raw = dataLines.join('\n');
          dataLines = [];
          try {
            const parsed = JSON.parse(raw);
            if (eventName === 'status') onStatus?.(parsed);
            else if (eventName === 'kernel') onKernel?.(parsed);
          } catch {}
          eventName = 'message';
        };

        while (!closed) {
          const { done, value } = await reader.read();
          if (done) break;
          buf += decoder.decode(value, { stream: true });
          let nl;
          while ((nl = buf.indexOf('\n')) >= 0) {
            const line = buf.slice(0, nl).replace(/\r$/, '');
            buf = buf.slice(nl + 1);
            if (line === '') {
              flushFrame();
            } else if (line.startsWith('event:')) {
              eventName = line.slice(6).trim();
            } else if (line.startsWith('data:')) {
              dataLines.push(line.slice(5).trimStart());
            }
          }
        }
        if (!closed) scheduleRetry();
      } catch (err) {
        if (closed) return;
        onError?.(err);
        scheduleRetry();
      }
    };
    void open();
    return () => {
      closed = true;
      if (retryTimer) { clearTimeout(retryTimer); retryTimer = null; }
      if (controller) { controller.abort(); controller = null; }
    };
  }

  return Object.freeze({
    get: (path, opts) => request(path, { ...opts, method: 'GET' }),
    post: (path, body, opts) => request(path, { ...opts, method: 'POST', body }),
    setCsrfToken,
    setTabToken,
    clearTabToken,
    connectSse,
  });
}

export function initTheme() {
  let saved = null;
  try { saved = localStorage.getItem(THEME_STORAGE_KEY); } catch {}
  const prefersDark = window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches;
  const theme = saved === 'dark' || saved === 'light' ? saved : (prefersDark ? 'dark' : 'light');
  document.documentElement.dataset.theme = theme;
  return theme;
}

export function toggleTheme() {
  const next = document.documentElement.dataset.theme === 'dark' ? 'light' : 'dark';
  document.documentElement.dataset.theme = next;
  try { localStorage.setItem(THEME_STORAGE_KEY, next); } catch {}
  return next;
}

export function base64UrlToUint8Array(b64u) {
  const pad = '='.repeat((4 - (b64u.length % 4)) % 4);
  const b64 = (b64u + pad).replaceAll('-', '+').replaceAll('_', '/');
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i += 1) out[i] = bin.charCodeAt(i);
  return out;
}

export function uint8ArrayToBase64Url(buf) {
  const bytes = buf instanceof Uint8Array ? buf : new Uint8Array(buf);
  let bin = '';
  for (let i = 0; i < bytes.length; i += 1) bin += String.fromCharCode(bytes[i]);
  return btoa(bin).replaceAll('+', '-').replaceAll('/', '_').replace(/=+$/g, '');
}

export function supportsBrowserPasskey() {
  return Boolean(
    window.PublicKeyCredential
    && navigator.credentials
    && typeof navigator.credentials.create === 'function'
    && typeof navigator.credentials.get === 'function'
    && window.location.hostname === 'localhost',
  );
}
