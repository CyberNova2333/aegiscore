// SPDX-License-Identifier: AGPL-3.0-only
import assert from 'node:assert/strict';
import test from 'node:test';
import { readFile } from 'node:fs/promises';
import {
  acknowledgeIncident,
  createPostureTracker,
  evaluatePosture,
  RESOLVED_HOLD_MS,
  resetPostureToNormal,
  WARNING_WINDOW_MS,
} from '../web/console/posture.mjs';

class Element {
  constructor(tag = '', text = '') {
    Object.assign(this, {
      tag,
      text,
      children: [],
      events: {},
      value: '',
      checked: false,
      selected: false,
      disabled: false,
      style: {},
      dataset: {},
      className: '',
    });
  }
  appendChild(child) { this.children.push(child); return child; }
  get firstChild() { return this.children[0]; }
  removeChild(child) { this.children.splice(this.children.indexOf(child), 1); }
  addEventListener(type, handler) { this.events[type] = handler; }
  setAttribute(key, value) { this[key] = value; }
  get textContent() { return this.text + this.children.map(child => child.textContent).join(''); }
}

const find = (node, predicate) => [
  ...(predicate(node) ? [node] : []),
  ...node.children.flatMap(child => find(child, predicate)),
];

test('posture transitions cover normal, attack/cloud warning, active alert, resolved window, ack, and reset', () => {
  const t0 = Date.parse('2026-12-16T10:00:00.000Z');
  const tracker = createPostureTracker();

  const idleSnap = {
    observedAt: new Date(t0).toISOString(),
    gateway: { running: true, telemetry: { allowed: 5, blocked: 0, redacted: 0, escalated: 0, recent: [] } },
    injectionAlerts: { activeCount: 0, items: [] },
    alertDeliveries: [],
    auditLogs: [{ time: new Date(t0 - 1000).toISOString(), event: 'preview_boot' }],
    panels: [],
  };

  assert.equal(evaluatePosture(idleSnap, tracker, t0).posture, 'normal');

  // Test-probe delivery alone must not trigger alert (red) or warning (orange)
  const probeSnap = {
    ...idleSnap,
    alertDeliveries: [{ ruleId: 'test-probe', createdAt: new Date(t0 - 1000).toISOString(), status: 'sent' }],
  };
  assert.equal(evaluatePosture(probeSnap, tracker, t0).posture, 'normal');

  // Attack sign within 10m window -> warning (orange)
  const attackSnap = {
    ...idleSnap,
    gateway: {
      running: true,
      telemetry: {
        allowed: 5,
        blocked: 1,
        redacted: 0,
        escalated: 0,
        recent: [{ time: new Date(t0 - 5000).toISOString(), decision: 'block', ruleId: 'FENCE-INJECTION' }],
      },
    },
  };
  const warnRes = evaluatePosture(attackSnap, tracker, t0);
  assert.equal(warnRes.posture, 'warning');
  assert.equal(warnRes.actionLabel, '确认解决');

  // Past 10m window -> subsides automatically into 5m resolved hold (green)
  const afterWindow = t0 + WARNING_WINDOW_MS + 1000;
  const resolvedAuto = evaluatePosture({ ...attackSnap, observedAt: new Date(afterWindow).toISOString() }, tracker, afterWindow);
  assert.equal(resolvedAuto.posture, 'resolved');
  assert.equal(resolvedAuto.actionLabel, '恢复常态');

  // Past 5m resolved hold -> auto returns to normal (blue)
  const afterHold = afterWindow + RESOLVED_HOLD_MS + 1000;
  assert.equal(evaluatePosture({ ...attackSnap, observedAt: new Date(afterHold).toISOString() }, tracker, afterHold).posture, 'normal');

  // Cloud API / fail-closed failure -> warning (orange)
  const cloudTracker = createPostureTracker();
  const cloudErrSnap = {
    ...idleSnap,
    gateway: {
      running: true,
      telemetry: {
        allowed: 5,
        blocked: 1,
        redacted: 0,
        escalated: 0,
        recent: [{ time: new Date(t0 - 2000).toISOString(), decision: 'block', ruleId: 'MODERATION-ALL-ENGINES-FAILED' }],
      },
    },
    panels: [{ id: 'llm-guard', status: 'error', summary: [{ label: '自动回退', value: '1', tone: 'warn' }] }],
  };
  const cloudRes = evaluatePosture(cloudErrSnap, cloudTracker, t0);
  assert.equal(cloudRes.posture, 'warning');
  assert.match(cloudRes.label, /云端 API/);

  // Active alert overrides warning -> alert (red)
  const alertSnap = {
    ...cloudErrSnap,
    injectionAlerts: {
      activeCount: 1,
      items: [{
        id: 1,
        active: true,
        updatedAt: new Date(t0 - 1000).toISOString(),
        activeUntil: new Date(t0 + 600_000).toISOString(),
      }],
    },
  };
  const alertRes = evaluatePosture(alertSnap, cloudTracker, t0);
  assert.equal(alertRes.posture, 'alert');
  assert.equal(alertRes.actionLabel, '确认解决');

  // Acknowledge incident -> immediate resolved (green), ignoring old events & counters
  acknowledgeIncident(cloudTracker, alertSnap, t0);
  assert.equal(evaluatePosture(alertSnap, cloudTracker, t0 + 1000).posture, 'resolved');

  // Manual reset -> immediate normal (blue)
  resetPostureToNormal(cloudTracker, t0 + 2000);
  assert.equal(evaluatePosture(alertSnap, cloudTracker, t0 + 2000).posture, 'normal');

  // Newer attack arriving after ackAt immediately re-triggers warning (orange)
  const freshAttack = {
    ...alertSnap,
    observedAt: new Date(t0 + 5000).toISOString(),
    gateway: {
      running: true,
      telemetry: {
        allowed: 5,
        blocked: 2,
        redacted: 0,
        escalated: 0,
        recent: [{ time: new Date(t0 + 5000).toISOString(), decision: 'escalate', ruleId: 'MOD-GRAY' }],
      },
    },
  };
  assert.equal(evaluatePosture(freshAttack, cloudTracker, t0 + 5000).posture, 'warning');

  // Freshly mitigated alert (active: false, within 5m of activeUntil) on fresh tracker -> resolved (green)
  const freshTracker = createPostureTracker();
  const mitigatedSnap = {
    ...idleSnap,
    injectionAlerts: {
      activeCount: 0,
      items: [{ id: 2, active: false, activeUntil: new Date(t0 - 60_000).toISOString() }],
    },
  };
  assert.equal(evaluatePosture(mitigatedSnap, freshTracker, t0).posture, 'resolved');
  resetPostureToNormal(freshTracker, t0 + 100);
  assert.equal(evaluatePosture(mitigatedSnap, freshTracker, t0 + 100).posture, 'normal');

  // Non-timestamp table cells (e.g. numeric ID "42" -> V8 year 2042) must neither raise false warning nor poison ackAt
  const bogusTracker = createPostureTracker();
  const bogusPanelSnap = {
    ...idleSnap,
    panels: [{
      id: 'custom-panel',
      status: 'ok',
      table: { columns: ['ID', 'Col1', 'Col2', 'Decision'], rows: [['42', 'x', 'y', 'block']] },
    }],
  };
  assert.equal(evaluatePosture(bogusPanelSnap, bogusTracker, t0).posture, 'normal');
  acknowledgeIncident(bogusTracker, bogusPanelSnap, t0);
  assert.ok(bogusTracker.ackAt <= t0 + 60_000, 'ackAt must stay bounded near nowMs');
  assert.equal(evaluatePosture({
    ...bogusPanelSnap,
    observedAt: new Date(t0 + 2000).toISOString(),
    injectionAlerts: { activeCount: 1, items: [{ id: 9, active: true, updatedAt: new Date(t0 + 2000).toISOString() }] },
  }, bogusTracker, t0 + 2000).posture, 'alert');

  // Corrupted persisted future ackAt is automatically healed
  const poisoned = createPostureTracker({ ackAt: Date.parse('2042-01-01T00:00:00.000Z') });
  assert.equal(evaluatePosture({
    ...idleSnap,
    observedAt: new Date(t0 + 1000).toISOString(),
    injectionAlerts: { activeCount: 1, items: [{ id: 10, active: true, updatedAt: new Date(t0 + 1000).toISOString() }] },
  }, poisoned, t0 + 1000).posture, 'alert');
});

test('console shell syncs dataset.posture and topbar ack/reset controls in-place', async () => {
  const previous = { Node: globalThis.Node, document: globalThis.document, window: globalThis.window, fetch: globalThis.fetch };
  const app = new Element('div');
  const rootEl = { dataset: {} };
  globalThis.Node = Element;
  globalThis.window = { location: { origin: 'http://127.0.0.1:18897' }, matchMedia: () => ({ matches: false }) };
  globalThis.document = {
    documentElement: rootEl,
    createElement: tag => new Element(tag),
    createTextNode: text => new Element('', text),
    querySelector: () => null,
    getElementById: id => id === 'app' ? app : null,
  };
  try {
    let source = await readFile(new URL('../web/console/main.mjs', import.meta.url), 'utf8');
    source = source.replace("'../shared/client.mjs'", JSON.stringify(new URL('../web/shared/client.mjs', import.meta.url).href))
      .replace("'./config-drafts.mjs'", JSON.stringify(new URL('../web/console/config-drafts.mjs', import.meta.url).href))
      .replace("'./posture.mjs'", JSON.stringify(new URL('../web/console/posture.mjs', import.meta.url).href));
    const bootstrap = /state\.theme = initTheme\(\);\s*void refreshAuthState\(\);/u;
    assert.match(source, bootstrap);
    source = source.replace(bootstrap, 'export { state, syncPosture, render };');
    const ui = await import(`data:text/javascript;base64,${Buffer.from(source + '\n// posture-dom').toString('base64')}`);

    const nowIso = new Date().toISOString();
    Object.assign(ui.state, {
      loading: false,
      auth: { authenticated: true, previewMode: true },
      status: {
        observedAt: nowIso,
        gateway: { running: true, url: 'http://127.0.0.1:18800', telemetry: { totalRequests: 1, blocked: 1, allowed: 0, redacted: 0, escalated: 0, recent: [{ time: nowIso, decision: 'block', ruleId: 'FENCE-KEY' }] } },
        kernel: { roots: ['gateway', 'console'], units: ['rule-fence', 'llm-guard'] },
        injectionAlerts: { activeCount: 1, items: [{ id: 1, active: true, updatedAt: nowIso, activeUntil: new Date(Date.now() + 600_000).toISOString() }] },
        alertDeliveries: [],
        auditLogs: [],
        panels: [],
      },
    });
    ui.syncPosture(ui.state.status);
    ui.render();
    assert.equal(rootEl.dataset.posture, 'alert');

    const ackBtn = find(app, node => node.tag === 'button' && node.textContent === '确认解决')[0];
    assert.ok(ackBtn, 'ack button renders during active alert');
    ackBtn.events.click();
    assert.equal(rootEl.dataset.posture, 'resolved');

    const resetBtn = find(app, node => node.tag === 'button' && node.textContent === '恢复常态')[0];
    assert.ok(resetBtn, 'reset button renders during resolved state');
    resetBtn.events.click();
    assert.equal(rootEl.dataset.posture, 'normal');
  } finally {
    for (const [key, value] of Object.entries(previous)) {
      if (value === undefined) delete globalThis[key]; else globalThis[key] = value;
    }
  }
});
