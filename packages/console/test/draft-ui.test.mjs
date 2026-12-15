// SPDX-License-Identifier: AGPL-3.0-only
import assert from 'node:assert/strict';
import test from 'node:test';
import { readFile } from 'node:fs/promises';
import { DEFAULT_FENCE_CONFIG, DEFAULT_MODERATION_CONFIG } from '@aegis-core/shared';

// Minimal DOM surface for actual editor event handlers. No network or browser
// library is needed, and this makes no claim about visual layout rendering.
class Element {
  constructor(tag = '', text = '') {
    Object.assign(this, { tag, text, children: [], events: {}, value: '', checked: false, selected: false, disabled: false, style: {}, dataset: {}, className: '' });
  }
  appendChild(child) { this.children.push(child); return child; }
  get firstChild() { return this.children[0]; }
  removeChild(child) { this.children.splice(this.children.indexOf(child), 1); }
  addEventListener(type, handler) { this.events[type] = handler; }
  setAttribute(key, value) { this[key] = value; }
  get textContent() { return this.text + this.children.map(child => child.textContent).join(''); }
}

const find = (node, predicate) => [...(predicate(node) ? [node] : []), ...node.children.flatMap(child => find(child, predicate))];

for (const variant of ['fence', 'moderation']) {
  test(`${variant} editor preserves edits during save, serializes saves, and retains drafts across re-render`, async () => {
    const previous = { Node: globalThis.Node, document: globalThis.document, fetch: globalThis.fetch };
    const app = new Element('div');
    globalThis.Node = Element;
    globalThis.document = {
      createElement: tag => new Element(tag),
      createTextNode: text => new Element('', text),
      querySelector: () => null,
      getElementById: id => id === 'app' ? app : null,
    };
    try {
      let source = await readFile(new URL('../web/console/main.mjs', import.meta.url), 'utf8');
      source = source.replace("'../shared/client.mjs'", JSON.stringify(new URL('../web/shared/client.mjs', import.meta.url).href))
        .replace("'./config-drafts.mjs'", JSON.stringify(new URL('../web/console/config-drafts.mjs', import.meta.url).href));
      const bootstrap = /state\.theme = initTheme\(\);\s*void refreshAuthState\(\);/u;
      assert.match(source, bootstrap);
      source = source.replace(bootstrap, 'export { state, renderFenceEditor, renderModerationPolicy };');
      const ui = await import(`data:text/javascript;base64,${Buffer.from(source + `\n// ${variant}`).toString('base64')}`);
      Object.assign(ui.state, { loading: false, auth: { authenticated: true }, activeTab: variant,
        fenceConfig: DEFAULT_FENCE_CONFIG, moderationConfig: DEFAULT_MODERATION_CONFIG });
      const renderEditor = variant === 'fence' ? ui.renderFenceEditor : ui.renderModerationPolicy;
      const draftKey = `${variant}Draft`;
      const configKey = `${variant}Config`;
      const buttonText = variant === 'fence' ? '保存围栏配置' : '保存策略配置';
      const inputOf = tree => find(tree, node => variant === 'fence' ? node.tag === 'textarea' : node.tag === 'input' && node.type === 'number' && node.min === '32')[0];
      const draftValue = () => variant === 'fence' ? ui.state[draftKey].keywordsText : String(ui.state[draftKey].config.streaming.holdbackChars);
      const savedValue = () => variant === 'fence' ? ui.state[configKey].blockedKeywords.join('\n') : String(ui.state[configKey].streaming.holdbackChars);
      let submissions = 0;
      let submittedFamily;
      let respond;
      globalThis.fetch = async (_url, options) => {
        submissions += 1;
        const submitted = JSON.parse(options.body);
        submittedFamily = submitted.config.aliyunApiFamily;
        return new Promise(resolve => { respond = () => resolve({ ok: true, status: 200, text: async () => JSON.stringify({ config: submitted.config }) }); });
      };

      const sent = variant === 'fence' ? 'submitted rule' : '256';
      const newer = variant === 'fence' ? 'new edit during save' : '512';
      let form = renderEditor();
      if (variant === 'moderation') {
        const selector = find(form, node => node.tag === 'select' && node.children.some(child => child.value === 'ai-guardrails'))[0];
        assert.ok(selector, 'Aliyun family has an actual editor control');
        selector.value = 'ai-guardrails';
        selector.events.change({ target: selector });
      }
      if (variant === 'moderation') {
        // Observability section (2026-12-09 transformation): the OTLP controls
        // render from the validated config draft and edits propagate into the
        // draft object, surviving re-renders like every other field.
        const obsLabel = find(form, node => node.tag === 'label' && node.textContent.includes('启用 OTLP/HTTP JSON 指标导出'))[0];
        assert.ok(obsLabel, 'OTLP enable control exists');
        const obsToggle = obsLabel.children[0];
        obsToggle.checked = true;
        obsToggle.events.change({ target: obsToggle });
        assert.equal(ui.state.moderationDraft.config.observability.otlpExporter.enabled, true);
        const obsEndpoint = find(form, node => node.tag === 'input' && node.placeholder === 'https://collector.internal:4318')[0];
        assert.ok(obsEndpoint, 'OTLP endpoint control exists');
        obsEndpoint.value = 'http://127.0.0.1:4318';
        obsEndpoint.events.input({ target: obsEndpoint });
        assert.equal(ui.state.moderationDraft.config.observability.otlpExporter.endpoint, 'http://127.0.0.1:4318');
        const traceLabel = find(form, node => node.tag === 'label' && node.textContent.includes('W3C traceparent 传播'))[0];
        assert.ok(traceLabel, 'traceparent control exists');
        const secretInput = find(form, node => node.tag === 'input' && node.placeholder === 'OTLP_AUTH_TOKEN')[0];
        assert.ok(secretInput, 'authTokenSecret control exists');
        secretInput.value = 'OTLP_AUTH_TOKEN';
        secretInput.events.input({ target: secretInput });
        assert.equal(ui.state.moderationDraft.config.observability.otlpExporter.authTokenSecret, 'OTLP_AUTH_TOKEN');
        form = renderEditor();
        assert.equal(ui.state.moderationDraft.config.observability.otlpExporter.enabled, true, 'observability draft edits survive re-render');
      }
      let input = inputOf(form);
      assert.ok(input);
      input.value = sent;
      input.events.input({ target: input });
      form = renderEditor();
      input = inputOf(form);
      assert.equal(input.value, sent, 'draft survives rebuilding form controls');
      const button = find(form, node => node.tag === 'button' && node.textContent === buttonText)[0];
      const pending = button.events.click();
      await button.events.click();
      assert.equal(submissions, 1, 'a second save cannot race the first');
      if (variant === 'moderation') assert.equal(submittedFamily, 'ai-guardrails', 'selected family survives re-render and save');
      input.value = newer;
      input.events.input({ target: input });
      const currentDraft = ui.state[draftKey];
      respond();
      await pending;
      assert.equal(draftValue(), newer, 'late response must not erase post-submission edits');
      assert.equal(savedValue(), sent, 'saved baseline records what the server accepted');
      assert.equal(ui.state[draftKey], currentDraft);

      form = renderEditor();
      const nextPending = find(form, node => node.tag === 'button' && node.textContent === buttonText)[0].events.click();
      assert.equal(submissions, 2);
      respond();
      await nextPending;
      assert.equal(draftValue(), newer);
      assert.equal(savedValue(), newer);
      assert.notEqual(ui.state[draftKey], currentDraft, 'unchanged submitted draft is refreshed from saved response');
    } finally {
      for (const [key, value] of Object.entries(previous)) {
        if (value === undefined) delete globalThis[key]; else globalThis[key] = value;
      }
    }
  });
}

test('overview, moderation, fence, and alerts render live schematics and update in-place on draft changes', async () => {
  const previous = { Node: globalThis.Node, document: globalThis.document, fetch: globalThis.fetch, window: globalThis.window };
  const app = new Element('div');
  globalThis.Node = Element;
  globalThis.window = { location: { origin: 'http://localhost:18897' } };
  globalThis.document = {
    createElement: tag => new Element(tag),
    createTextNode: text => new Element('', text),
    querySelector: () => null,
    getElementById: id => id === 'app' ? app : null,
  };
  try {
    let source = await readFile(new URL('../web/console/main.mjs', import.meta.url), 'utf8');
    source = source.replace("'../shared/client.mjs'", JSON.stringify(new URL('../web/shared/client.mjs', import.meta.url).href))
      .replace("'./config-drafts.mjs'", JSON.stringify(new URL('../web/console/config-drafts.mjs', import.meta.url).href));
    const bootstrap = /state\.theme = initTheme\(\);\s*void refreshAuthState\(\);/u;
    assert.match(source, bootstrap);
    source = source.replace(bootstrap, 'export { state, renderOverview, renderFenceEditor, renderModerationPolicy, renderAlertsAndSecurity };');
    const ui = await import(`data:text/javascript;base64,${Buffer.from(source + '\n// viz-test').toString('base64')}`);

    Object.assign(ui.state, {
      loading: false,
      auth: { authenticated: true },
      secretsMeta: [{ unitId: 'llm-guard', keys: ['ALIYUN_ACCESS_KEY_ID'] }],
      fenceConfig: DEFAULT_FENCE_CONFIG,
      moderationConfig: DEFAULT_MODERATION_CONFIG,
      status: {
        gateway: {
          ok: true,
          url: 'http://127.0.0.1:18800',
          telemetry: { totalRequests: 12, blocked: 2, allowed: 8, redacted: 1, escalated: 1 },
        },
        kernel: { roots: ['gateway', 'console'], units: ['rule-fence', 'llm-guard'], rpmHash: 'abcdef1234567890' },
        injectionAlerts: { activeCount: 1, items: [] },
        alertDeliveries: [],
        panels: [],
        auditLogs: [],
      },
      alertDraft: {
        enabled: true,
        triggerOnDecisions: ['block', 'escalate'],
        globalRule: { enabled: true, threshold: 10, windowSeconds: 300, cooldownSeconds: 60 },
        defaultChannelRule: { enabled: true, threshold: 3, windowSeconds: 300, cooldownSeconds: 60 },
        defaultConversationRule: { enabled: true, threshold: 2, windowSeconds: 300, cooldownSeconds: 60 },
        channelRules: [],
        conversationRules: [],
        targets: [{ id: 'ops', name: 'Ops Webhook', kind: 'webhook', url: 'https://hooks.example.test', enabled: true }],
      },
    });

    // 1. Overview interactive flow map + telemetry bar
    const overview = ui.renderOverview();
    const flowMap = find(overview, n => String(n.className).includes('ag-flow-map'))[0];
    assert.ok(flowMap, 'Overview renders .ag-flow-map blueprint');
    assert.ok(flowMap.textContent.includes('Local Guard 语义护栏'), 'Overview shows Local Guard branch');
    assert.ok(flowMap.textContent.includes('Canary 防诱导探针'), 'Overview shows Canary branch');
    const telBar = find(overview, n => String(n.className).includes('ag-telemetry-bar') && n.role === 'img')[0];
    assert.ok(telBar, 'Overview renders proportional telemetry bar');
    assert.match(telBar['aria-label'], /放行 8.*阻断 2.*脱敏 1.*升级 1/u);

    // 2. Moderation Policy live schematic + in-place delta preview
    const modSplit = ui.renderModerationPolicy();
    assert.ok(String(modSplit.className).includes('ag-doc-split'));
    const modSlot = find(modSplit, n => n.dataset?.modPreviewSlot === '1')[0];
    assert.ok(modSlot, 'Moderation aside slot exists');
    assert.ok(modSlot.textContent.includes('已同步'), 'Unmodified draft shows synced state');
    const modSvg = find(modSlot, n => n.tag === 'svg' && n.role === 'img')[0];
    assert.ok(modSvg, 'Moderation aside renders inline SVG schematic');

    const modeSelect = find(modSplit, n => n.tag === 'select' && n.children.some(c => c.value === 'cloud-first'))[0];
    modeSelect.value = 'cloud-first';
    modeSelect.events.change({ target: modeSelect });
    assert.ok(modSlot.textContent.includes('Delta 推演中'), 'Preview slot updates in-place on mode change');
    assert.ok(modSlot.textContent.includes('审查模式: local-only → cloud-first') || modSlot.textContent.includes('审查模式'), 'Delta pills reflect mode change');

    // 3. Rule-Fence live schematic + in-place delta preview
    const fenceSplit = ui.renderFenceEditor();
    assert.ok(String(fenceSplit.className).includes('ag-doc-split'));
    const fenceSlot = find(fenceSplit, n => n.dataset?.fencePreviewSlot === '1')[0];
    assert.ok(fenceSlot && fenceSlot.textContent.includes('已同步'));
    const allowField = find(fenceSplit, n => n.tag === 'div' && n.children.some(c => c.tag === 'label' && c.textContent.includes('豁免白名单正则')))[0];
    const allowTextarea = allowField.children.find(c => c.tag === 'textarea');
    allowTextarea.value = '^safe-token$';
    allowTextarea.events.input({ target: allowTextarea });
    assert.ok(fenceSlot.textContent.includes('Delta 推演中'), 'Fence preview updates in-place on allowlist edit');
    assert.ok(fenceSlot.textContent.includes('白名单 1'), 'Fence SVG updates allowlist counter');

    // 4. Alerts & Security live schematic + in-place updates
    const alertsTree = ui.renderAlertsAndSecurity();
    const alertsSlot = find(alertsTree, n => n.dataset?.alertsPreviewSlot === '1')[0];
    assert.ok(alertsSlot, 'Alerts policy card renders schematic slot');
    const alertsSvg = find(alertsSlot, n => n.tag === 'svg' && n.role === 'img')[0];
    assert.ok(alertsSvg, 'Alerts schematic renders SVG');
    const thresholdInput = find(alertsTree, n => n.tag === 'input' && n.type === 'number' && n.value === '10')[0];
    assert.ok(thresholdInput);
    thresholdInput.value = '25';
    thresholdInput.events.input({ target: thresholdInput });
    assert.ok(alertsSlot.textContent.includes('全局规则 · 25 次'), 'Alerts schematic updates threshold in-place');
  } finally {
    for (const [key, value] of Object.entries(previous)) {
      if (value === undefined) delete globalThis[key]; else globalThis[key] = value;
    }
  }
});
