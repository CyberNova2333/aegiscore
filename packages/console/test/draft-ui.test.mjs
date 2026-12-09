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
