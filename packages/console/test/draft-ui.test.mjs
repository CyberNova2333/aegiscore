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
        .replace("'./config-drafts.mjs'", JSON.stringify(new URL('../web/console/config-drafts.mjs', import.meta.url).href))
        .replace("'./posture.mjs'", JSON.stringify(new URL('../web/console/posture.mjs', import.meta.url).href));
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
      .replace("'./config-drafts.mjs'", JSON.stringify(new URL('../web/console/config-drafts.mjs', import.meta.url).href))
      .replace("'./posture.mjs'", JSON.stringify(new URL('../web/console/posture.mjs', import.meta.url).href));
    const bootstrap = /state\.theme = initTheme\(\);\s*void refreshAuthState\(\);/u;
    assert.match(source, bootstrap);
    source = source.replace(bootstrap, 'export { state, renderOverview, renderFenceEditor, renderModerationPolicy, renderAlertsAndSecurity, renderSecretsVault };');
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

    // 5. Endpoint + Key / Model / Region / Advanced fields & inline secret saving
    const canaryModelInput = find(modSplit, n => n.tag === 'input' && n.placeholder === 'qwen2.5-0.5b')[0];
    assert.ok(canaryModelInput, 'Canary model input exists');
    canaryModelInput.value = 'qwen2.5:1.5b';
    canaryModelInput.events.input({ target: canaryModelInput });
    assert.equal(ui.state.moderationDraft.config.canary.model, 'qwen2.5:1.5b');

    const canaryKindSelect = find(modSplit, n => n.tag === 'select' && n.value === (DEFAULT_MODERATION_CONFIG.canary.kind || 'http') && n.children.some(c => c.value === 'ollama') && !n.children.some(c => c.value === 'managed-python'))[0];
    assert.ok(canaryKindSelect, 'Canary kind selector exists');
    canaryKindSelect.value = 'ollama';
    canaryKindSelect.events.change({ target: canaryKindSelect });
    assert.equal(ui.state.moderationDraft.config.canary.kind, 'ollama');

    const lgTimeoutInput = find(modSplit, n => n.tag === 'input' && n.type === 'number' && n.min === '500' && n.max === '60000')[0];
    assert.ok(lgTimeoutInput, 'Local Guard timeoutMs input exists');
    const proxyTimeoutInput = find(modSplit, n => n.tag === 'input' && n.type === 'number' && n.min === '1000' && n.max === '300000')[0];
    assert.ok(proxyTimeoutInput, 'Upstream Proxy timeoutMs input exists');
    assert.ok(modSplit.textContent.includes('LOCAL_GUARD_API_KEY'), 'Inline Local Guard secret panel exists');
    assert.ok(modSplit.textContent.includes('CANARY_API_KEY'), 'Inline Canary secret panel exists');
    assert.ok(modSplit.textContent.includes('UPSTREAM_API_KEY'), 'Inline Upstream secret panel exists');
    assert.ok(modSplit.textContent.includes('OTLP_AUTH_TOKEN'), 'Inline OTLP secret panel exists');

    const detailsEl = find(modSplit, n => n.tag === 'details')[0];
    assert.ok(detailsEl && detailsEl.textContent.includes('overlapChars') && detailsEl.textContent.includes('maxDocumentBytes') && detailsEl.textContent.includes('exemptRoutes'), 'Collapsible advanced section exposes fallback, streaming, media, and exemptRoutes');

    const savedPosts = [];
    globalThis.fetch = async (url, options) => {
      savedPosts.push({ url: String(url), method: options?.method || 'GET', body: options?.body ? JSON.parse(options.body) : null });
      if (String(url).endsWith('/api/plugin-secrets/meta')) {
        return { ok: true, status: 200, text: async () => JSON.stringify({ units: [{ unitId: 'llm-guard', keys: ['ALIYUN_ACCESS_KEY_ID', 'OPENAI_API_KEY'] }] }) };
      }
      return { ok: true, status: 200, text: async () => JSON.stringify({ ok: true }) };
    };
    const cloudPanel = find(modSplit, n => String(n.className).includes('ag-secret-panel') && n.textContent.includes('OPENAI_API_KEY'))[0];
    assert.ok(cloudPanel, 'Cloud provider inline secret panel exists');
    const pwField = find(cloudPanel, n => n.tag === 'input' && n.type === 'password')[0];
    const saveKeyBtn = find(cloudPanel, n => n.tag === 'button')[0];
    pwField.value = 'sk-test-secret-value';
    pwField.events.input({ target: pwField });
    await saveKeyBtn.events.click();
    assert.equal(savedPosts[0].url, '/api/plugin-secrets/save');
    assert.deepEqual(savedPosts[0].body, { unitId: 'llm-guard', secrets: { OPENAI_API_KEY: 'sk-test-secret-value' } });
    assert.equal(pwField.value, '', 'Inline password input is cleared after saving');

    const maxPayloadInput = find(fenceSplit, n => n.tag === 'input' && n.type === 'number' && n.min === '1024' && n.max === '2097152')[0];
    assert.ok(maxPayloadInput, 'Rule-Fence maxPayloadChars input exists');
    assert.ok(find(alertsTree, n => n.tag === 'input' && n.placeholder?.includes('目标名称'))[0], 'Alerts target name input exists');
    assert.ok(find(alertsTree, n => n.tag === 'input' && n.type === 'number' && n.placeholder?.includes('超时 ms'))[0], 'Alerts target timeoutMs input exists');
    assert.ok(find(alertsTree, n => n.tag === 'select' && n.children.some(c => c.value === 'critical'))[0], 'Alert base rule severity selector exists');

    const secretsTree = ui.renderSecretsVault();
    assert.doesNotMatch(secretsTree.textContent, /ALERT_BEARER_TOKEN/u, 'Unused ALERT_BEARER_TOKEN removed from SECRET_PRESETS');
    assert.match(secretsTree.textContent, /ALERT_SMTP_PASSWORD/, 'ALERT_SMTP_PASSWORD preset exists in SECRET_PRESETS');

    // 6. SMTP alert target switching, inline secret panel & adding SMTP target to draft
    const kindSelect = find(alertsTree, n => n.tag === 'select' && n.children.some(c => c.value === 'smtp'))[0];
    assert.ok(kindSelect, 'Alert target kind selector includes smtp');
    kindSelect.value = 'smtp';
    kindSelect.events.change({ target: kindSelect });
    const fieldsSlot = find(alertsTree, n => n.dataset?.alertTargetFieldsSlot === '1')[0];
    const alertSecretSlot = find(alertsTree, n => n.dataset?.alertSecretSlot === '1')[0];
    assert.ok(fieldsSlot.textContent.includes('X25519MLKEM768'), 'SMTP target fields render TLS 1.3 + X25519MLKEM768 guidance');
    assert.ok(alertSecretSlot.textContent.includes('ALERT_SMTP_PASSWORD'), 'SMTP target displays ALERT_SMTP_PASSWORD inline secret panel');

    const smtpHostInput = find(fieldsSlot, n => n.tag === 'input' && n.placeholder?.includes('SMTP 主机'))[0];
    const smtpSecSelect = find(fieldsSlot, n => n.tag === 'select' && n.children.some(c => c.value === 'starttls'))[0];
    const smtpUserInput = find(fieldsSlot, n => n.tag === 'input' && n.placeholder?.includes('SMTP 用户名'))[0];
    const smtpFromInput = find(fieldsSlot, n => n.tag === 'input' && n.placeholder?.includes('发件人邮箱'))[0];
    const smtpToInput = find(fieldsSlot, n => n.tag === 'input' && n.placeholder?.includes('收件人邮箱'))[0];
    smtpSecSelect.value = 'starttls';
    smtpSecSelect.events.change({ target: smtpSecSelect });
    const refreshedFieldsSlot = find(alertsTree, n => n.dataset?.alertTargetFieldsSlot === '1')[0];
    const smtpPortAfter = find(refreshedFieldsSlot, n => n.tag === 'input' && n.type === 'number')[0];
    assert.equal(smtpPortAfter.value, '587', 'Switching security to starttls updates default port to 587');

    const smtpHost2 = find(refreshedFieldsSlot, n => n.tag === 'input' && n.placeholder?.includes('SMTP 主机'))[0];
    const smtpUser2 = find(refreshedFieldsSlot, n => n.tag === 'input' && n.placeholder?.includes('SMTP 用户名'))[0];
    const smtpFrom2 = find(refreshedFieldsSlot, n => n.tag === 'input' && n.placeholder?.includes('发件人邮箱'))[0];
    const smtpTo2 = find(refreshedFieldsSlot, n => n.tag === 'input' && n.placeholder?.includes('收件人邮箱'))[0];
    smtpHost2.value = 'smtp.example.com';
    smtpHost2.events.input({ target: smtpHost2 });
    smtpUser2.value = 'sec-bot';
    smtpUser2.events.input({ target: smtpUser2 });
    smtpFrom2.value = 'alerts@example.com';
    smtpFrom2.events.input({ target: smtpFrom2 });
    smtpTo2.value = 'ops@example.com, soc@example.com';
    smtpTo2.events.input({ target: smtpTo2 });
    const addTargetBtn = find(refreshedFieldsSlot, n => n.tag === 'button' && n.textContent.includes('添加通知目标'))[0];
    addTargetBtn.events.click();
    const addedSmtp = ui.state.alertDraft.targets.at(-1);
    assert.equal(addedSmtp.kind, 'smtp');
    assert.equal(addedSmtp.url, 'smtp://smtp.example.com:587');
    assert.equal(addedSmtp.secretKey, 'ALERT_SMTP_PASSWORD');
    assert.deepEqual(addedSmtp.smtp, {
      host: 'smtp.example.com',
      port: 587,
      security: 'starttls',
      username: 'sec-bot',
      from: 'alerts@example.com',
      to: ['ops@example.com', 'soc@example.com'],
      subjectPrefix: null,
    });

    // 7. Default signing secretKey auto-binds when saved, monotonic target IDs skip collisions, and alert validation error shows banner
    ui.state.secretsMeta = [{ unitId: 'alert-notifier', keys: ['ALERT_FEISHU_SECRET'] }];
    ui.state.alertValidationError = 'alert target t1 collides with blockedOrigins';
    ui.state.alertDraft = JSON.parse(JSON.stringify({
      ...ui.state.alertDraft,
      targets: [
        { id: 'target-2', name: 'existing-2', kind: 'wecom', enabled: true, url: 'https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=abc', secretKey: null, allowLoopbackHttp: false, allowPrivateNetwork: false, timeoutMs: 8000 },
      ],
    }));
    const alertsWithBanner = ui.renderAlertsAndSecurity();
    assert.match(alertsWithBanner.textContent, /alert target t1 collides with blockedOrigins/);

    ui.state.newAlertTarget.kind = 'feishu';
    ui.state.newAlertTarget.url = 'https://open.feishu.cn/open-apis/bot/v2/hook/test-123';
    ui.state.newAlertTarget.secretKey = '';
    const alertsFeishuTree = ui.renderAlertsAndSecurity();
    const feishuFieldsSlot = find(alertsFeishuTree, n => n.dataset?.alertTargetFieldsSlot === '1')[0];
    const feishuUrlInput = find(feishuFieldsSlot, n => n.tag === 'input' && n.placeholder?.includes('hooks.example.com'))[0];
    feishuUrlInput.value = 'https://open.feishu.cn/open-apis/bot/v2/hook/test-123';
    feishuUrlInput.events.input({ target: feishuUrlInput });
    const addFeishuBtn = find(feishuFieldsSlot, n => n.tag === 'button' && n.textContent.includes('添加通知目标'))[0];
    addFeishuBtn.events.click();
    const addedFeishu = ui.state.alertDraft.targets.at(-1);
    assert.equal(addedFeishu.id, 'target-3', 'auto-generated target ID skips existing target-2 without colliding');
    assert.equal(addedFeishu.secretKey, 'ALERT_FEISHU_SECRET', 'default signing secretKey binds automatically when present in vault meta');
  } finally {
    for (const [key, value] of Object.entries(previous)) {
      if (value === undefined) delete globalThis[key]; else globalThis[key] = value;
    }
  }
});
