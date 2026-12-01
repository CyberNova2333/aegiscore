// SPDX-License-Identifier: AGPL-3.0-only
import test from 'node:test';
import assert from 'node:assert/strict';
import {
  CONTENT_INSPECT_V2_PROTOCOL_VERSION,
  MechanismSlot,
  applyOutputRedaction,
  assertSafeEndpointUrl,
  buildContentInspectRequest,
  canonicalJson,
  classifyIpLiteral,
  createFrozenRpm,
  extractConversationFromHeaders,
  extractOpenAiModalityPackets,
  isRpmShape,
  matchTargetedChannelRules,
  matchTargetedConversationRules,
  sanitizeAuditMetadata,
  sha256Tagged,
  validateAlertConfig,
  validateConsolePanelDecl,
  validateContentInspectVerdict,
  validateContractDecl,
  validateFenceConfig,
  validateModerationConfig,
  withDeadline,
} from '../src/index.mjs';

test('shared: contract validation enforces root vs extension executionBoundary', () => {
  const root = validateContractDecl({
    schemaVersion: 1,
    id: 'gateway',
    kind: 'root-plugin',
    version: '1.0.0',
    executionBoundary: 'in-process-root',
    provides: ['gateway:dispatch'],
  });
  assert.equal(root.executionBoundary, 'in-process-root');

  assert.throws(() => validateContractDecl({
    schemaVersion: 1,
    id: 'bad-ext',
    kind: 'extension-plugin',
    version: '1.0.0',
    executionBoundary: 'in-process-root',
  }));
});

test('shared: RPM canonical JSON & manifest hash round-trip', async () => {
  const entryHash = await sha256Tagged('export async function apply() {}');
  const rpm = await createFrozenRpm({
    target: 'runtime',
    rootPlugins: [
      { id: 'console', version: '1.0.0', entryHash, provides: ['console:loopback'] },
      { id: 'gateway', version: '1.0.0', entryHash, provides: ['gateway:dispatch'] },
    ],
  });
  assert.equal(isRpmShape(rpm), true);
  assert.equal(rpm.rootPlugins[0].id, 'console');
  assert.equal(canonicalJson({ b: 2, a: 1 }), '{"a":1,"b":2}');
});

test('shared: withDeadline executes LIFO rollback on failure', async () => {
  const order = [];
  await assert.rejects(() => withDeadline(5000, async run => {
    run.add(() => order.push('first'));
    run.add(() => order.push('second'));
    throw new Error('boom');
  }), /boom/);
  assert.deepEqual(order, ['second', 'first']);
});

test('shared: MechanismSlot enforces monotonic blocked latch and forbids replace when allowReplace=false', async () => {
  const slot = new MechanismSlot({ name: 'content:inspect@1', policy: 'trusted', allowReplace: false });
  const fakeCtx = { effect(fn) { return fn(); } };
  const bound = Object.create(slot, {
    ctx: { value: fakeCtx },
    [Symbol.for('cordis.original')]: { value: slot },
  });

  assert.throws(() => bound.hook('replace', () => {}), /forbids replace/);

  let secondSawBlocked = false;
  bound.hook('before', input => ({ ...input, blocked: true, reason: 'denied-first' }), { order: 10 });
  bound.hook('before', input => {
    secondSawBlocked = true;
    return { ...input, blocked: false };
  }, { order: 20 });

  const out = await slot.run({ route: '/v1/inspect', text: 'test' }, cur => cur);
  assert.equal(out.blocked, true);
  assert.equal(out.reason, 'denied-first');
  assert.equal(secondSawBlocked, false);
});

test('shared: ContentInspect v2 protocol enforces input/output decision boundaries and OpenAI extraction', () => {
  const req = buildContentInspectRequest({
    protocolVersion: CONTENT_INSPECT_V2_PROTOCOL_VERSION,
    stage: 'input',
    requestId: 'req-1',
    route: '/v1/chat/completions',
    payload: { text: 'hello' },
  });
  assert.equal(req.route, '/v1/chat/completions');

  assert.throws(() => validateContentInspectVerdict({
    protocolVersion: 2,
    decision: 'redact',
    redactedPayload: 'masked',
  }, { stage: 'input' }), /cannot silently rewrite/);

  assert.throws(() => validateContentInspectVerdict({
    protocolVersion: 2,
    decision: 'escalate',
  }, { stage: 'output' }), /cannot escalate/);

  const redacted = applyOutputRedaction(
    { choices: [{ index: 0, message: { role: 'assistant', content: 'secret sk-12345' } }] },
    { protocolVersion: 2, decision: 'redact', redactedPayload: 'secret [REDACTED]' },
    { stage: 'output' },
  );
  assert.equal(redacted.choices[0].message.content, 'secret [REDACTED]');

  const extracted = extractOpenAiModalityPackets([
    {
      role: 'user',
      content: [
        { type: 'text', text: 'Check this image' },
        { type: 'image_url', image_url: { url: 'data:image/png;base64,iVBORw0KGgo=' } },
      ],
    },
  ]);
  assert.equal(extracted.text, 'Check this image');
  assert.equal(extracted.packets.length, 2);
  assert.equal(extracted.packets[1].modality, 'image');
});

test('shared: network-policy SSRF classifier and moderation/fence configs', () => {
  assert.equal(classifyIpLiteral('169.254.169.254'), 'blocked');
  assert.equal(classifyIpLiteral('::ffff:169.254.169.254'), 'blocked');
  assert.equal(classifyIpLiteral('192.168.1.20'), 'private');
  assert.equal(classifyIpLiteral('127.0.0.1'), 'loopback');
  assert.throws(() => assertSafeEndpointUrl('http://169.254.169.254/latest', { allowPrivateNetwork: true }));
  assert.throws(() => assertSafeEndpointUrl('http://192.168.1.20:11434', { allowPrivateNetwork: false }));
  assert.ok(assertSafeEndpointUrl('http://192.168.1.20:11434', { allowPrivateNetwork: true }));

  const modCfg = validateModerationConfig({ mode: 'guard-plus-canary', policyProfile: 'strict' });
  assert.equal(modCfg.canary.enabled, true);
  assert.equal(modCfg.fallback.onAllFailedInput, 'block');

  const fenceCfg = validateFenceConfig({ blockedKeywords: ['forbidden-term'], outputSecretAction: 'redact' });
  assert.deepEqual(fenceCfg.blockedKeywords, ['forbidden-term']);

  const conv = extractConversationFromHeaders({
    'x-aegis-channel-id': 'slack-bot',
    'x-aegis-conversation-type': 'group',
    'x-aegis-conversation-id': 'C012345',
  });
  assert.equal(conv.channelId, 'slack-bot');
  assert.deepEqual(conv.conversation, { type: 'group', id: 'C012345' });

  const meta = sanitizeAuditMetadata({ event: 'blocked', prompt: 'secret-text', apiKey: 'sk-123', ruleId: 'R1' });
  assert.equal(meta.event, 'blocked');
  assert.equal(meta.ruleId, 'R1');
  assert.equal('prompt' in meta, false);
  assert.equal('apiKey' in meta, false);

  const panel = validateConsolePanelDecl({ id: 'llm-guard', title: 'Guard', category: 'moderation' });
  assert.equal(panel.readOnly, true);
});

test('shared: alert-config validates targeted rules, time windows, SSRF targets, and rule matching', () => {
  const cfg = validateAlertConfig({
    enabled: true,
    triggerOnDecisions: ['block', 'escalate'],
    globalRule: { enabled: true, threshold: 10, windowSeconds: 300, cooldownSeconds: 60, severity: 'critical', targetIds: ['ops'] },
    channelRules: [
      { id: 'vip-chan', channelId: 'prod-bot', threshold: 2, windowSeconds: 120, cooldownSeconds: 30, severity: 'high', targetIds: ['ops'] },
    ],
    conversationRules: [
      { id: 'vip-conv', channelId: 'prod-bot', conversationType: 'group', conversationId: 'room-42', threshold: 1, windowSeconds: 60, cooldownSeconds: 10, severity: 'critical', targetIds: ['ops'] },
    ],
    targets: [
      { id: 'ops', name: 'Ops Hook', kind: 'webhook', url: 'https://hooks.example.com/aegis', secretKey: 'ALERT_WEBHOOK_SECRET' },
    ],
  });
  assert.equal(cfg.globalRule.windowSeconds, 300);
  assert.equal(cfg.channelRules.length, 1);
  assert.equal(cfg.conversationRules.length, 1);
  assert.equal(matchTargetedChannelRules(cfg, 'prod-bot').length, 1);
  assert.equal(matchTargetedChannelRules(cfg, 'other-bot').length, 0);
  assert.equal(matchTargetedConversationRules(cfg, { channelId: 'prod-bot', conversation: { type: 'group', id: 'room-42' } }).length, 1);
  assert.equal(matchTargetedConversationRules(cfg, { channelId: 'other-bot', conversation: { type: 'group', id: 'room-42' } }).length, 0);

  assert.throws(() => validateAlertConfig({
    targets: [{ id: 'bad-ssrf', kind: 'webhook', url: 'http://169.254.169.254/latest' }],
  }));
  assert.throws(() => validateAlertConfig({
    globalRule: { windowSeconds: 5 },
  }), /windowSeconds/);
  assert.throws(() => validateAlertConfig({
    globalRule: { targetIds: ['nonexistent'] },
  }), /Unknown alert target ID/);
});
