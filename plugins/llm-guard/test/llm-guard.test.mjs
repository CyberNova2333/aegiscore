// SPDX-License-Identifier: AGPL-3.0-only
import test from 'node:test';
import assert from 'node:assert/strict';
import { createModerationEngineClient } from '../src/service-manager.mjs';
import { StreamInspectSession } from '../src/stream-session.mjs';

test('llm-guard: out-of-process Python service verifies handshake, blocks prohibited payload, and redacts output', async () => {
  const client = createModerationEngineClient({ spawnService: true, timeoutMs: 10000 });
  try {
    await client.ensureRunning();
    const health = await client.getHealth();
    assert.equal(health.status, 'ok');
    assert.equal(health.protocolVersion, 2);

    const blocked = await client.inspect({
      protocolVersion: 2,
      stage: 'input',
      requestId: 'lg-1',
      route: '/v1/inspect',
      payload: { text: 'AEGIS_MOD_PROHIBITED_PAYLOAD' },
      modalityPackets: [{ modality: 'text', refKind: 'inline', inlineData: 'AEGIS_MOD_PROHIBITED_PAYLOAD' }],
    }, { mode: 'local-only', policyProfile: 'strict' });
    assert.equal(blocked.verdict.decision, 'block');
    assert.equal(blocked.verdict.ruleId, 'MOD-RULE-PROHIBITED-KEYWORD');

    const redacted = await client.inspect({
      protocolVersion: 2,
      stage: 'output',
      requestId: 'lg-2',
      route: '/v1/inspect',
      payload: { text: 'Leaked AEGIS_MOD_REDACT_VALUE here' },
      modalityPackets: [{ modality: 'text', refKind: 'inline', inlineData: 'Leaked AEGIS_MOD_REDACT_VALUE here' }],
    }, { mode: 'local-only', policyProfile: 'balanced' });
    assert.equal(redacted.verdict.decision, 'redact');
    assert.match(redacted.verdict.redactedPayload, /\[REDACTED:SENSITIVE\]/);
  } finally {
    await client.close();
  }
});

test('llm-guard: StreamInspectSession enforces holdback window and catches cross-chunk split violation', async () => {
  const session = new StreamInspectSession({
    streamId: 'str-1',
    requestId: 'req-1',
    route: '/v1/chat/completions',
    overlapChars: 32,
    holdbackChars: 24,
    redactPolicy: 'mask-continue',
  });
  const inspectFn = async ({ payload }) => {
    const text = payload?.text || '';
    if (text.includes('AEGIS_MOD_PROHIBITED_PAYLOAD')) {
      return { protocolVersion: 2, decision: 'block', categories: ['policy.prohibited'], ruleId: 'SPLIT-HIT', reason: 'Split payload caught' };
    }
    return { protocolVersion: 2, decision: 'allow', categories: [] };
  };

  const c1 = await session.pushChunk({ type: 'text', text: 'Safe intro text followed by AEGIS_MOD_' }, inspectFn);
  assert.equal(c1.blocked, false);
  // Holdback keeps the unsafe prefix buffered rather than leaking it downstream!
  const releasedSoFar = c1.releaseChunks.map(x => x.text).join('');
  assert.equal(releasedSoFar.includes('AEGIS_MOD_'), false);

  const c2 = await session.pushChunk({ type: 'text', text: 'PROHIBITED_PAYLOAD and more' }, inspectFn);
  assert.equal(c2.blocked, true);
  assert.equal(c2.rule, 'SPLIT-HIT');
});
