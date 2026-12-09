// SPDX-License-Identifier: AGPL-3.0-only
import assert from 'node:assert/strict';
import test from 'node:test';
import { StreamInspectSession } from '../src/stream-session.mjs';

test('reasoning events preserve their channel and inspect with overlap', async () => {
  const session = new StreamInspectSession({ streamId: 'reasoning-overlap', requestId: 'reasoning-overlap' });
  const inspected = [];
  const released = [];
  const inspect = async request => {
    inspected.push(request.modalityPackets?.[0]?.inlineData || '');
    return { decision: 'allow' };
  };
  for (const text of ['AKIA', 'IOSF', 'ODNN7', 'EXAMPLE']) {
    const result = await session.pushChunk({ type: 'reasoning', text }, inspect);
    released.push(...(result.releaseChunks || []));
  }
  assert.ok(inspected.some(text => text.includes('AKIAIOSFODNN7EXAMPLE')), 'rolling overlap must eventually cover the split secret');
  assert.equal(released.length, 4);
  assert.ok(released.every(chunk => chunk.type === 'reasoning'), 'reasoning must not be relabelled as content');
  assert.equal(released.map(chunk => chunk.text).join(''), 'AKIAIOSFODNN7EXAMPLE');
});

test('redacted reasoning keeps its reasoning channel', async () => {
  const session = new StreamInspectSession({ streamId: 'reasoning-redact', requestId: 'reasoning-redact' });
  const result = await session.pushChunk(
    { type: 'reasoning', text: 'secret' },
    async () => ({ decision: 'redact', redactedPayload: '[REDACTED]' }),
  );
  const chunk = result.releaseChunks.find(item => item.type === 'reasoning');
  assert.ok(chunk, 'redacted reasoning event must be released as a reasoning event');
  assert.equal(chunk.text, '[REDACTED]');
  assert.equal(chunk.redacted, true);
});

test('oversized reasoning events fail closed before release', async () => {
  const session = new StreamInspectSession({ streamId: 'reasoning-oversized', requestId: 'reasoning-oversized' });
  const result = await session.pushChunk(
    { type: 'reasoning', text: 'x'.repeat(2001) },
    async () => ({ decision: 'allow' }),
  );
  assert.equal(result.blocked, true);
  assert.equal(result.rule, 'MODERATION-STREAM-REASONING-OVERSIZED');
});
