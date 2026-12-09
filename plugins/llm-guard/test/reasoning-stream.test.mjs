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
  let result = await session.pushChunk({ type: 'reasoning', text: 'AKIA' }, inspect);
  released.push(...(result.releaseChunks || []));
  result = await session.pushChunk({ type: 'reasoning', text: 'IOSFODNN7EXAMPLE' }, inspect);
  released.push(...(result.releaseChunks || []));
  assert.ok(inspected[1].includes('AKIA'), 'second reasoning inspection must include the previous tail');
  assert.equal(released.length, 2);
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
