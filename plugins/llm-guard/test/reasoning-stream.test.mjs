// SPDX-License-Identifier: AGPL-3.0-only
import assert from 'node:assert/strict';
import test from 'node:test';
import { StreamInspectSession, extractAllFinalResultPackets } from '../src/stream-session.mjs';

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

test('non-BMP reasoning is bounded by code points, not UTF-16 units', async () => {
  const session = new StreamInspectSession({ streamId: 'reasoning-astral', requestId: 'reasoning-astral' });
  const text = '😀'.repeat(1500); // 3000 UTF-16 code units, 1500 code points
  const result = await session.pushChunk({ type: 'reasoning', text }, async () => ({ decision: 'allow' }));
  assert.equal(result.blocked, false, 'valid 1500-code-point reasoning must not hit the 2000-unit window');
});

test('media redaction without a textual caption fails closed', async () => {
  const session = new StreamInspectSession({ streamId: 'media-redact', requestId: 'media-redact' });
  const result = await session.pushChunk(
    { type: 'image', mimeType: 'image/png', data: 'AAAA' },
    async () => ({ decision: 'redact', redactedPayload: '[REDACTED]' }),
  );
  assert.equal(result.blocked, true);
  assert.equal(result.rule, 'MODERATION-STREAM-MEDIA-REDACT-BLOCK');
});

test('final result audit includes refusal, annotations and reasoning detail text', () => {
  const packets = extractAllFinalResultPackets({
    choices: [{
      message: {
        role: 'assistant',
        content: 'visible',
        refusal: 'REFUSAL_SECRET',
        annotations: [{ text: 'ANNOTATION_SECRET' }],
        reasoning: 'REASONING_SECRET',
        reasoning_details: [{ text: 'DETAIL_SECRET' }],
      },
    }],
  });
  const text = packets.find(packet => packet.modality === 'text')?.inlineData || '';
  for (const expected of ('visible REFUSAL_SECRET ANNOTATION_SECRET REASONING_SECRET DETAIL_SECRET').split(' ')) {
    assert.ok(text.includes(expected), `${expected} must be inspected`);
  }
});

test('redacted reasoning overlap is not duplicated in the released event', async () => {
  const session = new StreamInspectSession({ streamId: 'reasoning-redact-overlap', requestId: 'reasoning-redact-overlap' });
  const releases = [];
  const first = await session.pushChunk({ type: 'reasoning', text: 'HELLO ' }, async () => ({ decision: 'allow' }));
  releases.push(...(first.releaseChunks || []));
  const second = await session.pushChunk(
    { type: 'reasoning', text: 'SECRET' },
    async () => ({ decision: 'redact', redactedPayload: 'HELLO [REDACTED]' }),
  );
  releases.push(...(second.releaseChunks || []));
  assert.equal(releases.map(chunk => chunk.text || '').join(''), 'HELLO [REDACTED]');
});
