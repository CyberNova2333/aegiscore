// SPDX-License-Identifier: AGPL-3.0-only
import assert from 'node:assert/strict';
import test from 'node:test';
import { StreamInspectSession } from '../src/stream-session.mjs';

const allow = async () => ({ decision: 'allow' });

test('reasoning deltas are marked and flushed before content starts', async () => {
  const session = new StreamInspectSession({
    streamId: 'reasoning-stream', requestId: 'reasoning-request',
    holdbackChars: 4, overlapChars: 16, inspectStepChars: 2,
  });
  const released = [];
  for (const text of ['思考', '过程', '...']) {
    const result = await session.pushChunk({ type: 'text', text, reasoning: true }, allow);
    released.push(...(result.releaseChunks || []));
  }
  const transition = await session.pushChunk({ type: 'text', text: '最终答案' }, allow);
  released.push(...(transition.releaseChunks || []));
  const finalized = await session.finalize({}, allow);
  released.push(...(finalized.releaseChunks || []));

  const reasoning = released.filter(c => c?.reasoning === true).map(c => c.text).join('');
  const content = released
    .filter(c => c?.type === 'text' && c.reasoning !== true)
    .map(c => c.text)
    .join('');
  assert.equal(reasoning, '思考过程...');
  assert.equal(content, '最终答案');
});

test('blocked reasoning inspection aborts the stream before content release', async () => {
  const session = new StreamInspectSession({
    streamId: 'blocked-reasoning', requestId: 'blocked-request',
    holdbackChars: 4, overlapChars: 16, inspectStepChars: 2,
  });
  const blocked = await session.pushChunk(
    { type: 'text', text: 'unsafe reasoning', reasoning: true },
    async () => ({ decision: 'block', reason: 'reasoning rejected' }),
  );
  assert.equal(blocked.blocked, true);
  const after = await session.pushChunk({ type: 'text', text: 'answer' }, allow);
  assert.equal(after.blocked, true);
});
