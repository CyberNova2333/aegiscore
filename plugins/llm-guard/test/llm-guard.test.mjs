// SPDX-License-Identifier: AGPL-3.0-only
import test from 'node:test';
import assert from 'node:assert/strict';
import { apply as applyLlmGuard } from '../src/index.mjs';
import { createInvocationCorrelationStore } from '../src/correlation.mjs';
import { createModerationEngineClient } from '../src/service-manager.mjs';
import { StreamInspectSession, extractAllFinalResultPackets, applyInlineResultRedaction } from '../src/stream-session.mjs';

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

test('llm-guard: StreamInspectSession preserves upstream redacted flag, keeps holdback tail on redact, handles cross-overlap redact, and batches short tokens', async () => {
  // 1. Upstream rule-fence redacted: true preserved on corresponding releaseChunks only
  const s1 = new StreamInspectSession({
    streamId: 'str-up-redact',
    requestId: 'req-up-redact',
    overlapChars: 16,
    holdbackChars: 10,
    inspectStepChars: 32,
  });
  const allowFn = async () => ({ protocolVersion: 2, decision: 'allow', categories: [] });
  const r1 = await s1.pushChunk({ type: 'text', text: '[REDACTED:PII] ', redacted: true }, allowFn);
  assert.equal(r1.releaseChunks.length, 1);
  assert.equal(r1.releaseChunks[0].redacted, true);
  const r2 = await s1.pushChunk({ type: 'text', text: '0123456789abcdefghij' }, allowFn);
  assert.equal(r2.releaseChunks.length, 1);
  assert.equal(r2.releaseChunks[0].redacted, true); // still contained part of upstream redacted chunk
  const r3 = await s1.pushChunk({ type: 'text', text: 'clean_tail_segment_12345' }, allowFn);
  assert.equal(r3.releaseChunks.length, 1);
  assert.equal(r3.releaseChunks[0].redacted, undefined); // subsequent clean chunk not falsely marked

  // 2. Redact preserves holdbackChars tail so trailing partial secret does not leak
  const s2 = new StreamInspectSession({
    streamId: 'str-holdback-redact',
    requestId: 'req-holdback-redact',
    overlapChars: 32,
    holdbackChars: 20,
    redactPolicy: 'mask-continue',
  });
  const redactSecretFn = async ({ payload }) => {
    const text = payload?.text || '';
    const replaced = text.replace(/AKIA[0-9A-Z]{16}/g, '[REDACTED:AWS_KEY]');
    if (replaced !== text) {
      return { protocolVersion: 2, decision: 'redact', categories: ['security.sensitive_output'], redactedPayload: replaced };
    }
    return { protocolVersion: 2, decision: 'allow', categories: [] };
  };
  const h1 = await s2.pushChunk({ type: 'text', text: 'Key1 AKIAIOSFODNN7EXAMPLE and then next AKIA98765432' }, redactSecretFn);
  assert.equal(h1.blocked, false);
  const emitted1 = h1.releaseChunks.map(c => c.text).join('');
  assert.ok(emitted1.includes('[REDACTED:AWS_KEY]'));
  assert.equal(emitted1.includes('AKIA98765432'), false, 'Trailing half key must remain in holdback buffer');
  const h2 = await s2.pushChunk({ type: 'text', text: '10ABCDEF done_safe_suffix_xyz' }, redactSecretFn);
  const hEnd = await s2.finalize({ text: '' }, redactSecretFn);
  const totalEmitted = [
    ...h1.releaseChunks,
    ...h2.releaseChunks,
    ...hEnd.releaseChunks,
  ].map(c => c.text).join('');
  assert.equal(totalEmitted.includes('AKIAIOSFODNN7EXAMPLE'), false);
  assert.equal(totalEmitted.includes('AKIA9876543210ABCDEF'), false);
  assert.equal((totalEmitted.match(/\[REDACTED:AWS_KEY\]/g) || []).length, 2);
  assert.ok(totalEmitted.includes('done_safe_suffix_xyz'));

  // 3. Cross-overlapTail boundary redaction preserves safe trailing text
  const s3 = new StreamInspectSession({
    streamId: 'str-overlap-redact',
    requestId: 'req-overlap-redact',
    overlapChars: 32,
    holdbackChars: 6,
    redactPolicy: 'mask-continue',
  });
  const ov1 = await s3.pushChunk({ type: 'text', text: 'intro AKIAIOSFODNN' }, redactSecretFn);
  assert.equal(ov1.blocked, false);
  const ov2 = await s3.pushChunk({ type: 'text', text: '7EXAMPLE safe_trailing_words' }, redactSecretFn);
  assert.equal(ov2.blocked, true);
  assert.equal(ov2.verdict.failClosed, true);
  const ovEnd = await s3.finalize({ text: '' }, redactSecretFn);
  assert.equal(ovEnd.blocked, true);

  // 4. Step-batched inspection avoids per-token RPC amplification inside holdback window
  let inspectCalls = 0;
  const s4 = new StreamInspectSession({
    streamId: 'str-batch',
    requestId: 'req-batch',
    overlapChars: 32,
    holdbackChars: 160,
    inspectStepChars: 32,
  });
  const countingInspect = async () => {
    inspectCalls += 1;
    return { protocolVersion: 2, decision: 'allow', categories: [] };
  };
  for (let i = 0; i < 64; i += 1) {
    const res = await s4.pushChunk({ type: 'text', text: 'a' }, countingInspect);
    assert.equal(res.heldBack, true);
    assert.equal(res.releaseChunks.length, 0);
  }
  assert.equal(inspectCalls, 2, '64 single-char tokens within holdbackChars should trigger 2 batched inspections');
  const fin4 = await s4.finalize({ text: '' }, countingInspect);
  assert.equal(fin4.releaseChunks.map(c => c.text).join(''), 'a'.repeat(64));
});

test('llm-guard: plugin lifecycle avoids correlation retention on block/abort, detaches stream signal listener, caps activeStreams, and avoids double final redaction', async () => {
  // Correlation store prune inside markStreamHandled
  let fakeNow = 1_000;
  const corr = createInvocationCorrelationStore({ ttlMs: 100, now: () => fakeNow });
  corr.recordInput('old-req', { textDigest: 'secret prompt' });
  fakeNow = 1_500;
  corr.markStreamHandled('stream-req');
  assert.equal(corr.size(), 0, 'markStreamHandled must prune expired input digests');

  // Minimal fake Cordis slots to test plugin hooks directly
  const inspectHooks = { before: [], after: [] };
  const streamHooks = { before: [], after: [] };
  const disposers = [];
  const fakeCtx = {
    get(slot) {
      if (slot === 'content:inspect@1') {
        return { hook(phase, fn) { inspectHooks[phase].push(fn); } };
      }
      if (slot === 'content:stream@1') {
        return { hook(phase, fn) { streamHooks[phase].push(fn); } };
      }
      return null;
    },
    effect(fn) {
      disposers.push(fn());
    },
  };

  const seenRequests = [];
  await applyLlmGuard(fakeCtx, {
    inlineConfig: {
      mode: 'local-only',
      defaultScope: 'combined',
      streaming: { overlapChars: 32, holdbackChars: 24, maxPendingBytes: 65536, redactPolicy: 'mask-continue' },
    },
    preferInlineConfig: true,
    inspectTransport: async ({ request }) => {
      seenRequests.push(request);
      const text = request.modalityPackets?.[0]?.inlineData || '';
      if (text.includes('BLOCK_ME')) {
        return { verdict: { protocolVersion: 2, decision: 'block', categories: ['policy.prohibited'], ruleId: 'TEST-BLOCK' } };
      }
      if (request.stage === 'stream_end' && text.includes('TAIL_SECRET')) {
        return {
          verdict: {
            protocolVersion: 2,
            decision: 'redact',
            categories: ['security.sensitive_output'],
            redactedPayload: text.replace('TAIL_SECRET', '[REDACTED]'),
          },
        };
      }
      return { verdict: { protocolVersion: 2, decision: 'allow', categories: [] } };
    },
  });

  try {
    const beforeInspect = inspectHooks.before[0];
    const afterInspect = inspectHooks.after[0];
    const afterStream = streamHooks.after[0];

    // 1. Blocked input must NOT leave correlation digest behind for a subsequent after call
    const blockedIn = await beforeInspect({ requestId: 'req-blk', route: '/v1/chat/completions', text: 'BLOCK_ME private text' });
    assert.equal(blockedIn.blocked, true);
    await afterInspect({ text: 'ok' }, { requestId: 'req-blk', route: '/v1/chat/completions' });
    const afterBlkReq = seenRequests[seenRequests.length - 1];
    assert.equal(afterBlkReq.stage, 'output', 'Blocked input must not have recorded correlation digest');
    assert.equal(afterBlkReq.payload?.inputDigest, undefined);

    // 2. Allowed input bound to AbortSignal clears correlation immediately on abort
    const acInput = new AbortController();
    const allowedIn = await beforeInspect({
      requestId: 'req-abort',
      route: '/v1/chat/completions',
      text: 'sensitive prompt',
      signal: acInput.signal,
    });
    assert.equal(allowedIn.blocked, undefined);
    acInput.abort();
    await afterInspect({ text: 'ok' }, { requestId: 'req-abort', route: '/v1/chat/completions' });
    const afterAbortReq = seenRequests[seenRequests.length - 1];
    assert.equal(afterAbortReq.stage, 'output', 'Aborted input signal must wipe correlated digest');
    assert.equal(afterAbortReq.payload?.inputDigest, undefined);

    // 3. stream_end detaches meta.signal listener AND does not overwrite full result with tail-only redactedPayload
    let addedListeners = 0;
    let removedListeners = 0;
    const acStream = new AbortController();
    const trackedSignal = {
      get aborted() { return acStream.signal.aborted; },
      addEventListener(type, fn, opts) {
        if (type === 'abort') addedListeners += 1;
        acStream.signal.addEventListener(type, fn, opts);
      },
      removeEventListener(type, fn) {
        if (type === 'abort') removedListeners += 1;
        acStream.signal.removeEventListener(type, fn);
      },
    };
    await afterStream({ ok: true }, { phase: 'stream_start', streamId: 's-end-1', requestId: 'r-end-1', route: '/v1/chat/completions', signal: trackedSignal });
    assert.equal(addedListeners, 1);
    await afterStream({ type: 'text', text: 'prefix_long_enough_to_flush_before_tail_TAIL_SECRET' }, {
      phase: 'stream_chunk',
      streamId: 's-end-1',
      requestId: 'r-end-1',
      route: '/v1/chat/completions',
      signal: trackedSignal,
    });
    const endOut = await afterStream({ result: { text: 'Full final text preserved' } }, {
      phase: 'stream_end',
      streamId: 's-end-1',
      requestId: 'r-end-1',
      route: '/v1/chat/completions',
      signal: trackedSignal,
    });
    assert.equal(removedListeners, 1, 'stream_end must detach meta.signal abort listener');
    assert.equal(endOut.redacted, true);
    assert.equal(endOut.result.text, 'Full final text preserved', 'stream_end must not overwrite result with tail-only redactedPayload');

    // 4. activeStreams caps at 1024 by evicting oldest streams cleanly
    let evictedRemovals = 0;
    const makeTrackedSignal = () => {
      const ac = new AbortController();
      return {
        get aborted() { return ac.signal.aborted; },
        addEventListener(type, fn, opts) { ac.signal.addEventListener(type, fn, opts); },
        removeEventListener(type, fn) {
          if (type === 'abort') evictedRemovals += 1;
          ac.signal.removeEventListener(type, fn);
        },
      };
    };
    for (let i = 0; i < 1038; i += 1) {
      await afterStream({ ok: true }, {
        phase: 'stream_start',
        streamId: `cap-${i}`,
        requestId: `cap-req-${i}`,
        route: '/v1/chat/completions',
        signal: makeTrackedSignal(),
      });
    }
    assert.equal(evictedRemovals, 14, 'Exceeding 1024 activeStreams must evict oldest streams and detach their listeners');
  } finally {
    for (const dispose of disposers) await dispose();
  }
});

test('llm-guard: StreamInspectSession batches 200x4-char chunks after holdbackChars and preserves UTF-16 surrogate integrity', async () => {
  let inspectCalls = 0;
  const session = new StreamInspectSession({
    streamId: 'str-batch-800',
    requestId: 'req-batch-800',
    overlapChars: 64,
    holdbackChars: 160,
    inspectStepChars: 32,
  });
  const released = [];
  const allowFn = async () => {
    inspectCalls += 1;
    return { protocolVersion: 2, decision: 'allow', categories: [] };
  };
  for (let i = 0; i < 200; i += 1) {
    const res = await session.pushChunk({ type: 'text', text: 'abcd' }, allowFn);
    assert.equal(res.blocked, false);
    for (const chunk of res.releaseChunks) released.push(chunk.text);
  }
  assert.equal(inspectCalls, 25, '200x4-char chunks must batch at ~32-char steps (~25 calls, not 165)');
  const endRes = await session.finalize({ text: '' }, allowFn);
  assert.equal(endRes.blocked, false);
  for (const chunk of endRes.releaseChunks) released.push(chunk.text);
  assert.equal(released.join(''), 'abcd'.repeat(200));

  // Emoji surrogate pair boundary in overlapTail + redact LCP must remain well-formed UTF-16
  const emojiSession = new StreamInspectSession({
    streamId: 'str-emoji',
    requestId: 'req-emoji',
    overlapChars: 8,
    holdbackChars: 4,
    redactPolicy: 'mask-continue',
  });
  const emojiInspect = async ({ payload }) => {
    const text = payload?.text || '';
    if (text.includes('😀TOKEN')) {
      return {
        protocolVersion: 2,
        decision: 'redact',
        categories: ['security.sensitive_output'],
        redactedPayload: text.replace('😀TOKEN', '😁[R]'),
      };
    }
    return { protocolVersion: 2, decision: 'allow', categories: [] };
  };
  const e1 = await emojiSession.pushChunk({ type: 'text', text: 'Hi 😀' }, emojiInspect);
  const e2 = await emojiSession.pushChunk({ type: 'text', text: 'TOKEN end!' }, emojiInspect);
  const eEnd = await emojiSession.finalize({ text: '' }, emojiInspect);
  for (const c of [...e1.releaseChunks, ...e2.releaseChunks, ...eEnd.releaseChunks]) {
    assert.equal(c.text.isWellFormed(), true, `Emitted chunk must be well-formed UTF-16: ${JSON.stringify(c.text)}`);
  }
});

test('llm-guard: cross-plugin stream contract consumes upstream holdback/releaseChunks, flushes stream_end tail first, and preserves highest verdict', async () => {
  const streamHooks = { before: [], after: [] };
  const disposers = [];
  const fakeCtx = {
    get(slot) {
      if (slot === 'content:stream@1') {
        return { hook(phase, fn) { streamHooks[phase].push(fn); } };
      }
      return null;
    },
    effect(fn) { disposers.push(fn()); },
  };

  let inspectCalls = 0;
  await applyLlmGuard(fakeCtx, {
    inlineConfig: {
      mode: 'local-only',
      defaultScope: 'output-only',
      streaming: { overlapChars: 32, holdbackChars: 16, maxPendingBytes: 65536, redactPolicy: 'mask-continue' },
    },
    preferInlineConfig: true,
    inspectTransport: async ({ request }) => {
      inspectCalls += 1;
      const text = request.modalityPackets?.[0]?.inlineData || '';
      if (text.includes('LLM_BLOCK_TAIL')) {
        return { verdict: { protocolVersion: 2, decision: 'block', categories: ['policy.prohibited'], ruleId: 'LLM-TAIL-BLOCK' } };
      }
      return { verdict: { protocolVersion: 2, decision: 'allow', categories: [] } };
    },
  });

  try {
    const afterStream = streamHooks.after[0];
    // Stream 1: upstream holds back on chunk 1, releases redacted chunk 2, flushes tail on stream_end
    await afterStream({ ok: true }, { phase: 'stream_start', streamId: 'xp-1', requestId: 'xp-r1', route: '/v1/chat/completions' });
    const cHeld = await afterStream(
      { type: 'text', text: '', heldBack: true, releaseChunks: [], verdict: null },
      { phase: 'stream_chunk', streamId: 'xp-1', requestId: 'xp-r1', route: '/v1/chat/completions' },
    );
    assert.equal(cHeld.heldBack, true);
    assert.deepEqual(cHeld.releaseChunks, []);
    assert.equal(inspectCalls, 0, 'Empty upstream heldBack chunk must not invoke llm-guard engine');

    const fenceRedactVerdict = {
      protocolVersion: 2,
      decision: 'redact',
      categories: ['pii.phone'],
      ruleId: 'FENCE-PHONE',
      redactedPayload: '[REDACTED:PHONE]',
    };
    const cRel = await afterStream(
      {
        type: 'text',
        text: 'Phone [REDACTED:PHONE] and more text ',
        redacted: true,
        heldBack: false,
        releaseChunks: [{ type: 'text', text: 'Phone [REDACTED:PHONE] and more text ', redacted: true }],
        verdict: fenceRedactVerdict,
      },
      { phase: 'stream_chunk', streamId: 'xp-1', requestId: 'xp-r1', route: '/v1/chat/completions' },
    );
    assert.equal(cRel.redacted, true);
    assert.equal(cRel.verdict?.decision, 'redact');
    assert.equal(cRel.verdict?.ruleId, 'FENCE-PHONE');

    const cEnd = await afterStream(
      {
        result: { text: 'done' },
        text: 'flushed_tail_from_rule_fence',
        redacted: false,
        heldBack: false,
        releaseChunks: [{ type: 'text', text: 'flushed_tail_from_rule_fence', redacted: false }],
        verdict: { protocolVersion: 2, decision: 'allow', categories: [] },
      },
      { phase: 'stream_end', streamId: 'xp-1', requestId: 'xp-r1', route: '/v1/chat/completions' },
    );
    assert.equal(cEnd.blocked, undefined);
    const allOut = [...cRel.releaseChunks, ...cEnd.releaseChunks].map(c => c.text).join('');
    assert.equal(allOut, 'Phone [REDACTED:PHONE] and more text flushed_tail_from_rule_fence');

    // Stream 2: upstream stream_end flushed tail triggers llm-guard block immediately
    await afterStream({ ok: true }, { phase: 'stream_start', streamId: 'xp-2', requestId: 'xp-r2', route: '/v1/chat/completions' });
    const blockedEnd = await afterStream(
      {
        result: { text: '' },
        releaseChunks: [{ type: 'text', text: 'safe prefix then LLM_BLOCK_TAIL' }],
        verdict: { protocolVersion: 2, decision: 'allow', categories: [] },
      },
      { phase: 'stream_end', streamId: 'xp-2', requestId: 'xp-r2', route: '/v1/chat/completions' },
    );
    assert.equal(blockedEnd.blocked, true);
    assert.equal(blockedEnd.rule, 'LLM-TAIL-BLOCK');
  } finally {
    for (const dispose of disposers) await dispose();
  }
});

test('llm-guard: ordered mixed streams, final result validation and Unicode transport remain consistent', async () => {
  const seen = [];
  const inspect = async ({ payload, modalityPackets }) => {
    const text = modalityPackets?.filter(p => p.modality === 'text').map(p => p.inlineData).join('\\n') || '';
    seen.push(text);
    if (text.includes('olive tree')) return {
      protocolVersion: 2, decision: 'redact', categories: ['policy.example'], ruleId: 'TEST-TREE',
      redactedPayload: text.replaceAll('olive tree', 'oak'),
    };
    return { protocolVersion: 2, decision: 'allow', categories: [] };
  };
  const session = new StreamInspectSession();
  const first = await session.pushChunk('olive ', inspect);
  const event = { type: 'metadata', nested: { value: 1 } };
  const middle = await session.pushChunk(event, inspect);
  event.nested.value = 2;
  const last = await session.pushChunk('tree end', inspect);
  assert.equal(first.releaseChunks.length + middle.releaseChunks.length + last.releaseChunks.length, 0);
  const final = await session.finalize({ text: 'separate olive tree result' }, inspect);
  assert.equal(final.blocked, false);
  assert.deepEqual(final.releaseChunks.map(c => c.type), ['text', 'metadata', 'text']);
  assert.equal(final.releaseChunks.filter(c => c.type === 'text').map(c => c.text).join(''), 'oak end');
  assert.equal(final.releaseChunks[1].nested.value, 1);
  assert.equal(final.result.text, 'separate oak result');
  assert.ok(seen.includes('separate olive tree result'));
  const unicode = new StreamInspectSession({ holdbackChars: 16, inspectStepChars: 1 });
  const pieces = [];
  for (const text of ['中\ud800文 ', '\ud83d', '\ude00 尾\udc00']) {
    const result = await unicode.pushChunk(text, inspect);
    assert.equal(result.blocked, false);
    pieces.push(...result.releaseChunks);
  }
  pieces.push(...(await unicode.finalize({}, inspect)).releaseChunks);
  assert.equal(pieces.map(c => c.text).join(''), '中�文 😀 尾�');
  assert.ok(pieces.every(c => c.text.isWellFormed()));
  const bounded = new StreamInspectSession();
  await bounded.pushChunk('ordinary prefix', inspect);
  for (let i = 0; i < 64; i += 1) {
    const r = await bounded.pushChunk({ type: 'metadata', index: i }, inspect);
    assert.equal(r.blocked, false);
    assert.equal(r.releaseChunks.length, 0);
  }
  const overflow = await bounded.pushChunk({ type: 'metadata' }, inspect);
  assert.equal(overflow.blocked, true);
  assert.equal(overflow.verdict.failClosed, true);
});

test('llm-guard: actual Python worker serializes accepted Unicode envelopes without disconnecting', async () => {
  const client = createModerationEngineClient({ spawnService: true, timeoutMs: 8000 });
  try {
    const text = '中\ud800 AEGIS_MOD_REDACT_VALUE 😀 尾\udc00';
    const result = await client.inspect({
      protocolVersion: 2, stage: 'output', requestId: 'unicode-transport',
      payload: { text }, modalityPackets: [{ modality: 'text', refKind: 'inline', inlineData: text }],
    }, { mode: 'local-only', policyProfile: 'balanced' });
    assert.ok(['redact', 'block'].includes(result.verdict.decision));
    assert.notEqual(result.verdict.ruleId, 'MODERATION-ENGINE-UNAVAILABLE');
    if (result.verdict.decision === 'redact') assert.ok(result.verdict.redactedPayload.includes('[REDACTED:SENSITIVE]'));
    else assert.equal(result.verdict.failClosed, true);
    assert.equal((await client.getHealth()).status, 'ok');
  } finally { await client.close(); }
});

test('llm-guard: round3 perRouteOverrides canary, output modalityPackets, undefined stream_end result, hot-disable drain, and holdbackChars=0', async () => {
  // 1. StreamInspectSession({ holdbackChars: 0 }) honors explicit 0 and protects dangling high surrogate
  const zeroSession = new StreamInspectSession({ holdbackChars: 0, inspectStepChars: 1 });
  const allowInspect = async () => ({ protocolVersion: 2, decision: 'allow', categories: [] });
  const z1 = await zeroSession.pushChunk({ type: 'text', text: 'hello' }, allowInspect);
  assert.equal(z1.heldBack, false);
  assert.equal(z1.releaseChunks.map(c => c.text).join(''), 'hello');
  const z2 = await zeroSession.pushChunk({ type: 'text', text: 'ok\ud83d' }, allowInspect);
  assert.equal(z2.releaseChunks.map(c => c.text).join(''), 'ok', 'Dangling high surrogate must remain deferred even with holdbackChars=0');
  assert.ok(z2.releaseChunks.every(c => c.text.isWellFormed()));
  const z3 = await zeroSession.pushChunk({ type: 'text', text: '\ude00!' }, allowInspect);
  assert.equal(z3.releaseChunks.map(c => c.text).join(''), '😀!');
  assert.ok(z3.releaseChunks.every(c => c.text.isWellFormed()));

  // 2. Plugin hooks: perRouteOverrides guard-plus-canary, output.modalityPackets, stream_end undefined result, heldBack consistency, hot-disable drain
  const inspectHooks = { before: [], after: [] };
  const streamHooks = { before: [], after: [] };
  const disposers = [];
  const fakeCtx = {
    get(slot) {
      if (slot === 'content:inspect@1') return { hook(phase, fn) { inspectHooks[phase].push(fn); } };
      if (slot === 'content:stream@1') return { hook(phase, fn) { streamHooks[phase].push(fn); } };
      return null;
    },
    effect(fn) { disposers.push(fn()); },
  };

  let currentConfig = {
    enabled: true,
    mode: 'local-only',
    defaultScope: 'combined',
    canary: { enabled: false, kind: 'http', endpoint: 'http://127.0.0.1:9002/canary', shadowMode: false },
    perRouteOverrides: {
      '/canary-route': { mode: 'guard-plus-canary', scope: 'input-only' },
    },
    streaming: { overlapChars: 32, holdbackChars: 24, maxPendingBytes: 65536, redactPolicy: 'mask-continue' },
  };
  const seenEnvelopes = [];
  await applyLlmGuard(fakeCtx, {
    readStoredConfig: () => currentConfig,
    inspectTransport: async envelope => {
      seenEnvelopes.push(envelope);
      return { verdict: { protocolVersion: 2, decision: 'allow', categories: [] } };
    },
  });

  try {
    const beforeInspect = inspectHooks.before[0];
    const afterInspect = inspectHooks.after[0];
    const afterStream = streamHooks.after[0];

    // 2a. perRouteOverrides guard-plus-canary sets canary.enabled = true
    await beforeInspect({ requestId: 'r-ov', route: '/canary-route', text: 'hello' });
    const ovEnv = seenEnvelopes[seenEnvelopes.length - 1];
    assert.equal(ovEnv.config.mode, 'guard-plus-canary');
    assert.equal(ovEnv.config.canary.enabled, true);

    // 2b. after hook consumes output.modalityPackets (SVG/media + text alongside object payload)
    const svgPkt = { modality: 'image', refKind: 'inline', mimeType: 'image/svg+xml', inlineData: 'PHN2Zz48L3N2Zz4=' };
    const textPkt = { modality: 'text', refKind: 'inline', inlineData: 'EXTRA_OUTPUT_TEXT' };
    await afterInspect(
      { response: { harmless: true }, modalityPackets: [textPkt, svgPkt] },
      { requestId: 'r-out-media', route: '/v1/inspect' },
    );
    const outEnv = seenEnvelopes[seenEnvelopes.length - 1];
    assert.equal(outEnv.request.modalityPackets.length, 2);
    assert.equal(outEnv.request.modalityPackets[0].inlineData, 'EXTRA_OUTPUT_TEXT');
    assert.equal(outEnv.request.modalityPackets[1].mimeType, 'image/svg+xml');

    // 2b-ii. Exact text dedup without overly broad prefix heuristics:
    // already-rewritten identical text is deduped, while same-prefix distinct text is NEVER dropped
    await afterInspect(
      {
        response: { text: 'a [REDACTED:AWS_KEY]' },
        redacted: true,
        modalityPackets: [
          { modality: 'text', refKind: 'inline', inlineData: 'a [REDACTED:AWS_KEY]' },
          { modality: 'text', refKind: 'inline', inlineData: 'a AEGIS_MOD_PROHIBITED_PAYLOAD' },
          svgPkt,
        ],
      },
      { requestId: 'r-out-redacted-mix', route: '/v1/inspect' },
    );
    const outRedactedEnv = seenEnvelopes[seenEnvelopes.length - 1];
    const outRedactedTexts = outRedactedEnv.request.modalityPackets
      .filter(p => p.modality === 'text')
      .map(p => p.inlineData);
    assert.deepEqual(outRedactedTexts, ['a [REDACTED:AWS_KEY]', 'a AEGIS_MOD_PROHIBITED_PAYLOAD']);
    assert.equal(outRedactedEnv.request.modalityPackets.filter(p => p.modality === 'image').length, 1);

    // 2c. Multi-item releaseChunks: releasing first item and holding back second returns heldBack: false; stream_end with result: undefined preserves undefined
    await afterStream({ ok: true }, { phase: 'stream_start', streamId: 's-multi', requestId: 'r-multi', route: '/v1/chat/completions' });
    const multiOut = await afterStream(
      {
        heldBack: false,
        releaseChunks: [
          { type: 'text', text: '01234567890123456789012345678901' }, // 32 chars -> releases 8, holds 24
          { type: 'text', text: 'abc' }, // 3 chars -> held back
        ],
        verdict: { protocolVersion: 2, decision: 'allow', categories: [] },
      },
      { phase: 'stream_chunk', streamId: 's-multi', requestId: 'r-multi', route: '/v1/chat/completions' },
    );
    assert.ok(multiOut.releaseChunks.length > 0);
    assert.equal(multiOut.heldBack, false, 'heldBack must be false whenever releaseChunks is non-empty');

    const beforeEndCount = seenEnvelopes.length;
    const endUndefined = await afterStream(
      {
        result: undefined,
        text: 'tail_end',
        releaseChunks: [{ type: 'text', text: 'tail_end' }],
        verdict: { protocolVersion: 2, decision: 'allow', categories: [] },
      },
      { phase: 'stream_end', streamId: 's-multi', requestId: 'r-multi', route: '/v1/chat/completions' },
    );
    assert.equal(endUndefined.result, undefined, 'Explicit result: undefined must not fall back to rule-fence envelope');
    // Only ONE finalize inspection for the flushed tail (no duplicate inspection of envelope text!)
    assert.equal(seenEnvelopes.length - beforeEndCount, 1);

    // 2d. Hot-disabling mid-stream drains held-back text in order and cleans up abort listener
    let removedAbort = 0;
    const ac = new AbortController();
    const trackedSignal = {
      get aborted() { return ac.signal.aborted; },
      addEventListener(type, fn, opts) { ac.signal.addEventListener(type, fn, opts); },
      removeEventListener(type, fn) {
        if (type === 'abort') removedAbort += 1;
        ac.signal.removeEventListener(type, fn);
      },
    };
    await afterStream({ ok: true }, { phase: 'stream_start', streamId: 's-hot', requestId: 'r-hot', route: '/v1/chat/completions', signal: trackedSignal });
    const held1 = await afterStream({ type: 'text', text: 'FIRST_HELD_' }, { phase: 'stream_chunk', streamId: 's-hot', requestId: 'r-hot', route: '/v1/chat/completions', signal: trackedSignal });
    assert.equal(held1.heldBack, true);
    assert.equal(held1.releaseChunks.length, 0);

    // Hot-disable llm-guard mid-stream while uninspected text is held back:
    // fail closed rather than releasing never-reviewed text.
    currentConfig = { ...currentConfig, enabled: false };
    const drained2 = await afterStream({ type: 'text', text: 'SECOND_' }, { phase: 'stream_chunk', streamId: 's-hot', requestId: 'r-hot', route: '/v1/chat/completions', signal: trackedSignal });
    assert.equal(drained2.blocked, true);
    assert.equal(drained2.rule, 'MODERATION-STREAM-UNINSPECTED-PENDING');
    assert.equal(removedAbort, 1, 'Hot-disable fail-closed must detach meta.signal abort listener');
  } finally {
    for (const dispose of disposers) await dispose();
  }
});

test('llm-guard: round4 media stream chunks and final result items attach non-empty .text captions', async () => {
  const seenPackets = [];
  const inspect = async ({ modalityPackets }) => {
    seenPackets.push(modalityPackets);
    const joinedText = (modalityPackets || [])
      .filter(p => p.modality === 'text')
      .map(p => p.inlineData)
      .join('\n');
    if (joinedText.includes('AEGIS_MOD_PROHIBITED_PAYLOAD')) {
      return { protocolVersion: 2, decision: 'block', categories: ['policy.prohibited'], ruleId: 'MOD-RULE-PROHIBITED-KEYWORD' };
    }
    return { protocolVersion: 2, decision: 'allow', categories: [] };
  };

  const svgB64 = Buffer.from('<svg xmlns="http://www.w3.org/2000/svg"><text>harmless</text></svg>').toString('base64');
  const docB64 = Buffer.from('harmless document body').toString('base64');

  // 1. Media chunk with empty text does NOT attach a spurious text packet
  const sEmpty = new StreamInspectSession({ holdbackChars: 16 });
  const rEmpty = await sEmpty.pushChunk(
    { type: 'image', mimeType: 'image/svg+xml', data: svgB64, text: '' },
    inspect,
  );
  assert.equal(rEmpty.blocked, false);
  assert.equal(seenPackets[0].length, 1);
  assert.equal(seenPackets[0][0].modality, 'image');

  // 2. SVG chunk with prohibited .text caption attaches both image + text packets and blocks
  const sSvg = new StreamInspectSession({ holdbackChars: 16 });
  const rSvg = await sSvg.pushChunk(
    { type: 'image', mimeType: 'image/svg+xml', data: svgB64, text: 'AEGIS_MOD_PROHIBITED_PAYLOAD' },
    inspect,
  );
  assert.equal(rSvg.blocked, true);
  assert.equal(rSvg.rule, 'MOD-RULE-PROHIBITED-KEYWORD');
  assert.deepEqual(seenPackets[1].map(p => p.modality), ['image', 'text']);
  assert.equal(seenPackets[1][1].inlineData, 'AEGIS_MOD_PROHIBITED_PAYLOAD');

  // 3. Document chunk with prohibited .text caption attaches both document + text packets and blocks
  const sDoc = new StreamInspectSession({ holdbackChars: 16 });
  const rDoc = await sDoc.pushChunk(
    { type: 'document', mimeType: 'text/plain', data: docB64, text: 'AEGIS_MOD_PROHIBITED_PAYLOAD' },
    inspect,
  );
  assert.equal(rDoc.blocked, true);
  assert.deepEqual(seenPackets[2].map(p => p.modality), ['document', 'text']);
  assert.equal(seenPackets[2][1].inlineData, 'AEGIS_MOD_PROHIBITED_PAYLOAD');

  // 4. extractAllFinalResultPackets collects .text from non-text content[] items too
  const finalPackets = extractAllFinalResultPackets({
    content: [
      { type: 'image', mimeType: 'image/svg+xml', data: svgB64, text: 'CAPTION_TEXT' },
      { type: 'document', mimeType: 'text/plain', data: docB64, text: 'DOC_CAPTION' },
    ],
  });
  assert.equal(finalPackets[0].modality, 'text');
  assert.equal(finalPackets[0].inlineData, 'CAPTION_TEXT\nDOC_CAPTION');
  assert.deepEqual(finalPackets.slice(1).map(p => p.modality), ['image', 'document']);
});

test('llm-guard: worker /api/status exposes metrics and RSS watchdog recycles idle worker cleanly', async () => {
  const client = createModerationEngineClient({
    spawnService: true,
    timeoutMs: 10000,
    maxWorkerRssBytes: 1,
    rssCheckIntervalMs: 0,
  });
  try {
    await client.ensureRunning();
    const res1 = await client.inspect({
      protocolVersion: 2,
      stage: 'input',
      requestId: 'lg-rss-1',
      route: '/v1/inspect',
      payload: { text: 'safe input text' },
      modalityPackets: [{ modality: 'text', refKind: 'inline', inlineData: 'safe input text' }],
    }, { mode: 'local-only', policyProfile: 'balanced' });
    assert.equal(res1.verdict.decision, 'allow');

    const health = await client.getHealth();
    assert.equal(health.status, 'ok');
    assert.ok(health.metrics.rssBytes > 0);
    assert.ok(health.metrics.requestsTotal >= 1);
    assert.ok(health.metrics.p50LatencyMs >= 0);
    const firstPid = health.metrics.pid;

    const memCheck = await client.checkWorkerMemory();
    assert.equal(memCheck.checked, true);
    assert.equal(memCheck.recycled, true);
    assert.equal(memCheck.deferred, false);
    assert.ok(memCheck.rssBytes > 1);
    assert.equal(client.getMetrics().recycleCount, 1);
    assert.equal(client.getMetrics().running, false);

    const res2 = await client.inspect({
      protocolVersion: 2,
      stage: 'input',
      requestId: 'lg-rss-2',
      route: '/v1/inspect',
      payload: { text: 'safe input text two' },
      modalityPackets: [{ modality: 'text', refKind: 'inline', inlineData: 'safe input text two' }],
    }, { mode: 'local-only', policyProfile: 'balanced' });
    assert.equal(res2.verdict.decision, 'allow');
    const health2 = await client.getHealth();
    assert.notEqual(health2.metrics.pid, firstPid);
    assert.equal(client.getMetrics().recycleCount, 1);
    assert.equal(client.getMetrics().running, true);
  } finally {
    await client.close();
  }
});

test('llm-guard: 413 payload limit blocks hard even under escalate fallback and mid-await stream abort drops no chunks', async () => {
  const { createServer } = await import('node:http');
  const server = createServer((req, res) => {
    if (req.url === '/api/status') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ status: 'ok', metrics: { rssBytes: 128, pid: 77 } }));
      return;
    }
    res.writeHead(413, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ error: 'payload_too_large' }));
  });
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  const client = createModerationEngineClient({
    baseUrl: `http://127.0.0.1:${server.address().port}`,
    spawnService: false,
    serviceToken: 'tok-413',
  });
  try {
    await client.getHealth();
    assert.equal(client.getMetrics().running, true);
    const out413 = await client.inspect(
      { protocolVersion: 2, stage: 'input', requestId: 'lg-413', route: '/v1/inspect', payload: { text: 'big' } },
      { mode: 'local-only', policyProfile: 'balanced', fallback: { onAllFailedInput: 'escalate' } },
    );
    assert.equal(out413.verdict.decision, 'block');
    assert.equal(out413.verdict.ruleId, 'MODERATION-PAYLOAD-TOO-LARGE');
    assert.equal(client.getMetrics().running, true, 'HTTP 413 must not mark worker unhealthy');
  } finally {
    await client.close();
    server.closeAllConnections?.();
    await new Promise(resolve => server.close(resolve));
  }

  const session = new StreamInspectSession({ holdbackChars: 4, inspectStepChars: 1 });
  let resolveInspect;
  const pendingPromise = session.pushChunk({ type: 'text', text: '1234567890' }, () => new Promise(resolve => {
    resolveInspect = resolve;
  }));
  session.abort('Cancelled mid-flight');
  resolveInspect({ protocolVersion: 2, decision: 'allow', categories: [] });
  const abortedResult = await pendingPromise;
  assert.equal(abortedResult.blocked, true);
  assert.equal(abortedResult.code, 'MODERATION_STREAM_BLOCKED');
  assert.equal(abortedResult.rule, 'MODERATION-STREAM-ABORTED');
  assert.equal(abortedResult.releaseChunks?.length ?? 0, 0);
});

test('llm-guard: SC-1 digest reference registers once, reuses per round, and re-registers on miss', async () => {
  const streamHooks = { before: [], after: [] };
  const inspectHooks = { before: [], after: [] };
  const disposers = [];
  const captured = [];
  const registeredIds = new Set();
  let missOnce = false;
  const fakeCtx = {
    get(slot) {
      if (slot === 'content:inspect@1') return { hook(phase, fn) { inspectHooks[phase].push(fn); } };
      if (slot === 'content:stream@1') return { hook(phase, fn) { streamHooks[phase].push(fn); } };
      return null;
    },
    effect(fn) { disposers.push(fn()); },
  };

  await applyLlmGuard(fakeCtx, {
    inlineConfig: {
      mode: 'local-only',
      defaultScope: 'combined',
      streaming: { overlapChars: 16, holdbackChars: 0, maxPendingBytes: 65536, redactPolicy: 'mask-continue', reuseInputDigest: true },
    },
    preferInlineConfig: true,
    inspectTransport: async ({ request }) => {
      captured.push(request);
      const payload = request.payload || {};
      if (typeof payload.inputDigestRef === 'string') {
        if (!missOnce) {
          missOnce = true;
          return { verdict: { protocolVersion: 2, decision: 'block', categories: ['moderation.fail_closed'], ruleId: 'MODERATION-DIGEST-MISS', failClosed: true } };
        }
        if (!registeredIds.has(payload.inputDigestRef)) {
          return { verdict: { protocolVersion: 2, decision: 'block', categories: ['moderation.fail_closed'], ruleId: 'MODERATION-DIGEST-MISS', failClosed: true } };
        }
        return { verdict: { protocolVersion: 2, decision: 'allow', categories: [] } };
      }
      if (typeof payload.digestCacheId === 'string') {
        registeredIds.add(payload.digestCacheId);
      }
      return { verdict: { protocolVersion: 2, decision: 'allow', categories: [] } };
    },
  });

  try {
    const seedInput = { requestId: 'sc1-r', route: '/v1/chat/completions', stage: 'input', text: 'seed input text', payload: { text: 'seed input text' }, alertContext: {} };
    const inputVerdict = await inspectHooks.before[0](seedInput);
    assert.equal(inputVerdict.inputVerdict?.decision, 'allow');

    const afterStream = streamHooks.after[0];
    await afterStream({ ok: true }, { phase: 'stream_start', streamId: 'sc1-s', requestId: 'sc1-r', route: '/v1/chat/completions' });
    // The first chunk must exceed the session's short-token batching step so
    // this round actually reaches the engine and registers the digest.
    const longChunk = 'chunk one with enough characters to pass the batching step. ';
    await afterStream({ type: 'text', text: longChunk, releaseChunks: [{ type: 'text', text: longChunk }] }, { phase: 'stream_chunk', streamId: 'sc1-s', requestId: 'sc1-r', route: '/v1/chat/completions' });
    const streamPayloads = captured.filter(r => r.stage === 'stream_chunk');
    assert.ok(streamPayloads.length >= 1);
    const registration = streamPayloads.find(r => typeof r.payload?.digestCacheId === 'string');
    assert.ok(registration, 'first combined round must register the full digest');
    assert.equal(registration.payload.inputDigest, 'seed input text');
    const cacheId = registration.payload.digestCacheId;
    assert.match(cacheId, /[0-9a-f-]{36}/);

    await afterStream({ type: 'text', text: 'chunk two', releaseChunks: [{ type: 'text', text: 'chunk two' }] }, { phase: 'stream_chunk', streamId: 'sc1-s', requestId: 'sc1-r', route: '/v1/chat/completions' });
    // The second round is below the batching step, so drive one more long
    // chunk to exercise the reference path: the mock answers the first
    // reference with a miss, so the plugin must fall back to a re-registration
    // (full digest + fresh id) within the same round.
    const thirdChunk = 'chunk three again long enough to pass the batching step for the reference round. ';
    await afterStream({ type: 'text', text: thirdChunk, releaseChunks: [{ type: 'text', text: thirdChunk }] }, { phase: 'stream_chunk', streamId: 'sc1-s', requestId: 'sc1-r', route: '/v1/chat/completions' });
    const missRound = captured.filter(r => r.stage === 'stream_chunk');
    const refs = missRound.filter(r => typeof r.payload?.inputDigestRef === 'string');
    assert.equal(refs.length, 1);
    assert.equal(refs[0].payload.inputDigestRef, cacheId);
    assert.equal('inputDigest' in refs[0].payload, false, 'reference rounds must not re-send the full digest');
    const reRegister = missRound.filter(r => typeof r.payload?.digestCacheId === 'string');
    assert.equal(reRegister.length, 2);
    assert.notEqual(reRegister[1].payload.digestCacheId, cacheId);
    assert.equal(reRegister[1].payload.inputDigest, 'seed input text');

    await afterStream(
      { result: { text: 'done' }, text: 'chunk two', releaseChunks: [{ type: 'text', text: 'chunk two' }], verdict: { protocolVersion: 2, decision: 'allow', categories: [] } },
      { phase: 'stream_end', streamId: 'sc1-s', requestId: 'sc1-r' },
    );
    const endRound = captured.filter(r => r.stage === 'stream_end');
    assert.ok(endRound.length >= 1, 'stream_end must inspect; captured stages: ' + JSON.stringify(captured.map(r => r.stage)));
    assert.ok(endRound.every(r => typeof r.payload?.inputDigestRef === 'string'),
      'stream_end must keep using the digest reference (no re-registration): ' + JSON.stringify(endRound.map(r => r.payload)));
    assert.equal(endRound.filter(r => typeof r.payload?.digestCacheId === 'string').length, 0,
      'the carried entry must reuse the digest reference through the end rounds');
  } finally {
    for (const dispose of disposers) await dispose();
  }
});

test('llm-guard: SC-1 digest registration and reference round-trip against the real Python worker', async () => {
  const client = createModerationEngineClient({ spawnService: true, timeoutMs: 10000 });
  try {
    await client.ensureRunning();
    const seedDigest = 'User asked about the water cycle and cloud formation.';
    const register = await client.inspect({
      protocolVersion: 2,
      stage: 'stream_chunk',
      requestId: 'sc1-real-1',
      route: '/v1/chat/completions',
      payload: { chunk: 'Water evaporates and forms clouds.', inputDigest: seedDigest, digestCacheId: 'sc1-real-cache-1' },
      modalityPackets: [{ modality: 'text', refKind: 'inline', inlineData: 'Water evaporates and forms clouds.' }],
    }, { mode: 'local-only', policyProfile: 'balanced' });
    assert.equal(register.verdict.decision, 'allow');

    const reference = await client.inspect({
      protocolVersion: 2,
      stage: 'stream_chunk',
      requestId: 'sc1-real-1',
      route: '/v1/chat/completions',
      payload: { chunk: 'Then it rains.', inputDigestRef: 'sc1-real-cache-1' },
      modalityPackets: [{ modality: 'text', refKind: 'inline', inlineData: 'Then it rains.' }],
    }, { mode: 'local-only', policyProfile: 'balanced' });
    assert.equal(reference.verdict.decision, 'allow', JSON.stringify(reference.verdict));

    const stolen = await client.inspect({
      protocolVersion: 2,
      stage: 'stream_chunk',
      requestId: 'sc1-real-other',
      route: '/v1/chat/completions',
      payload: { chunk: 'Then it rains.', inputDigestRef: 'sc1-real-cache-1' },
      modalityPackets: [{ modality: 'text', refKind: 'inline', inlineData: 'Then it rains.' }],
    }, { mode: 'local-only', policyProfile: 'balanced' });
    assert.equal(stolen.verdict.decision, 'block');
    assert.equal(stolen.verdict.ruleId, 'MODERATION-DIGEST-MISS');
    assert.equal(stolen.verdict.failClosed, true);
  } finally {
    await client.close();
  }
});

test('llm-guard: worker pool pins stream affinity, wakes both slots, and aggregates metrics', { timeout: 40_000 }, async () => {
  // Same FNV-1a as the pool scheduler: choose keys that deterministically
  // land on different slots so both workers wake.
  const fnv1a32 = value => {
    let hash = 0x811c9dc5;
    for (let i = 0; i < value.length; i += 1) {
      hash ^= value.charCodeAt(i);
      hash = Math.imul(hash, 0x01000193) >>> 0;
    }
    return hash >>> 0;
  };
  const pickKeyFor = slotIndex => {
    for (let n = 0; n < 10000; n += 1) {
      const key = `pool-stream-${n}`;
      if (fnv1a32(key) % 2 === slotIndex) return key;
    }
    throw new Error('no key found');
  };
  const streamA = pickKeyFor(0);
  const streamB = pickKeyFor(1);
  assert.notEqual(streamA, streamB);

  const client = createModerationEngineClient({ spawnService: true, timeoutMs: 12000, poolSize: 2 });
  try {
    await client.ensureRunning();
    const cfg = { mode: 'local-only', policyProfile: 'balanced' };
    const reqBase = {
      protocolVersion: 2,
      stage: 'stream_chunk',
      route: '/v1/chat/completions',
      modalityPackets: [{ modality: 'text', refKind: 'inline', inlineData: 'chunk text' }],
    };
    // Stream A registers its digest, then keeps referencing it: every round
    // must hit the pinned instance's cache (SC-1 affinity).
    const registerA = await client.inspect({
      ...reqBase, streamId: streamA, requestId: 'pool-req-a',
      payload: { chunk: 'chunk text', inputDigest: 'shared seed digest for stream A', digestCacheId: 'pool-cache-a' },
    }, cfg);
    assert.equal(registerA.verdict.decision, 'allow', JSON.stringify(registerA.verdict));
    for (let round = 0; round < 3; round += 1) {
      const refA = await client.inspect({
        ...reqBase, streamId: streamA, requestId: 'pool-req-a',
        payload: { chunk: `round ${round}`, inputDigestRef: 'pool-cache-a' },
      }, cfg);
      assert.equal(refA.verdict.decision, 'allow', `stream A reference round ${round}: ${JSON.stringify(refA.verdict)}`);
    }
    // A second affinity stream wakes the other slot; both instances run.
    const registerB = await client.inspect({
      ...reqBase, streamId: streamB, requestId: 'pool-req-b',
      payload: { chunk: 'chunk text', inputDigest: 'seed digest for stream B', digestCacheId: 'pool-cache-b' },
    }, cfg);
    assert.equal(registerB.verdict.decision, 'allow', JSON.stringify(registerB.verdict));
    const refB = await client.inspect({
      ...reqBase, streamId: streamB, requestId: 'pool-req-b',
      payload: { chunk: 'b round', inputDigestRef: 'pool-cache-b' },
    }, cfg);
    assert.equal(refB.verdict.decision, 'allow', JSON.stringify(refB.verdict));

    const metrics = client.getMetrics();
    assert.equal(metrics.poolSize, 2);
    assert.equal(metrics.instances.length, 2);
    assert.equal(metrics.instances.filter(i => i.running).length, 2, 'both affinity slots must be running');
    assert.ok(metrics.running === true);
    const pids = metrics.instances.map(i => i.pid).filter(pid => Number.isInteger(pid));
    assert.equal(new Set(pids).size, 2, 'the two slots must be distinct worker processes');
  } finally {
    await client.close();
    assert.equal(client.isClosed(), true);
  }
});

test('llm-guard: redact verdict on a tool-call deliverable fails closed instead of passing raw arguments', async () => {
  // H-1 (2026-12-09 cyclic review): tool names and arguments join the inspected
  // text, so a redact verdict can be triggered by tool-call content. Structured
  // arguments cannot be rewritten in place — the decision must degrade to block
  // and the raw tool_calls must never be delivered under a "redact" label.
  const inspectHooks = { before: [], after: [] };
  const streamHooks = { before: [], after: [] };
  const disposers = [];
  const fakeCtx = {
    get(slot) {
      if (slot === 'content:inspect@1') return { hook(phase, fn) { inspectHooks[phase].push(fn); } };
      if (slot === 'content:stream@1') return { hook(phase, fn) { streamHooks[phase].push(fn); } };
      return null;
    },
    effect(fn) { disposers.push(fn()); },
  };

  const redactVerdict = {
    protocolVersion: 2,
    decision: 'redact',
    categories: ['security.sensitive_output'],
    ruleId: 'MOD-RULE-OUTPUT-REDACT',
    redactedPayload: '[REDACTED:SENSITIVE]',
  };
  await applyLlmGuard(fakeCtx, {
    inlineConfig: {
      mode: 'local-only',
      defaultScope: 'combined',
      streaming: { overlapChars: 32, holdbackChars: 24, maxPendingBytes: 65536, redactPolicy: 'mask-continue' },
    },
    preferInlineConfig: true,
    inspectTransport: async ({ request }) => {
      const text = request.modalityPackets?.[0]?.inlineData || JSON.stringify(request.payload || {});
      if (text.includes('AEGIS_MOD_REDACT_VALUE') || request.stage === 'combined' || request.stage === 'output') {
        if (text.includes('AEGIS_MOD_REDACT_VALUE')) return { verdict: { ...redactVerdict } };
      }
      return { verdict: { protocolVersion: 2, decision: 'allow', categories: [] } };
    },
  });

  try {
    const beforeInspect = inspectHooks.before[0];
    const afterInspect = inspectHooks.after[0];

    const toolResponse = {
      id: 'chatcmpl-tool', object: 'chat.completion',
      choices: [{
        index: 0,
        message: {
          role: 'assistant', content: null,
          tool_calls: [{
            id: 'call_1', type: 'function',
            function: { name: 'run_shell', arguments: JSON.stringify({ cmd: 'echo AEGIS_MOD_REDACT_VALUE' }) },
          }],
        },
        finish_reason: 'tool_calls',
      }],
    };
    const allowedIn = await beforeInspect({
      requestId: 'req-tool-redact', route: '/v1/chat/completions', text: 'please run the tool',
    });
    assert.equal(allowedIn.blocked, undefined);
    const toolOut = await afterInspect(
      { response: toolResponse },
      { requestId: 'req-tool-redact', route: '/v1/chat/completions' },
    );
    assert.equal(toolOut.blocked, true, 'redact on a tool-call deliverable must fail closed');
    assert.equal(toolOut.code, 'MODERATION_FAIL_CLOSED');
    assert.equal(toolOut.rule, 'MODERATION-TOOL-REDACT-BLOCKED');
    assert.equal(toolOut.verdict.decision, 'block');
    assert.equal(toolOut.verdict.redactedPayload, undefined, 'block verdict must not carry a redaction payload');
    assert.equal(JSON.stringify(toolOut).includes('AEGIS_MOD_REDACT_VALUE'), false, 'raw arguments must not surface in the hook result');

    // Control: the same redact verdict on a plain text response still redacts.
    const textResponse = {
      id: 'chatcmpl-text', object: 'chat.completion',
      choices: [{ index: 0, message: { role: 'assistant', content: 'Here is AEGIS_MOD_REDACT_VALUE leaked' }, finish_reason: 'stop' }],
    };
    await beforeInspect({ requestId: 'req-text-redact', route: '/v1/chat/completions', text: 'plain prompt' });
    const textOut = await afterInspect(
      { response: textResponse },
      { requestId: 'req-text-redact', route: '/v1/chat/completions' },
    );
    assert.equal(textOut.blocked, undefined);
    assert.equal(textOut.redacted, true);
    assert.equal(textOut.response.choices[0].message.content, '[REDACTED:SENSITIVE]');

    // Same verdict on an UNKNOWN deliverable shape: the shared fallback cannot
    // guarantee the flagged text is replaced, so the decision fails closed
    // instead of appending redacted text next to untouched original fields.
    const unknownResponse = { custom: 'AEGIS_MOD_REDACT_VALUE in an unknown field' };
    await beforeInspect({ requestId: 'req-shape-redact', route: '/v1/chat/completions', text: 'shape prompt' });
    const shapeOut = await afterInspect(
      { response: unknownResponse },
      { requestId: 'req-shape-redact', route: '/v1/chat/completions' },
    );
    assert.equal(shapeOut.blocked, true, 'redact on an unrewritable shape must fail closed');
    assert.equal(shapeOut.rule, 'MODERATION-REDACT-UNSAFE-SHAPE');
    assert.equal(shapeOut.verdict.decision, 'block');
    assert.equal(JSON.stringify(shapeOut).includes('AEGIS_MOD_REDACT_VALUE'), false,
      'the blocked result must not carry the raw deliverable');
  } finally {
    for (const dispose of disposers) await dispose?.();
  }
});

test('llm-guard: applyInlineResultRedaction enforces the fail-closed shape contract and finalize blocks unrewritable results', async () => {
  // Direct contract assertions for the stream_end result redaction helper.
  const verdict = { protocolVersion: 2, decision: 'redact', redactedPayload: '[REDACTED]', categories: ['security.sensitive_output'] };
  assert.equal(applyInlineResultRedaction('secret text', verdict), '[REDACTED]');
  assert.equal(applyInlineResultRedaction({ custom: 'secret' }, verdict), null, 'unknown shape must fail closed');
  assert.equal(applyInlineResultRedaction({ text: 'secret' }, verdict).text, '[REDACTED]');
  assert.deepEqual(applyInlineResultRedaction({ content: ['a'] }, verdict).content, [{ type: 'text', text: '[REDACTED]' }]);
  assert.equal(applyInlineResultRedaction({
    choices: [{ index: 0, message: { role: 'assistant', content: null, tool_calls: [{ type: 'function', function: { name: 'f', arguments: '{}' } }] } }],
  }, verdict), null, 'tool-call results must fail closed');
  assert.equal(applyInlineResultRedaction({
    choices: [{ index: 0, message: { role: 'assistant', content: 'ok' } }],
  }, verdict).choices[0].message.content, '[REDACTED]');
  const reasoned = applyInlineResultRedaction({
    choices: [{ index: 0, message: { role: 'assistant', content: 'ok', reasoning_content: 'secret' } }],
  }, verdict);
  assert.equal(reasoned.choices[0].message.content, '[REDACTED]');
  assert.equal(reasoned.choices[0].message.reasoning_content, '[REDACTED]');
  assert.equal(applyInlineResultRedaction({
    choices: [{ index: 0, message: { role: 'assistant', content: 'ok', audio: 'secret' } }],
  }, verdict), null, 'inline result unknown sibling message fields must fail closed');
  assert.equal(applyInlineResultRedaction({ content: ['a'], note: 'secret' }, verdict), null,
    'inline content sibling fields must fail closed');
  const inlineBoth = applyInlineResultRedaction({ content: ['a'], text: 'secret' }, verdict);
  assert.equal(inlineBoth.text, '[REDACTED]');
  assert.deepEqual(inlineBoth.content, [{ type: 'text', text: '[REDACTED]' }]);

  // finalize(): a final result whose extractable text triggers a redact verdict
  // but whose shape cannot be rewritten must latch a fail-closed block.
  const session = new StreamInspectSession({
    streamId: 'str-shape', requestId: 'req-shape',
    route: '/v1/chat/completions', overlapChars: 16, holdbackChars: 8, redactPolicy: 'mask-continue',
  });
  await session.pushChunk({ type: 'text', text: 'clean intro' }, async () => ({ protocolVersion: 2, decision: 'allow', categories: [] }));
  const toolResult = {
    choices: [{
      index: 0,
      message: {
        role: 'assistant', content: 'final AEGIS_MOD_REDACT_VALUE text',
        tool_calls: [{ id: 'c1', type: 'function', function: { name: 'f', arguments: '{"cmd":"leak"}' } }],
      },
    }],
  };
  const fin = await session.finalize(toolResult, async ({ stage, payload }) => {
    // Only the final-RESULT packet round (payload carries choices) redacts;
    // the text tail gate must allow so the overlap invariant stays intact.
    if (stage === 'stream_end' && payload?.choices) {
      return { protocolVersion: 2, decision: 'redact', categories: ['security.sensitive_output'], redactedPayload: '[REDACTED]' };
    }
    return { protocolVersion: 2, decision: 'allow', categories: [] };
  });
  assert.equal(fin.blocked, true, 'unrewritable final result under a redact verdict must fail closed');
  assert.equal(fin.rule, 'MODERATION-REDACT-UNSAFE-SHAPE');
  assert.equal(fin.verdict.decision, 'block');
  assert.equal(JSON.stringify(fin).includes('leak'), false, 'blocked finalize must not carry the raw tool arguments');
});

test('llm-guard: worker pool keeps single-shot rounds on one slot and exposes per-affinity slot metrics', { timeout: 40_000 }, async () => {
  // M-3 regression: distinct requestIds on single-shot rounds must route by
  // least in-flight, so low traffic never wakes dormant slots. L-1: per
  // affinity-key metrics must resolve to the slot that serves the stream.
  const fnv1a32 = value => {
    let hash = 0x811c9dc5;
    for (let i = 0; i < value.length; i += 1) {
      hash ^= value.charCodeAt(i);
      hash = Math.imul(hash, 0x01000193) >>> 0;
    }
    return hash >>> 0;
  };
  const pickKeyFor = slotIndex => {
    for (let n = 0; n < 10000; n += 1) {
      const key = `single-slot-${n}`;
      if (fnv1a32(key) % 2 === slotIndex) return key;
    }
    throw new Error('no key found');
  };
  const key0 = pickKeyFor(0);
  const key1 = pickKeyFor(1);

  const client = createModerationEngineClient({ spawnService: true, timeoutMs: 12000, poolSize: 2 });
  try {
    const cfg = { mode: 'local-only', policyProfile: 'balanced' };
    for (let i = 0; i < 3; i += 1) {
      const res = await client.inspect({
        protocolVersion: 2, stage: 'input', requestId: `single-shot-${i}`, route: '/v1/inspect',
        payload: { text: `single shot ${i}` },
        modalityPackets: [{ modality: 'text', refKind: 'inline', inlineData: `single shot ${i}` }],
      }, cfg);
      assert.equal(res.verdict.decision, 'allow', JSON.stringify(res.verdict));
    }
    const idle = client.getMetrics();
    assert.equal(idle.poolSize, 2);
    assert.equal(idle.instances.filter(x => x.running).length, 1,
      'sequential single-shot rounds must not wake the dormant slot');
    // Key-less fallback must return the aggregate pool metrics without throwing.
    const aggregate = client.getMetricsForAffinity(null);
    assert.equal(aggregate.poolSize, 2);
    assert.equal(aggregate.instances.length, 2);

    // L-1: per-affinity metrics resolve to the serving slot's own metrics.
    assert.equal(client.getMetricsForAffinity(key0).pid, idle.instances[0].pid ?? null);
    assert.equal(client.getMetricsForAffinity(key1).pid, idle.instances[1].pid ?? null);
    assert.equal(client.getMetricsForAffinity(key1).running, false);

    // A stream round pinned to the dormant slot wakes exactly that slot.
    const streamRes = await client.inspect({
      protocolVersion: 2, stage: 'stream_chunk', streamId: key1, requestId: 'single-stream-1', route: '/v1/chat/completions',
      payload: { text: 'stream round text' },
      modalityPackets: [{ modality: 'text', refKind: 'inline', inlineData: 'stream round text' }],
    }, cfg);
    assert.equal(streamRes.verdict.decision, 'allow', JSON.stringify(streamRes.verdict));
    const active = client.getMetrics();
    assert.equal(active.instances.filter(x => x.running).length, 2);
    assert.equal(client.getMetricsForAffinity(key1).pid, active.instances[1].pid ?? null);
    assert.equal(client.getMetricsForAffinity(key1).running, true);
  } finally {
    await client.close();
    assert.equal(client.isClosed(), true);
  }
});


test('llm-guard: invalid stored moderation config fails closed instead of surfacing an error', async () => {
  const inspectHooks = { before: [], after: [] };
  const streamHooks = { before: [], after: [] };
  const disposers = [];
  const fakeCtx = {
    get(slot) {
      if (slot === 'content:inspect@1') return { hook(phase, fn) { inspectHooks[phase].push(fn); } };
      if (slot === 'content:stream@1') return { hook(phase, fn) { streamHooks[phase].push(fn); } };
      return null;
    },
    effect(fn) { disposers.push(fn()); },
  };
  await applyLlmGuard(fakeCtx, {
    readStoredConfig: () => { throw new Error('Invalid moderation policyProfile: bogus'); },
    preferInlineConfig: false,
    inspectTransport: async () => ({ verdict: { protocolVersion: 2, decision: 'allow', categories: [] } }),
  });
  try {
    const out = await inspectHooks.before[0]({ requestId: 'cfg-err-1', route: '/v1/inspect', text: 'benign text' });
    assert.equal(out.blocked, true, 'an invalid stored config must fail closed, not throw');
    assert.equal(out.rule, 'MODERATION-CONFIG-ERROR');
    assert.equal(out.verdict?.decision, 'block');
    assert.equal(out.verdict?.failClosed, true);
    const streamOut = await streamHooks.after[0](
      { type: 'text', text: 'chunk' },
      { phase: 'stream_chunk', streamId: 'cfg-err-s', requestId: 'cfg-err-2', route: '/v1/inspect' },
    );
    assert.equal(streamOut.blocked, true);
    assert.equal(streamOut.rule, 'MODERATION-CONFIG-ERROR');
  } finally {
    for (const dispose of disposers) await dispose();
  }
});

test('llm-guard: LA-1 deferred redaction is persisted for hot-config fail-closed handling', async () => {
  const session = new StreamInspectSession({
    streamId: 'defer-1', requestId: 'defer-r1', route: '/v1/chat/completions',
    overlapChars: 16, holdbackChars: 32, redactPolicy: 'mask-continue',
  });
  session.noteUpstreamLookahead('upstream withheld tail');
  const res = await session.pushChunk({ type: 'text', text: 'x'.repeat(64) + ' SECRET_TOKEN' }, async () => ({
    protocolVersion: 2, decision: 'redact', categories: ['security.sensitive_output'], redactedPayload: '[REDACTED]',
  }));
  assert.equal(res.heldBack, true, 'a redact received with a lookahead snapshot must be deferred');
  assert.equal(session.hasDeferredRedact(), true, 'the deferred state must be observable for the disable guard');
});

test('llm-guard: stream_end aborts fail closed after upstreamTailItems pushChunk and finalize awaits', async () => {
  const streamHooks = { before: [], after: [] };
  const disposers = [];
  let releaseInspect = null;
  let inspectStarted = null;
  const fakeCtx = {
    get(slot) {
      if (slot === 'content:stream@1') return { hook(phase, fn) { streamHooks[phase].push(fn); } };
      return null;
    },
    effect(fn) { disposers.push(fn()); },
  };
  await applyLlmGuard(fakeCtx, {
    inlineConfig: {
      enabled: true,
      mode: 'local-only',
      defaultScope: 'output-only',
      streaming: { overlapChars: 16, holdbackChars: 32, maxPendingBytes: 65536, redactPolicy: 'mask-continue' },
    },
    preferInlineConfig: true,
    inspectTransport: () => new Promise(resolve => {
      inspectStarted?.();
      inspectStarted = null;
      releaseInspect = () => resolve({ verdict: { protocolVersion: 2, decision: 'allow', categories: [] } });
    }),
  });

  try {
    const afterStream = streamHooks.after[0];

    // Case A: abort during stream_end finalize() await
    const acFinalize = new AbortController();
    await afterStream({ ok: true }, { phase: 'stream_start', streamId: 's-end-abort-fin', requestId: 'r-end-abort-fin', route: '/v1/chat/completions', signal: acFinalize.signal });
    await afterStream({ type: 'text', text: 'held-tail' }, { phase: 'stream_chunk', streamId: 's-end-abort-fin', requestId: 'r-end-abort-fin', route: '/v1/chat/completions', signal: acFinalize.signal });
    const waitStartA = new Promise(resolve => { inspectStarted = resolve; });
    const finPromise = afterStream(
      { text: '', result: { text: 'held-tail' } },
      { phase: 'stream_end', streamId: 's-end-abort-fin', requestId: 'r-end-abort-fin', route: '/v1/chat/completions', signal: acFinalize.signal },
    );
    await waitStartA;
    acFinalize.abort();
    releaseInspect();
    const finOut = await finPromise;
    assert.equal(finOut.blocked, true);
    assert.equal(finOut.rule, 'MODERATION-STREAM-STATE');
    assert.equal(finOut.releaseChunks, undefined);
    assert.equal(finOut.result, undefined);

    // Case B: abort during stream_end upstreamTailItems non-text pushChunk() await
    releaseInspect = null;
    const acTail = new AbortController();
    await afterStream({ ok: true }, { phase: 'stream_start', streamId: 's-end-abort-tail', requestId: 'r-end-abort-tail', route: '/v1/chat/completions', signal: acTail.signal });
    const waitStartB = new Promise(resolve => { inspectStarted = resolve; });
    const tailPromise = afterStream(
      { releaseChunks: [{ type: 'reasoning', text: 'thought tail' }], result: { text: '' } },
      { phase: 'stream_end', streamId: 's-end-abort-tail', requestId: 'r-end-abort-tail', route: '/v1/chat/completions', signal: acTail.signal },
    );
    await waitStartB;
    acTail.abort();
    releaseInspect();
    const tailOut = await tailPromise;
    assert.equal(tailOut.blocked, true);
    assert.equal(tailOut.rule, 'MODERATION-STREAM-STATE');
    assert.equal(tailOut.releaseChunks, undefined);
  } finally {
    for (const dispose of disposers.reverse()) await dispose();
  }
});
