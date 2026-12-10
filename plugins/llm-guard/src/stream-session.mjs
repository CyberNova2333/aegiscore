// SPDX-License-Identifier: AGPL-3.0-only
// Stateful streaming holdback and overlap window manager for content:stream@1 incremental moderation.
import { OrderedStreamEvents, carriesAnyStringValue } from '@aegis/shared';

function safeUtf16Boundary(text, desiredIndex) {
  if (desiredIndex <= 0) return 0;
  if (desiredIndex >= text.length) return text.length;
  const code = text.charCodeAt(desiredIndex - 1);
  if (code >= 0xd800 && code <= 0xdbff) return desiredIndex - 1;
  return desiredIndex;
}

function codePointLength(text) {
  let count = 0;
  for (const _ of text) count += 1;
  return count;
}

function codePointTail(text, maxChars) {
  const chars = Array.from(text);
  return chars.slice(-maxChars).join('');
}

function safeOverlapSlice(text, maxChars) {
  if (!text || maxChars <= 0) return '';
  if (text.length <= maxChars) return text;
  let start = text.length - maxChars;
  const code = text.charCodeAt(start);
  if (code >= 0xdc00 && code <= 0xdfff && start + 1 <= text.length) start += 1;
  return text.slice(start);
}

const VERDICT_SEVERITY = { allow: 0, escalate: 1, redact: 2, block: 3 };
const REASONING_EVENT_OVERLAP_CHARS = 256;

function pickHigherVerdict(a, b) {
  if (!a) return b || null;
  if (!b) return a;
  const sa = VERDICT_SEVERITY[a.decision] ?? 0;
  const sb = VERDICT_SEVERITY[b.decision] ?? 0;
  return sb > sa ? b : a;
}

function extractTextFromChunk(rawChunk) {
  if (typeof rawChunk === 'string') return rawChunk;
  if (!rawChunk || typeof rawChunk !== 'object') return '';
  if (typeof rawChunk.text === 'string' && (!rawChunk.type || rawChunk.type === 'text' || rawChunk.type === 'delta')) {
    return rawChunk.text;
  }
  return null;
}

function toBlockResult(verdict, fallbackRule = 'MODERATION-STREAM-BLOCK') {
  const isFailClosed = verdict?.failClosed === true || (Array.isArray(verdict?.categories) && verdict.categories.includes('moderation.fail_closed'));
  return {
    blocked: true,
    code: isFailClosed ? 'MODERATION_FAIL_CLOSED' : 'MODERATION_STREAM_BLOCKED',
    rule: verdict?.ruleId || fallbackRule,
    reason: verdict?.reason || 'Blocked by real-time streaming content moderation.',
    verdict,
  };
}

export class StreamInspectSession {
  #streamId;
  #requestId;
  #route;
  #model;
  #overlapChars;
  #holdbackChars;
  #maxPendingBytes;
  #inspectStepChars;
  #redactPolicy;
  #pendingText = '';
  #overlapTail = '';
  #upstreamLookaheadTail = '';
  #redactedSpans = [];
  #pendingRedactedFlag = false;
  #deferredRedact = false;
  #uninspectedChars = 0;
  #seq = 0;
  #aborted = false;
  #abortResult = null;
  #finalized = false;
  #reasoningOverlapTail = '';
  #events = new OrderedStreamEvents();

  constructor({
    streamId = '',
    requestId = '',
    route = 'default',
    model = '',
    overlapChars = 128,
    holdbackChars = 160,
    maxPendingBytes = 256 * 1024,
    inspectStepChars = 32,
    redactPolicy = 'mask-continue',
  } = {}) {
    this.#streamId = String(streamId || '');
    this.#requestId = String(requestId || '');
    this.#route = String(route || 'default');
    this.#model = String(model || '');
    this.#overlapChars = Math.max(16, Math.trunc(Number(overlapChars) || 128));
    const parsedHoldback = (
      holdbackChars === null
      || holdbackChars === undefined
      || holdbackChars === ''
      || typeof holdbackChars === 'boolean'
    )
      ? NaN
      : Number(holdbackChars);
    this.#holdbackChars = Number.isFinite(parsedHoldback) ? Math.max(0, Math.trunc(parsedHoldback)) : 160;
    this.#maxPendingBytes = Math.max(4096, Math.trunc(Number(maxPendingBytes) || (256 * 1024)));
    this.#inspectStepChars = Math.max(1, Math.trunc(Number(inspectStepChars) || 32));
    this.#redactPolicy = redactPolicy === 'strict-block' ? 'strict-block' : 'mask-continue';
  }

  get isAborted() { return this.#aborted; }
  get isFinalized() { return this.#finalized; }
  get holdbackChars() { return this.#holdbackChars; }

  setHoldbackChars(nextHoldback) {
    const parsed = (
      nextHoldback === null
      || nextHoldback === undefined
      || nextHoldback === ''
      || typeof nextHoldback === 'boolean'
    )
      ? NaN
      : Number(nextHoldback);
    if (Number.isFinite(parsed)) {
      this.#holdbackChars = Math.max(0, Math.min(2048, Math.trunc(parsed)));
    }
    return this.#holdbackChars;
  }

  /**
   * Record the upstream detector's current withheld tail as a READ-ONLY
   * inspection hint (LA-1 shared-lookahead protocol). The tail widens every
   * inspection input — the checked range never shrinks — and only reduces the
   * effective holdback window; it is never released and never trusted as a
   * safety verdict by itself. Each call replaces the previous snapshot, so a
   * stale tail can only overestimate (never underestimate) the effective
   * window, which stays the conservative direction.
   */
  noteUpstreamLookahead(tail) {
    if (typeof tail !== 'string' || !tail.length) {
      this.#upstreamLookaheadTail = '';
      return this.#upstreamLookaheadTail;
    }
    // Only the most recent characters can shrink the window; cap the snapshot
    // so abnormal upstream states cannot bloat inspection payloads.
    const capped = tail.length > 2048 ? tail.slice(-2048) : tail;
    this.#upstreamLookaheadTail = capped.toWellFormed();
    return this.#upstreamLookaheadTail;
  }

  get upstreamLookaheadLength() { return this.#upstreamLookaheadTail.length; }

  hasDeferredRedact() { return this.#deferredRedact; }

  hasUninspected() { return this.#uninspectedChars > 0; }

  #recordRedactedSpan(start, end) {
    if (end <= start) return;
    const last = this.#redactedSpans[this.#redactedSpans.length - 1];
    if (last && last[1] >= start) {
      last[1] = Math.max(last[1], end);
    } else {
      this.#redactedSpans.push([start, end]);
    }
  }

  #consumeRedactedPrefix(cut) {
    const hadRedacted = this.#pendingRedactedFlag || this.#redactedSpans.some(([s, e]) => s < cut && e > 0);
    this.#pendingRedactedFlag = false;
    const next = [];
    for (const [s, e] of this.#redactedSpans) {
      const ns = Math.max(0, s - cut);
      const ne = e - cut;
      if (ne > 0) next.push([ns, ne]);
    }
    this.#redactedSpans = next;
    return hadRedacted;
  }

  #consumeAllRedacted() {
    const hadRedacted = this.#pendingRedactedFlag || this.#redactedSpans.length > 0;
    this.#pendingRedactedFlag = false;
    this.#redactedSpans = [];
    return hadRedacted;
  }

  abort(reason = 'Stream inspection cancelled.') {
    if (this.#aborted) return;
    this.#aborted = true;
    this.#pendingText = '';
    this.#overlapTail = '';
    this.#reasoningOverlapTail = '';
    this.#events.clear();
    this.#redactedSpans = [];
    this.#pendingRedactedFlag = false;
    this.#uninspectedChars = 0;
    this.#abortResult = {
      blocked: true,
      code: 'MODERATION_STREAM_BLOCKED',
      rule: 'MODERATION-STREAM-ABORTED',
      reason,
    };
  }

  drainPending() {
    if (this.#aborted || this.#finalized) return [];
    this.#finalized = true;
    this.#deferredRedact = false;
    const pending = this.#pendingText.toWellFormed();
    const wasRedacted = this.#consumeAllRedacted();
    this.#pendingText = '';
    this.#overlapTail = '';
    this.#reasoningOverlapTail = '';
    this.#uninspectedChars = 0;
    return this.#events.release(pending, wasRedacted);
  }

  #latchBlock(result) {
    this.#aborted = true;
    this.#pendingText = '';
    this.#overlapTail = '';
    this.#events.clear();
    this.#redactedSpans = [];
    this.#pendingRedactedFlag = false;
    this.#uninspectedChars = 0;
    this.#abortResult = result;
    return result;
  }

  #bufferLimitResult() {
    return this.#latchBlock(toBlockResult({
      protocolVersion: 2, decision: 'block', failClosed: true,
      ruleId: 'MODERATION-STREAM-MAX-PENDING', categories: ['moderation.fail_closed'],
      reason: 'Stream holdback buffer exceeded its configured limit.',
    }));
  }

  #releasePrefix(cut, verdict) {
    const released = this.#pendingText.slice(0, cut);
    const wasRedacted = this.#consumeRedactedPrefix(cut);
    this.#pendingText = this.#pendingText.slice(cut);
    this.#overlapTail = safeOverlapSlice(this.#overlapTail + released, this.#overlapChars);
    const releaseChunks = this.#events.release(released, wasRedacted);
    return { blocked: false, heldBack: releaseChunks.length === 0 && (this.#pendingText.length > 0 || this.#events.size > 0), releaseChunks, verdict };
  }

  async #inspectTextBuffer(stage, inspectFn) {
    this.#uninspectedChars = 0;
    let inspectable = this.#pendingText;
    let deferredTail = '';
    if (stage === 'stream_chunk' && /[\uD800-\uDBFF]$/.test(inspectable)) {
      deferredTail = inspectable.slice(-1);
      inspectable = inspectable.slice(0, -1);
    }
    inspectable = inspectable.toWellFormed();
    this.#pendingText = inspectable + deferredTail;
    if (!inspectable.length) {
      return stage === 'stream_end'
        ? this.#releasePrefix(0, null)
        : { blocked: false, releaseChunks: [], heldBack: this.#pendingText.length > 0 || this.#events.size > 0, verdict: null };
    }
    // LA-1: the upstream withheld tail joins every inspection input (checked
    // range only grows) but never joins the releasable pending buffer. The
    // final tail gate runs after the upstream flush, so its pending buffer
    // already contains the former withheld text and the stale snapshot is
    // ignored there.
    const lookaheadTail = stage === 'stream_end' ? '' : this.#upstreamLookaheadTail;
    const windowText = this.#overlapTail + inspectable + lookaheadTail;
    const seq = this.#seq++;
    const verdict = await inspectFn({
      stage, streamId: this.#streamId, requestId: this.#requestId,
      route: this.#route, model: this.#model, seq,
      payload: {
        text: windowText,
        pendingLength: inspectable.length,
        overlapLength: this.#overlapTail.length,
        ...(lookaheadTail.length ? { lookaheadTailLength: lookaheadTail.length } : {}),
      },
      modalityPackets: [{ modality: 'text', refKind: 'inline', inlineData: windowText }],
    });
    if (this.#aborted) return this.#abortResult;
    if (verdict.decision === 'block') return this.#latchBlock(toBlockResult(verdict));
    if (verdict.decision === 'redact') {
      if (stage === 'stream_chunk' && lookaheadTail.length) {
        // LA-1: a redaction payload covers overlap+pending+tail as one text;
        // applying it while the tail is still only a hint would splice tail
        // bytes into the releasable pending buffer. Defer the rewrite to a
        // later tail-free round or the final tail gate and keep holding —
        // the conservative direction for release timing. The final tail gate
        // itself is never deferred: it runs with an empty snapshot and must
        // apply the rewrite so the stream can complete. The deferred state is
        // persisted so a hot config change that disables Stage 2 cannot drain
        // this pending buffer as if it were clean.
        this.#deferredRedact = true;
        return { blocked: false, heldBack: true, releaseChunks: [], verdict };
      }
      this.#deferredRedact = false;
      if (this.#redactPolicy === 'strict-block') {
        return this.#latchBlock(toBlockResult({ ...verdict, decision: 'block',
          reason: verdict.reason || 'Redacted stream segment rejected under strict-block policy.',
        }, 'MODERATION-STREAM-STRICT-REDACT'));
      }
      const rawRedacted = (typeof verdict.redactedPayload === 'string' ? verdict.redactedPayload : '[REDACTED]').toWellFormed();
      if (!rawRedacted.startsWith(this.#overlapTail)) {
        return this.#latchBlock(toBlockResult({ ...verdict, decision: 'block', failClosed: true,
          reason: 'Stream update would modify text that was already released.',
        }, 'MODERATION-STREAM-OVERLAP-BLOCK'));
      }
      const nextPending = rawRedacted.slice(this.#overlapTail.length) + deferredTail;
      this.#events.remap(this.#pendingText, nextPending);
      this.#pendingText = nextPending;
      this.#redactedSpans = nextPending.length ? [[0, nextPending.length]] : [];
      this.#pendingRedactedFlag = true;
      if (Buffer.byteLength(nextPending, 'utf8') + this.#events.bytes > this.#maxPendingBytes) return this.#bufferLimitResult();
    }
    if (stage === 'stream_end') return this.#releasePrefix(this.#pendingText.length, verdict);
    // LA-1: characters inside the upstream withheld tail were already covered
    // by previous inspection rounds (each round inspects overlap + pending +
    // the tail snapshot), so the effective holdback shrinks by exactly the
    // tail length; the released prefix itself only ever contains upstream-
    // released text that this detector has checked.
    const lookaheadRelief = Math.min(this.#holdbackChars, lookaheadTail.length);
    const effectiveHoldback = this.#holdbackChars - lookaheadRelief;
    const maxRelease = Math.max(0, this.#pendingText.length - deferredTail.length);
    const cut = safeUtf16Boundary(
      this.#pendingText,
      Math.min(maxRelease, Math.max(0, this.#pendingText.length - effectiveHoldback)),
    );
    if (cut <= 0) return { blocked: false, heldBack: true, releaseChunks: [], verdict };
    return this.#releasePrefix(cut, verdict);
  }

  async pushChunk(rawChunk, inspectFn, { deferTextInspection = false } = {}) {
    if (this.#aborted) return this.#abortResult;
    if (this.#finalized) {
      return { blocked: true, code: 'MODERATION_STREAM_BLOCKED', rule: 'MODERATION-STREAM-ENDED', reason: 'Stream already finalized.' };
    }

    const text = extractTextFromChunk(rawChunk);
    if (text === null) {
      let obj;
      try {
        obj = this.#events.enqueue(rawChunk, this.#pendingText.length, this.#maxPendingBytes, Buffer.byteLength(this.#pendingText, 'utf8'));
      } catch {
        return this.#bufferLimitResult();
      }
      const seq = this.#seq++;
      const packets = [];
      if (obj.type === 'image' || obj.type === 'audio' || obj.type === 'video' || obj.type === 'document') {
        packets.push({
          modality: obj.type,
          refKind: 'inline',
          ...(typeof obj.mimeType === 'string' ? { mimeType: obj.mimeType } : {}),
          ...(typeof obj.data === 'string' ? { inlineData: obj.data } : {}),
        });
      }
      const reasoningEvent = obj.type === 'reasoning' && typeof obj.text === 'string' && obj.text.length > 0;
      if (reasoningEvent && codePointLength(this.#reasoningOverlapTail) + codePointLength(obj.text) > 2000) {
        return this.#latchBlock(toBlockResult({
          protocolVersion: 2, decision: 'block', failClosed: true,
          ruleId: 'MODERATION-STREAM-REASONING-OVERSIZED',
          categories: ['moderation.fail_closed'],
          reason: 'Reasoning event exceeded the bounded inspection window.',
        }));
      }
      const inspectionText = reasoningEvent
        ? (this.#reasoningOverlapTail + obj.text).toWellFormed()
        : obj.text;
      if (typeof inspectionText === 'string' && inspectionText.length > 0) {
        packets.push({
          modality: 'text',
          refKind: 'inline',
          inlineData: inspectionText,
        });
      }
      const inspectionPayload = reasoningEvent ? { text: inspectionText } : obj;
      const chunkVerdict = await inspectFn({
        stage: 'stream_chunk', streamId: this.#streamId, requestId: this.#requestId,
        route: this.#route, model: this.#model, seq, payload: inspectionPayload, modalityPackets: packets.length > 0 ? packets : null,
      });
      if (this.#aborted) return this.#abortResult;
      if (chunkVerdict.decision === 'block') return this.#latchBlock(toBlockResult(chunkVerdict));
      if (chunkVerdict.decision === 'redact') {
        if (this.#redactPolicy === 'strict-block') return this.#latchBlock(toBlockResult({ ...chunkVerdict, decision: 'block' }, 'MODERATION-STREAM-STRICT-REDACT'));
        // Media redaction only has a well-defined meaning for a textual
        // caption. With no caption there is no text to rewrite, so keeping the
        // original binary payload while labelling it redacted would be false.
        const hasCaptionText = obj && typeof obj.text === 'string' && obj.text.length > 0;
        if (!reasoningEvent && obj.type !== 'text' && obj.type !== 'delta' && !hasCaptionText) {
          return this.#latchBlock(toBlockResult({
            protocolVersion: 2, decision: 'block', failClosed: true,
            ruleId: 'MODERATION-STREAM-MEDIA-REDACT-BLOCK', categories: ['moderation.fail_closed'],
            reason: 'Media redaction without textual content is not verifiable; failing closed.',
          }));
        }
        try {
          let redacted = (typeof chunkVerdict.redactedPayload === 'string' ? chunkVerdict.redactedPayload : '[REDACTED]').toWellFormed();
          this.#events.replaceLast({
            ...(obj && typeof obj === 'object' ? obj : { type: 'text' }),
            text: redacted,
            redacted: true,
          }, this.#maxPendingBytes, Buffer.byteLength(this.#pendingText, 'utf8'));
          if (reasoningEvent) {
            if (this.#reasoningOverlapTail && !redacted.startsWith(this.#reasoningOverlapTail)) {
              return this.#latchBlock(toBlockResult({
                protocolVersion: 2, decision: 'block', failClosed: true,
                ruleId: 'MODERATION-STREAM-OVERLAP-BLOCK', categories: ['moderation.fail_closed'],
                reason: 'Reasoning redaction would rewrite already released overlap.',
              }));
            }
            if (reasoningEvent && this.#reasoningOverlapTail) redacted = redacted.slice(this.#reasoningOverlapTail.length);
            this.#reasoningOverlapTail = codePointTail(this.#reasoningOverlapTail + redacted, REASONING_EVENT_OVERLAP_CHARS);
          }
        } catch {
          return this.#bufferLimitResult();
        }
      }
      if (reasoningEvent && chunkVerdict.decision !== 'redact') {
        this.#reasoningOverlapTail = codePointTail(this.#reasoningOverlapTail + obj.text, REASONING_EVENT_OVERLAP_CHARS);
      }
      // An event does not end the logical text stream. Its owned snapshot stays
      // at the original text offset until the preceding text can be released.
      const releaseChunks = this.#pendingText.length ? [] : this.#events.release('');
      return { blocked: false, heldBack: releaseChunks.length === 0, releaseChunks, verdict: chunkVerdict };
    }

    return this.#pushTextChunk(text, rawChunk, inspectFn, { deferTextInspection });
  }

  async #pushTextChunk(text, rawChunk, inspectFn, { deferTextInspection = false } = {}) {
    if (text.length > 0) this.#reasoningOverlapTail = '';
    const incomingRedacted = Boolean(rawChunk && typeof rawChunk === 'object' && rawChunk.redacted === true);
    if (!text.length) {
      if (incomingRedacted) this.#pendingRedactedFlag = true;
      return { blocked: false, heldBack: this.#pendingText.length > 0, releaseChunks: [], verdict: null };
    }

    const prevLen = this.#pendingText.length;
    const nextPending = this.#pendingText + text;
    const pendingBytes = Buffer.byteLength(nextPending, 'utf8');
    if (pendingBytes + this.#events.bytes > this.#maxPendingBytes) {
      return this.#latchBlock({
        blocked: true,
        code: 'MODERATION_STREAM_BUFFER_OVERFLOW',
        rule: 'MODERATION-STREAM-MAX-PENDING',
        reason: `Stream holdback buffer exceeded ${this.#maxPendingBytes} byte limit.`,
      });
    }
    this.#pendingText = nextPending;
    if (incomingRedacted) {
      this.#recordRedactedSpan(prevLen, nextPending.length);
    }
    this.#uninspectedChars += text.length;
    // An upstream final tail is inspected with our pending tail exactly once
    // by finalize. Nothing is released before that final inspection succeeds.
    if (deferTextInspection) return { blocked: false, heldBack: true, releaseChunks: [], verdict: null };
    const effectiveStep = this.#holdbackChars > 0 ? Math.min(this.#inspectStepChars, this.#holdbackChars) : 0;
    const nearLimit = pendingBytes >= Math.floor(this.#maxPendingBytes * 0.75);
    if (effectiveStep > 0 && this.#uninspectedChars < effectiveStep && !nearLimit) {
      return { blocked: false, heldBack: true, releaseChunks: [], verdict: null };
    }
    return this.#inspectTextBuffer('stream_chunk', inspectFn);
  }

  async finalize(rawFinalResult, inspectFn) {
    if (this.#aborted) return this.#abortResult;
    if (this.#finalized) return { blocked: false, releaseChunks: [], result: rawFinalResult, verdict: null };
    this.#finalized = true;

    const tailGate = await this.#inspectTextBuffer('stream_end', inspectFn);
    if (this.#aborted) return this.#abortResult;
    if (tailGate.blocked) return tailGate;

    const finalPackets = extractAllFinalResultPackets(rawFinalResult);
    let finalResult = rawFinalResult;
    let endVerdict = tailGate.verdict;
    if (finalPackets.length > 0) {
      const packetVerdict = await inspectFn({
        stage: 'stream_end',
        streamId: this.#streamId,
        requestId: this.#requestId,
        route: this.#route,
        model: this.#model,
        seq: this.#seq++,
        payload: rawFinalResult,
        modalityPackets: finalPackets,
      });
      if (this.#aborted) return this.#abortResult;
      if (packetVerdict.decision === 'block') return this.#latchBlock(toBlockResult(packetVerdict));
      if (packetVerdict.decision === 'redact') {
        if (this.#redactPolicy === 'strict-block') {
          return this.#latchBlock(toBlockResult({ ...packetVerdict, decision: 'block' }, 'MODERATION-STREAM-STRICT-REDACT'));
        }
        finalResult = applyInlineResultRedaction(rawFinalResult, packetVerdict);
        if (finalResult === null) {
          // Fail-closed shape contract: the final result carries extractable
          // text but its shape cannot be structurally rewritten, so delivering
          // it under a redact label would pass the original fields through.
          return this.#latchBlock(toBlockResult({ ...packetVerdict, decision: 'block' }, 'MODERATION-REDACT-UNSAFE-SHAPE'));
        }
      }
      endVerdict = pickHigherVerdict(endVerdict, packetVerdict);
    }

    this.#overlapTail = '';
    return { blocked: false, releaseChunks: tailGate.releaseChunks, result: finalResult, verdict: endVerdict };
  }
}

export function extractNonTextResultPackets(result) {
  const content = Array.isArray(result?.content) ? result.content : [];
  const packets = [];
  content.forEach((item, sourceIndex) => {
    if (!item || typeof item !== 'object') return;
    if (item.type === 'image' || item.type === 'audio' || item.type === 'video' || item.type === 'document') {
      packets.push({
        modality: item.type,
        refKind: 'inline',
        sourceIndex,
        ...(typeof item.mimeType === 'string' ? { mimeType: item.mimeType } : {}),
        ...(typeof item.data === 'string' ? { inlineData: item.data } : {}),
      });
    }
  });
  return packets;
}

export function extractAllFinalResultPackets(result) {
  const packets = extractNonTextResultPackets(result);
  const textParts = [];
  if (typeof result === 'string' && result.length > 0) textParts.push(result);
  if (typeof result?.text === 'string' && result.text.trim()) textParts.push(result.text);
  if (Array.isArray(result?.content)) {
    for (const item of result.content) {
      if (item && typeof item === 'object' && typeof item.text === 'string' && item.text.length > 0) {
        textParts.push(item.text);
      }
    }
  }
  if (Array.isArray(result?.choices)) {
    for (const choice of result.choices) {
      const msgContent = choice?.message?.content;
      if (typeof msgContent === 'string' && msgContent.length > 0) {
        textParts.push(msgContent);
      } else if (Array.isArray(msgContent)) {
        for (const part of msgContent) {
          if (part && typeof part === 'object' && typeof part.text === 'string' && part.text.length > 0) {
            textParts.push(part.text);
          }
        }
      }
      const message = choice?.message;
      if (typeof message?.reasoning_content === 'string' && message.reasoning_content.length > 0) {
        textParts.push(message.reasoning_content);
      }
      for (const value of [message?.reasoning, message?.reasoning_details]) {
        if (typeof value === 'string' && value.length > 0) textParts.push(value);
        else if (Array.isArray(value)) {
          for (const item of value) {
            if (typeof item === 'string' && item.length > 0) textParts.push(item);
            else if (item && typeof item === 'object' && typeof item.text === 'string' && item.text.length > 0) textParts.push(item.text);
          }
        } else if (value && typeof value === 'object' && typeof value.text === 'string' && value.text.length > 0) {
          textParts.push(value.text);
        }
      }
      if (typeof message?.refusal === 'string' && message.refusal.length > 0) textParts.push(message.refusal);
      if (Array.isArray(message?.annotations)) {
        for (const annotation of message.annotations) {
          if (!annotation || typeof annotation !== 'object') continue;
          if (typeof annotation.text === 'string' && annotation.text.length > 0) textParts.push(annotation.text);
          if (typeof annotation.content === 'string' && annotation.content.length > 0) textParts.push(annotation.content);
        }
      }
      const inspectCall = call => {
        if (!call || typeof call !== 'object') return;
        if (typeof call.id === 'string' && call.id.length > 0) textParts.push(call.id);
        if (typeof call.name === 'string' && call.name.length > 0) textParts.push(call.name);
        if (typeof call.arguments === 'string' && call.arguments.length > 0) textParts.push(call.arguments);
      };
      inspectCall(message?.function_call);
      if (Array.isArray(message?.tool_calls)) {
        for (const call of message.tool_calls) inspectCall(call?.function);
      }
    }
  }
  const combined = textParts.join('\n');
  if (combined) packets.unshift({ modality: 'text', refKind: 'inline', inlineData: combined });
  if (packets.length > 64) throw Object.assign(new RangeError('Final result exceeds 64 modality packets including text.'), { status: 400 });
  return packets;
}

const INLINE_CHAT_RESPONSE_KEYS = new Set(['id', 'object', 'created', 'model', 'choices', 'usage']);
const INLINE_CHAT_CHOICE_KEYS = new Set(['index', 'message', 'finish_reason']);
const INLINE_CHAT_MESSAGE_KEYS = new Set(['role', 'content', 'reasoning_content']);
const INLINE_CONTENT_KEYS = new Set(['content', 'text', 'id', 'object', 'model', 'created', 'usage', 'role', 'type', 'finish_reason']);
const INLINE_TEXT_KEYS = new Set(['text', 'id', 'object', 'model', 'created', 'usage', 'role', 'type', 'finish_reason']);

function hasOnlyKeys(value, allowed) {
  return Boolean(value) && typeof value === 'object' && !Array.isArray(value)
    && Object.keys(value).every(key => allowed.has(key));
}

/**
 * Apply a stream_end packet redaction verdict to the final result object.
 * Same fail-closed shape contract as `applyOutputRedaction`: known shapes must
 * match their strict field allowlists (sibling string fields could carry the
 * flagged text unrewritten), content and text are rewritten together when
 * both exist, and unknown shapes return `null` unless a bounded scan proves
 * there is no string content anywhere.
 */
export function applyInlineResultRedaction(result, verdict) {
  const replacement = typeof verdict?.redactedPayload === 'string'
    ? verdict.redactedPayload
    : JSON.stringify(verdict?.redactedPayload ?? '[REDACTED]');
  if (typeof result === 'string') return replacement;
  if (!result || typeof result !== 'object') return result;
  if (Array.isArray(result.content)) {
    if (!hasOnlyKeys(result, INLINE_CONTENT_KEYS)) return null;
    if (Object.hasOwn(result, 'text') && typeof result.text !== 'string') return null;
    let nextContent;
    if (Array.isArray(verdict?.redactions) && verdict.redactions.length > 0) {
      nextContent = result.content.map(item => (item && typeof item === 'object' ? { ...item } : item));
      for (const entry of verdict.redactions) {
        if (entry.index >= 0 && entry.index < nextContent.length) {
          nextContent[entry.index] = { type: 'text', text: entry.replacementText };
        }
      }
    } else {
      nextContent = [{ type: 'text', text: replacement }];
    }
    return {
      ...result,
      content: nextContent,
      ...(typeof result.text === 'string' ? { text: replacement } : {}),
    };
  }
  if (Array.isArray(result.choices)) {
    if (!hasOnlyKeys(result, INLINE_CHAT_RESPONSE_KEYS)) return null;
    for (const choice of result.choices) {
      const message = choice && typeof choice === 'object' ? choice.message : null;
      if (!message || typeof message !== 'object'
          || !hasOnlyKeys(choice, INLINE_CHAT_CHOICE_KEYS)
          || !hasOnlyKeys(message, INLINE_CHAT_MESSAGE_KEYS)
          || Array.isArray(message.tool_calls)
          || (message.function_call && typeof message.function_call === 'object')) {
        return null;
      }
    }
    return {
      ...result,
      choices: result.choices.map(c => {
        if (!c?.message) return c;
        const hasContent = typeof c.message.content === 'string';
        const hasReasoning = typeof c.message.reasoning_content === 'string';
        const message = { ...c.message };
        if (hasContent && hasReasoning) {
          message.content = '[REDACTED]';
          message.reasoning_content = '[REDACTED]';
        } else if (hasReasoning) {
          message.reasoning_content = '[REDACTED]';
        } else {
          message.content = replacement;
        }
        return { ...c, message };
      }),
    };
  }
  if (typeof result.text === 'string') {
    if (!hasOnlyKeys(result, INLINE_TEXT_KEYS)) return null;
    return { ...result, text: replacement };
  }
  // Unknown shape: no string content anywhere (and no scan limit) means nothing
  // in the result can hold the flagged text; anything else fails closed.
  if (!carriesAnyStringValue(result)) {
    return { ...result, text: replacement, content: [{ type: 'text', text: replacement }] };
  }
  return null;
}
