// SPDX-License-Identifier: AGPL-3.0-only
// Out-of-process Cordis 4 extension plugin (order: 10) for deterministic secret, PII, and regex fencing.
import {
  CONTENT_INSPECT_V2_PROTOCOL_VERSION,
  OrderedStreamEvents,
  DEFAULT_FENCE_CONFIG,
  applyOutputRedaction,
  buildContentInspectRequest,
  extractOpenAiModalityPackets,
  validateConsolePanelDecl,
  validateContentInspectVerdict,
  validateFenceConfig,
  isValidatedFenceConfig,
} from '@aegis/shared';
import { contract } from './contract.mjs';
import { createRuleFenceClient } from './service-manager.mjs';

export { contract } from './contract.mjs';
export { createRuleFenceClient } from './service-manager.mjs';

export const name = 'plugin-rule-fence';
const MAX_RECENT_EVENTS = 12;
const REASONING_OVERLAP_CHARS = 256;
const STREAM_HOLDBACK_CHARS = 160;
const STREAM_OVERLAP_CHARS = 512;
const STREAM_INSPECT_STEP_CHARS = 32;
const STREAM_MAX_PENDING_BYTES = 256 * 1024;
const MAX_ACTIVE_STREAMS = 1024;
// Bounded re-inspection of in-place redaction rewrites: a replacement payload
// can itself form new matches with the surrounding buffer, so each rewrite is
// re-inspected before release; a chain that never stabilizes fails closed.
const MAX_INPLACE_REDACT_ROUNDS = 3;

function resolveHoldbackChars(config) {
  const raw = config?.streaming?.holdbackChars;
  if (raw === null || raw === undefined || raw === '' || typeof raw === 'boolean') return STREAM_HOLDBACK_CHARS;
  const parsed = Number(raw);
  return Number.isFinite(parsed) ? Math.max(0, Math.min(2048, Math.trunc(parsed))) : STREAM_HOLDBACK_CHARS;
}

function isHighSurrogate(code) {
  return code >= 0xd800 && code <= 0xdbff;
}

function isLowSurrogate(code) {
  return code >= 0xdc00 && code <= 0xdfff;
}

function safeUtf16Boundary(text, desiredIndex) {
  if (desiredIndex <= 0) return 0;
  if (desiredIndex >= text.length) return text.length;
  if (isHighSurrogate(text.charCodeAt(desiredIndex - 1))) {
    return desiredIndex - 1;
  }
  return desiredIndex;
}

function safeOverlapSlice(text, maxChars) {
  if (!text || maxChars <= 0) return '';
  if (text.length <= maxChars) {
    return isLowSurrogate(text.charCodeAt(0)) ? text.slice(1) : text;
  }
  let start = text.length - maxChars;
  if (isLowSurrogate(text.charCodeAt(start)) && start + 1 <= text.length) {
    start += 1;
  }
  return text.slice(start);
}

function safeCommonPrefixLen(a, b) {
  let lcp = 0;
  const maxLcp = Math.min(a.length, b.length);
  while (lcp < maxLcp && a.charCodeAt(lcp) === b.charCodeAt(lcp)) {
    lcp += 1;
  }
  if (lcp > 0 && isHighSurrogate(a.charCodeAt(lcp - 1))) {
    lcp -= 1;
  }
  return lcp;
}

function ensureWellFormedUtf16(text) {
  if (typeof text !== 'string' || !text) return '';
  if (typeof text.isWellFormed === 'function' && text.isWellFormed()) return text;
  if (typeof text.toWellFormed === 'function') return text.toWellFormed();
  return text;
}

function verdictRank(verdict) {
  if (!verdict || typeof verdict !== 'object') return 0;
  switch (verdict.decision) {
    case 'block': return 4;
    case 'redact': return 3;
    case 'escalate': return 2;
    case 'allow': return 1;
    default: return 0;
  }
}

function pickHigherVerdict(a, b) {
  const ra = verdictRank(a);
  const rb = verdictRank(b);
  if (rb > ra) return b;
  if (ra > rb) return a;
  return b || a || null;
}

function recordRedactedSpan(state, start, end) {
  if (end <= start) return;
  const next = [...state.redactedSpans, [start, end]];
  next.sort((x, y) => (x[0] - y[0]) || (x[1] - y[1]));
  const merged = [next[0]];
  for (let i = 1; i < next.length; i += 1) {
    const cur = next[i];
    const last = merged[merged.length - 1];
    if (cur[0] <= last[1]) {
      last[1] = Math.max(last[1], cur[1]);
    } else {
      merged.push(cur);
    }
  }
  state.redactedSpans = merged;
}

function recordInPlaceRedaction(state, oldPending, newPending) {
  const modStart = safeCommonPrefixLen(oldPending, newPending);
  let oldTailIdx = oldPending.length;
  let newTailIdx = newPending.length;
  while (
    oldTailIdx > modStart
    && newTailIdx > modStart
    && oldPending.charCodeAt(oldTailIdx - 1) === newPending.charCodeAt(newTailIdx - 1)
  ) {
    oldTailIdx -= 1;
    newTailIdx -= 1;
  }
  if (oldTailIdx < oldPending.length && isLowSurrogate(oldPending.charCodeAt(oldTailIdx))) {
    oldTailIdx += 1;
    newTailIdx += 1;
  }
  const delta = newPending.length - oldPending.length;
  const shifted = [];
  for (const [s, e] of state.redactedSpans) {
    if (e <= modStart) {
      shifted.push([s, e]);
    } else if (s >= oldTailIdx) {
      const ns = Math.max(0, s + delta);
      const ne = Math.max(ns, e + delta);
      if (ne > ns) shifted.push([ns, ne]);
    } else {
      if (s < modStart) shifted.push([s, modStart]);
      if (e > oldTailIdx) {
        const ns = Math.max(0, oldTailIdx + delta);
        const ne = Math.max(ns, e + delta);
        if (ne > ns) shifted.push([ns, ne]);
      }
    }
  }
  state.redactedSpans = shifted;
  if (newTailIdx > modStart) {
    recordRedactedSpan(state, modStart, newTailIdx);
  } else {
    state.pendingRedactedFlag = true;
  }
}

function consumeRedactedPrefix(state, cut) {
  const hadRedacted = state.pendingRedactedFlag || state.redactedSpans.some(([s, e]) => s < cut && e > 0);
  state.pendingRedactedFlag = false;
  const next = [];
  for (const [s, e] of state.redactedSpans) {
    const ns = Math.max(0, s - cut);
    const ne = e - cut;
    if (ne > 0) next.push([ns, ne]);
  }
  state.redactedSpans = next;
  return hadRedacted;
}

function consumeAllRedacted(state) {
  const hadRedacted = state.pendingRedactedFlag || state.redactedSpans.length > 0;
  state.pendingRedactedFlag = false;
  state.redactedSpans = [];
  return hadRedacted;
}

function hasMediaPackets(value) {
  return Array.isArray(value?.modalityPackets)
    && value.modalityPackets.some(packet => packet && ['image', 'audio', 'video', 'document'].includes(packet.modality));
}

function hasMediaMessages(value) {
  return Array.isArray(value?.messages)
    && value.messages.some(message => Array.isArray(message?.content)
      && message.content.some(part => part && ['image', 'image_url', 'input_audio', 'audio', 'video', 'video_url', 'file', 'document'].includes(part.type)));
}

function extractTextFromInput(input) {
  const parts = [];
  const seen = new Set();
  const push = raw => {
    if (typeof raw !== 'string') return;
    if (!raw.trim() || seen.has(raw)) return;
    seen.add(raw);
    parts.push(raw);
  };

  if (typeof input?.text === 'string') {
    push(input.text);
  }
  if (Array.isArray(input?.modalityPackets)) {
    for (const pkt of input.modalityPackets) {
      if (pkt && typeof pkt === 'object' && pkt.modality === 'text' && typeof pkt.inlineData === 'string') {
        push(pkt.inlineData);
      }
    }
  }
  const payload = input?.payload;
  if (typeof payload === 'string') {
    push(payload);
  } else if (payload && typeof payload === 'object') {
    if (typeof payload.text === 'string') push(payload.text);
    if (Array.isArray(payload.messages)) {
      const extracted = extractOpenAiModalityPackets(payload.messages);
      if (extracted.text) push(extracted.text);
    }
    if (parts.length === 0 && !hasMediaPackets(input) && !hasMediaPackets(payload) && !hasMediaMessages(payload)) {
      try { push(JSON.stringify(payload)); } catch {}
    }
  }
  return parts.join('\n');
}

function extractToolCallStrings(obj) {
  if (!obj || typeof obj !== 'object') return [];
  const out = [];
  if (Array.isArray(obj.tool_calls)) {
    for (const tc of obj.tool_calls) {
      const fn = tc?.function;
      if (!fn || typeof fn !== 'object') continue;
      if (typeof fn.name === 'string' && fn.name.length) out.push(fn.name);
      if (typeof fn.arguments === 'string' && fn.arguments.length) {
        out.push(fn.arguments);
      } else if (fn.arguments && typeof fn.arguments === 'object') {
        try { out.push(JSON.stringify(fn.arguments)); } catch {}
      }
    }
  }
  if (obj.function_call && typeof obj.function_call === 'object') {
    const fc = obj.function_call;
    if (typeof fc.name === 'string' && fc.name.length) out.push(fc.name);
    if (typeof fc.arguments === 'string' && fc.arguments.length) {
      out.push(fc.arguments);
    } else if (fc.arguments && typeof fc.arguments === 'object') {
      try { out.push(JSON.stringify(fc.arguments)); } catch {}
    }
  }
  return out;
}

function extractExplicitText(value) {
  if (typeof value === 'string') return value;
  if (!value || typeof value !== 'object') return '';
  const parts = [];
  if (typeof value.text === 'string' && value.text.length) parts.push(value.text);
  if (Array.isArray(value.choices)) {
    for (const c of value.choices) {
      const msg = c?.message;
      if (msg && typeof msg === 'object') {
        if (typeof msg.reasoning_content === 'string' && msg.reasoning_content.length) {
          parts.push(msg.reasoning_content);
        }
        if (typeof msg.content === 'string' && msg.content.length) {
          parts.push(msg.content);
          parts.push(...extractToolCallStrings(msg));
        } else {
          const inner = extractExplicitText(msg);
          if (inner) parts.push(inner);
        }
      }
    }
  }
  if (Array.isArray(value.content)) {
    for (const p of value.content) {
      if (p && typeof p === 'object' && (p.type === 'text' || p.type === 'input_text' || p.type === 'output_text') && typeof p.text === 'string' && p.text.length) {
        parts.push(p.text);
      }
    }
  }
  parts.push(...extractToolCallStrings(value));
  return parts.filter(Boolean).join('\n');
}

function codePointLength(text) {
  let count = 0;
  for (const _ of text) count += 1;
  return count;
}

function codePointTail(text, maxChars) {
  const chars = Array.from(text);
  return chars.slice(-maxChars).join('').toWellFormed();
}

function lookaheadSnapshot(pendingText) {
  const text = typeof pendingText === 'string' ? pendingText : '';
  return text.length > 2048 ? text.slice(-2048).toWellFormed() : text;
}

function extractTextFromOutputAndPackets(output) {
  const parts = [];
  const seen = new Set();
  const push = raw => {
    if (typeof raw !== 'string') return;
    if (!raw.length || seen.has(raw)) return;
    seen.add(raw);
    parts.push(raw);
  };

  const response = output && typeof output === 'object' && Object.hasOwn(output, 'response')
    ? output.response
    : output;

  const explicit = extractExplicitText(response);
  if (explicit) {
    push(explicit);
  }
  if (response && typeof response === 'object' && Array.isArray(response.messages)) {
    const extracted = extractOpenAiModalityPackets(response.messages);
    if (extracted.text) push(extracted.text);
  }

  const packetLists = [
    Array.isArray(output?.modalityPackets) ? output.modalityPackets : null,
    response && typeof response === 'object' && Array.isArray(response.modalityPackets) ? response.modalityPackets : null,
  ];
  for (const list of packetLists) {
    if (!list) continue;
    for (const pkt of list) {
      if (
        pkt
        && typeof pkt === 'object'
        && pkt.modality === 'text'
        && (!pkt.refKind || pkt.refKind === 'inline')
        && typeof pkt.inlineData === 'string'
      ) {
        push(pkt.inlineData);
      }
    }
  }

  if (
    response
    && typeof response === 'object'
    && !explicit
    && typeof response.text !== 'string'
    && !Array.isArray(response.choices)
    && !Array.isArray(response.content)
    && !Array.isArray(response.messages)
    && !hasMediaPackets(output)
    && !hasMediaPackets(response)
  ) {
    try {
      const serialized = JSON.stringify(response);
      if (serialized && serialized !== '{}' && serialized !== '[]') push(serialized);
    } catch {}
  }

  return parts.join('\n');
}

function rewriteInlineTextPackets(packets, redactedText) {
  if (!Array.isArray(packets) || typeof redactedText !== 'string') return null;
  let replacedText = false;
  const next = [];
  for (const pkt of packets) {
    if (pkt && typeof pkt === 'object' && pkt.modality === 'text' && (!pkt.refKind || pkt.refKind === 'inline')) {
      if (!replacedText) {
        next.push({ ...pkt, inlineData: redactedText });
        replacedText = true;
      }
    } else {
      next.push(pkt);
    }
  }
  return replacedText ? next : null;
}

function isNonTextStreamChunk(output) {
  return Boolean(
    output
    && typeof output === 'object'
    && typeof output.type === 'string'
    && output.type !== 'text'
    && output.type !== 'delta',
  );
}

export async function apply(ctx, cfg = {}) {
  const inspectSlot = ctx.get('content:inspect@1');
  const streamSlot = ctx.get('content:stream@1');
  const panelSlot = ctx.get('console:panel@1');

  const activeStreams = new Map();
  const client = cfg.client || createRuleFenceClient({
    baseUrl: cfg.engineBaseUrl || null,
    pythonPath: cfg.pythonPath,
    spawnService: cfg.spawnService ?? !cfg.engineBaseUrl,
    timeoutMs: cfg.timeoutMs,
    serviceToken: cfg.serviceToken || null,
    inspectTransport: cfg.inspectTransport || null,
    maxWorkerRssBytes: cfg.maxWorkerRssBytes,
    rssCheckIntervalMs: cfg.rssCheckIntervalMs,
    poolSize: cfg.workerPoolSize,
  });

  ctx.effect(() => async () => {
    for (const streamId of [...activeStreams.keys()]) {
      cleanupStream(streamId);
    }
    if (typeof cfg.onRegisterRegexValidator === 'function') {
      try { cfg.onRegisterRegexValidator(null); } catch {}
    }
    if (typeof cfg.onRegisterMetricsProvider === 'function') {
      try { cfg.onRegisterMetricsProvider(null); } catch {}
    }
    if (!cfg.client && typeof client.close === 'function') {
      await client.close();
    }
  }, 'rule-fence:close');

  if (typeof cfg.onRegisterRegexValidator === 'function') {
    cfg.onRegisterRegexValidator((patterns, opts) => client.validateRegexes(patterns, opts));
  }
  if (typeof cfg.onRegisterMetricsProvider === 'function' && typeof client.getMetrics === 'function') {
    cfg.onRegisterMetricsProvider(() => client.getMetrics());
  }

  const stats = {
    inspectedInput: 0,
    inspectedOutput: 0,
    inspectedStream: 0,
    blocked: 0,
    redacted: 0,
    failClosed: 0,
    recentEvents: [],
  };

  const validatedInlineCache = new WeakMap();

  function createEmptyStreamState(signal, onAbort, { startedDisabled = false } = {}) {
    return {
      overlapTail: '',
      reasoningTail: '',
      pendingText: '',
      events: new OrderedStreamEvents(),
      redactedSpans: [],
      pendingRedactedFlag: false,
      anyRedacted: false,
      uninspectedChars: 0,
      lastNonAllowVerdict: null,
      aborted: false,
      startedDisabled: Boolean(startedDisabled),
      signal: signal || null,
      onAbort: onAbort || null,
    };
  }

  function resetStreamBuffer(entry, { startedDisabled = false } = {}) {
    entry.overlapTail = '';
    entry.reasoningTail = '';
    entry.pendingText = '';
    entry.events.clear();
    entry.redactedSpans = [];
    entry.pendingRedactedFlag = false;
    entry.anyRedacted = false;
    entry.uninspectedChars = 0;
    entry.lastNonAllowVerdict = null;
    entry.startedDisabled = Boolean(startedDisabled);
  }

  function cleanupStream(streamId) {
    if (!streamId) return null;
    const entry = activeStreams.get(streamId);
    if (!entry) return null;
    activeStreams.delete(streamId);
    if (entry.signal && entry.onAbort) {
      try { entry.signal.removeEventListener('abort', entry.onAbort); } catch {}
    }
    return entry;
  }

  function ensureStreamState(streamId, signal, { startedDisabled = false } = {}) {
    if (!streamId) return createEmptyStreamState(null, null, { startedDisabled });
    let entry = activeStreams.get(streamId);
    if (entry) return entry;
    while (activeStreams.size >= MAX_ACTIVE_STREAMS) {
      const oldestKey = activeStreams.keys().next().value;
      cleanupStream(oldestKey);
    }
    const onAbort = () => {
      const removed = cleanupStream(streamId);
      if (removed) removed.aborted = true;
    };
    entry = createEmptyStreamState(signal, onAbort, { startedDisabled });
    activeStreams.set(streamId, entry);
    if (signal) {
      if (signal.aborted) {
        cleanupStream(streamId);
      } else {
        signal.addEventListener('abort', onAbort, { once: true });
      }
    }
    return entry;
  }

  function ensureValidatedConfig(raw, { cacheable = false } = {}) {
    if (isValidatedFenceConfig(raw)) return raw;
    if (cacheable && raw && typeof raw === 'object') {
      const cached = validatedInlineCache.get(raw);
      if (cached) return cached;
      const validated = validateFenceConfig(raw);
      validatedInlineCache.set(raw, validated);
      return validated;
    }
    return validateFenceConfig(raw);
  }

  function resolveConfig() {
    try {
      if (cfg.preferInlineConfig && cfg.inlineConfig) {
        return { config: ensureValidatedConfig(cfg.inlineConfig, { cacheable: true }), error: null };
      }
      const stored = typeof cfg.readStoredConfig === 'function' ? cfg.readStoredConfig() : null;
      if (stored) {
        return { config: ensureValidatedConfig(stored), error: null };
      }
      if (cfg.inlineConfig) {
        return { config: ensureValidatedConfig(cfg.inlineConfig, { cacheable: true }), error: null };
      }
      return { config: DEFAULT_FENCE_CONFIG, error: null };
    } catch (error) {
      return { config: null, error };
    }
  }

  function buildConfigErrorVerdict(stage, requestId, error) {
    return validateContentInspectVerdict({
      protocolVersion: CONTENT_INSPECT_V2_PROTOCOL_VERSION,
      decision: 'block',
      categories: ['fence.config_error'],
      ruleId: 'FENCE-CONFIG-ERROR',
      failClosed: true,
      reason: `Invalid rule-fence configuration (fail-closed): ${error?.message || 'configuration load failed'}.`,
      ...(requestId ? { requestId } : {}),
    }, { stage });
  }

  function recordVerdict(stage, route, verdict) {
    if (stage === 'input') stats.inspectedInput += 1;
    else if (stage === 'stream_chunk' || stage === 'stream_end' || stage === 'stream_start') stats.inspectedStream += 1;
    else stats.inspectedOutput += 1;

    if (verdict.failClosed) stats.failClosed += 1;
    if (verdict.decision === 'block') stats.blocked += 1;
    else if (verdict.decision === 'redact') stats.redacted += 1;

    if (verdict.decision !== 'allow') {
      stats.recentEvents.unshift({
        time: new Date().toISOString().slice(11, 19),
        route: String(route || 'default').slice(0, 48),
        stage,
        decision: verdict.decision,
        ruleId: verdict.ruleId || 'FENCE-HIT',
      });
      if (stats.recentEvents.length > MAX_RECENT_EVENTS) {
        stats.recentEvents.length = MAX_RECENT_EVENTS;
      }
    }
  }

  function maybeRecordInjection(verdict, stage, requestObj, alertContext) {
    if (!cfg.recordInjection || verdict.failClosed) return;
    if (verdict.ruleId !== 'FENCE-PROMPT-INJECTION' && !verdict.categories?.includes('prompt.injection')) return;
    cfg.recordInjection({
      ...alertContext,
      requestId: requestObj.requestId,
      route: requestObj.route,
      rule: 'prompt.injection',
      action: verdict.decision,
      stage,
      source: stage === 'input' ? 'input' : 'output',
    });
  }

  function streamLimit(config) {
    const payloadLimit = Number.isInteger(config.maxPayloadChars) ? config.maxPayloadChars : STREAM_MAX_PENDING_BYTES;
    return Math.min(STREAM_MAX_PENDING_BYTES, Math.max(1024, payloadLimit) - STREAM_OVERLAP_CHARS);
  }

  function failStream(meta, ruleId, reason) {
    cleanupStream(meta.streamId || meta.requestId);
    const verdict = validateContentInspectVerdict({
      protocolVersion: CONTENT_INSPECT_V2_PROTOCOL_VERSION,
      decision: 'block', categories: ['fence.fail_closed'], failClosed: true,
      ruleId, reason, ...(meta.requestId ? { requestId: meta.requestId } : {}),
    }, { stage: meta.phase || 'stream_chunk' });
    return { blocked: true, code: 'FENCE_FAIL_CLOSED', rule: ruleId, reason, verdict };
  }

  async function inspectPendingBuffer(state, stage, meta, config, streamId) {
    const safeOverlap = ensureWellFormedUtf16(state.overlapTail);
    // The overlap is already-released text and never changes during in-place
    // rewrites; re-inspection rounds only rewrite the pending region after it.
    state.overlapTail = safeOverlap;
    let inPlaceRedactions = 0;
    for (;;) {
      // Release the exact text we inspect. Keep a trailing high surrogate until
      // the next text chunk can complete it; finalization normalizes lone halves.
      let inspectablePending = state.pendingText;
      let deferredTail = '';
      if (
        stage === 'stream_chunk'
        && inspectablePending.length > 0
        && isHighSurrogate(inspectablePending.charCodeAt(inspectablePending.length - 1))
      ) {
        deferredTail = inspectablePending.slice(-1);
        inspectablePending = inspectablePending.slice(0, -1);
      }
      const safePending = ensureWellFormedUtf16(inspectablePending);
      state.pendingText = safePending + deferredTail;
      const windowText = safeOverlap + safePending;
      if (!windowText) {
        state.uninspectedChars = 0;
        return { blocked: false, verdict: null };
      }

      const req = buildContentInspectRequest({
        protocolVersion: CONTENT_INSPECT_V2_PROTOCOL_VERSION,
        stage,
        requestId: meta.requestId,
        streamId: meta.streamId,
        seq: meta.seq ?? 0,
        route: meta.route || 'default',
        payload: { text: windowText },
        modalityPackets: [{ modality: 'text', refKind: 'inline', inlineData: windowText }],
      });
      const { verdict } = await client.inspect(req, config, { signal: meta.signal });
      if (meta.signal?.aborted || state.aborted || (stage !== 'stream_end' && activeStreams.get(streamId) !== state)) {
        return failStream(meta, 'FENCE-STREAM-STATE', 'Stream is not active.');
      }
      recordVerdict(stage, req.route, verdict);
      maybeRecordInjection(verdict, stage, req, meta.alertContext);
      state.uninspectedChars = 0;

      if (verdict.decision === 'allow') {
        return { blocked: false, verdict };
      }

      if (verdict.decision === 'redact' && typeof verdict.redactedPayload === 'string') {
        const safeRedacted = ensureWellFormedUtf16(verdict.redactedPayload);
        const lcp = safeCommonPrefixLen(safeOverlap, safeRedacted);
        if (lcp < safeOverlap.length) {
          // Match crossed back into already-released overlapTail (> holdbackChars); fail closed.
          cleanupStream(streamId);
          const blockVerdict = validateContentInspectVerdict({
            protocolVersion: CONTENT_INSPECT_V2_PROTOCOL_VERSION,
            decision: 'block',
            categories: verdict.categories?.length ? [...verdict.categories] : ['fence.fail_closed'],
            ruleId: verdict.ruleId || 'FENCE-STREAM-OVERLAP-BLOCK',
            score: verdict.score ?? 0.95,
            failClosed: true,
            reason: `Sensitive match crossed already-released stream holdback boundary (${verdict.ruleId || 'policy'}); blocking fail-closed.`,
            ...(meta.requestId ? { requestId: meta.requestId } : {}),
          }, { stage });
          recordVerdict(stage, req.route, blockVerdict);
          return {
            blocked: true,
            code: 'FENCE_FAIL_CLOSED',
            rule: blockVerdict.ruleId,
            reason: blockVerdict.reason,
            verdict: blockVerdict,
          };
        }
        const nextPending = safeRedacted.slice(safeOverlap.length) + deferredTail;
        if (Buffer.byteLength(nextPending, 'utf8') + state.events.bytes > streamLimit(config)) {
          return failStream(meta, 'FENCE-STREAM-MAX-PENDING', 'Stream holdback buffer exceeded its configured limit.');
        }
        state.events.remap(state.pendingText, nextPending);
        recordInPlaceRedaction(state, state.pendingText, nextPending);
        state.pendingText = nextPending;
        state.anyRedacted = true;
        state.lastNonAllowVerdict = pickHigherVerdict(state.lastNonAllowVerdict, verdict);
        inPlaceRedactions += 1;
        if (inPlaceRedactions >= MAX_INPLACE_REDACT_ROUNDS) {
          // The replacement keeps producing non-allow verdicts (e.g. a rule
          // whose replacement re-triggers itself). Fail closed instead of
          // looping forever or releasing an unbounded rewrite chain.
          cleanupStream(streamId);
          const loopVerdict = validateContentInspectVerdict({
            protocolVersion: CONTENT_INSPECT_V2_PROTOCOL_VERSION,
            decision: 'block',
            categories: ['fence.redact_loop'],
            ruleId: 'FENCE-STREAM-REDACT-LOOP',
            failClosed: true,
            reason: `In-place stream redaction did not stabilize within ${MAX_INPLACE_REDACT_ROUNDS} rewrites; failing closed.`,
            ...(meta.requestId ? { requestId: meta.requestId } : {}),
          }, { stage });
          recordVerdict(stage, req.route, loopVerdict);
          return {
            blocked: true,
            code: 'FENCE_FAIL_CLOSED',
            rule: loopVerdict.ruleId,
            reason: loopVerdict.reason,
            verdict: loopVerdict,
          };
        }
        // The replacement text can form new matches with the surrounding
        // buffer (replacement + adjacent pending text); re-inspect the
        // rewritten window before any of it is released.
        continue;
      }

      cleanupStream(streamId);
      return {
        blocked: true,
        code: verdict.failClosed ? 'FENCE_FAIL_CLOSED' : 'FENCE_STREAM_BLOCKED',
        rule: verdict.ruleId || 'FENCE-STREAM-BLOCKED',
        reason: verdict.reason || 'Stream output blocked by offline deterministic rule fence.',
        verdict,
      };
    }
  }

  if (cfg.eagerStart === true) {
    await client.ensureRunning();
  }

  if (inspectSlot) {
    // Runs strictly BEFORE llm-guard (order: 50)
    inspectSlot.hook('before', async input => {
      if (input.skipInput === true) return input;
      const { config, error: configError } = resolveConfig();
      if (configError || !config) {
        const verdict = buildConfigErrorVerdict('input', input.requestId, configError);
        recordVerdict('input', input.route || 'default', verdict);
        return {
          ...input,
          blocked: true,
          code: 'FENCE_FAIL_CLOSED',
          rule: verdict.ruleId,
          reason: verdict.reason,
          verdict,
        };
      }
      if (!config.enabled) return input;

      const text = ensureWellFormedUtf16(extractTextFromInput(input));
      const req = buildContentInspectRequest({
        protocolVersion: CONTENT_INSPECT_V2_PROTOCOL_VERSION,
        stage: 'input',
        requestId: input.requestId,
        route: input.route || 'default',
        model: input.model || null,
        payload: { text },
        modalityPackets: text ? [{ modality: 'text', refKind: 'inline', inlineData: text }] : [],
      });
      const { verdict } = await client.inspect(req, config, { signal: input.signal });
      recordVerdict('input', req.route, verdict);
      maybeRecordInjection(verdict, 'input', req, input.alertContext);

      if (verdict.decision === 'allow') return input;
      return {
        ...input,
        blocked: true,
        code: verdict.failClosed ? 'FENCE_FAIL_CLOSED' : 'FENCE_INPUT_BLOCKED',
        rule: verdict.ruleId || 'FENCE-INPUT-BLOCKED',
        reason: verdict.reason || 'Prompt blocked by offline deterministic rule fence.',
        verdict,
      };
    }, { order: 10 });

    inspectSlot.hook('after', async (output, input) => {
      if (output?.blocked === true || output?.streamHandled === true || input.skipOutput === true) return output;
      const { config, error: configError } = resolveConfig();
      if (configError || !config) {
        const verdict = buildConfigErrorVerdict('output', input.requestId, configError);
        recordVerdict('output', input.route || 'default', verdict);
        return {
          blocked: true,
          code: 'FENCE_FAIL_CLOSED',
          rule: verdict.ruleId,
          reason: verdict.reason,
          verdict,
        };
      }
      if (!config.enabled) return output;

      const text = ensureWellFormedUtf16(extractTextFromOutputAndPackets(output));
      if (!text) return output;

      const req = buildContentInspectRequest({
        protocolVersion: CONTENT_INSPECT_V2_PROTOCOL_VERSION,
        stage: 'output',
        requestId: input.requestId,
        route: input.route || 'default',
        model: input.model || null,
        payload: { text },
        modalityPackets: [{ modality: 'text', refKind: 'inline', inlineData: text }],
      });
      const { verdict } = await client.inspect(req, config, { signal: input.signal });
      recordVerdict('output', req.route, verdict);
      maybeRecordInjection(verdict, 'output', req, input.alertContext);

      if (verdict.decision === 'allow') return output;
      if (verdict.decision === 'redact') {
        // modalityPackets are rewritten by the fence separately; keep them out
        // of the shared shape allowlist and reattach the rewritten list after.
        const rawResponse = output?.response ?? output;
        const packetCarrier = rawResponse && typeof rawResponse === 'object' && !Array.isArray(rawResponse)
          ? rawResponse.modalityPackets : undefined;
        let responseForRedaction = rawResponse;
        if (packetCarrier !== undefined) {
          const { modalityPackets, ...rest } = rawResponse;
          responseForRedaction = rest;
        }
        let redactedResponse = applyOutputRedaction(responseForRedaction, verdict, { stage: 'output' });
        if (packetCarrier !== undefined && redactedResponse !== null) {
          const rewritten = rewriteInlineTextPackets(packetCarrier, verdict.redactedPayload);
          redactedResponse = { ...redactedResponse, modalityPackets: rewritten ?? packetCarrier };
        }
        if (redactedResponse === null) {
          // Fail-closed shape contract (2026-12-09 cyclic review follow-up):
          // the deliverable cannot be structurally rewritten, so appending a
          // redacted text field next to untouched original fields would pass
          // the flagged content through. Degrade to a block and do not carry
          // the raw deliverable on the blocked result.
          const { redactedPayload, redactions, ...blockVerdict } = verdict;
          return {
            blocked: true,
            code: 'FENCE_FAIL_CLOSED',
            rule: verdict.ruleId || 'FENCE-REDACT-UNSAFE-SHAPE',
            reason: 'Response shape cannot be structurally redacted; failing closed.',
            verdict: { ...blockVerdict, decision: 'block', ruleId: verdict.ruleId || 'FENCE-REDACT-UNSAFE-SHAPE' },
          };
        }
        const nextModalityPackets = rewriteInlineTextPackets(output?.modalityPackets, verdict.redactedPayload);
        if (redactedResponse && typeof redactedResponse === 'object') {
          const nextResponsePackets = rewriteInlineTextPackets(redactedResponse.modalityPackets, verdict.redactedPayload);
          if (nextResponsePackets) {
            redactedResponse = { ...redactedResponse, modalityPackets: nextResponsePackets };
          }
        }
        return {
          ...(output && typeof output === 'object' ? output : {}),
          ...(nextModalityPackets ? { modalityPackets: nextModalityPackets } : {}),
          response: redactedResponse,
          verdict,
          redacted: true,
        };
      }
      return {
        blocked: true,
        code: verdict.failClosed ? 'FENCE_FAIL_CLOSED' : 'FENCE_OUTPUT_BLOCKED',
        rule: verdict.ruleId || 'FENCE-OUTPUT-BLOCKED',
        reason: verdict.reason || 'Output blocked by offline deterministic rule fence.',
        verdict,
      };
    }, { order: 10 });
  }

  if (streamSlot) {
    streamSlot.hook('after', async (output, meta) => {
      const streamId = meta?.streamId || meta?.requestId || null;
      if (output?.blocked === true) {
        cleanupStream(streamId);
        return output;
      }

      if (meta?.phase === 'stream_start') {
        const { config, error: configError } = resolveConfig();
        if (configError || !config) {
          const verdict = buildConfigErrorVerdict('stream_start', meta.requestId, configError);
          recordVerdict('stream_start', meta.route || 'default', verdict);
          return {
            blocked: true,
            code: 'FENCE_FAIL_CLOSED',
            rule: verdict.ruleId,
            reason: verdict.reason,
            verdict,
          };
        }
        if (config.enabled) {
          if (!streamId || meta.signal?.aborted) return failStream(meta, 'FENCE-STREAM-STATE', 'Stream is not active.');
          cleanupStream(streamId);
          ensureStreamState(streamId, meta.signal, { startedDisabled: false });
        } else if (streamId && !meta.signal?.aborted) {
          cleanupStream(streamId);
          ensureStreamState(streamId, meta.signal, { startedDisabled: true });
        }
        return output;
      }

      if (meta?.phase !== 'stream_chunk' && meta?.phase !== 'stream_end') {
        return output;
      }

      const { config, error: configError } = resolveConfig();
      if (configError || !config) {
        cleanupStream(streamId);
        const verdict = buildConfigErrorVerdict(meta.phase, meta.requestId, configError);
        recordVerdict(meta.phase, meta.route || 'default', verdict);
        return {
          blocked: true,
          code: 'FENCE_FAIL_CLOSED',
          rule: verdict.ruleId,
          reason: verdict.reason,
          verdict,
        };
      }

      if (meta.phase === 'stream_end') {
        const existing = cleanupStream(streamId);
        if (!config.enabled) {
          if (existing && (existing.pendingText.length > 0 || existing.events.size > 0)) {
            const flushed = ensureWellFormedUtf16(existing.pendingText);
            const flushedRedacted = consumeAllRedacted(existing);
            return {
              ...(output && typeof output === 'object' ? output : {}),
              text: flushed,
              redacted: Boolean(flushedRedacted || existing.anyRedacted),
              heldBack: false,
              releaseChunks: existing.events.release(flushed, flushedRedacted),
              verdict: existing.lastNonAllowVerdict || null,
            };
          }
          return output;
        }
        if (!streamId || !existing || meta.signal?.aborted) {
          return failStream(meta, 'FENCE-STREAM-STATE', 'Stream is not active.');
        }
        existing.startedDisabled = false;
        const state = existing;

        if (typeof output?.text === 'string' && output.text.length > 0) {
          const prevLen = state.pendingText.length;
          state.pendingText += output.text;
          if (output.redacted === true) {
            recordRedactedSpan(state, prevLen, state.pendingText.length);
            state.anyRedacted = true;
          }
        }

        if (Buffer.byteLength(state.pendingText, 'utf8') + state.events.bytes > streamLimit(config)) {
          return failStream(meta, 'FENCE-STREAM-MAX-PENDING', 'Stream holdback buffer exceeded its configured limit.');
        }
        let flushVerdict = null;
        let flushedText = '';
        let flushedRedacted = false;
        let releaseChunks = [];
        if (state.pendingText.length > 0) {
          const flushGate = await inspectPendingBuffer(state, 'stream_end', meta, config, streamId);
          if (flushGate.blocked) return flushGate;
          if (meta.signal?.aborted || state.aborted) {
            return failStream(meta, 'FENCE-STREAM-STATE', 'Stream is not active.');
          }
          flushVerdict = flushGate.verdict;
          flushedText = state.pendingText;
          flushedRedacted = consumeAllRedacted(state);
          state.pendingText = '';
        }
        releaseChunks = state.events.release(flushedText, flushedRedacted);

        let resultVerdict = null;
        let resultRedacted = false;
        let redactedResult;
        if (output && typeof output === 'object' && output.result !== undefined) {
          const resultText = ensureWellFormedUtf16(extractExplicitText(output.result));
          if (resultText) {
            const req = buildContentInspectRequest({
              protocolVersion: CONTENT_INSPECT_V2_PROTOCOL_VERSION,
              stage: 'stream_end',
              requestId: meta.requestId,
              streamId: meta.streamId,
              seq: meta.seq ?? 0,
              route: meta.route || 'default',
              payload: { text: resultText },
              modalityPackets: [{ modality: 'text', refKind: 'inline', inlineData: resultText }],
            });
            const { verdict } = await client.inspect(req, config, { signal: meta.signal });
            if (meta.signal?.aborted || state.aborted) {
              return failStream(meta, 'FENCE-STREAM-STATE', 'Stream is not active.');
            }
            recordVerdict('stream_end', req.route, verdict);
            maybeRecordInjection(verdict, 'stream_end', req, meta.alertContext);
            resultVerdict = verdict;
            if (verdict.decision === 'block') {
              return {
                blocked: true,
                code: verdict.failClosed ? 'FENCE_FAIL_CLOSED' : 'FENCE_STREAM_BLOCKED',
                rule: verdict.ruleId || 'FENCE-STREAM-BLOCKED',
                reason: verdict.reason || 'Stream end blocked by offline deterministic rule fence.',
                verdict,
              };
            }
            if (verdict.decision === 'redact') {
              // Fail-closed shape contract: every redact decision (including
              // redactions-only verdicts without a redactedPayload string) must
              // rewrite the result; an unrewritable object is delivered as null
              // instead of keeping its original fields under a redact label.
              // Strings without a payload rewrite to the canonical placeholder.
              redactedResult = applyOutputRedaction(output.result, verdict, { stage: 'stream_end' });
              resultRedacted = true;
              state.anyRedacted = true;
            }
          }
        }

        const anyRedacted = Boolean(flushedRedacted || resultRedacted || state.anyRedacted);
        const finalVerdict = pickHigherVerdict(
          state.lastNonAllowVerdict,
          pickHigherVerdict(flushVerdict, resultVerdict),
        );
        return {
          ...(output && typeof output === 'object' ? output : {}),
          ...(redactedResult !== undefined ? { result: redactedResult } : {}),
          text: flushedText,
          redacted: anyRedacted,
          heldBack: false,
          releaseChunks,
          verdict: finalVerdict,
        };
      }

      // stream_chunk
      if (!config.enabled) {
        const existing = streamId ? activeStreams.get(streamId) : null;
        if (existing && (existing.pendingText.length > 0 || existing.events.size > 0)) {
          const flushed = ensureWellFormedUtf16(existing.pendingText);
          const flushedRedacted = consumeAllRedacted(existing);
          const flushedChunks = existing.events.release(flushed, flushedRedacted);
          const trailingChunks = isNonTextStreamChunk(output)
            ? [output]
            : (typeof output === 'string'
              ? (output.length > 0 ? [{ type: 'text', text: output }] : [])
              : (output && typeof output === 'object' && typeof output.text === 'string' && output.text.length > 0
                ? [output]
                : []));
          const releaseChunks = [...flushedChunks, ...trailingChunks];
          const anyRedacted = Boolean(
            flushedRedacted
            || existing.anyRedacted
            || (output && typeof output === 'object' && output.redacted === true),
          );
          const preservedVerdict = existing.lastNonAllowVerdict || null;
          resetStreamBuffer(existing, { startedDisabled: true });
          return {
            ...(output && typeof output === 'object' ? output : { type: 'text' }),
            text: '',
            ...(anyRedacted ? { redacted: true } : {}),
            heldBack: false,
            releaseChunks,
            verdict: preservedVerdict,
          };
        }
        if (existing && !existing.startedDisabled) {
          resetStreamBuffer(existing, { startedDisabled: true });
        }
        return output;
      }
      const state = streamId ? activeStreams.get(streamId) : null;
      if (!state || meta.signal?.aborted) {
        return failStream(meta, 'FENCE-STREAM-STATE', 'Stream is not active.');
      }
      if (state.startedDisabled) {
        state.startedDisabled = false;
      }
      const holdbackChars = resolveHoldbackChars(config);
      const streamMeta = holdbackChars > 0 ? { streamHoldbackAppliedChars: holdbackChars } : {};
      const maxPendingBytes = streamLimit(config);
      if (isNonTextStreamChunk(output)) {
        let mediaEvent = output;
        let mediaVerdict = null;
        let mediaRedacted = output.redacted === true;
        if (mediaRedacted) state.anyRedacted = true;
        const captionText = typeof output.text === 'string' && output.text.length > 0
          ? ensureWellFormedUtf16(output.text)
          : '';
        const reasoningEvent = output.type === 'reasoning';
        if (reasoningEvent && codePointLength(state.reasoningTail) + codePointLength(captionText) > 2000) {
          return failStream(meta, 'FENCE-STREAM-REASONING-OVERSIZED', 'Reasoning event exceeded the bounded inspection window.');
        }
        const reasoningContext = reasoningEvent && state.reasoningTail
          ? (state.reasoningTail + captionText).toWellFormed()
          : captionText;
        if (reasoningContext) {
          const req = buildContentInspectRequest({
            protocolVersion: CONTENT_INSPECT_V2_PROTOCOL_VERSION,
            stage: 'stream_chunk',
            requestId: meta.requestId,
            streamId: meta.streamId,
            seq: meta.seq ?? 0,
            route: meta.route || 'default',
            payload: { text: reasoningContext },
            modalityPackets: [{ modality: 'text', refKind: 'inline', inlineData: reasoningContext }],
          });
          const { verdict } = await client.inspect(req, config, { signal: meta.signal });
          recordVerdict('stream_chunk', req.route, verdict);
          maybeRecordInjection(verdict, 'stream_chunk', req, meta.alertContext);
          if (activeStreams.get(streamId) !== state || meta.signal?.aborted) {
            return failStream(meta, 'FENCE-STREAM-STATE', 'Stream is not active.');
          }
          mediaVerdict = verdict;
          if (verdict.decision === 'block') {
            cleanupStream(streamId);
            return {
              blocked: true,
              code: verdict.failClosed ? 'FENCE_FAIL_CLOSED' : 'FENCE_STREAM_BLOCKED',
              rule: verdict.ruleId || 'FENCE-STREAM-BLOCKED',
              reason: verdict.reason || 'Stream chunk blocked by offline deterministic rule fence.',
              verdict,
            };
          }
          if (verdict.decision === 'redact') {
            let redacted = typeof verdict.redactedPayload === 'string'
              ? ensureWellFormedUtf16(verdict.redactedPayload)
              : '[REDACTED]';
            if (!reasoningEvent && !captionText) {
              return failStream(meta, 'FENCE-MEDIA-REDACT-BLOCK', 'Media redaction without textual content is not verifiable; failing closed.');
            }
            if (reasoningEvent && state.reasoningTail) {
              if (!redacted.startsWith(state.reasoningTail)) {
                return failStream(meta, 'FENCE-STREAM-OVERLAP-BLOCK', 'Reasoning redaction would rewrite already released overlap.');
              }
              redacted = redacted.slice(state.reasoningTail.length);
            }
            mediaEvent = {
              ...output,
              text: redacted,
              redacted: true,
            };
            mediaRedacted = true;
            state.anyRedacted = true;
          }
          if (reasoningEvent) {
            state.reasoningTail = codePointTail(state.reasoningTail + (mediaEvent.text || ''), REASONING_OVERLAP_CHARS);
          }
          if (verdict.decision !== 'allow') {
            state.lastNonAllowVerdict = pickHigherVerdict(state.lastNonAllowVerdict, verdict);
          }
        }
        try {
          state.events.enqueue(mediaEvent, state.pendingText.length, maxPendingBytes, Buffer.byteLength(state.pendingText, 'utf8'));
        } catch {
          return failStream(meta, 'FENCE-STREAM-MAX-PENDING', 'Stream holdback buffer exceeded its configured limit.');
        }
        const releaseChunks = state.pendingText.length ? [] : state.events.release('');
        return {
          text: '',
          ...(mediaRedacted ? { redacted: true } : {}),
          heldBack: releaseChunks.length === 0,
          releaseChunks,
          verdict: pickHigherVerdict(state.lastNonAllowVerdict, mediaVerdict),
          ...streamMeta,
          // LA-1: expose the withheld tail as a read-only inspection hint.
          streamLookaheadTail: lookaheadSnapshot(state.pendingText),
        };
      }
      const chunkText = typeof output?.text === 'string'
        ? output.text
        : (typeof output === 'string' ? output : '');
      if (chunkText.length > 0) state.reasoningTail = '';
      const incomingRedacted = Boolean(output && typeof output === 'object' && output.redacted === true);

      if (!chunkText.length) {
        if (incomingRedacted) {
          state.pendingRedactedFlag = true;
          state.anyRedacted = true;
        }
        return {
          ...(output && typeof output === 'object' ? output : { type: 'text' }),
          text: '',
          heldBack: state.pendingText.length > 0,
          releaseChunks: [],
          verdict: null,
          ...streamMeta,
          streamLookaheadTail: lookaheadSnapshot(state.pendingText),
        };
      }

      const prevLen = state.pendingText.length;
      const nextPending = state.pendingText + chunkText;
      const pendingBytes = Buffer.byteLength(nextPending, 'utf8');
      if (pendingBytes + state.events.bytes > maxPendingBytes) {
        cleanupStream(streamId);
        const verdict = validateContentInspectVerdict({
          protocolVersion: CONTENT_INSPECT_V2_PROTOCOL_VERSION,
          decision: 'block',
          categories: ['fence.size_limit'],
          ruleId: 'FENCE-STREAM-MAX-PENDING',
          failClosed: true,
          reason: `Rule-fence stream holdback buffer exceeded ${maxPendingBytes} byte limit.`,
          ...(meta.requestId ? { requestId: meta.requestId } : {}),
        }, { stage: 'stream_chunk' });
        recordVerdict('stream_chunk', meta.route || 'default', verdict);
        return {
          blocked: true,
          code: 'FENCE_STREAM_BUFFER_OVERFLOW',
          rule: verdict.ruleId,
          reason: verdict.reason,
          verdict,
        };
      }

      state.pendingText = nextPending;
      if (incomingRedacted) {
        recordRedactedSpan(state, prevLen, nextPending.length);
        state.anyRedacted = true;
      }
      state.uninspectedChars += chunkText.length;

      const effectiveStep = holdbackChars > 0 ? Math.min(STREAM_INSPECT_STEP_CHARS, holdbackChars) : 0;
      if (effectiveStep > 0 && state.uninspectedChars < effectiveStep && pendingBytes < Math.floor(maxPendingBytes * 0.8)) {
        return {
          ...(output && typeof output === 'object' ? output : { type: 'text' }),
          text: '',
          heldBack: true,
          releaseChunks: [],
          verdict: null,
          ...streamMeta,
          streamLookaheadTail: lookaheadSnapshot(state.pendingText),
        };
      }

      const gate = await inspectPendingBuffer(state, 'stream_chunk', meta, config, streamId);
      if (gate.blocked) return gate;
      if (meta.signal?.aborted || state.aborted || activeStreams.get(streamId) !== state) {
        return failStream(meta, 'FENCE-STREAM-STATE', 'Stream is not active.');
      }

      const stepVerdict = gate.verdict;
      if (holdbackChars > 0 && state.pendingText.length <= holdbackChars) {
        return {
          ...(output && typeof output === 'object' ? output : { type: 'text' }),
          text: '',
          heldBack: true,
          releaseChunks: [],
          verdict: stepVerdict && stepVerdict.decision !== 'allow'
            ? stepVerdict
            : (state.lastNonAllowVerdict || stepVerdict),
          ...streamMeta,
          streamLookaheadTail: lookaheadSnapshot(state.pendingText),
        };
      }

      const maxRelease = state.pendingText.length - (isHighSurrogate(state.pendingText.charCodeAt(state.pendingText.length - 1)) ? 1 : 0);
      const desiredCut = Math.min(maxRelease, state.pendingText.length - holdbackChars);
      const cut = safeUtf16Boundary(state.pendingText, desiredCut);
      if (cut <= 0) {
        return {
          ...(output && typeof output === 'object' ? output : { type: 'text' }),
          text: '',
          heldBack: true,
          releaseChunks: [],
          verdict: stepVerdict && stepVerdict.decision !== 'allow'
            ? stepVerdict
            : (state.lastNonAllowVerdict || stepVerdict),
          ...streamMeta,
          streamLookaheadTail: lookaheadSnapshot(state.pendingText),
        };
      }

      const released = state.pendingText.slice(0, cut);
      state.pendingText = state.pendingText.slice(cut);
      state.overlapTail = safeOverlapSlice(state.overlapTail + released, STREAM_OVERLAP_CHARS);
      const chunkRedacted = consumeRedactedPrefix(state, cut);
      const releaseVerdict = pickHigherVerdict(state.lastNonAllowVerdict, stepVerdict);

      return {
        ...(output && typeof output === 'object' ? output : { type: 'text' }),
        text: released,
        redacted: chunkRedacted,
        heldBack: false,
        releaseChunks: state.events.release(released, chunkRedacted),
        verdict: releaseVerdict,
        ...streamMeta,
        streamLookaheadTail: lookaheadSnapshot(state.pendingText),
      };
    }, { order: 10 });
  }

  if (panelSlot) {
    panelSlot.register('rule-fence', validateConsolePanelDecl({
      id: 'rule-fence',
      title: '离线规则围栏（order: 10）',
      subtitle: '确定性凭据 / PII / 注入特征与自定义正则高速预检（先于 LLM 审查执行）',
      category: 'fence',
      order: 10,
      executionBoundary: 'out-of-process',
      getSnapshot() {
        const { config, error: configError } = resolveConfig();
        const total = stats.inspectedInput + stats.inspectedOutput + stats.inspectedStream;
        if (configError || !config) {
          return {
            status: 'error',
            summary: [
              { label: '围栏状态', value: '配置异常（Fail-Closed）', tone: 'err' },
              { label: '累计预检', value: String(total), tone: 'info' },
              { label: '阻断 / 脱敏', value: `${stats.blocked} / ${stats.redacted}`, tone: 'err' },
              { label: '自定义正则', value: '—', tone: 'err' },
            ],
            notices: [
              {
                tone: 'err',
                text: String(configError?.message || '规则围栏配置文件校验失败，已进入 Fail-Closed 阻断状态。').slice(0, 240),
              },
            ],
            table: {
              columns: ['时间', '路由', '阶段', '处置', '规则码'],
              rows: stats.recentEvents.slice(0, 8).map(ev => [ev.time, ev.route, ev.stage, ev.decision, ev.ruleId]),
            },
          };
        }
        return {
          status: stats.failClosed > 0 ? 'error' : (stats.blocked > 0 ? 'warn' : 'ok'),
          summary: [
            { label: '围栏状态', value: config.enabled ? '已启用' : '已关闭', tone: config.enabled ? 'ok' : 'warn' },
            { label: '累计预检', value: String(total), tone: 'info' },
            { label: '阻断 / 脱敏', value: `${stats.blocked} / ${stats.redacted}`, tone: stats.blocked > 0 ? 'warn' : 'ok' },
            { label: '自定义正则', value: String(config.forbiddenPatterns.length + config.redactPatterns.length), tone: 'neutral' },
          ],
          table: {
            columns: ['时间', '路由', '阶段', '处置', '规则码'],
            rows: stats.recentEvents.slice(0, 8).map(ev => [ev.time, ev.route, ev.stage, ev.decision, ev.ruleId]),
          },
        };
      },
    }));
  }


}
