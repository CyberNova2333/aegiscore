// SPDX-License-Identifier: AGPL-3.0-only
// Cordis slot-backed Generative LLM moderation dispatch pipeline (sync, combined, and native holdback streaming).
import crypto from 'node:crypto';
import { ContentBlockedError } from '@aegis-core/shared';
import { sha256Hex } from './host-safety.mjs';

export { ContentBlockedError };

const MAX_RECENT_TELEMETRY = 40;
const MAX_LATENCY_SAMPLES = 512;
const VERDICT_SEVERITY = Object.freeze({ allow: 0, escalate: 1, redact: 2, block: 3 });

function percentile(sorted, pct) {
  if (sorted.length === 0) return 0;
  const idx = Math.min(sorted.length - 1, Math.max(0, Math.ceil(pct * sorted.length) - 1));
  return Math.round(sorted[idx] * 1000) / 1000;
}
const STREAM_CONTROL_KEYS = new Set([
  'blocked',
  'heldBack',
  'releaseChunks',
  'verdict',
  'redacted',
  'chunk',
  'code',
  'rule',
  'reason',
  'result',
  'streamHoldbackAppliedChars',
  'streamLookaheadTail',
  'lookaheadTailLength',
  'digestCacheId',
  'inputDigestRef',
]);

const DIRECT_STREAM_REASONING_CHARS = 1500;

export function sanitizeRawStreamChunk(raw, { strict = false } = {}) {
  if (typeof raw === 'string') {
    return { type: 'text', text: raw };
  }
  if (raw && typeof raw === 'object' && !Array.isArray(raw)) {
    const clean = {};
    for (const [k, v] of Object.entries(raw)) {
      if (STREAM_CONTROL_KEYS.has(k) || k === '__proto__' || k === 'constructor' || k === 'prototype') continue;
      clean[k] = v;
    }
    if (clean.type === undefined && typeof clean.text === 'string') {
      clean.type = 'text';
    }
    return clean;
  }
  if (strict) {
    throw Object.assign(new TypeError('Each stream chunk must be a string or a plain object.'), { status: 400 });
  }
  return { type: 'text', text: String(raw ?? '') };
}

function pickHigherSeverityVerdict(current, candidate) {
  if (!candidate || typeof candidate !== 'object') return current || null;
  if (!current || typeof current !== 'object') return candidate;
  const curRank = VERDICT_SEVERITY[current.decision] ?? 0;
  const nextRank = VERDICT_SEVERITY[candidate.decision] ?? 0;
  if (nextRank > curRank) return candidate;
  if (nextRank === curRank && nextRank > 0 && (candidate.ruleId || !current.ruleId)) return candidate;
  return current;
}

export function createModerationDispatchPipeline({
  slots,
  record = () => {},
  onModerationAlert = null,
  isReady = () => true,
} = {}) {
  if (!slots?.contentInspect || !slots?.contentStream || !slots?.policyRule) {
    throw new Error('createModerationDispatchPipeline requires Cordis kernel moderation slots.');
  }

  function requireReady() {
    if (!isReady()) throw Object.assign(new Error("Moderation service is not ready."), { status: 503 });
  }
  const inflight = new Map();
  const latencyRing = new Float64Array(MAX_LATENCY_SAMPLES);
  let latencyCount = 0;
  let latencyIndex = 0;
  const telemetry = {
    totalRequests: 0,
    allowed: 0,
    blocked: 0,
    redacted: 0,
    escalated: 0,
    streamSessions: 0,
    recent: [],
  };

  function emitAlertHit(alertContext, { requestId, route, rule, action, stage, source }) {
    if (typeof onModerationAlert !== 'function' || action === 'allow') return;
    try {
      onModerationAlert({
        channelId: alertContext?.channelId || 'default',
        channelRef: alertContext?.channelRef,
        conversation: alertContext?.conversation,
        conversationObj: alertContext?.conversationObj || null,
        requestId,
        route,
        rule: rule || 'MODERATION-HIT',
        action,
        stage,
        source: source || (stage === 'input' ? 'input' : stage === 'combined' ? 'combined' : 'output'),
      });
    } catch {}
  }

  function pushTelemetry(entry) {
    if (Number.isFinite(entry?.latencyMs) && entry.latencyMs >= 0) {
      latencyRing[latencyIndex] = entry.latencyMs;
      latencyIndex = (latencyIndex + 1) % MAX_LATENCY_SAMPLES;
      latencyCount = Math.min(latencyCount + 1, MAX_LATENCY_SAMPLES);
    }
    telemetry.recent.unshift({
      time: new Date().toISOString(),
      ...entry,
    });
    if (telemetry.recent.length > MAX_RECENT_TELEMETRY) {
      telemetry.recent.length = MAX_RECENT_TELEMETRY;
    }
    try { record('moderation_decision', entry); } catch {}
  }

  function buildAlertContext(channelId, conversation) {
    const cleanChannel = typeof channelId === 'string' && channelId.trim() ? channelId.trim() : 'default';
    const channelRef = sha256Hex(cleanChannel).slice(0, 24);
    const convRef = conversation
      ? `${conversation.type}:${sha256Hex([channelRef, conversation.type, conversation.id]).slice(0, 24)}`
      : null;
    return Object.freeze({
      channelId: cleanChannel,
      channelRef,
      conversation: convRef,
      conversationObj: conversation ? Object.freeze({ type: conversation.type, id: conversation.id }) : null,
    });
  }

  async function evaluatePolicyRules(evalCtx) {
    const ordered = slots.policyRule
      .entries()
      .slice()
      .sort((a, b) => (a.impl?.order ?? 100) - (b.impl?.order ?? 100));
    for (const entry of ordered) {
      if (typeof entry.impl?.evaluate !== 'function') continue;
      let verdict;
      try {
        verdict = await entry.impl.evaluate(evalCtx);
      } catch {
        return { decision: 'deny', rule: entry.name, code: 'POLICY_RULE_ERROR', reason: 'Policy rule failed (fail-closed).' };
      }
      if (verdict?.decision === 'allow') continue;
      return {
        decision: 'deny',
        rule: entry.name,
        code: verdict?.code || 'POLICY_DENIED',
        reason: verdict?.reason || 'Request blocked by policy rule.',
      };
    }
    return { decision: 'allow' };
  }

  function runStreamSlot(meta, initialPayload) {
    return slots.contentStream.run(meta, async () => initialPayload);
  }

  /**
   * Direct single-shot moderation (`input`, `output`, or `combined`).
   */
  async function inspect({
    stage = 'input',
    route = '/v1/inspect',
    model = null,
    requestId = `req-${crypto.randomUUID()}`,
    text = '',
    payload = null,
    modalityPackets = null,
    channelId = 'default',
    conversation = null,
    signal = null,
    skipAlerts = false,
    skipTelemetry = false,
    honorScope = false,
    correlationRequestId = null,
  } = {}) {
    requireReady();
    if (!skipTelemetry) telemetry.totalRequests += 1;
    const started = performance.now();
    const controller = new AbortController();
    const onAbort = () => controller.abort();
    if (signal) {
      if (signal.aborted) controller.abort();
      else signal.addEventListener('abort', onAbort, { once: true });
    }
    inflight.set(requestId, controller);
    const alertContext = buildAlertContext(channelId, conversation);
    try {
      const policy = await evaluatePolicyRules({ requestId, route, stage, model, signal: controller.signal });
      if (policy.decision !== 'allow') {
        if (!skipTelemetry) telemetry.blocked += 1;
        const verdict = {
          protocolVersion: 2,
          decision: 'block',
          categories: ['policy.denied'],
          ruleId: policy.rule || 'POLICY-DENIED',
          reason: policy.reason,
          score: 0.99,
          requestId,
          latencyMs: performance.now() - started,
        };
        if (!skipTelemetry) pushTelemetry({ route, stage, decision: 'block', ruleId: verdict.ruleId, latencyMs: verdict.latencyMs });
        if (!skipAlerts) {
          emitAlertHit(alertContext, { requestId, route, rule: verdict.ruleId, action: 'block', stage, source: stage === 'input' ? 'input' : 'output' });
        }
        return { blocked: true, decision: 'block', verdict, telemetry: { engineUsed: 'policy-rule' } };
      }

      const isInputOnly = stage === 'input';
      const isOutputOnly = stage === 'output';
      const outputResponse = payload && typeof payload === 'object' ? payload : { text: String(text || '') };
      const outputPackets = !isInputOnly
        ? (() => {
            const list = Array.isArray(modalityPackets) ? [...modalityPackets] : [];
            const rawText = typeof text === 'string' ? text : '';
            if (rawText) {
              const responseText = typeof outputResponse?.text === 'string' ? outputResponse.text : null;
              const alreadyInPackets = list.some(
                p => p && typeof p === 'object' && p.modality === 'text' && (!p.refKind || p.refKind === 'inline') && p.inlineData === rawText,
              );
              if (!alreadyInPackets && (list.length > 0 || responseText !== rawText) && list.length < 64) {
                list.unshift({ modality: 'text', refKind: 'inline', inlineData: rawText });
              }
            }
            return list.length > 0 ? list : null;
          })()
        : null;

      const invocation = Object.freeze({
        requestId,
        route,
        model,
        text: isOutputOnly ? '' : String(text || ''),
        payload: isOutputOnly ? null : (payload ?? { text: String(text || '') }),
        modalityPackets: isOutputOnly ? null : modalityPackets,
        skipInput: isOutputOnly,
        skipOutput: isInputOnly,
        forceStage: honorScope ? null : stage,
        correlationRequestId: typeof correlationRequestId === 'string' && correlationRequestId ? correlationRequestId : null,
        alertContext,
        signal: controller.signal,
      });

      const outcome = await slots.contentInspect.run(invocation, async current => {
        if (current?.blocked === true) {
          return {
            blocked: true,
            code: current.code || 'MODERATION_BLOCKED',
            rule: current.rule || current.verdict?.ruleId || 'MODERATION-BLOCKED',
            reason: current.reason || current.verdict?.reason || 'Blocked by moderation pipeline.',
            verdict: current.verdict || {
              protocolVersion: 2,
              decision: 'block',
              categories: ['moderation.blocked'],
              ruleId: current.rule || 'MODERATION-BLOCKED',
              reason: current.reason || 'Blocked by moderation pipeline.',
              score: 0.95,
              requestId,
            },
            telemetry: current.telemetry || { engineUsed: 'pipeline' },
          };
        }
        if (isInputOnly) {
          const verdict = current.inputVerdict || {
            protocolVersion: 2,
            decision: current.escalated ? 'escalate' : 'allow',
            categories: [],
            score: current.escalated ? 0.72 : 0.02,
            requestId,
            latencyMs: performance.now() - started,
          };
          return {
            blocked: false,
            escalated: Boolean(current.escalated || verdict.decision === 'escalate'),
            verdict,
            telemetry: current.inputTelemetry || { engineUsed: 'pipeline' },
          };
        }
        return {
          response: outputResponse,
          ...(outputPackets ? { modalityPackets: outputPackets } : {}),
          escalated: Boolean(current.escalated),
          inputVerdict: current.inputVerdict || null,
        };
      });

      const mergedVerdict = pickHigherSeverityVerdict(outcome?.inputVerdict, outcome?.verdict);
      const baseVerdict = mergedVerdict || {
        protocolVersion: 2,
        decision: outcome?.blocked ? 'block' : (outcome?.redacted ? 'redact' : (outcome?.escalated ? 'escalate' : 'allow')),
        categories: [],
        score: outcome?.blocked ? 0.95 : (outcome?.escalated ? 0.72 : 0.02),
        ruleId: outcome?.rule || null,
        reason: outcome?.reason || '',
        requestId,
        latencyMs: performance.now() - started,
      };
      const decision = outcome?.blocked
        ? 'block'
        : (outcome?.redacted
            ? 'redact'
            : (baseVerdict.decision === 'block' || baseVerdict.decision === 'redact'
                ? baseVerdict.decision
                : (outcome?.escalated || baseVerdict.decision === 'escalate' ? 'escalate' : 'allow')));
      const verdict = decision !== baseVerdict.decision
        ? { ...baseVerdict, decision }
        : baseVerdict;
      if (!skipTelemetry) {
        if (decision === 'block') telemetry.blocked += 1;
        else if (decision === 'redact') telemetry.redacted += 1;
        else if (decision === 'escalate') telemetry.escalated += 1;
        else telemetry.allowed += 1;

        pushTelemetry({
          route,
          stage,
          decision,
          ruleId: verdict.ruleId || 'ALLOW',
          latencyMs: performance.now() - started,
        });
      }
      if (decision !== 'allow' && !skipAlerts) {
        emitAlertHit(alertContext, {
          requestId,
          route,
          rule: verdict.ruleId || 'MODERATION-HIT',
          action: decision,
          stage,
          source: stage === 'input' ? 'input' : stage === 'combined' ? 'combined' : 'output',
        });
      }

      const redactedText = decision === 'redact'
        ? (typeof outcome?.response?.text === 'string'
          ? outcome.response.text
          : (typeof verdict?.redactedPayload === 'string' ? verdict.redactedPayload : null))
        : null;

      return {
        blocked: decision === 'block',
        redacted: decision === 'redact',
        escalated: decision === 'escalate',
        decision,
        ruleId: verdict.ruleId || null,
        score: verdict.score ?? null,
        categories: Array.isArray(verdict.categories) ? verdict.categories : [],
        reason: verdict.reason || '',
        ...(redactedText !== null ? { redactedText } : {}),
        verdict,
        response: outcome?.response ?? null,
        telemetry: outcome?.telemetry || { engineUsed: 'pipeline' },
      };
    } catch (error) {
      if (!controller.signal.aborted) controller.abort(error);
      throw error;
    } finally {
      if (signal) signal.removeEventListener('abort', onAbort);
      inflight.delete(requestId);
    }
  }

  /**
   * Full LLM exchange guard (input pre-check -> upstream LLM call or stream -> output/stream post-check).
   */
  async function guardExchange({
    route = '/v1/chat/completions',
    model = null,
    requestId = `req-${crypto.randomUUID()}`,
    text = '',
    payload = null,
    modalityPackets = null,
    channelId = 'default',
    conversation = null,
    signal = null,
    escalateAction = 'block',
    streaming = false,
    skipInput = false,
    skipAlerts = false,
    onChunk = null,
    executeUpstream,
  } = {}) {
    requireReady();
    if (typeof executeUpstream !== 'function') {
      throw new Error('guardExchange requires an executeUpstream callback.');
    }
    telemetry.totalRequests += 1;
    const started = performance.now();
    const controller = new AbortController();
    const onAbort = () => controller.abort();
    if (signal) {
      if (signal.aborted) controller.abort();
      else signal.addEventListener('abort', onAbort, { once: true });
    }
    inflight.set(requestId, controller);
    const alertContext = buildAlertContext(channelId, conversation);
    let reportedOutcome = null;
    const reportOutcome = value => {
      if (!value || typeof value !== 'object') return;
      reportedOutcome = { ...(reportedOutcome || {}), ...value };
    };

    try {
      const policy = await evaluatePolicyRules({ requestId, route, stage: skipInput ? 'stream' : 'input', model, signal: controller.signal });
      if (policy.decision !== "allow") throw new ContentBlockedError(policy.reason || "Request blocked by policy rule.", { code: policy.code || "POLICY_DENIED", rule: policy.rule || null, stage: skipInput ? 'stream' : 'input' });
      const invocation = Object.freeze({
        requestId,
        route,
        model,
        text: skipInput ? '' : String(text || ''),
        payload: skipInput ? null : (payload ?? { text: String(text || '') }),
        modalityPackets: skipInput ? null : modalityPackets,
        skipInput: Boolean(skipInput),
        alertContext,
        streaming: Boolean(streaming),
        signal: controller.signal,
      });

      let outcome = await slots.contentInspect.run(invocation, async current => {
        if (current?.blocked === true) {
          throw new ContentBlockedError(current.reason || 'Input prompt blocked by moderation policy.', {
            code: current.code || 'MODERATION_INPUT_BLOCKED',
            rule: current.rule || current.verdict?.ruleId || null,
            categories: current.verdict?.categories || [],
            score: current.verdict?.score ?? null,
            stage: 'input',
          });
        }
        if (current?.escalated === true && escalateAction === 'block') {
          throw new ContentBlockedError(current.inputVerdict?.reason || 'Input prompt escalated and blocked by gateway policy.', {
            code: 'MODERATION_ESCALATED_BLOCKED',
            rule: current.inputVerdict?.ruleId || 'MODERATION-ESCALATE',
            categories: current.inputVerdict?.categories || [],
            score: current.inputVerdict?.score ?? null,
            stage: 'input',
          });
        }

        if (streaming && typeof onChunk === 'function') {
          telemetry.streamSessions += 1;
          const startGate = await runStreamSlot({
            phase: 'stream_start',
            alertContext,
            requestId,
            streamId: requestId,
            route,
            model,
            signal: controller.signal,
          }, { phase: 'stream_start', ok: true });
          if (startGate?.blocked === true) {
            throw new ContentBlockedError(startGate.reason || 'Stream blocked at start.', {
              code: startGate.code || 'MODERATION_STREAM_BLOCKED',
              rule: startGate.rule || null,
              stage: 'stream_start',
            });
          }

          let inSeq = 0;
          let streamRedacted = false;
          let streamOutputEscalated = false;
          let lastStreamVerdict = null;
          const trackStreamGate = (gateRes, emittedChunks) => {
            if (gateRes?.redacted === true || gateRes?.verdict?.decision === 'redact') {
              streamRedacted = true;
            }
            if (Array.isArray(emittedChunks) && emittedChunks.some(c => c && typeof c === 'object' && c.redacted === true)) {
              streamRedacted = true;
            }
            if (gateRes?.verdict) {
              lastStreamVerdict = pickHigherSeverityVerdict(lastStreamVerdict, gateRes.verdict);
            }
            if (gateRes?.escalated === true || gateRes?.verdict?.decision === 'escalate') {
              streamOutputEscalated = true;
            }
          };
          const enforceEscalation = (gateRes, stage) => {
            if (!(gateRes?.escalated === true || gateRes?.verdict?.decision === 'escalate')) return false;
            streamOutputEscalated = true;
            if (escalateAction === 'block') {
              const escalatedErr = new ContentBlockedError('Stream output escalated and blocked by gateway policy.', {
                code: 'MODERATION_ESCALATED_BLOCKED',
                rule: gateRes?.verdict?.ruleId || 'MODERATION-ESCALATE',
                categories: gateRes?.verdict?.categories || [],
                score: gateRes?.verdict?.score ?? null,
                stage,
              });
              controller.abort(escalatedErr);
              throw escalatedErr;
            }
            return true;
          };
          trackStreamGate(startGate, null);
          enforceEscalation(startGate, 'stream_start');

          const emitRawChunk = async rawChunk => {
            controller.signal.throwIfAborted();
            const seq = inSeq++;
            const sanitizedChunk = sanitizeRawStreamChunk(rawChunk);
            const gated = await runStreamSlot({
              phase: 'stream_chunk',
              alertContext,
              requestId,
              streamId: requestId,
              route,
              model,
              seq,
              signal: controller.signal,
            }, sanitizedChunk);
            if (gated?.blocked === true) {
              const blockErr = new ContentBlockedError(gated.reason || 'Stream output blocked by moderation policy.', {
                code: gated.code || 'MODERATION_STREAM_BLOCKED',
                rule: gated.rule || gated.verdict?.ruleId || null,
                categories: gated.verdict?.categories || [],
                score: gated.verdict?.score ?? null,
                stage: 'stream_chunk',
              });
              controller.abort(blockErr);
              throw blockErr;
            }
            enforceEscalation(gated, 'stream_chunk');
            controller.signal.throwIfAborted();
            if (Array.isArray(gated?.releaseChunks)) {
              trackStreamGate(gated, gated.releaseChunks);
              for (const rel of gated.releaseChunks) await onChunk(rel);
              return;
            }
            if (gated?.heldBack !== true) {
              const emitted = gated?.chunk !== undefined ? gated.chunk : gated;
              trackStreamGate(gated, [emitted]);
              await onChunk(emitted);
              return;
            }
            trackStreamGate(gated, null);
          };

          const rawFinal = await executeUpstream({ signal: controller.signal, emit: emitRawChunk, escalated: Boolean(current?.escalated || streamOutputEscalated), reportOutcome });
          const endGate = await runStreamSlot({
            phase: 'stream_end',
            alertContext,
            requestId,
            streamId: requestId,
            route,
            model,
            seq: inSeq,
            signal: controller.signal,
          }, { result: rawFinal });
          if (endGate?.blocked === true) {
            throw new ContentBlockedError(endGate.reason || 'Stream tail blocked by moderation policy.', {
              code: endGate.code || 'MODERATION_STREAM_BLOCKED',
              rule: endGate.rule || endGate.verdict?.ruleId || null,
              categories: endGate.verdict?.categories || [],
              score: endGate.verdict?.score ?? null,
              stage: 'stream_end',
            });
          }
          enforceEscalation(endGate, 'stream_end');
          trackStreamGate(endGate, endGate?.releaseChunks);
          if (Array.isArray(endGate?.releaseChunks)) {
            for (const rel of endGate.releaseChunks) await onChunk(rel);
          }
          return {
            streamHandled: true,
            redacted: streamRedacted,
            response: endGate?.result !== undefined ? endGate.result : rawFinal,
            verdict: lastStreamVerdict || endGate?.verdict || current?.inputVerdict || null,
            escalated: Boolean(current?.escalated || streamOutputEscalated),
            inputVerdict: current?.inputVerdict || null,
          };
        }

        const upstreamResponse = await executeUpstream({ signal: controller.signal, escalated: Boolean(current?.escalated), reportOutcome });
        return {
          response: upstreamResponse,
          redacted: Boolean(reportedOutcome?.redacted),
          escalated: Boolean(current?.escalated || reportedOutcome?.escalated),
          ...(reportedOutcome?.verdict ? { verdict: reportedOutcome.verdict } : {}),
          inputVerdict: current?.inputVerdict || null,
        };
      });

      if (reportedOutcome) {
        // Extension output hooks may replace the callback result and drop
        // host-only fields; merge the long-output review outcome after the
        // slot has finished so redact/escalate decisions are counted.
        outcome = {
          ...(outcome || {}),
          redacted: Boolean(outcome?.redacted || reportedOutcome.redacted),
          escalated: Boolean(outcome?.escalated || reportedOutcome.escalated),
          verdict: pickHigherSeverityVerdict(outcome?.verdict, reportedOutcome.verdict),
        };
      }

      if (outcome?.blocked === true) {
        throw new ContentBlockedError(outcome.reason || 'Output response blocked by moderation policy.', {
          code: outcome.code || 'MODERATION_OUTPUT_BLOCKED',
          rule: outcome.rule || outcome.verdict?.ruleId || null,
          categories: outcome.verdict?.categories || [],
          score: outcome.verdict?.score ?? null,
          stage: 'output',
        });
      }

      const mergedExchangeVerdict = pickHigherSeverityVerdict(outcome?.inputVerdict, outcome?.verdict);
      const decision = outcome?.redacted ? 'redact' : (outcome?.escalated ? 'escalate' : 'allow');
      const finalExchangeVerdict = mergedExchangeVerdict && (VERDICT_SEVERITY[decision] ?? 0) > (VERDICT_SEVERITY[mergedExchangeVerdict.decision] ?? 0)
        ? { ...mergedExchangeVerdict, decision }
        : mergedExchangeVerdict;
      if (decision === 'redact') telemetry.redacted += 1;
      else if (decision === 'escalate') telemetry.escalated += 1;
      else telemetry.allowed += 1;

      pushTelemetry({
        route,
        stage: streaming ? 'stream' : 'combined',
        decision,
        ruleId: finalExchangeVerdict?.ruleId || 'ALLOW',
        latencyMs: performance.now() - started,
      });
      if (decision !== 'allow' && !skipAlerts) {
        emitAlertHit(alertContext, {
          requestId,
          route,
          rule: finalExchangeVerdict?.ruleId || 'MODERATION-HIT',
          action: decision,
          stage: streaming ? 'stream' : 'output',
          source: streaming ? 'output' : 'combined',
        });
      }

      return {
        response: outcome?.response,
        redacted: Boolean(outcome?.redacted),
        escalated: Boolean(outcome?.escalated),
        verdict: finalExchangeVerdict || null,
      };
    } catch (error) {
      if (!controller.signal.aborted) controller.abort(error);
      if (error instanceof ContentBlockedError) {
        telemetry.blocked += 1;
        pushTelemetry({
          route,
          stage: error.stage || 'input',
          decision: 'block',
          ruleId: error.rule || error.code,
          latencyMs: performance.now() - started,
        });
        if (!skipAlerts) {
          emitAlertHit(alertContext, {
            requestId,
            route,
            rule: error.rule || error.code || 'MODERATION-BLOCKED',
            action: 'block',
            stage: error.stage || 'input',
            source: error.stage === 'input' ? 'input' : 'output',
          });
        }
      }
      throw error;
    } finally {
      if (signal) signal.removeEventListener('abort', onAbort);
      inflight.delete(requestId);
    }
  }

  /**
   * Direct incremental stream inspection for `/v1/inspect/stream` or SDK callers.
   */
  async function inspectStream({
    route = '/v1/inspect/stream',
    model = null,
    requestId = `req-${crypto.randomUUID()}`,
    chunks = [],
    channelId = 'default',
    conversation = null,
    signal = null,
    skipAlerts = false,
  } = {}) {
    const released = [];
    try {
      const res = await guardExchange({
        route,
        model,
        requestId,
        text: '',
        channelId,
        conversation,
        signal,
        streaming: true,
        skipInput: true,
        skipAlerts,
        onChunk: async chunk => { released.push(chunk); },
        executeUpstream: async ({ emit }) => {
          for (const item of chunks) {
            const sanitized = sanitizeRawStreamChunk(item);
            if (sanitized && typeof sanitized === 'object' && sanitized.type === 'reasoning'
                && typeof sanitized.text === 'string') {
              const chars = Array.from(sanitized.text);
              for (let start = 0; start < chars.length; start += DIRECT_STREAM_REASONING_CHARS) {
                await emit({ ...sanitized, text: chars.slice(start, start + DIRECT_STREAM_REASONING_CHARS).join('') });
              }
            } else {
              await emit(sanitized);
            }
          }
          return { completed: true };
        },
      });
      const wasRedacted = Boolean(res.redacted || released.some(c => c?.redacted));
      return {
        blocked: false,
        redacted: wasRedacted,
        decision: wasRedacted ? 'redact' : 'allow',
        releaseChunks: released,
        verdict: res.verdict,
      };
    } catch (error) {
      if (error instanceof ContentBlockedError) {
        return {
          blocked: true,
          decision: 'block',
          code: error.code,
          rule: error.rule,
          reason: error.message,
          categories: error.categories,
          score: error.score,
          // A blocked response must never return bytes that were released
          // before the block; callers could otherwise persist them downstream.
          releaseChunks: [],
          releasedCount: released.length,
        };
      }
      throw error;
    }
  }

  function abort(requestId) { inflight.get(requestId)?.abort(); }
  function abortAll() { for (const c of inflight.values()) c.abort(); }

  return Object.freeze({
    inspect,
    inspectStream,
    guardExchange,
    abort,
    abortAll,
    inflightCount: () => inflight.size,
    getTelemetry: () => {
      const sortedLatencies = latencyRing.slice(0, latencyCount).sort();
      return {
        totalRequests: telemetry.totalRequests,
        allowed: telemetry.allowed,
        blocked: telemetry.blocked,
        redacted: telemetry.redacted,
        escalated: telemetry.escalated,
        streamSessions: telemetry.streamSessions,
        inflight: inflight.size,
        latencyMs: {
          samples: latencyCount,
          p50: percentile(sortedLatencies, 0.5),
          p95: percentile(sortedLatencies, 0.95),
          p99: percentile(sortedLatencies, 0.99),
        },
        recent: telemetry.recent.slice(0, 20),
      };
    },
  });
}
