// SPDX-License-Identifier: AGPL-3.0-only
// Cordis slot-backed Generative LLM moderation dispatch pipeline (sync, combined, and native holdback streaming).
import crypto from 'node:crypto';
import { ContentBlockedError } from '@aegis-core/shared';
import { sha256Hex } from './host-safety.mjs';

export { ContentBlockedError };

const MAX_RECENT_TELEMETRY = 40;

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
  } = {}) {
    requireReady();
    telemetry.totalRequests += 1;
    const started = Date.now();
    const alertContext = buildAlertContext(channelId, conversation);
    const policy = await evaluatePolicyRules({ requestId, route, stage, model, signal });
    if (policy.decision !== 'allow') {
      telemetry.blocked += 1;
      const verdict = {
        protocolVersion: 2,
        decision: 'block',
        categories: ['policy.denied'],
        ruleId: policy.rule || 'POLICY-DENIED',
        reason: policy.reason,
        score: 0.99,
        requestId,
        latencyMs: Date.now() - started,
      };
      pushTelemetry({ route, stage, decision: 'block', ruleId: verdict.ruleId, latencyMs: verdict.latencyMs });
      emitAlertHit(alertContext, { requestId, route, rule: verdict.ruleId, action: 'block', stage, source: stage === 'input' ? 'input' : 'output' });
      return { blocked: true, decision: 'block', verdict, telemetry: { engineUsed: 'policy-rule' } };
    }

    const isInputOnly = stage === 'input';
    const isOutputOnly = stage === 'output';
    const invocation = Object.freeze({
      requestId,
      route,
      model,
      text: isOutputOnly ? '' : String(text || ''),
      payload: isOutputOnly ? null : (payload ?? { text: String(text || '') }),
      modalityPackets: isOutputOnly ? null : modalityPackets,
      skipInput: isOutputOnly,
      skipOutput: isInputOnly,
      forceStage: stage,
      alertContext,
      signal,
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
          latencyMs: Date.now() - started,
        };
        return {
          blocked: false,
          escalated: Boolean(current.escalated || verdict.decision === 'escalate'),
          verdict,
          telemetry: current.inputTelemetry || { engineUsed: 'pipeline' },
        };
      }
      return {
        response: payload && typeof payload === 'object' ? payload : { text: String(text || '') },
        escalated: Boolean(current.escalated),
        inputVerdict: current.inputVerdict || null,
      };
    });

    const verdict = outcome?.verdict || {
      protocolVersion: 2,
      decision: outcome?.blocked ? 'block' : (outcome?.redacted ? 'redact' : (outcome?.escalated ? 'escalate' : 'allow')),
      categories: [],
      score: outcome?.blocked ? 0.95 : 0.02,
      ruleId: outcome?.rule || null,
      reason: outcome?.reason || '',
      requestId,
      latencyMs: Date.now() - started,
    };
    const decision = outcome?.blocked
      ? 'block'
      : (outcome?.redacted ? 'redact' : verdict.decision);
    if (decision === 'block') telemetry.blocked += 1;
    else if (decision === 'redact') telemetry.redacted += 1;
    else if (decision === 'escalate') telemetry.escalated += 1;
    else telemetry.allowed += 1;

    pushTelemetry({
      route,
      stage,
      decision,
      ruleId: verdict.ruleId || 'ALLOW',
      latencyMs: Date.now() - started,
    });
    if (decision !== 'allow') {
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
    onChunk = null,
    executeUpstream,
  } = {}) {
    requireReady();
    if (typeof executeUpstream !== 'function') {
      throw new Error('guardExchange requires an executeUpstream callback.');
    }
    telemetry.totalRequests += 1;
    const started = Date.now();
    const controller = new AbortController();
    const onAbort = () => controller.abort();
    if (signal) {
      if (signal.aborted) controller.abort();
      else signal.addEventListener('abort', onAbort, { once: true });
    }
    inflight.set(requestId, controller);
    const alertContext = buildAlertContext(channelId, conversation);

    try {
      const policy = await evaluatePolicyRules({ requestId, route, stage: "input", model, signal: controller.signal });
      if (policy.decision !== "allow") throw new ContentBlockedError(policy.reason || "Request blocked by policy rule.", { code: policy.code || "POLICY_DENIED", rule: policy.rule || null, stage: "input" });
      const invocation = Object.freeze({
        requestId,
        route,
        model,
        text: String(text || ''),
        payload: payload ?? { text: String(text || '') },
        modalityPackets,
        alertContext,
        streaming: Boolean(streaming),
        signal: controller.signal,
      });

      const outcome = await slots.contentInspect.run(invocation, async current => {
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
          const emitRawChunk = async rawChunk => {
            controller.signal.throwIfAborted();
            const seq = inSeq++;
            const gated = await runStreamSlot({
              phase: 'stream_chunk',
              alertContext,
              requestId,
              streamId: requestId,
              route,
              model,
              seq,
              signal: controller.signal,
            }, rawChunk && typeof rawChunk === 'object' ? { ...rawChunk } : { type: 'text', text: String(rawChunk ?? '') });
            if (gated?.blocked === true) {
              const blockErr = new ContentBlockedError(gated.reason || 'Stream output blocked by moderation policy.', {
                code: gated.code || 'MODERATION_STREAM_BLOCKED',
                rule: gated.rule || null,
                categories: gated.verdict?.categories || [],
                score: gated.verdict?.score ?? null,
                stage: 'stream_chunk',
              });
              controller.abort(blockErr);
              throw blockErr;
            }
            controller.signal.throwIfAborted();
            if (Array.isArray(gated?.releaseChunks)) {
              for (const rel of gated.releaseChunks) await onChunk(rel);
              return;
            }
            if (gated?.heldBack !== true) {
              await onChunk(gated?.chunk !== undefined ? gated.chunk : gated);
            }
          };

          const rawFinal = await executeUpstream({ signal: controller.signal, emit: emitRawChunk, escalated: Boolean(current?.escalated) });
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
              rule: endGate.rule || null,
              categories: endGate.verdict?.categories || [],
              score: endGate.verdict?.score ?? null,
              stage: 'stream_end',
            });
          }
          if (Array.isArray(endGate?.releaseChunks)) {
            for (const rel of endGate.releaseChunks) await onChunk(rel);
          }
          return {
            streamHandled: true,
            response: endGate?.result !== undefined ? endGate.result : rawFinal,
            verdict: endGate?.verdict || current.inputVerdict || null,
            escalated: Boolean(current?.escalated),
          };
        }

        const upstreamResponse = await executeUpstream({ signal: controller.signal, escalated: Boolean(current?.escalated) });
        return {
          response: upstreamResponse,
          escalated: Boolean(current?.escalated),
          inputVerdict: current?.inputVerdict || null,
        };
      });

      if (outcome?.blocked === true) {
        throw new ContentBlockedError(outcome.reason || 'Output response blocked by moderation policy.', {
          code: outcome.code || 'MODERATION_OUTPUT_BLOCKED',
          rule: outcome.rule || outcome.verdict?.ruleId || null,
          categories: outcome.verdict?.categories || [],
          score: outcome.verdict?.score ?? null,
          stage: 'output',
        });
      }

      const decision = outcome?.redacted ? 'redact' : (outcome?.escalated ? 'escalate' : 'allow');
      if (decision === 'redact') telemetry.redacted += 1;
      else if (decision === 'escalate') telemetry.escalated += 1;
      else telemetry.allowed += 1;

      pushTelemetry({
        route,
        stage: streaming ? 'stream' : 'combined',
        decision,
        ruleId: outcome?.verdict?.ruleId || 'ALLOW',
        latencyMs: Date.now() - started,
      });
      if (decision !== 'allow') {
        emitAlertHit(alertContext, {
          requestId,
          route,
          rule: outcome?.verdict?.ruleId || 'MODERATION-HIT',
          action: decision,
          stage: streaming ? 'stream' : 'output',
          source: streaming ? 'output' : 'combined',
        });
      }

      return {
        response: outcome?.response,
        redacted: Boolean(outcome?.redacted),
        escalated: Boolean(outcome?.escalated),
        verdict: outcome?.verdict || outcome?.inputVerdict || null,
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
          latencyMs: Date.now() - started,
        });
        emitAlertHit(alertContext, {
          requestId,
          route,
          rule: error.rule || error.code || 'MODERATION-BLOCKED',
          action: 'block',
          stage: error.stage || 'input',
          source: error.stage === 'input' ? 'input' : 'output',
        });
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
        onChunk: async chunk => { released.push(chunk); },
        executeUpstream: async ({ emit }) => {
          for (const item of chunks) {
            await emit(typeof item === 'string' ? { type: 'text', text: item } : item);
          }
          return { completed: true };
        },
      });
      return { blocked: false, decision: released.some(c => c?.redacted) ? 'redact' : 'allow', releaseChunks: released, verdict: res.verdict };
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
          releaseChunks: released,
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
    getTelemetry: () => ({
      totalRequests: telemetry.totalRequests,
      allowed: telemetry.allowed,
      blocked: telemetry.blocked,
      redacted: telemetry.redacted,
      escalated: telemetry.escalated,
      streamSessions: telemetry.streamSessions,
      inflight: inflight.size,
      recent: telemetry.recent.slice(0, 20),
    }),
  });
}
