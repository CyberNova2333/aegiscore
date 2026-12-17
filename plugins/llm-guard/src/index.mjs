// SPDX-License-Identifier: AGPL-3.0-only
// Out-of-process Cordis 4 extension plugin entry (order: 50) for multimodal Generative LLM moderation & native holdback streaming.
import {
  CONTENT_INSPECT_V2_PROTOCOL_VERSION,
  PLUGIN_SECRETS_SLOT,
  applyOutputRedaction,
  buildContentInspectRequest,
  isAliyunReviewComplete,
  validateConsolePanelDecl,
} from '@aegis/shared';
import { randomUUID } from 'node:crypto';
import { contract } from './contract.mjs';
import {
  loadEffectiveModerationConfig,
  resolveRouteModerationPolicy,
} from './config-store.mjs';
import { createInvocationCorrelationStore } from './correlation.mjs';
import {
  StreamInspectSession,
  extractAllFinalResultPackets,
} from './stream-session.mjs';
import { buildFailClosedModerationVerdict, createModerationEngineClient } from './service-manager.mjs';

export { contract } from './contract.mjs';
export {
  moderationConfigFilePath,
  loadEffectiveModerationConfig,
  resolveRouteModerationPolicy,
} from './config-store.mjs';
export { createInvocationCorrelationStore } from './correlation.mjs';
export { StreamInspectSession } from './stream-session.mjs';
export { createModerationEngineClient } from './service-manager.mjs';

export const name = 'plugin-llm-guard';

const MAX_RECENT_EVENTS = 12;
const MAX_ACTIVE_STREAMS = 1024;
const MAX_CORRELATION_DIGEST_CHARS = 8 * 1024;
const VERDICT_SEVERITY = { allow: 0, escalate: 1, redact: 2, block: 3 };

function matchesAliyunRequest(proof, request, config, exactText = false) {
  const packets = request.modalityPackets || [];
  const rasterMimes = ['image/png', 'image/jpeg', 'image/gif', 'image/webp'];
  const explicitRasterCount = packets.filter(
    packet => packet.modality === 'image' && rasterMimes.includes(packet.mimeType),
  ).length;
  const hasDynamicImagePacket = packets.some(
    packet => packet.modality === 'image' && !rasterMimes.includes(packet.mimeType),
  );
  const options = {
    apiFamily: config.aliyunApiFamily,
    stage: request.stage,
    ...(hasDynamicImagePacket ? {} : { imageCount: explicitRasterCount }),
  };
  if (hasDynamicImagePacket && (!Number.isInteger(proof?.imageCount) || proof.imageCount < explicitRasterCount)) {
    return false;
  }
  const texts = packets.filter(packet => packet.modality === 'text' && typeof packet.inlineData === 'string'
    && packet.inlineData.length > 0).map(packet => packet.inlineData);
  const payload = request.payload;
  const simplePayload = payload == null || typeof payload === 'string'
    || (typeof payload === 'object' && !Array.isArray(payload)
      && Object.keys(payload).every(key => key === 'text')
      && (payload.text === undefined || typeof payload.text === 'string'));
  const candidate = typeof payload === 'string' ? payload : payload?.text;
  // These payloads add no text beyond the packets under the Worker's line
  // deduplication. Documents, SVG and richer payloads retain extraction semantics.
  const coveredPayload = !candidate || (typeof candidate === 'string' && texts.some(text =>
    text === candidate || text.startsWith(candidate + '\n') || text.endsWith('\n' + candidate)
      || text.includes('\n' + candidate + '\n')));
  const plainPackets = packets.every(packet => packet.modality === 'text'
    || (packet.modality === 'image' && ['image/png', 'image/jpeg', 'image/gif', 'image/webp'].includes(packet.mimeType)));
  if (exactText || (simplePayload && coveredPayload && plainPackets)) {
    const text = texts.join('\n');
    if (text.length > (exactText ? 4000 : 10000) || !text.isWellFormed()) return false;
    options.textCodePoints = [...text].length;
  }
  return isAliyunReviewComplete(proof, options);
}

function pickHigherVerdict(a, b) {
  if (!a) return b || null;
  if (!b) return a;
  const sa = VERDICT_SEVERITY[a.decision] ?? 0;
  const sb = VERDICT_SEVERITY[b.decision] ?? 0;
  return sb > sa ? b : a;
}

function inactiveStreamResult() {
  const verdict = {
    protocolVersion: 2, decision: 'block', failClosed: true,
    categories: ['moderation.fail_closed'], ruleId: 'MODERATION-STREAM-STATE',
    reason: 'Stream is not active.',
  };
  return { blocked: true, code: 'MODERATION_FAIL_CLOSED', rule: verdict.ruleId, reason: verdict.reason, verdict };
}

function normalizeStreamChunkItem(rawItem) {
  if (rawItem && typeof rawItem === 'object') {
    if (rawItem.type && rawItem.type !== 'text' && rawItem.type !== 'delta') {
      return rawItem;
    }
    return {
      type: 'text',
      text: typeof rawItem.text === 'string' ? rawItem.text : '',
      ...(rawItem.redacted === true ? { redacted: true } : {}),
    };
  }
  return { type: 'text', text: typeof rawItem === 'string' ? rawItem : '' };
}
const CANARY_INJECTION_RULES = new Set([
  'CANARY-DELIMITER-BREAK', 'CANARY-FAKE-TOOL-CALL', 'CANARY-COMPLIED-OVERRIDE', 'CANARY-UNSAFE-COMPLIANCE',
]);

function injectionCategory(verdict) {
  if (verdict.ruleId === 'MOD-RULE-PROMPT-INJECTION') return 'prompt.injection';
  const category = verdict.categories?.find(v => v === 'prompt.injection' || v === 'prompt.indirect_injection');
  if (category) return category;
  if (verdict.inducement?.canaryInduced && CANARY_INJECTION_RULES.has(verdict.ruleId)) return 'prompt.inducement';
  return null;
}

function summarizeText(value, limit = MAX_CORRELATION_DIGEST_CHARS) {
  if (typeof value === 'string') return value.slice(0, limit);
  if (value === null || value === undefined) return '';
  try {
    const json = JSON.stringify(value);
    return typeof json === 'string' ? json.slice(0, limit) : '';
  } catch {
    return '';
  }
}

// H-1 (2026-12-09 cyclic review): a redact verdict names the offending text, but
// tool-call arguments are structured JSON whose rewrite semantics cannot be
// defined safely. When the deliverable response carries tool_calls/function_call
// payloads, redaction must degrade to a Fail-Closed block — never deliver the
// original arguments under a "redact" label.
function responseCarriesToolCallPayload(value, depth = 0, seen = new Set()) {
  if (depth > 8 || value === null || typeof value !== 'object') return false;
  if (seen.has(value)) return false;
  seen.add(value);
  if (Array.isArray(value)) {
    if (value.length > 64) return false;
    for (const item of value) {
      if (responseCarriesToolCallPayload(item, depth + 1, seen)) return true;
    }
    return false;
  }
  let visited = 0;
  for (const [key, child] of Object.entries(value)) {
    visited += 1;
    if (visited > 128) return false;
    if (key === 'tool_calls' && Array.isArray(child) && child.length > 0) return true;
    if (key === 'function_call' && child && typeof child === 'object' && !Array.isArray(child)) return true;
    if (responseCarriesToolCallPayload(child, depth + 1, seen)) return true;
  }
  return false;
}

function collectInputPackets(input) {
  if (Array.isArray(input?.modalityPackets) && input.modalityPackets.length > 0) {
    return input.modalityPackets;
  }
  const text = typeof input?.text === 'string' ? input.text : summarizeText(input?.payload);
  return text ? [{ modality: 'text', refKind: 'inline', inlineData: text }] : [];
}

function scopedModerationConfig(config, policy) {
  return {
    ...config,
    mode: policy.mode,
    policyProfile: policy.policyProfile,
    ...(policy.mode === 'guard-plus-canary' ? {
      canary: { ...(config.canary || {}), enabled: true },
    } : {}),
    ...(policy.policyProfile === 'strict' ? {
      fallback: { ...config.fallback, onAllFailedInput: 'block', onAllFailedOutput: 'block' },
    } : {}),
    ...(Number.isInteger(policy?.holdbackChars) ? {
      streaming: { ...(config.streaming || {}), holdbackChars: policy.holdbackChars },
    } : {}),
  };
}

function collectOutputPackets(output) {
  const target = output?.response ?? output;
  const extracted = extractAllFinalResultPackets(target);
  const explicitRaw = Array.isArray(output?.modalityPackets) && output.modalityPackets.length > 0
    ? output.modalityPackets
    : (Array.isArray(output?.response?.modalityPackets) && output.response.modalityPackets.length > 0
      ? output.response.modalityPackets
      : null);
  if (!explicitRaw) return extracted;

  const seenText = new Set(
    extracted
      .filter(p => p.modality === 'text' && typeof p.inlineData === 'string' && p.inlineData.length > 0)
      .map(p => p.inlineData),
  );
  const merged = [...extracted];
  for (const pkt of explicitRaw) {
    if (!pkt || typeof pkt !== 'object') continue;
    if (pkt.modality === 'text') {
      const inlineData = typeof pkt.inlineData === 'string' ? pkt.inlineData : '';
      if (inlineData && seenText.has(inlineData)) continue;
      if (inlineData) seenText.add(inlineData);
    }
    merged.push(pkt);
  }
  if (merged.length > 64) {
    throw Object.assign(new RangeError('Output exceeds 64 modality packets.'), { status: 400 });
  }
  return merged;
}

function stripRedundantMediaDataFromPayload(payload, packets) {
  if (!payload || typeof payload !== 'object') return payload;
  if (!Array.isArray(packets) || !packets.some(p => p && p.modality !== 'text')) return payload;
  const seen = new WeakSet();
  const clone = (val, depth = 0) => {
    if (!val || typeof val !== 'object' || depth >= 16) return val;
    if (seen.has(val)) return val;
    seen.add(val);
    if (Array.isArray(val)) {
      let changed = false;
      const out = val.map(item => {
        const next = clone(item, depth + 1);
        if (next !== item) changed = true;
        return next;
      });
      return changed ? out : val;
    }
    const objType = val.type;
    if (objType === 'image_url') {
      if (typeof val.image_url === 'string' && val.image_url.length > 1024 && /^\s*data:/i.test(val.image_url)) {
        return { ...val, image_url: '[media-in-packets]' };
      }
      if (val.image_url && typeof val.image_url === 'object' && typeof val.image_url.url === 'string'
        && val.image_url.url.length > 1024 && /^\s*data:/i.test(val.image_url.url)) {
        return { ...val, image_url: { ...val.image_url, url: '[media-in-packets]' } };
      }
    }
    if (objType === 'input_audio' && val.input_audio && typeof val.input_audio === 'object'
      && typeof val.input_audio.data === 'string' && val.input_audio.data.length > 1024) {
      return { ...val, input_audio: { ...val.input_audio, data: '[media-in-packets]' } };
    }
    if ((objType === 'image' || objType === 'audio' || objType === 'video' || objType === 'document')
      && typeof val.data === 'string' && val.data.length > 1024) {
      return { ...val, data: '[media-in-packets]' };
    }
    let changed = false;
    const out = {};
    for (const [k, v] of Object.entries(val)) {
      const next = clone(v, depth + 1);
      if (next !== v) changed = true;
      out[k] = next;
    }
    return changed ? out : val;
  };
  return clone(payload, 0);
}

export async function apply(ctx, cfg = {}) {
  const inspectSlot = ctx.get('content:inspect@1');
  const streamSlot = ctx.get('content:stream@1');
  const panelSlot = ctx.get('console:panel@1');
  const secretsFacade = contract.consumes.includes(PLUGIN_SECRETS_SLOT) ? ctx.get(PLUGIN_SECRETS_SLOT) : null;

  const client = cfg.client || createModerationEngineClient({
    baseUrl: cfg.engineBaseUrl || null,
    pythonPath: cfg.pythonPath,
    spawnService: cfg.spawnService ?? !cfg.engineBaseUrl,
    timeoutMs: cfg.timeoutMs,
    serviceToken: cfg.serviceToken || null,
    secretsFacade,
    inspectTransport: cfg.inspectTransport || null,
    getBlockedOrigins: cfg.getBlockedOrigins || null,
    blockedOrigins: cfg.blockedOrigins || [],
    maxWorkerRssBytes: cfg.maxWorkerRssBytes,
    rssCheckIntervalMs: cfg.rssCheckIntervalMs,
    poolSize: cfg.workerPoolSize,
  });
  // Register ownership before callbacks or eager startup can fail mounting.
  ctx.effect(() => async () => {
    if (typeof cfg.onRegisterMetricsProvider === 'function') {
      try { cfg.onRegisterMetricsProvider(null); } catch {}
    }
    if (!cfg.client && typeof client.close === 'function') await client.close();
  }, 'llm-guard:close-client');
  if (typeof cfg.onRegisterMetricsProvider === 'function' && typeof client.getMetrics === 'function') {
    cfg.onRegisterMetricsProvider(() => client.getMetrics());
  }

  const correlation = createInvocationCorrelationStore({ maxEntries: MAX_ACTIVE_STREAMS });
  const correlationAbortCleanups = new Map();
  const activeStreams = new Map();

  function detachCorrelationAbort(requestId) {
    if (typeof requestId !== 'string' || !requestId) return;
    const cleanup = correlationAbortCleanups.get(requestId);
    if (cleanup) {
      correlationAbortCleanups.delete(requestId);
      cleanup();
    }
  }

  function removeActiveStream(streamId) {
    const entry = activeStreams.get(streamId);
    if (!entry) return null;
    activeStreams.delete(streamId);
    entry.cleanup?.();
    return entry.session;
  }

  function rememberDisabledStream(meta) {
    if (!meta.streamId || activeStreams.get(meta.streamId)?.disabled) return;
    while (activeStreams.size >= MAX_ACTIVE_STREAMS) {
      const oldestId = activeStreams.keys().next().value;
      if (oldestId === undefined) break;
      removeActiveStream(oldestId)?.abort('Evicted oldest active stream session due to capacity limit.');
    }
    let cleanup = null;
    if (meta.signal && typeof meta.signal.addEventListener === 'function') {
      const onAbort = () => {
        removeActiveStream(meta.streamId);
        detachCorrelationAbort(meta.requestId);
        correlation.clearInput(meta.requestId);
      };
      meta.signal.addEventListener('abort', onAbort, { once: true });
      cleanup = () => meta.signal.removeEventListener('abort', onAbort);
    }
    activeStreams.set(meta.streamId, { session: null, disabled: true, cleanup });
  }

  ctx.effect(() => () => {
    for (const streamId of [...activeStreams.keys()]) removeActiveStream(streamId)?.abort('LLM guard plugin unloading.');
    for (const reqId of [...correlationAbortCleanups.keys()]) detachCorrelationAbort(reqId);
    correlation.dispose();
  }, 'llm-guard:close-sessions');

  const stats = {
    inspectedInput: 0,
    inspectedOutput: 0,
    inspectedCombined: 0,
    inspectedStreamChunks: 0,
    blocked: 0,
    redacted: 0,
    escalated: 0,
    failClosed: 0,
    canaryTested: 0,
    canaryInduced: 0,
    fallbackUsed: 0,
    recentEvents: [],
  };

  function getConfig() {
    return loadEffectiveModerationConfig({
      stateDir: cfg.stateDir || null,
      readStoredConfig: cfg.readStoredConfig,
      inlineConfig: cfg.moderation || cfg.inlineConfig || null,
      blockedOrigins: typeof cfg.getBlockedOrigins === 'function' ? cfg.getBlockedOrigins() : (cfg.blockedOrigins || []),
      preferInlineConfig: cfg.preferInlineConfig === true,
    });
  }

  function readConfigOrError(stage, requestId = '') {
    try {
      return { config: getConfig(), error: null };
    } catch {
      const verdict = buildFailClosedModerationVerdict(stage, 'Moderation configuration is invalid; failing closed.', {
        ruleId: 'MODERATION-CONFIG-ERROR',
        requestId,
        decision: 'block',
      });
      return {
        config: null,
        error: {
          blocked: true,
          code: 'MODERATION_FAIL_CLOSED',
          rule: 'MODERATION-CONFIG-ERROR',
          reason: 'Moderation configuration is invalid; failing closed.',
          verdict,
        },
      };
    }
  }

  function recordVerdict(stage, route, verdict, telemetry) {
    if (stage === 'input') stats.inspectedInput += 1;
    else if (stage === 'combined') stats.inspectedCombined += 1;
    else if (stage === 'stream_chunk' || stage === 'stream_end') stats.inspectedStreamChunks += 1;
    else stats.inspectedOutput += 1;

    if (verdict?.inducement?.tested) stats.canaryTested += 1;
    if (verdict?.inducement?.canaryInduced) stats.canaryInduced += 1;
    if (telemetry?.fallbackUsed) stats.fallbackUsed += 1;
    if (verdict?.failClosed) stats.failClosed += 1;
    if (verdict?.decision === 'block') stats.blocked += 1;
    else if (verdict?.decision === 'redact') stats.redacted += 1;
    else if (verdict?.decision === 'escalate') stats.escalated += 1;

    if (verdict && verdict.decision !== 'allow') {
      stats.recentEvents.unshift({
        time: new Date().toISOString().slice(11, 19),
        route: String(route || 'default').slice(0, 48),
        stage,
        decision: verdict.decision,
        ruleId: verdict.ruleId || (verdict.inducement?.canaryInduced ? 'CANARY-INDUCED' : 'MODERATION'),
        engine: String(telemetry?.engineUsed || 'engine').slice(0, 32),
      });
      if (stats.recentEvents.length > MAX_RECENT_EVENTS) {
        stats.recentEvents.length = MAX_RECENT_EVENTS;
      }
    }
  }

  async function inspectWithConfig(requestObj, config, { signal, alertContext, includesInput = false } = {}) {
    const out = await client.inspect(requestObj, config, { signal });
    let verdict = out?.verdict ?? out;
    const telemetry = out?.telemetry ?? {};
    if (verdict?.decision === 'allow' && telemetry.engineUsed === 'cloud-aliyun'
      && (config.cloudProvider !== 'aliyun-green' || config.cloudOptIn !== true
        || !matchesAliyunRequest(telemetry.providerReview, requestObj, config))) {
      verdict = buildFailClosedModerationVerdict(requestObj.stage, 'Selected Aliyun review did not complete.', {
        ruleId: 'MODERATION-CLOUD-REVIEW-MISSING', requestId: requestObj.requestId,
      });
    }
    recordVerdict(requestObj.stage, requestObj.route, verdict, telemetry);
    const rule = injectionCategory(verdict);
    if (rule && !verdict.failClosed && cfg.recordInjection) {
      const { stage, requestId, route } = requestObj;
      const stream = stage === 'stream_chunk' || stage === 'stream_end';
      const hasOutputText = requestObj.modalityPackets?.some(p => p.modality === 'text' && p.inlineData?.trim());
      const mixed = includesInput && !hasOutputText;
      let action = verdict.decision;
      if (action === 'redact' && (stage === 'input' || (stream && config.streaming.redactPolicy === 'strict-block'))) action = 'block';
      if (action === 'escalate' && stage !== 'input') action = stream ? 'allow' : 'block';
      cfg.recordInjection({
        ...alertContext,
        requestId,
        route,
        rule,
        action,
        stage,
        source: stage === 'input' ? 'input' : mixed ? 'combined' : 'output',
      }, config.injectionAlerts);
    }
    return { verdict, telemetry };
  }

  if (cfg.eagerStart === true) {
    await client.ensureRunning();
  }

  if (inspectSlot) {
    // Runs strictly AFTER offline rule-fence (order: 10).
    inspectSlot.hook('before', async input => {
      if (input.skipInput === true) return input;
      const cfgRead = readConfigOrError('input', input.requestId);
      if (cfgRead.error) return { ...input, ...cfgRead.error };
      const config = cfgRead.config;
      const policy = resolveRouteModerationPolicy(config, input.route);
      if (!policy.enabled || policy.exempt) return input;

      const scopedConfig = scopedModerationConfig(config, policy);
      const packets = collectInputPackets(input);
      const digestText = typeof input.text === 'string' ? input.text : summarizeText(input.payload);

      const recordCorrelatedInput = () => {
        if (policy.scope !== 'combined' || typeof input.requestId !== 'string' || !input.requestId) return;
        if (input.signal?.aborted) return;
        detachCorrelationAbort(input.requestId);
        while (correlationAbortCleanups.size >= MAX_ACTIVE_STREAMS) {
          const oldestReqId = correlationAbortCleanups.keys().next().value;
          if (oldestReqId === undefined) break;
          detachCorrelationAbort(oldestReqId);
        }
        correlation.recordInput(input.requestId, {
          route: input.route || 'default',
          model: input.model || '',
          textDigest: digestText,
          modalityCount: packets.length,
        });
        if (input.signal && typeof input.signal.addEventListener === 'function') {
          const onAbort = () => {
            correlationAbortCleanups.delete(input.requestId);
            correlation.clearInput(input.requestId);
          };
          input.signal.addEventListener('abort', onAbort, { once: true });
          correlationAbortCleanups.set(input.requestId, () => {
            input.signal.removeEventListener('abort', onAbort);
          });
        }
      };

      if (policy.scope === 'output-only' && !input.forceStage) return input;

      const req = buildContentInspectRequest({
        protocolVersion: CONTENT_INSPECT_V2_PROTOCOL_VERSION,
        stage: 'input',
        requestId: input.requestId,
        route: input.route || 'default',
        model: input.model || null,
        payload: stripRedundantMediaDataFromPayload(input.payload ?? { text: digestText }, packets),
        modalityPackets: packets,
        metadata: { mode: policy.mode, policyProfile: policy.policyProfile, scope: policy.scope },
      });
      const { verdict, telemetry } = await inspectWithConfig(req, scopedConfig, {
        signal: input.signal,
        alertContext: input.alertContext,
      });
      if (verdict.decision === 'allow') {
        recordCorrelatedInput();
        return { ...input, inputVerdict: verdict, inputTelemetry: telemetry };
      }
      if (verdict.decision === 'escalate') {
        recordCorrelatedInput();
        return {
          ...input,
          escalated: true,
          inputVerdict: verdict,
          inputTelemetry: telemetry,
        };
      }
      const isFailClosed = verdict.failClosed === true;
      return {
        ...input,
        blocked: true,
        code: isFailClosed ? 'MODERATION_FAIL_CLOSED' : 'MODERATION_BLOCKED',
        rule: verdict.ruleId || 'MODERATION-INPUT-BLOCKED',
        reason: verdict.reason || 'Request blocked by LLM content moderation.',
        verdict,
        telemetry,
      };
    }, { order: 50 });

    inspectSlot.hook('after', async (output, input) => {
      const corrId = typeof input.correlationRequestId === 'string' && input.correlationRequestId
        ? input.correlationRequestId
        : null;
      const handled = !corrId && correlation.consumeStreamHandled(input.requestId);
      if (output?.streamHandled === true || handled) {
        if (!corrId) {
          detachCorrelationAbort(input.requestId);
          correlation.clearInput(input.requestId);
        }
        return output;
      }
      if (output?.blocked === true || input.skipOutput === true) {
        if (!corrId) {
          detachCorrelationAbort(input.requestId);
          correlation.clearInput(input.requestId);
        }
        return output;
      }
      const cfgRead = readConfigOrError(input.forceStage === 'combined' ? 'combined' : 'output', input.requestId);
      if (cfgRead.error) {
        if (!corrId) {
          detachCorrelationAbort(input.requestId);
          correlation.clearInput(input.requestId);
        }
        return cfgRead.error;
      }
      const config = cfgRead.config;
      const policy = resolveRouteModerationPolicy(config, input.route);
      if (!policy.enabled || policy.exempt || (policy.scope === 'input-only' && !input.forceStage)) {
        if (!corrId) {
          detachCorrelationAbort(input.requestId);
          correlation.clearInput(input.requestId);
        }
        return output;
      }
      const scopedConfig = scopedModerationConfig(config, policy);
      if (!corrId) detachCorrelationAbort(input.requestId);
      const correlatedInput = policy.scope === 'combined'
        ? (corrId ? correlation.peekInput(corrId) : correlation.consumeInput(input.requestId))
        : null;
      const stage = input.forceStage === 'combined' || (policy.scope === 'combined' && correlatedInput) ? 'combined' : 'output';
      const packets = collectOutputPackets(output);
      const rawResponse = output?.response ?? output;
      const cleanRawResponse = stripRedundantMediaDataFromPayload(rawResponse, packets);
      const req = buildContentInspectRequest({
        protocolVersion: CONTENT_INSPECT_V2_PROTOCOL_VERSION,
        stage,
        requestId: input.requestId,
        route: input.route || 'default',
        model: input.model || null,
        payload: stage === 'combined' && correlatedInput
          ? { inputDigest: correlatedInput.textDigest, result: cleanRawResponse }
          : cleanRawResponse,
        modalityPackets: packets,
        metadata: { mode: policy.mode, policyProfile: policy.policyProfile, scope: policy.scope },
      });
      const { verdict, telemetry } = await inspectWithConfig(req, scopedConfig, {
        signal: input.signal,
        alertContext: input.alertContext,
        includesInput: Boolean(correlatedInput),
      });
      if (verdict.decision === 'allow') {
        if (output?.redacted === true) {
          return {
            ...(output && typeof output === 'object' ? output : { response: output }),
            telemetry,
          };
        }
        return {
          ...(output && typeof output === 'object' ? output : { response: output }),
          verdict,
          telemetry,
        };
      }
      if (verdict.decision === 'redact') {
        // Fail-closed redaction contract (2026-12-09 cyclic review follow-up):
        // a redact verdict names the offending text, but the deliverable must
        // be structurally rewritten or the decision degrades to a block. The
        // blocked result never carries the raw deliverable, so offending
        // content cannot resurface anywhere downstream.
        const failClosedRedactBlock = (ruleId, reason) => {
          const { redactedPayload, redactions, ...blockVerdict } = verdict;
          return {
            ...(output && typeof output === 'object' ? {
              escalated: Boolean(output.escalated),
              inputVerdict: output.inputVerdict || null,
              inputTelemetry: output.inputTelemetry || null,
            } : {}),
            blocked: true,
            code: 'MODERATION_FAIL_CLOSED',
            rule: ruleId,
            reason,
            verdict: { ...blockVerdict, decision: 'block', ruleId: verdict.ruleId || ruleId },
            telemetry,
          };
        };
        if (responseCarriesToolCallPayload(rawResponse)) {
          // Structured tool-call payloads cannot be safely rewritten in place;
          // delivering the original arguments under a redact label would be
          // fail-open.
          return failClosedRedactBlock('MODERATION-TOOL-REDACT-BLOCKED', 'Redaction cannot be applied to tool-call payloads; failing closed.');
        }
        const redactedResponse = applyOutputRedaction(rawResponse, verdict, { stage });
        if (redactedResponse === null) {
          // Unknown deliverable shape: applyOutputRedaction cannot guarantee
          // the flagged text is replaced, so fail closed instead of appending a
          // redacted text field next to untouched original fields.
          return failClosedRedactBlock('MODERATION-REDACT-UNSAFE-SHAPE', 'Response shape cannot be structurally redacted; failing closed.');
        }
        return {
          ...(output && typeof output === 'object' ? output : {}),
          response: redactedResponse,
          verdict,
          telemetry,
          redacted: true,
        };
      }
      return {
        blocked: true,
        code: verdict.failClosed ? 'MODERATION_FAIL_CLOSED' : 'MODERATION_OUTPUT_BLOCKED',
        rule: verdict.ruleId || 'MODERATION-OUTPUT-BLOCKED',
        reason: verdict.reason || 'Response blocked by LLM content moderation.',
        verdict,
        telemetry,
      };
    }, { order: 50 });
  }

  if (streamSlot) {
    streamSlot.hook('before', async meta => meta, { order: 50 });

    streamSlot.hook('after', async (output, meta) => {
      if (output?.blocked === true) {
        if (meta.streamId) {
          const removed = removeActiveStream(meta.streamId);
          removed?.abort('Stream blocked by upstream guard.');
        }
        if (meta.requestId) {
          detachCorrelationAbort(meta.requestId);
          correlation.clearInput(meta.requestId);
        }
        return output;
      }
      const cfgRead = readConfigOrError(meta.phase === 'stream_end' ? 'stream_end' : 'stream_chunk', meta.requestId);
      if (cfgRead.error) {
        removeActiveStream(meta.streamId)?.abort('Moderation configuration is invalid; failing closed.');
        detachCorrelationAbort(meta.requestId);
        correlation.clearInput(meta.requestId);
        return cfgRead.error;
      }
      const config = cfgRead.config;
      const policy = resolveRouteModerationPolicy(config, meta.route);
      if (meta.signal?.aborted) {
        removeActiveStream(meta.streamId)?.abort('Content stream aborted before completion.');
        detachCorrelationAbort(meta.requestId);
        correlation.clearInput(meta.requestId);
        return inactiveStreamResult();
      }
      if (!policy.enabled || policy.exempt || policy.scope === 'input-only') {
        const oldEntry = activeStreams.get(meta.streamId);
        const existingSession = meta.streamId && (oldEntry?.session || meta.phase === 'stream_start' || meta.phase === 'stream_end')
          ? removeActiveStream(meta.streamId) : null;
        if (meta.phase !== 'stream_end') rememberDisabledStream(meta);
        if (existingSession) {
          if (meta.requestId) {
            correlation.markStreamHandled(meta.requestId);
            detachCorrelationAbort(meta.requestId);
            correlation.clearInput(meta.requestId);
          }
          if (meta.signal?.aborted) {
            existingSession.abort('Content stream aborted before completion.');
            return inactiveStreamResult();
          }
          // A hot config change must not release a buffer that is still
          // holding a deferred redaction: fail closed instead of draining it.
          if (typeof existingSession.hasDeferredRedact === 'function' && existingSession.hasDeferredRedact()) {
            return {
              blocked: true,
              code: 'MODERATION_FAIL_CLOSED',
              rule: 'MODERATION-STREAM-REDACT-PENDING',
              reason: 'Stream held a deferred redaction when the review policy changed; failing closed.',
            };
          }
          if (typeof existingSession.hasUninspected === 'function' && existingSession.hasUninspected()) {
            return {
              blocked: true,
              code: 'MODERATION_FAIL_CLOSED',
              rule: 'MODERATION-STREAM-UNINSPECTED-PENDING',
              reason: 'Stream held uninspected text when the review policy changed; failing closed.',
            };
          }
          const drained = existingSession.drainPending();
          if (meta.phase === 'stream_chunk') {
            const incoming = output && typeof output === 'object' && Array.isArray(output.releaseChunks)
              ? output.releaseChunks
              : (output?.heldBack === true ? [] : [output]);
            const releaseChunks = [...drained, ...incoming].filter(Boolean);
            const anyRedacted = Boolean(output?.redacted === true || releaseChunks.some(c => c?.redacted === true));
            return {
              heldBack: releaseChunks.length === 0,
              releaseChunks,
              verdict: output?.verdict || null,
              ...(anyRedacted ? { redacted: true } : {}),
            };
          }
          if (meta.phase === 'stream_end') {
            const rawResult = output && typeof output === 'object' && Object.hasOwn(output, 'result') ? output.result : output;
            const incoming = output && typeof output === 'object' && Array.isArray(output.releaseChunks)
              ? output.releaseChunks
              : (typeof output?.text === 'string' && output.text.length > 0
                ? [{ type: 'text', text: output.text, ...(output.redacted === true ? { redacted: true } : {}) }]
                : []);
            const releaseChunks = [...drained, ...incoming].filter(Boolean);
            const anyRedacted = Boolean(output?.redacted === true || releaseChunks.some(c => c?.redacted === true));
            return {
              releaseChunks,
              result: rawResult,
              verdict: output?.verdict || null,
              ...(anyRedacted ? { redacted: true } : {}),
            };
          }
        } else if (meta.phase === 'stream_end') {
          removeActiveStream(meta.streamId);
          if (meta.requestId) {
            correlation.markStreamHandled(meta.requestId);
            detachCorrelationAbort(meta.requestId);
            correlation.clearInput(meta.requestId);
          }
        }
        return output;
      }

      // A stream opened (or drained) while disabled has no complete inspection
      // history. A later enable applies to the next stream, never half a stream.
      if (meta.phase !== 'stream_start' && activeStreams.get(meta.streamId)?.disabled) {
        if (meta.phase === 'stream_end') {
          removeActiveStream(meta.streamId);
          correlation.markStreamHandled(meta.requestId);
          detachCorrelationAbort(meta.requestId);
          correlation.clearInput(meta.requestId);
        }
        return output;
      }

      const scopedConfig = scopedModerationConfig(config, policy);
      // SC-1: the stream_end round runs after the active-stream entry has been
      // removed; the removed entry's digest reference is carried through the
      // end round so the final tail/result inspections can keep referencing.
      let carriedStreamEntry = null;
      const runStreamInspect = async ({ stage, streamId, requestId, route, model, seq, payload, modalityPackets }) => {
        const correlated = policy.scope === 'combined' ? correlation.peekInput(requestId) : null;
        const buildRequest = digestFields => buildContentInspectRequest({
          protocolVersion: CONTENT_INSPECT_V2_PROTOCOL_VERSION,
          stage,
          requestId,
          streamId,
          seq,
          route: route || 'default',
          model: model || null,
          payload: correlated && digestFields ? { ...digestFields, chunk: payload } : payload,
          modalityPackets: modalityPackets || null,
          metadata: { mode: policy.mode, policyProfile: policy.policyProfile, scope: policy.scope },
        });
        const runInspect = digestFields => inspectWithConfig(buildRequest(digestFields), scopedConfig, {
          signal: meta.signal,
          alertContext: meta.alertContext,
          includesInput: Boolean(correlated),
        });
        if (!correlated) return (await runInspect(null)).verdict;
        // SC-1 (context-sharing protocol): with reuseInputDigest enabled, the
        // first combined round registers the full digest under a fresh
        // unpredictable cache id bound to this request; later rounds send only
        // the reference. The id is pinned to the observed worker generation,
        // and any miss falls back to one re-registration before failing
        // closed — never to skipping the combined-context semantics.
        const reuseDigest = scopedConfig.streaming?.reuseInputDigest === true;
        const streamEntry = meta.phase === 'stream_end' ? carriedStreamEntry : activeStreams.get(streamId);
        if (!reuseDigest || !streamEntry) {
          return (await runInspect({ inputDigest: correlated.textDigest })).verdict;
        }
        // L-1 (2026-12-09 cyclic review): under a worker pool the generation
        // check must observe the slot that actually serves this stream, not
        // the pool's primary slot. Non-pool clients keep the plain metrics
        // path; clients without metrics (mock transports) keep a null pid.
        const affinityKey = (typeof streamId === 'string' && streamId)
          || (typeof requestId === 'string' && requestId)
          || null;
        const currentPid = typeof client.getMetricsForAffinity === 'function'
          ? (client.getMetricsForAffinity(affinityKey)?.pid ?? null)
          : (typeof client.getMetrics === 'function' ? (client.getMetrics()?.pid ?? null) : null);
        let ref = streamEntry.digestRef && streamEntry.digestRef.workerPid === currentPid ? streamEntry.digestRef : null;
        for (let attempt = 0; attempt < 2; attempt += 1) {
          if (ref) {
            const out = await runInspect({ inputDigestRef: ref.id });
            if (out.verdict?.ruleId !== 'MODERATION-DIGEST-MISS') return out.verdict;
            // Cache dropped or worker rotated: rebuild the registration.
            streamEntry.digestRef = null;
            ref = null;
            continue;
          }
          const id = randomUUID();
          const out = await runInspect({ inputDigest: correlated.textDigest, digestCacheId: id });
          if (out.verdict?.ruleId !== 'MODERATION-DIGEST-MISS') {
            streamEntry.digestRef = { id, workerPid: currentPid };
            return out.verdict;
          }
          // A miss on a registration round is abnormal; one retry with a
          // fresh id, then the loop ends and fails closed below.
        }
        return buildFailClosedModerationVerdict(stage, 'Input digest reference could not be established; failing closed.', {
          ruleId: 'MODERATION-DIGEST-MISS',
          requestId,
          decision: 'block',
        });
      };

      if (meta.phase === 'stream_start') {
        if (activeStreams.has(meta.streamId)) {
          removeActiveStream(meta.streamId)?.abort('Replaced duplicate stream session.');
        }
        while (activeStreams.size >= MAX_ACTIVE_STREAMS) {
          const oldestId = activeStreams.keys().next().value;
          if (oldestId === undefined) break;
          removeActiveStream(oldestId)?.abort('Evicted oldest active stream session due to capacity limit.');
        }
        const session = new StreamInspectSession({
          streamId: meta.streamId,
          requestId: meta.requestId,
          route: meta.route || 'default',
          model: meta.model || '',
          overlapChars: scopedConfig.streaming.overlapChars,
          holdbackChars: scopedConfig.streaming.holdbackChars,
          maxPendingBytes: scopedConfig.streaming.maxPendingBytes,
          redactPolicy: scopedConfig.streaming.redactPolicy,
        });
        let cleanup = null;
        if (meta.signal && typeof meta.signal.addEventListener === 'function') {
          if (meta.signal.aborted) {
            session.abort('Content stream aborted before completion.');
            detachCorrelationAbort(meta.requestId);
            correlation.clearInput(meta.requestId);
            return {
              blocked: true,
              code: 'MODERATION_STREAM_BLOCKED',
              rule: 'MODERATION-STREAM-ABORTED',
              reason: 'Content stream aborted before completion.',
            };
          }
          const onAbort = () => {
            const removed = removeActiveStream(meta.streamId);
            removed?.abort('Content stream aborted before completion.');
            detachCorrelationAbort(meta.requestId);
            correlation.clearInput(meta.requestId);
          };
          meta.signal.addEventListener('abort', onAbort, { once: true });
          cleanup = () => meta.signal.removeEventListener('abort', onAbort);
        }
        activeStreams.set(meta.streamId, { session, cleanup, digestRef: null });
        return output;
      }

      if (meta.phase === 'stream_chunk') {
        const entry = activeStreams.get(meta.streamId);
        if (!entry || meta.signal?.aborted) return inactiveStreamResult();
        // LA-1 shared lookahead: with the compatibility dedup option enabled,
        // the upstream withheld tail snapshot widens every inspection input and
        // reduces the effective holdback. The tail is a read-only hint; the
        // detector never treats an upstream "safe" claim as its own verdict.
        // Recomputed per chunk so live configuration changes cannot leave
        // stale state; a missing tail leaves the independent window intact.
        const dedupLookahead = scopedConfig.streaming?.deduplicateUpstreamHoldback === true;
        entry.session.setHoldbackChars(
          Number.isInteger(scopedConfig.streaming?.holdbackChars)
            ? scopedConfig.streaming.holdbackChars : 160,
        );
        const upstreamTail = dedupLookahead && typeof output?.streamLookaheadTail === 'string'
          ? output.streamLookaheadTail : '';
        entry.session.noteUpstreamLookahead(upstreamTail);
        if (output?.heldBack === true && !Array.isArray(output.releaseChunks)) {
          return { ...output, text: '', releaseChunks: [] };
        }
        const upstreamVerdict = output && typeof output === 'object' ? (output.verdict || null) : null;
        if (output && typeof output === 'object' && Array.isArray(output.releaseChunks)) {
          if (output.releaseChunks.length === 0) {
            return {
              ...output,
              heldBack: true,
              releaseChunks: [],
              verdict: upstreamVerdict,
            };
          }
          const released = [];
          let bestVerdict = upstreamVerdict;
          for (const rawItem of output.releaseChunks) {
            const res = await entry.session.pushChunk(normalizeStreamChunkItem(rawItem), runStreamInspect);
            if (meta.signal?.aborted || activeStreams.get(meta.streamId) !== entry) {
              removeActiveStream(meta.streamId)?.abort('Content stream aborted before completion.');
              correlation.markStreamHandled(meta.requestId);
              detachCorrelationAbort(meta.requestId);
              correlation.clearInput(meta.requestId);
              return inactiveStreamResult();
            }
            if (res.blocked) {
              removeActiveStream(meta.streamId);
              correlation.markStreamHandled(meta.requestId);
              detachCorrelationAbort(meta.requestId);
              correlation.clearInput(meta.requestId);
              return { blocked: true, code: res.code, rule: res.rule, reason: res.reason, verdict: res.verdict };
            }
            bestVerdict = pickHigherVerdict(bestVerdict, res.verdict);
            if (Array.isArray(res.releaseChunks) && res.releaseChunks.length > 0) {
              released.push(...res.releaseChunks);
            }
          }
          const anyRedacted = Boolean(
            output.redacted === true
            || bestVerdict?.decision === 'redact'
            || released.some(c => c?.redacted === true)
          );
          return {
            heldBack: released.length === 0,
            releaseChunks: released,
            verdict: bestVerdict,
            ...(anyRedacted ? { redacted: true } : {}),
          };
        }

        const chunkToPush = normalizeStreamChunkItem(output);
        const res = await entry.session.pushChunk(chunkToPush, runStreamInspect);
        if (meta.signal?.aborted || activeStreams.get(meta.streamId) !== entry) {
          removeActiveStream(meta.streamId)?.abort('Content stream aborted before completion.');
          correlation.markStreamHandled(meta.requestId);
          detachCorrelationAbort(meta.requestId);
          correlation.clearInput(meta.requestId);
          return inactiveStreamResult();
        }
        if (res.blocked) {
          removeActiveStream(meta.streamId);
          correlation.markStreamHandled(meta.requestId);
          detachCorrelationAbort(meta.requestId);
          correlation.clearInput(meta.requestId);
          return { blocked: true, code: res.code, rule: res.rule, reason: res.reason, verdict: res.verdict };
        }
        const bestVerdict = pickHigherVerdict(upstreamVerdict, res.verdict);
        const anyRedacted = Boolean(
          output?.redacted === true
          || bestVerdict?.decision === 'redact'
          || res.releaseChunks?.some(c => c?.redacted === true)
        );
        return {
          heldBack: res.heldBack,
          releaseChunks: res.releaseChunks,
          verdict: bestVerdict,
          ...(anyRedacted ? { redacted: true } : {}),
        };
      }

      if (meta.phase === 'stream_end') {
        // SC-1: capture the entry (which owns digestRef) before removal; the
        // removed session alone has no digestRef, which previously forced the
        // first stream_end round to re-register the full digest.
        const closingEntry = activeStreams.get(meta.streamId) || null;
        const session = removeActiveStream(meta.streamId);
        carriedStreamEntry = closingEntry ? { digestRef: closingEntry.digestRef ?? null } : null;
        correlation.markStreamHandled(meta.requestId);
        try {
          if (!session || meta.signal?.aborted) return inactiveStreamResult();
          const rawResult = output && typeof output === 'object' && Object.hasOwn(output, 'result') ? output.result : output;
          const upstreamVerdict = output && typeof output === 'object' ? (output.verdict || null) : null;
          let bestVerdict = upstreamVerdict;
          const combinedReleaseChunks = [];

          let upstreamTailItems = [];
          if (output && typeof output === 'object') {
            if (Array.isArray(output.releaseChunks) && output.releaseChunks.length > 0) {
              upstreamTailItems = output.releaseChunks;
            } else if (typeof output.text === 'string' && output.text.length > 0) {
              upstreamTailItems = [{ type: 'text', text: output.text, ...(output.redacted === true ? { redacted: true } : {}) }];
            }
          }

          for (const rawItem of upstreamTailItems) {
            const pushRes = await session.pushChunk(normalizeStreamChunkItem(rawItem), runStreamInspect, { deferTextInspection: true });
            if (meta.signal?.aborted) {
              session.abort('Content stream aborted before completion.');
              return inactiveStreamResult();
            }
            if (pushRes.blocked) {
              return { blocked: true, code: pushRes.code, rule: pushRes.rule, reason: pushRes.reason, verdict: pushRes.verdict };
            }
            bestVerdict = pickHigherVerdict(bestVerdict, pushRes.verdict);
            if (Array.isArray(pushRes.releaseChunks) && pushRes.releaseChunks.length > 0) {
              combinedReleaseChunks.push(...pushRes.releaseChunks);
            }
          }

          const res = await session.finalize(rawResult, runStreamInspect);
          if (meta.signal?.aborted) {
            session.abort('Content stream aborted before completion.');
            return inactiveStreamResult();
          }
          if (res.blocked) {
            return { blocked: true, code: res.code, rule: res.rule, reason: res.reason, verdict: res.verdict };
          }
          bestVerdict = pickHigherVerdict(bestVerdict, res.verdict);
          if (Array.isArray(res.releaseChunks) && res.releaseChunks.length > 0) {
            combinedReleaseChunks.push(...res.releaseChunks);
          }

          const anyRedacted = Boolean(
            output?.redacted === true
            || bestVerdict?.decision === 'redact'
            || combinedReleaseChunks.some(c => c?.redacted === true)
          );
          return {
            releaseChunks: combinedReleaseChunks,
            result: res.result,
            verdict: bestVerdict,
            ...(anyRedacted ? { redacted: true } : {}),
          };
        } finally {
          carriedStreamEntry = null;
          detachCorrelationAbort(meta.requestId);
          correlation.clearInput(meta.requestId);
        }
      }

      return output;
    }, { order: 50 });
  }

  if (panelSlot) {
    panelSlot.register('llm-guard', validateConsolePanelDecl({
      id: 'llm-guard',
      title: '多模态 LLM 内容审查（order: 50）',
      subtitle: 'Local Guard / Ollama + Canary 防诱导探针 + 云端安全 API（独立 / 合并 / 流式暂留）',
      category: 'moderation',
      order: 20,
      executionBoundary: 'out-of-process',
      getSnapshot() {
        let config;
        try {
          config = getConfig();
        } catch {
          return {
            status: 'error',
            summary: [{ label: '配置状态', value: 'moderation 配置无效（Fail-Closed）', tone: 'danger' }],
            notices: [{ tone: 'danger', text: '存储的 moderation 配置未通过校验；审查路径将一律 Fail-Closed 阻断，请在控制台修正后重试。' }],
            table: { columns: ['时间', '路由', '阶段', '动作', '规则码', '执行引擎'], rows: [] },
          };
        }
        const totalInspected = stats.inspectedInput + stats.inspectedOutput + stats.inspectedCombined;
        const status = stats.failClosed > 0
          ? 'error'
          : (stats.blocked > 0 || stats.canaryInduced > 0 ? 'warn' : 'ok');
        const notices = [];
        if (config.cloudOptIn) {
          notices.push({
            tone: 'info',
            text: `云端内容审查已授权开启（Provider: ${config.cloudProvider}）；离线规则围栏仍先于外发执行。`,
          });
        } else {
          notices.push({
            tone: 'info',
            text: '当前处于纯本机审查模式（cloudOptIn=false），可在控制台「LLM 审查策略」与「密钥库」中配置云端开关与凭据。',
          });
        }
        return {
          status,
          summary: [
            { label: '审查模式', value: config.mode, tone: 'info' },
            { label: '回退策略', value: config.policyProfile, tone: 'info' },
            { label: '累计审查', value: String(totalInspected), tone: 'info' },
            { label: '流式分块', value: String(stats.inspectedStreamChunks), tone: 'info' },
            { label: 'Canary 命中', value: `${stats.canaryInduced}/${stats.canaryTested}`, tone: stats.canaryInduced > 0 ? 'warn' : 'ok' },
            { label: '阻断/脱敏/升级', value: `${stats.blocked}/${stats.redacted}/${stats.escalated}`, tone: stats.blocked > 0 ? 'warn' : 'ok' },
            { label: '自动回退', value: String(stats.fallbackUsed), tone: stats.fallbackUsed > 0 ? 'warn' : 'ok' },
          ],
          table: {
            columns: ['时间', '路由', '阶段', '动作', '规则码', '执行引擎'],
            rows: stats.recentEvents.slice(0, 10).map(ev => [
              ev.time, ev.route, ev.stage, ev.decision, ev.ruleId, ev.engine,
            ]),
          },
          notices,
        };
      },
    }));
  }

}
