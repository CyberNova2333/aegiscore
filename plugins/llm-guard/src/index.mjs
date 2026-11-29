// SPDX-License-Identifier: AGPL-3.0-only
// Out-of-process Cordis 4 extension plugin entry (order: 50) for multimodal Generative LLM moderation & native holdback streaming.
import {
  CONTENT_INSPECT_V2_PROTOCOL_VERSION,
  PLUGIN_SECRETS_SLOT,
  applyOutputRedaction,
  buildContentInspectRequest,
  validateConsolePanelDecl,
} from '@aegis-core/shared';
import { contract } from './contract.mjs';
import {
  loadEffectiveModerationConfig,
  resolveRouteModerationPolicy,
} from './config-store.mjs';
import { createInvocationCorrelationStore } from './correlation.mjs';
import {
  StreamInspectSession,
  applyInlineResultRedaction,
  extractAllFinalResultPackets,
} from './stream-session.mjs';
import { createModerationEngineClient } from './service-manager.mjs';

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
const MAX_CORRELATION_DIGEST_CHARS = 8 * 1024;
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

function collectInputPackets(input) {
  if (Array.isArray(input?.modalityPackets) && input.modalityPackets.length > 0) {
    return input.modalityPackets.slice(0, 64);
  }
  const text = typeof input?.text === 'string' ? input.text : summarizeText(input?.payload);
  return text ? [{ modality: 'text', refKind: 'inline', inlineData: text }] : [];
}

function collectOutputPackets(output) {
  const target = output?.response ?? output;
  return extractAllFinalResultPackets(target);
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
  });

  const correlation = createInvocationCorrelationStore();
  const activeStreams = new Map();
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
      blockedOrigins: cfg.blockedOrigins || [],
      preferInlineConfig: cfg.preferInlineConfig === true,
    });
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
    const verdict = out?.verdict ?? out;
    const telemetry = out?.telemetry ?? {};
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
      const config = getConfig();
      const policy = resolveRouteModerationPolicy(config, input.route);
      if (!policy.enabled || policy.exempt) return input;

      const scopedConfig = { ...config, mode: policy.mode, policyProfile: policy.policyProfile };
      const packets = collectInputPackets(input);
      const digestText = typeof input.text === 'string' ? input.text : summarizeText(input.payload);

      if (policy.scope === 'combined') {
        correlation.recordInput(input.requestId, {
          route: input.route || 'default',
          model: input.model || '',
          textDigest: digestText,
          modalityCount: packets.length,
        });
      }
      if (policy.scope === 'output-only' && !input.forceStage) return input;

      const req = buildContentInspectRequest({
        protocolVersion: CONTENT_INSPECT_V2_PROTOCOL_VERSION,
        stage: 'input',
        requestId: input.requestId,
        route: input.route || 'default',
        model: input.model || null,
        payload: input.payload ?? { text: digestText },
        modalityPackets: packets,
        metadata: { mode: policy.mode, policyProfile: policy.policyProfile, scope: policy.scope },
      });
      const { verdict, telemetry } = await inspectWithConfig(req, scopedConfig, {
        signal: input.signal,
        alertContext: input.alertContext,
      });
      if (verdict.decision === 'allow') {
        return { ...input, inputVerdict: verdict, inputTelemetry: telemetry };
      }
      if (verdict.decision === 'escalate') {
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
      if (correlation.consumeStreamHandled(input.requestId)) {
        correlation.consumeInput(input.requestId);
        return output;
      }
      if (output?.blocked === true || input.skipOutput === true) {
        correlation.consumeInput(input.requestId);
        return output;
      }
      const config = getConfig();
      const policy = resolveRouteModerationPolicy(config, input.route);
      if (!policy.enabled || policy.exempt || (policy.scope === 'input-only' && !input.forceStage)) {
        correlation.consumeInput(input.requestId);
        return output;
      }
      const scopedConfig = { ...config, mode: policy.mode, policyProfile: policy.policyProfile };
      const correlatedInput = policy.scope === 'combined' ? correlation.consumeInput(input.requestId) : null;
      const stage = input.forceStage === 'combined' || (policy.scope === 'combined' && correlatedInput) ? 'combined' : 'output';
      const packets = collectOutputPackets(output);
      const rawResponse = output?.response ?? output;
      const req = buildContentInspectRequest({
        protocolVersion: CONTENT_INSPECT_V2_PROTOCOL_VERSION,
        stage,
        requestId: input.requestId,
        route: input.route || 'default',
        model: input.model || null,
        payload: stage === 'combined' && correlatedInput
          ? { inputDigest: correlatedInput.textDigest, result: rawResponse }
          : rawResponse,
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
        const redactedResponse = applyOutputRedaction(rawResponse, verdict, { stage });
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
      if (output?.blocked === true) return output;
      const config = getConfig();
      const policy = resolveRouteModerationPolicy(config, meta.route);
      if (!policy.enabled || policy.exempt || policy.scope === 'input-only') return output;

      const scopedConfig = { ...config, mode: policy.mode, policyProfile: policy.policyProfile };
      const runStreamInspect = async ({ stage, streamId, requestId, route, model, seq, payload, modalityPackets }) => {
        const correlated = policy.scope === 'combined' ? correlation.peekInput(requestId) : null;
        const req = buildContentInspectRequest({
          protocolVersion: CONTENT_INSPECT_V2_PROTOCOL_VERSION,
          stage,
          requestId,
          streamId,
          seq,
          route: route || 'default',
          model: model || null,
          payload: correlated ? { inputDigest: correlated.textDigest, chunk: payload } : payload,
          modalityPackets: modalityPackets || null,
          metadata: { mode: policy.mode, policyProfile: policy.policyProfile, scope: policy.scope },
        });
        const { verdict } = await inspectWithConfig(req, scopedConfig, {
          signal: meta.signal,
          alertContext: meta.alertContext,
          includesInput: Boolean(correlated),
        });
        return verdict;
      };

      if (meta.phase === 'stream_start') {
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
        activeStreams.set(meta.streamId, session);
        if (meta.signal) {
          meta.signal.addEventListener('abort', () => {
            session.abort('Content stream aborted before completion.');
            activeStreams.delete(meta.streamId);
          }, { once: true });
        }
        return output;
      }

      if (meta.phase === 'stream_chunk') {
        const session = activeStreams.get(meta.streamId);
        if (!session) return output;
        const res = await session.pushChunk(output, runStreamInspect);
        if (res.blocked) {
          activeStreams.delete(meta.streamId);
          correlation.markStreamHandled(meta.requestId);
          return { blocked: true, code: res.code, rule: res.rule, reason: res.reason, verdict: res.verdict };
        }
        return { heldBack: res.heldBack, releaseChunks: res.releaseChunks, verdict: res.verdict };
      }

      if (meta.phase === 'stream_end') {
        const session = activeStreams.get(meta.streamId);
        activeStreams.delete(meta.streamId);
        correlation.markStreamHandled(meta.requestId);
        if (!session) return output;
        const rawResult = output && typeof output === 'object' ? (output.result ?? output) : output;
        const res = await session.finalize(rawResult, runStreamInspect);
        if (res.blocked) {
          return { blocked: true, code: res.code, rule: res.rule, reason: res.reason, verdict: res.verdict };
        }
        if (res.verdict?.decision === 'redact' && res.result !== undefined) {
          return {
            releaseChunks: res.releaseChunks,
            result: applyInlineResultRedaction(res.result, res.verdict),
            verdict: res.verdict,
          };
        }
        return { releaseChunks: res.releaseChunks, result: res.result, verdict: res.verdict };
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
        const config = getConfig();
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

  ctx.effect(() => async () => {
    for (const session of activeStreams.values()) session.abort('LLM guard plugin unloading.');
    activeStreams.clear();
    correlation.dispose();
    if (!cfg.client && typeof client.close === 'function') await client.close();
  }, 'llm-guard:close');
}
