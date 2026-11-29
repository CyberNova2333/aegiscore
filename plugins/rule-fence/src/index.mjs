// SPDX-License-Identifier: AGPL-3.0-only
// Out-of-process Cordis 4 extension plugin (order: 10) for deterministic secret, PII, and regex fencing.
import {
  CONTENT_INSPECT_V2_PROTOCOL_VERSION,
  DEFAULT_FENCE_CONFIG,
  applyOutputRedaction,
  buildContentInspectRequest,
  validateConsolePanelDecl,
  validateFenceConfig,
} from '@aegis-core/shared';
import { contract } from './contract.mjs';
import { createRuleFenceClient } from './service-manager.mjs';

export { contract } from './contract.mjs';
export { createRuleFenceClient } from './service-manager.mjs';

export const name = 'plugin-rule-fence';
const MAX_RECENT_EVENTS = 12;

function extractTextFromOutput(output) {
  if (typeof output === 'string') return output;
  if (!output || typeof output !== 'object') return '';
  if (typeof output.text === 'string') return output.text;
  if (Array.isArray(output.choices)) {
    return output.choices
      .map(c => (typeof c?.message?.content === 'string' ? c.message.content : ''))
      .filter(Boolean)
      .join('\n');
  }
  if (Array.isArray(output.content)) {
    return output.content
      .filter(p => p && typeof p === 'object' && p.type === 'text' && typeof p.text === 'string')
      .map(p => p.text)
      .join('\n');
  }
  try { return JSON.stringify(output); } catch { return ''; }
}

export async function apply(ctx, cfg = {}) {
  const inspectSlot = ctx.get('content:inspect@1');
  const streamSlot = ctx.get('content:stream@1');
  const panelSlot = ctx.get('console:panel@1');

  const client = cfg.client || createRuleFenceClient({
    baseUrl: cfg.engineBaseUrl || null,
    pythonPath: cfg.pythonPath,
    spawnService: cfg.spawnService ?? !cfg.engineBaseUrl,
    timeoutMs: cfg.timeoutMs,
    serviceToken: cfg.serviceToken || null,
    inspectTransport: cfg.inspectTransport || null,
  });

  const stats = {
    inspectedInput: 0,
    inspectedOutput: 0,
    inspectedStream: 0,
    blocked: 0,
    redacted: 0,
    failClosed: 0,
    recentEvents: [],
  };

  function getConfig() {
    if (cfg.preferInlineConfig && cfg.inlineConfig) {
      return validateFenceConfig(cfg.inlineConfig);
    }
    const stored = typeof cfg.readStoredConfig === 'function' ? cfg.readStoredConfig() : null;
    if (stored) return validateFenceConfig(stored);
    if (cfg.inlineConfig) return validateFenceConfig(cfg.inlineConfig);
    return DEFAULT_FENCE_CONFIG;
  }

  function recordVerdict(stage, route, verdict) {
    if (stage === 'input') stats.inspectedInput += 1;
    else if (stage === 'stream_chunk' || stage === 'stream_end') stats.inspectedStream += 1;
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

  if (cfg.eagerStart === true) {
    await client.ensureRunning();
  }

  if (inspectSlot) {
    // Runs strictly BEFORE llm-guard (order: 50)
    inspectSlot.hook('before', async input => {
      if (input.skipInput === true) return input;
      const config = getConfig();
      if (!config.enabled) return input;

      const text = typeof input.text === 'string' ? input.text : '';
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
      const config = getConfig();
      if (!config.enabled) return output;

      const text = extractTextFromOutput(output?.response ?? output);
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
        const redactedResponse = applyOutputRedaction(output?.response ?? output, verdict, { stage: 'output' });
        return {
          ...(output && typeof output === 'object' ? output : {}),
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
      if (output?.blocked === true || (meta.phase !== 'stream_chunk' && meta.phase !== 'stream_end')) return output;
      const config = getConfig();
      if (!config.enabled) return output;

      const chunkText = typeof output?.text === 'string'
        ? output.text
        : (typeof output === 'string' ? output : '');
      if (!chunkText) return output;

      const req = buildContentInspectRequest({
        protocolVersion: CONTENT_INSPECT_V2_PROTOCOL_VERSION,
        stage: meta.phase,
        requestId: meta.requestId,
        streamId: meta.streamId,
        seq: meta.seq ?? 0,
        route: meta.route || 'default',
        payload: { text: chunkText },
        modalityPackets: [{ modality: 'text', refKind: 'inline', inlineData: chunkText }],
      });
      const { verdict } = await client.inspect(req, config, { signal: meta.signal });
      recordVerdict(meta.phase, req.route, verdict);
      maybeRecordInjection(verdict, meta.phase, req, meta.alertContext);

      if (verdict.decision === 'allow') return output;
      if (verdict.decision === 'redact' && typeof verdict.redactedPayload === 'string') {
        return {
          ...(output && typeof output === 'object' ? output : { type: 'text' }),
          text: verdict.redactedPayload,
          redacted: true,
        };
      }
      return {
        blocked: true,
        code: verdict.failClosed ? 'FENCE_FAIL_CLOSED' : 'FENCE_STREAM_BLOCKED',
        rule: verdict.ruleId || 'FENCE-STREAM-BLOCKED',
        reason: verdict.reason || 'Stream chunk blocked by offline deterministic rule fence.',
        verdict,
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
        const config = getConfig();
        const total = stats.inspectedInput + stats.inspectedOutput + stats.inspectedStream;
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

  ctx.effect(() => async () => {
    if (!cfg.client && typeof client.close === 'function') {
      await client.close();
    }
  }, 'rule-fence:close');
}
