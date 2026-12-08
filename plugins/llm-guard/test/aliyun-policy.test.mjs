// SPDX-License-Identifier: AGPL-3.0-only
import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { apply } from '../src/index.mjs';

function setupContext() {
  const before = [], cleanups = [];
  return { before, ctx: {
    get(name) { return name === 'content:inspect@1' ? { hook(phase, fn) { if (phase === 'before') before.push(fn); } } : null; },
    effect(fn) { cleanups.push(fn()); },
  }, async close() { for (const fn of cleanups.reverse()) await fn?.(); } };
}

test('Aliyun policy round-trips the selected family and rejects stale or wrong-family cloud allows', async () => {
  for (const family of ['content-security', 'ai-guardrails']) {
    for (const invalid of [false, 'missing', 'wrong-family', 'wrong-service', 'wrong-count']) {
      const state = setupContext();
      let received;
      await apply(state.ctx, { inlineConfig: {
        enabled: true, cloudOptIn: true, cloudProvider: 'aliyun-green', aliyunApiFamily: family,
        mode: 'cloud-first', policyProfile: 'strict', defaultScope: 'input-only',
      }, client: {
        async inspect(request, config) {
          received = config;
          const apiFamily = invalid === 'wrong-family'
            ? family === 'ai-guardrails' ? 'content-security' : 'ai-guardrails' : family;
          const calls = family === 'ai-guardrails'
            ? [{ action: 'MultiModalGuard', service: 'query_security_check' }]
            : [{ action: 'TextModerationPlus', service: 'llm_query_moderation' }];
          if (invalid === 'wrong-service') calls[0].service = 'wrong';
          return { verdict: { protocolVersion: 2, decision: 'allow', categories: [], requestId: request.requestId },
            telemetry: { engineUsed: 'cloud-aliyun', fallbackUsed: false,
              ...(invalid === 'missing' ? {} : { providerReview: {
                provider: 'aliyun-green', apiFamily, completed: true,
                textCodePoints: invalid === 'wrong-count' ? 1 : 5, imageCount: 0, calls,
              } }) } };
        },
        async close() {},
      } });
      const result = await state.before[0]({ requestId: 'family-' + family, route: '/v1/inspect',
        text: 'hello', payload: { text: 'hello' }, modalityPackets: [{ modality: 'text', refKind: 'inline', inlineData: 'hello' }] });
      assert.equal(received.aliyunApiFamily, family);
      assert.equal(result.blocked === true, Boolean(invalid), String(invalid));
      if (invalid) assert.equal(result.verdict.failClosed, true);
      await state.close();
    }
  }
});

test('Aliyun plain payload coverage agrees with the actual Python inspection result', async () => {
  const text = '安全 🛰\nhello';
  const python = process.env.AEGIS_PYTHON_PATH || process.env.PYTHON || 'python3';
  const script = `
import json, sys
from engine.router import evaluate_inspection
value = json.load(sys.stdin)
family = value["config"]["aliyunApiFamily"]
answer = {"Code": 200, "Data": {"Suggestion": "pass"}} if family == "ai-guardrails" else {
    "Code": 200, "Data": {"RiskLevel": "none", "Result": [{"Label": "nonLabel"}]}}
result = evaluate_inspection(
    inspect_request=value["request"], config=value["config"],
    auth={"ALIYUN_ACCESS_KEY_ID": "fixture-id", "ALIYUN_ACCESS_KEY_SECRET": "fixture-secret"},
    http_requester=lambda *args, **kwargs: (200, {}, json.dumps(answer).encode()))
print(json.dumps(result))
`;
  for (const apiFamily of ['content-security', 'ai-guardrails']) {
    for (const payload of [text, { text }]) {
      const state = setupContext();
      await apply(state.ctx, { inlineConfig: {
        enabled: true, cloudOptIn: true, cloudProvider: 'aliyun-green', aliyunApiFamily: apiFamily,
        mode: 'cloud-first', policyProfile: 'strict', defaultScope: 'input-only',
      }, client: {
        async inspect(request, config) {
          const child = spawnSync(python, ['-c', script], {
            cwd: fileURLToPath(new URL('../', import.meta.url)), encoding: 'utf8', timeout: 10000,
            input: JSON.stringify({ request, config }),
          });
          assert.equal(child.status, 0, child.stderr);
          const result = JSON.parse(child.stdout);
          assert.equal(result.verdict.decision, 'allow');
          assert.equal(result.telemetry.providerReview.textCodePoints, [...text].length);
          return result;
        },
        async close() {},
      } });
      try {
        const result = await state.before[0]({ requestId: 'real-count-' + apiFamily, route: '/v1/inspect',
          text, payload, modalityPackets: [{ modality: 'text', refKind: 'inline', inlineData: text }] });
        assert.notEqual(result.blocked, true);
        assert.equal(result.inputVerdict.decision, 'allow');
      } finally { await state.close(); }
    }
  }
});

test('Aliyun policy accepts SVG proof with 0 or 1 embedded raster and omits forced imageCount for ambiguous mimes', async () => {
  const svgB64 = Buffer.from('<svg><text>safe</text></svg>').toString('base64');
  for (const [mimeType, reportedImageCount] of [['image/svg+xml', 0], ['image/svg+xml', 1], [undefined, 0]]) {
    const state = setupContext();
    await apply(state.ctx, { inlineConfig: {
      enabled: true, cloudOptIn: true, cloudProvider: 'aliyun-green', aliyunApiFamily: 'ai-guardrails',
      mode: 'cloud-first', policyProfile: 'strict', defaultScope: 'input-only',
    }, client: {
      async inspect(request) {
        const calls = [
          { action: 'MultiModalGuard', service: 'query_security_check' },
          ...(reportedImageCount ? [{ action: 'MultiModalGuardForBase64', service: 'text_img_security_check' }] : []),
        ];
        return {
          verdict: { protocolVersion: 2, decision: 'allow', categories: [], requestId: request.requestId },
          telemetry: {
            engineUsed: 'cloud-aliyun',
            fallbackUsed: false,
            providerReview: {
              provider: 'aliyun-green',
              apiFamily: 'ai-guardrails',
              completed: true,
              textCodePoints: 4,
              imageCount: reportedImageCount,
              calls,
            },
          },
        };
      },
      async close() {},
    } });
    const pkt = mimeType
      ? { modality: 'image', refKind: 'inline', mimeType, inlineData: svgB64 }
      : { modality: 'image', refKind: 'inline', inlineData: svgB64 };
    try {
      const result = await state.before[0]({
        requestId: `svg-proof-${mimeType || 'none'}-${reportedImageCount}`,
        route: '/v1/inspect',
        text: 'safe',
        payload: { text: 'safe' },
        modalityPackets: [{ modality: 'text', refKind: 'inline', inlineData: 'safe' }, pkt],
      });
      assert.notEqual(result.blocked, true);
      assert.equal(result.inputVerdict.decision, 'allow');
    } finally {
      await state.close();
    }
  }
});
