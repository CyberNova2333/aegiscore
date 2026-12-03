// SPDX-License-Identifier: AGPL-3.0-only
// Provider evidence describes completed review calls; the host binds it to the
// actual request separately. Capability discovery never proves cloud readiness.
import { MODERATION_ALIYUN_API_FAMILIES } from './moderation-config.mjs';

const STAGES = new Set(['input', 'output', 'combined', 'stream_start', 'stream_chunk', 'stream_end']);
const ACTIONS = Object.freeze({
  'ai-guardrails': Object.freeze(['MultiModalGuard', 'MultiModalGuardForBase64']),
  'content-security': Object.freeze(['TextModerationPlus', 'DescribeUploadToken', 'ImageModeration']),
});

export function hasAliyunReviewCapability(provider, apiFamily) {
  if (!MODERATION_ALIYUN_API_FAMILIES.includes(apiFamily) || provider?.apiVersion !== '2022-03-02') return false;
  const cap = provider.apiFamilies?.[apiFamily];
  return cap?.apiFamily === apiFamily && cap.textMaxCodePoints === 2000
    && cap.maxImages === 1 && cap.singleFrameOnly === true
    && Array.isArray(cap.actions) && ACTIONS[apiFamily].every(action => cap.actions.includes(action));
}

export function isAliyunReviewComplete(proof, {
  apiFamily, stage, textCodePoints = proof?.textCodePoints, imageCount = proof?.imageCount,
} = {}) {
  if (!MODERATION_ALIYUN_API_FAMILIES.includes(apiFamily) || !STAGES.has(stage)
    || proof?.provider !== 'aliyun-green' || proof.apiFamily !== apiFamily || proof.completed !== true
    || !Number.isInteger(textCodePoints) || textCodePoints < 0
    || !Number.isInteger(imageCount) || imageCount < 0 || imageCount > 1
    || proof.textCodePoints !== textCodePoints || proof.imageCount !== imageCount
    || !Array.isArray(proof.calls)) return false;
  const input = stage === 'input' || stage === 'stream_start'
    || (apiFamily === 'content-security' && stage === 'combined');
  const maxText = apiFamily === 'content-security' && !input ? 5000 : 2000;
  if (textCodePoints > maxText || (!textCodePoints && !imageCount)) return false;
  const expected = [];
  if (textCodePoints) expected.push(apiFamily === 'ai-guardrails'
    ? ['MultiModalGuard', input ? 'query_security_check' : 'response_security_check']
    : ['TextModerationPlus', input ? 'llm_query_moderation' : 'llm_response_moderation']);
  if (imageCount) expected.push(apiFamily === 'ai-guardrails'
    ? ['MultiModalGuardForBase64', textCodePoints ? 'text_img_security_check'
      : input ? 'img_query_security_check' : 'img_response_security_check']
    : ['ImageModeration', 'aigcCheck']);
  if (proof.calls.length !== expected.length) return false;
  return expected.every(([action, service]) => proof.calls.filter(call =>
    call?.action === action && call.service === service).length === 1);
}
