// SPDX-License-Identifier: AGPL-3.0-only
import test from 'node:test';
import assert from 'node:assert/strict';
import {
  DEFAULT_MODERATION_CONFIG, MODERATION_ALIYUN_API_FAMILIES, validateModerationConfig,
  hasAliyunReviewCapability, isAliyunReviewComplete,
} from '../src/index.mjs';

const families = ['content-security', 'ai-guardrails'];
const call = (action, service) => ({ action, service });
const proof = (apiFamily, textCodePoints, imageCount, calls) => ({
  provider: 'aliyun-green', apiFamily, completed: true, textCodePoints, imageCount, calls,
});

test('Aliyun family selection preserves defaults and rejects every unsupported selector', () => {
  assert.equal(DEFAULT_MODERATION_CONFIG.mode, 'local-only');
  assert.equal(DEFAULT_MODERATION_CONFIG.cloudOptIn, false);
  assert.equal(validateModerationConfig({}).aliyunApiFamily, 'content-security');
  assert.deepEqual(MODERATION_ALIYUN_API_FAMILIES, families);
  for (const apiFamily of families) {
    assert.equal(validateModerationConfig({ cloudProvider: 'aliyun-green', aliyunApiFamily: apiFamily }).aliyunApiFamily, apiFamily);
  }
  for (const bad of [null, false, '', 'auto', 'AI-GUARDRAILS', 'content-security ', {}, []]) {
    assert.throws(() => validateModerationConfig({ aliyunApiFamily: bad }), /aliyunApiFamily/);
  }
});

test('Aliyun capabilities must advertise the selected family and every required action', () => {
  const caps = { apiVersion: '2022-03-02', cloudConnectivityVerified: false, apiFamilies: {
    'ai-guardrails': { apiFamily: 'ai-guardrails', textMaxCodePoints: 2000, maxImages: 1, singleFrameOnly: true,
      actions: ['MultiModalGuard', 'MultiModalGuardForBase64'] },
    'content-security': { apiFamily: 'content-security', textMaxCodePoints: 2000, maxImages: 1, singleFrameOnly: true,
      actions: ['TextModerationPlus', 'DescribeUploadToken', 'ImageModeration'] },
  } };
  for (const family of families) {
    assert.equal(hasAliyunReviewCapability(caps, family), true);
    for (const mutate of [
      value => { delete value.apiFamilies[family]; },
      value => { value.apiFamilies[family].actions.pop(); },
      value => { value.apiFamilies[family].singleFrameOnly = false; },
      value => { value.apiFamilies[family].maxImages = 0; },
      value => { value.apiFamilies[family].apiFamily = 'other'; },
    ]) {
      const invalid = structuredClone(caps); mutate(invalid);
      assert.equal(hasAliyunReviewCapability(invalid, family), false);
    }
  }
  assert.equal(hasAliyunReviewCapability({ ...caps, apiVersion: 'unknown' }, 'ai-guardrails'), false);
  assert.equal(hasAliyunReviewCapability(caps, 'auto'), false);
});

test('Aliyun proof covers the selected text, image and joint services in both directions', () => {
  const cases = [
    ['content-security', 'input', 5, 0, [call('TextModerationPlus', 'llm_query_moderation')]],
    ['content-security', 'combined', 5, 0, [call('TextModerationPlus', 'llm_query_moderation')]],
    ['content-security', 'output', 5, 0, [call('TextModerationPlus', 'llm_response_moderation')]],
    ['content-security', 'input', 0, 1, [call('ImageModeration', 'aigcCheck')]],
    ['content-security', 'output', 5, 1, [call('TextModerationPlus', 'llm_response_moderation'), call('ImageModeration', 'aigcCheck')]],
    ['ai-guardrails', 'input', 5, 0, [call('MultiModalGuard', 'query_security_check')]],
    ['ai-guardrails', 'combined', 5, 0, [call('MultiModalGuard', 'response_security_check')]],
    ['ai-guardrails', 'output', 5, 0, [call('MultiModalGuard', 'response_security_check')]],
    ['ai-guardrails', 'input', 0, 1, [call('MultiModalGuardForBase64', 'img_query_security_check')]],
    ['ai-guardrails', 'output', 0, 1, [call('MultiModalGuardForBase64', 'img_response_security_check')]],
    ['ai-guardrails', 'input', 5, 1, [call('MultiModalGuard', 'query_security_check'), call('MultiModalGuardForBase64', 'text_img_security_check')]],
    ['ai-guardrails', 'output', 5, 1, [call('MultiModalGuard', 'response_security_check'), call('MultiModalGuardForBase64', 'text_img_security_check')]],
  ];
  for (const [apiFamily, stage, textCodePoints, imageCount, calls] of cases) {
    const actual = proof(apiFamily, textCodePoints, imageCount, calls);
    const expected = { apiFamily, stage, textCodePoints, imageCount };
    assert.equal(isAliyunReviewComplete(actual, expected), true, JSON.stringify(expected));
    for (const mutate of [
      value => { value.completed = false; },
      value => { value.apiFamily = apiFamily === 'ai-guardrails' ? 'content-security' : 'ai-guardrails'; },
      value => { value.textCodePoints++; },
      value => { value.imageCount++; },
      value => { value.calls = []; },
      value => { value.calls[0].service = 'unknown'; },
      value => { value.calls.push(value.calls[0]); },
    ]) {
      const invalid = structuredClone(actual); mutate(invalid);
      assert.equal(isAliyunReviewComplete(invalid, expected), false);
    }
  }
  assert.equal(isAliyunReviewComplete(proof('ai-guardrails', 5, 1, [call('MultiModalGuard', 'query_security_check')]),
    { apiFamily: 'ai-guardrails', stage: 'input', textCodePoints: 5, imageCount: 1 }), false, 'image counts cannot replace the image API evidence');
  assert.equal(isAliyunReviewComplete(proof('content-security', 0, 0, []),
    { apiFamily: 'content-security', stage: 'input' }), false);
  assert.equal(isAliyunReviewComplete(proof('content-security', 5000, 0, [call('TextModerationPlus', 'llm_response_moderation')]),
    { apiFamily: 'content-security', stage: 'output' }), true);
  assert.equal(isAliyunReviewComplete(proof('ai-guardrails', 2001, 0, [call('MultiModalGuard', 'response_security_check')]),
    { apiFamily: 'ai-guardrails', stage: 'output' }), false);
});
