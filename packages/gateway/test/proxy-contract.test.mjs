// SPDX-License-Identifier: AGPL-3.0-only
import assert from 'node:assert/strict';
import test from 'node:test';
import {
  normalizeChatCompletionRequest,
  normalizeModelsListResponse,
  normalizeTextChatRequest,
  normalizeTextChatResponse,
  normalizeTextStreamDelta,
} from '../src/proxy-contract.mjs';
import { validateModerationConfig } from '@aegis-core/shared';

const req = { model: 'test-model', messages: [{ role: 'user', content: 'Ordinary text' }] };
const choice = { index: 0, message: { role: 'assistant', content: 'Ordinary answer' }, finish_reason: 'stop' };

test('proxy explicitly bounds accepted request shapes', () => {
  assert.equal(normalizeTextChatRequest(req).messages[0].content, 'Ordinary text');
  const parts = [{ type: 'text', text: 'First' }, { type: 'text', text: 'Second' }];
  assert.equal(normalizeTextChatRequest({ ...req, messages: [{ role: 'user', content: parts }] }).messages[0].content, 'First\nSecond');
  for (const invalid of [
    { ...req, extra: 'extra' }, { ...req, n: 2 }, { ...req, stream: 'true' },
    { ...req, messages: [{ role: 'user', content: [{ type: 'image_url', image_url: { url: 'https://example.invalid/sample.png' } }] }] },
    { ...req, messages: [{ role: 'user', content: 'ordinary', extra: 'other' }] },
    { ...req, messages: [{ role: 'tool', content: 'ordinary' }] },
  ]) assert.throws(() => normalizeTextChatRequest(invalid), { status: 400 });
});

test('proxy reconstructs output and rejects unhandled response shapes', () => {
  const ctx = { requestId: 'local-request', model: 'test-model', created: 1 };
  const result = normalizeTextChatResponse({ id: 'external-id', model: 'external-model', choices: [choice], extra: 'not forwarded' }, ctx);
  assert.equal(result.id, 'chatcmpl-local-request');
  assert.equal(result.model, 'test-model');
  assert.equal(result.extra, undefined);
  assert.equal(result.choices[0].message.content, 'Ordinary answer');
  assert.throws(() => normalizeTextChatResponse({ choices: [{ ...choice, message: { ...choice.message, extra: 'other' } }] }, ctx), { status: 502 });
  assert.throws(() => normalizeTextChatResponse({ choices: [choice, choice] }, ctx), { status: 502 });
  assert.throws(() => normalizeTextChatResponse({}, ctx), { status: 502 });
});

test('stream event contract preserves terminal reason, allows null delta.role, and rejects unsupported content', () => {
  assert.deepEqual(normalizeTextStreamDelta({ choices: [{ index: 0, delta: { content: 'ordinary' }, finish_reason: null }] }), { text: 'ordinary', finishReason: null });
  assert.deepEqual(normalizeTextStreamDelta({ choices: [{ index: 0, delta: { role: null, content: 'chunk' }, finish_reason: null }] }), { text: 'chunk', finishReason: null });
  assert.deepEqual(normalizeTextStreamDelta({ choices: [{ index: 0, delta: { role: 'assistant', content: null }, finish_reason: null }] }), { text: '', finishReason: null });
  assert.deepEqual(normalizeTextStreamDelta({ choices: [{ index: 0, delta: {}, finish_reason: 'length' }] }), { text: '', finishReason: 'length' });
  assert.throws(() => normalizeTextStreamDelta({ choices: [] }), { status: 502 });
  assert.throws(() => normalizeTextStreamDelta({ choices: [{ index: 0, delta: { role: 'tool', content: 'x' } }] }), { status: 502 });
  assert.throws(() => normalizeTextStreamDelta({ choices: [{ index: 0, delta: { content: { type: 'unsupported' } } }] }), { status: 502 });
  assert.throws(() => normalizeTextStreamDelta({ choices: [{ index: 0, delta: { extra: 'other' } }] }), { status: 502 });
});

test('models list contract reconstructs response from allowlisted fields only', () => {
  const out = normalizeModelsListResponse({
    object: 'list',
    extra_top: 'drop-me',
    data: [
      { id: 'gpt-4o-mini', object: 'model', created: 1700000000, owned_by: 'openai', permissions: ['secret'] },
      { id: 'bad id with spaces', object: 'model' },
      { id: 'qwen2.5:0.5b', owned_by: 'ollama', internal: true },
    ],
  });
  assert.deepEqual(out, {
    object: 'list',
    data: [
      { id: 'gpt-4o-mini', object: 'model', created: 1700000000, owned_by: 'openai' },
      { id: 'qwen2.5:0.5b', object: 'model', owned_by: 'ollama' },
    ],
  });
  assert.throws(() => normalizeModelsListResponse({ data: 'not-array' }), { status: 502 });
  assert.throws(() => normalizeModelsListResponse(null), { status: 502 });
});

test('legacy authorization forwarding is normalized off', () => {
  assert.equal(validateModerationConfig({ upstreamProxy: { forwardAuthHeader: true } }).upstreamProxy.forwardAuthHeader, false);
});

test('multimodal proxy opt-in allowlists inline raster images and rejects remote/svg/oversized parts', () => {
  const pngUrl = 'data:image/png;base64,iVBORw0KGgo=';
  const mmReq = {
    model: 'vision-model',
    messages: [{
      role: 'user',
      content: [
        { type: 'text', text: 'Describe this icon.' },
        { type: 'image_url', image_url: { url: pngUrl, detail: 'low' } },
      ],
    }],
  };

  // Default profile rejects multimodal image_url parts.
  assert.throws(() => normalizeChatCompletionRequest(mmReq), { status: 400 });

  // Opt-in reconstructs allowlisted inline raster parts cleanly.
  const normalized = normalizeChatCompletionRequest(mmReq, { allowMultimodalInputs: true, maxDataUrlBytes: 128 });
  assert.equal(normalized.messages[0].content.length, 2);
  assert.deepEqual(normalized.messages[0].content[1], {
    type: 'image_url',
    image_url: { url: pngUrl, detail: 'low' },
  });

  // Remote URLs, SVG data URIs, bad detail, oversized payloads, maxImageParts, and extra fields stay blocked.
  const rejects = [
    ...['png', 'jpeg', 'gif', 'webp'].map(type => ({ ...mmReq, messages: [{ role: 'user', content: [
      { type: 'image_url', image_url: { url: `data:image/${type};base64,${Buffer.from('<svg xmlns="http://www.w3.org/2000/svg"/>').toString('base64')}` } },
    ] }] })),
    { ...mmReq, messages: [{ role: 'user', content: [{ type: 'image_url', image_url: { url: pngUrl.replace('image/png', 'image/jpeg') } }] }] },
    { ...mmReq, messages: [{ role: 'user', content: [{ type: 'image_url', image_url: { url: 'https://example.invalid/a.png' } }] }] },
    { ...mmReq, messages: [{ role: 'user', content: [{ type: 'image_url', image_url: { url: 'data:image/svg+xml;base64,PHN2Zz4=' } }] }] },
    { ...mmReq, messages: [{ role: 'user', content: [{ type: 'image_url', image_url: { url: pngUrl, detail: 'extreme' } }] }] },
    { ...mmReq, messages: [{ role: 'user', content: [{ type: 'image_url', image_url: { url: pngUrl, extra: 1 } }] }] },
    { ...mmReq, messages: [{ role: 'user', content: [{ type: 'image_url', image_url: { url: `data:image/png;base64,${'A'.repeat(256)}` } }] }] },
    { ...mmReq, messages: [{ role: 'user', content: Array.from({ length: 3 }, () => ({ type: 'image_url', image_url: { url: pngUrl } })) }] },
  ];
  for (const bad of rejects) {
    assert.throws(
      () => normalizeChatCompletionRequest(bad, { allowMultimodalInputs: true, maxImageParts: 2, maxDataUrlBytes: 64 }),
      { status: 400 },
    );
  }
});
