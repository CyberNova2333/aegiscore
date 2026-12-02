// SPDX-License-Identifier: AGPL-3.0-only
import assert from 'node:assert/strict';
import test from 'node:test';
import {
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
