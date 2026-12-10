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
  assert.deepEqual(normalizeTextStreamDelta({ choices: [{ index: 0, delta: { content: 'ordinary' }, finish_reason: null }] }), { text: 'ordinary', reasoningText: '', finishReason: null });
  assert.deepEqual(normalizeTextStreamDelta({ choices: [{ index: 0, delta: { role: null, content: 'chunk' }, finish_reason: null }] }), { text: 'chunk', reasoningText: '', finishReason: null });
  assert.deepEqual(normalizeTextStreamDelta({ choices: [{ index: 0, delta: { role: 'assistant', content: null }, finish_reason: null }] }), { text: '', reasoningText: '', finishReason: null });
  assert.deepEqual(normalizeTextStreamDelta({ choices: [{ index: 0, delta: {}, finish_reason: 'length' }] }), { text: '', reasoningText: '', finishReason: 'length' });
  assert.deepEqual(normalizeTextStreamDelta({ choices: [{ index: 0, delta: { reasoning_content: 'thinking' }, finish_reason: null }] }), { text: '', reasoningText: 'thinking', finishReason: null });
  assert.throws(() => normalizeTextStreamDelta({ choices: [] }), { status: 502 });
  assert.throws(() => normalizeTextStreamDelta({ choices: [{ index: 0, delta: { role: 'tool', content: 'x' } }] }), { status: 502 });
  assert.throws(() => normalizeTextStreamDelta({ choices: [{ index: 0, delta: { content: { type: 'unsupported' } } }] }), { status: 502 });
  assert.throws(() => normalizeTextStreamDelta({ choices: [{ index: 0, delta: { reasoning_content: 42 } }] }), { status: 502 });
  assert.throws(() => normalizeTextStreamDelta({ choices: [{ index: 0, delta: { extra: 'other' } }] }), { status: 502 });
});

test('reasoning content is forwarded on responses but rejected on client requests', () => {
  const ctx = { requestId: 'reasoning-response', model: 'deepseek-flash', created: 1 };
  const result = normalizeTextChatResponse({
    choices: [{ index: 0, message: { role: 'assistant', content: 'OK', reasoning_content: 'let me think' }, finish_reason: 'stop' }],
  }, ctx);
  assert.equal(result.choices[0].message.reasoning_content, 'let me think');
  assert.equal(result.choices[0].message.content, 'OK');
  const aliasResult = normalizeTextChatResponse({
    choices: [{ index: 0, message: { role: 'assistant', content: 'OK', reasoning: 'alias thought' }, finish_reason: 'stop' }],
  }, ctx);
  assert.equal(aliasResult.choices[0].message.reasoning_content, 'alias thought');
  assert.deepEqual(normalizeTextStreamDelta({ choices: [{ index: 0, delta: { reasoning: 'alias stream' }, finish_reason: null }] }), { text: '', reasoningText: 'alias stream', finishReason: null });
  const detailsResult = normalizeTextChatResponse({
    choices: [{ index: 0, message: { role: 'assistant', content: 'OK', reasoning_details: [{ type: 'reasoning.text', text: 'details thought' }] }, finish_reason: 'stop' }],
  }, ctx);
  assert.equal(detailsResult.choices[0].message.reasoning_content, 'details thought');
  assert.deepEqual(normalizeTextStreamDelta({ choices: [{ index: 0, delta: { reasoning_details: [{ text: 'details stream' }] }, finish_reason: null }] }), { text: '', reasoningText: 'details stream', finishReason: null });
  assert.throws(() => normalizeTextStreamDelta({ choices: [{ index: 0, delta: { reasoning: 42 } }] }), { status: 502 });
  assert.throws(() => normalizeTextStreamDelta({ choices: [{ index: 0, delta: { reasoning_details: 42 } }] }), { status: 502 });
  const encrypted = normalizeTextChatResponse({
    choices: [{ index: 0, message: { role: 'assistant', content: 'OK', reasoning_details: { type: 'encrypted', data: 'opaque' } }, finish_reason: 'stop' }],
  }, ctx);
  assert.equal(encrypted.choices[0].message.reasoning_content, undefined);
  assert.throws(() => normalizeTextChatRequest({ ...req, messages: [{ role: 'user', content: 'hello', reasoning_content: 'uninspected' }] }), { status: 400 });
  assert.throws(() => normalizeTextChatRequest({ ...req, messages: [{ role: 'user', content: 'hello', reasoning: 'uninspected' }] }), { status: 400 });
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

test('tool-call proxy opt-in allowlists non-streaming tools and rejects legacy/streaming-adjacent shapes', () => {
  const tools = [{
    type: 'function',
    function: {
      name: 'run_shell',
      description: 'Execute a sandboxed shell command and return stdout.',
      parameters: { type: 'object', properties: { command: { type: 'string' } }, required: ['command'] },
    },
  }];
  const toolReq = {
    model: 'tool-model',
    messages: [
      { role: 'user', content: 'List the files in /tmp.' },
      { role: 'assistant', content: null, tool_calls: [{ id: 'call-1', type: 'function', function: { name: 'run_shell', arguments: '{"command":"ls /tmp"}' } }] },
      { role: 'tool', content: 'file-a\nfile-b', tool_call_id: 'call-1' },
    ],
    tools,
    tool_choice: 'auto',
  };

  // Default profile rejects tools, tool roles and tool_calls history outright.
  assert.throws(() => normalizeChatCompletionRequest(toolReq), { status: 400 });
  assert.throws(() => normalizeChatCompletionRequest({ ...toolReq, tools: undefined, tool_choice: undefined }), { status: 400 });

  // Legacy functions/function_call fields are rejected even under the opt-in.
  assert.throws(() => normalizeChatCompletionRequest({ ...toolReq, functions: tools.map(t => t.function) }, { allowToolCalls: true }), { status: 400 });
  assert.throws(() => normalizeChatCompletionRequest({ ...toolReq, function_call: 'auto' }, { allowToolCalls: true }), { status: 400 });

  // Opt-in reconstructs tools, history and tool results cleanly.
  const normalized = normalizeChatCompletionRequest(toolReq, { allowToolCalls: true });
  assert.equal(normalized.tool_choice, 'auto');
  assert.deepEqual(normalized.tools, tools);
  assert.deepEqual(normalized.messages[1].tool_calls, toolReq.messages[1].tool_calls);
  assert.deepEqual(normalized.messages[2], { role: 'tool', content: 'file-a\nfile-b', tool_call_id: 'call-1' });
  // Named tool_choice must reference a declared tool.
  assert.deepEqual(
    normalizeChatCompletionRequest({ ...toolReq, tool_choice: { type: 'function', function: { name: 'run_shell' } } }, { allowToolCalls: true }).tool_choice,
    { type: 'function', function: { name: 'run_shell' } },
  );

  // Structured-tool reject paths: unknown fields, bad names, undeclared tool_choice,
  // oversized descriptions/arguments, duplicate tool names, and tool ids.
  const rejects = [
    { ...toolReq, tool_choice: { type: 'function', function: { name: 'missing_tool' } } },
    { ...toolReq, tools: [{ ...tools[0], extra: 1 }] },
    { ...toolReq, tools: [{ type: 'function', function: { ...tools[0].function, name: 'bad name!' } }] },
    { ...toolReq, tools: [{ type: 'function', function: { ...tools[0].function, description: 'x'.repeat(9 * 1024) } }] },
    { ...toolReq, tools: [{ type: 'plugin', function: tools[0].function }] },
    { ...toolReq, tools: [...tools, { type: 'function', function: { name: 'run_shell' } }] },
    { ...toolReq, messages: [{ role: 'tool', content: 'x' }] },
    { ...toolReq, messages: [{ role: 'tool', content: 'x', tool_call_id: 'x'.repeat(200) }] },
    { ...toolReq, messages: [{ role: 'assistant', content: null, tool_calls: [{ type: 'function', function: { name: 'run_shell', arguments: 'not-json-but-' + 'x'.repeat(70 * 1024) } }] }] },
    { ...toolReq, messages: [{ role: 'assistant', content: null, tool_calls: [{ id: 'c', type: 'function', function: { name: 'run_shell', arguments: '{}' }, extra: 1 }] }] },
    { ...toolReq, tool_choice: 'always' },
  ];
  for (const bad of rejects) {
    assert.throws(() => normalizeChatCompletionRequest(bad, { allowToolCalls: true }), { status: 400 });
  }
});

test('tool-call response opt-in rebuilds assistant tool_calls and keeps text-only responses strict', () => {
  const toolResponse = {
    choices: [{
      index: 0,
      message: { role: 'assistant', content: null, tool_calls: [{ id: 'call-9', type: 'function', function: { name: 'run_shell', arguments: '{"command":"ls"}' } }] },
      finish_reason: 'tool_calls',
    }],
    usage: { prompt_tokens: 5, completion_tokens: 3, total_tokens: 8 },
  };

  // Default response contract rejects tool_calls payloads and the tool_calls finish reason.
  assert.throws(() => normalizeTextChatResponse(toolResponse, { requestId: 'r1', model: 'm' }), { status: 502 });

  // Opt-in rebuilds the allowlisted tool_calls shape.
  const rebuilt = normalizeTextChatResponse(toolResponse, { requestId: 'r1', model: 'm', allowToolCalls: true });
  assert.equal(rebuilt.choices[0].finish_reason, 'tool_calls');
  assert.equal(rebuilt.choices[0].message.content, null);
  assert.deepEqual(rebuilt.choices[0].message.tool_calls, toolResponse.choices[0].message.tool_calls);

  // Unknown fields, bad ids, oversized arguments and non-array payloads stay rejected.
  const rejects = [
    { ...toolResponse, choices: [{ ...toolResponse.choices[0], message: { ...toolResponse.choices[0].message, extra: 1 } }] },
    { ...toolResponse, choices: [{ ...toolResponse.choices[0], message: { role: 'assistant', content: null, tool_calls: [{ id: 'x'.repeat(200), type: 'function', function: { name: 'run_shell', arguments: '{}' } }] } }] },
    { ...toolResponse, choices: [{ ...toolResponse.choices[0], message: { role: 'assistant', content: null, tool_calls: [{ type: 'function', function: { name: 'run_shell', arguments: 'x'.repeat(70 * 1024) } }] } }] },
    { ...toolResponse, choices: [{ ...toolResponse.choices[0], message: { role: 'assistant', content: null, tool_calls: [{ type: 'function', function: { name: 'bad name', arguments: '{}' } }] } }] },
    { ...toolResponse, choices: [{ ...toolResponse.choices[0], message: { role: 'assistant', content: 'text with hidden tool_calls', tool_calls: [{ type: 'plugin', function: { name: 'run_shell', arguments: '{}' } }] } }] },
    { ...toolResponse, choices: [{ ...toolResponse.choices[0], finish_reason: 'stop', message: { role: 'assistant', content: null } }] },
  ];
  for (const bad of rejects) {
    assert.throws(() => normalizeTextChatResponse(bad, { requestId: 'r1', model: 'm', allowToolCalls: true }), { status: 502 });
  }
});
