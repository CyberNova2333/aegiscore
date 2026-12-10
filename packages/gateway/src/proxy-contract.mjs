// SPDX-License-Identifier: AGPL-3.0-only
// A deliberately bounded chat transport profile. Unsupported content shapes
// must not be silently passed around the inspection pipeline.
const object = value => value !== null && typeof value === 'object' && !Array.isArray(value);
const roles = new Set(['system', 'developer', 'user', 'assistant', 'tool']);
const finishes = new Set(['stop', 'length', 'content_filter']);
const modelId = /^[A-Za-z0-9][A-Za-z0-9._:/@-]{0,127}$/;
function invalid(message, status = 400) {
  throw Object.assign(new Error(message), { status });
}
function keysOnly(value, keys, message) {
  if (!object(value) || Object.keys(value).some(k => !keys.has(k))) invalid(message);
}
function finiteNumber(value, min, max, integer = false) {
  return typeof value === 'number' && Number.isFinite(value)
    && value >= min && value <= max && (!integer || Number.isInteger(value));
}
const requestKeys = new Set(['model', 'messages', 'stream', 'n', 'temperature', 'top_p', 'max_tokens',
  'max_completion_tokens', 'frequency_penalty', 'presence_penalty', 'seed']);
const toolRequestKeys = new Set([...requestKeys, 'tools', 'tool_choice']);
const messageKeys = new Set(['role', 'content']);
const responseMessageKeys = new Set(['role', 'content', 'reasoning_content', 'reasoning', 'reasoning_details']);
const assistantToolKeys = new Set(['role', 'content', 'tool_calls']);
const toolRoleKeys = new Set(['role', 'content', 'tool_call_id']);
const textPartKeys = new Set(['type', 'text']);
const imagePartKeys = new Set(['type', 'image_url']);
const imageUrlKeys = new Set(['url', 'detail']);
const toolCallKeys = new Set(['id', 'type', 'function']);
const toolCallFunctionKeys = new Set(['name', 'arguments']);
const toolDefKeys = new Set(['type', 'function']);
const toolDefFunctionKeys = new Set(['name', 'description', 'parameters']);
const toolChoiceObjectKeys = new Set(['type', 'function']);
const toolChoiceNameKeys = new Set(['name']);
const imageDetailValues = new Set(['auto', 'low', 'high']);
const toolChoiceModes = new Set(['none', 'auto', 'required']);
const toolNameId = /^[A-Za-z0-9_-]{1,64}$/;
const MAX_TOOL_CALLS_PER_MESSAGE = 16;
const MAX_TOOL_DEFINITIONS = 64;
const MAX_TOOL_ARGUMENTS_BYTES = 64 * 1024;
const MAX_TOOL_DESCRIPTION_BYTES = 8 * 1024;
const MAX_TOOL_PARAMETERS_BYTES = 32 * 1024;
const MAX_TOOLS_TOTAL_BYTES = 128 * 1024;
const MAX_REASONING_CONTENT_CHARS = 8 * 1024 * 1024;
const RASTER_DATA_URL_RE = /^data:image\/(png|jpeg|gif|webp);base64,([A-Za-z0-9+/]+={0,2})$/i;

function estimateBase64Bytes(b64) {
  if (!b64 || b64.length % 4 !== 0) return -1;
  const padding = b64.endsWith('==') ? 2 : (b64.endsWith('=') ? 1 : 0);
  return Math.floor((b64.length * 3) / 4) - padding;
}

function matchesRasterMagic(mimeSubtype, bytes) {
  switch (mimeSubtype.toLowerCase()) {
    case 'png':
      return bytes.length >= 8 && bytes.subarray(0, 8).equals(Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]));
    case 'jpeg':
      return bytes.length >= 3 && bytes[0] === 0xff && bytes[1] === 0xd8 && bytes[2] === 0xff;
    case 'gif':
      return bytes.length >= 6 && ['GIF87a', 'GIF89a'].includes(bytes.toString('ascii', 0, 6));
    case 'webp':
      return bytes.length >= 12 && bytes.toString('ascii', 0, 4) === 'RIFF' && bytes.toString('ascii', 8, 12) === 'WEBP';
    default:
      return false;
  }
}

export function normalizeChatCompletionRequest(raw, options = {}) {
  const allowMultimodalInputs = options?.allowMultimodalInputs === true;
  const allowToolCalls = options?.allowToolCalls === true;
  const maxImageParts = Number.isInteger(options?.maxImageParts) && options.maxImageParts > 0
    ? Math.min(16, options.maxImageParts)
    : 4;
  const maxDataUrlBytes = Number.isInteger(options?.maxDataUrlBytes) && options.maxDataUrlBytes > 0
    ? Math.min(16 * 1024 * 1024, options.maxDataUrlBytes)
    : (4 * 1024 * 1024);

  const validateToolCallList = (toolCalls, label) => {
    if (!Array.isArray(toolCalls) || toolCalls.length < 1 || toolCalls.length > MAX_TOOL_CALLS_PER_MESSAGE) {
      invalid(`${label} must be an array of 1..${MAX_TOOL_CALLS_PER_MESSAGE} entries.`);
    }
    return toolCalls.map(call => {
      keysOnly(call, toolCallKeys, 'Unsupported tool_call field.');
      if (call.type !== 'function') invalid('Only function tool_call entries are supported.');
      keysOnly(call.function, toolCallFunctionKeys, 'Unsupported tool_call function field.');
      if (typeof call.function.name !== 'string' || !toolNameId.test(call.function.name)) {
        invalid('Invalid tool_call function name.');
      }
      if (typeof call.function.arguments !== 'string' || !call.function.arguments.isWellFormed()
          || Buffer.byteLength(call.function.arguments, 'utf8') > MAX_TOOL_ARGUMENTS_BYTES) {
        invalid('Invalid tool_call arguments payload.');
      }
      const normalized = { type: 'function', function: { name: call.function.name, arguments: call.function.arguments } };
      if (typeof call.id === 'string' && call.id.length <= 128 && call.id.isWellFormed()) normalized.id = call.id;
      else if (call.id !== undefined) invalid('Invalid tool_call id.');
      return normalized;
    });
  };

  const normalizeToolsField = toolsRaw => {
    if (!Array.isArray(toolsRaw) || toolsRaw.length < 1 || toolsRaw.length > MAX_TOOL_DEFINITIONS) {
      invalid(`tools must be an array of 1..${MAX_TOOL_DEFINITIONS} definitions.`);
    }
    let totalBytes = 0;
    const seenNames = new Set();
    const tools = toolsRaw.map(def => {
      keysOnly(def, toolDefKeys, 'Unsupported tool definition field.');
      if (def.type !== 'function') invalid('Only function tool definitions are supported.');
      keysOnly(def.function, toolDefFunctionKeys, 'Unsupported tool function field.');
      if (typeof def.function.name !== 'string' || !toolNameId.test(def.function.name)) {
        invalid('Invalid tool function name.');
      }
      if (seenNames.has(def.function.name)) invalid('Duplicate tool function name.');
      seenNames.add(def.function.name);
      const fn = { name: def.function.name };
      if (def.function.description !== undefined) {
        if (typeof def.function.description !== 'string' || !def.function.description.isWellFormed()
            || Buffer.byteLength(def.function.description, 'utf8') > MAX_TOOL_DESCRIPTION_BYTES) {
          invalid('Invalid tool function description.');
        }
        fn.description = def.function.description;
      }
      if (def.function.parameters !== undefined) {
        const encoded = JSON.stringify(def.function.parameters);
        if (encoded === undefined
            || Buffer.byteLength(encoded, 'utf8') > MAX_TOOL_PARAMETERS_BYTES || !encoded.isWellFormed()) {
          invalid('Invalid tool function parameters schema.');
        }
        fn.parameters = def.function.parameters;
        totalBytes += Buffer.byteLength(encoded, 'utf8');
      }
      if (fn.description !== undefined) totalBytes += Buffer.byteLength(fn.description, 'utf8');
      totalBytes += fn.name.length;
      return { type: 'function', function: fn };
    });
    if (totalBytes > MAX_TOOLS_TOTAL_BYTES) invalid('Tool definitions exceed aggregate size budget.');
    return tools;
  };

  keysOnly(raw, allowToolCalls ? toolRequestKeys : requestKeys, 'Unsupported chat request field.');
  if (!allowToolCalls && (raw.tools !== undefined || raw.tool_choice !== undefined
      || raw.functions !== undefined || raw.function_call !== undefined)) {
    invalid('Unsupported chat request field; the current proxy profile does not accept tool calls.');
  }
  if (allowToolCalls && (raw.functions !== undefined || raw.function_call !== undefined)) {
    invalid('Legacy functions/function_call fields are not supported; migrate to tools/tool_choice.');
  }
  if (typeof raw.model !== 'string' || !modelId.test(raw.model)) invalid('Invalid model identifier.');
  if (!Array.isArray(raw.messages) || raw.messages.length < 1 || raw.messages.length > 128) invalid('Invalid chat message count.');
  let totalImages = 0;
  const messages = raw.messages.map(m => {
    keysOnly(m, m.role === 'tool' && allowToolCalls ? toolRoleKeys
      : (m.role === 'assistant' && allowToolCalls ? assistantToolKeys : messageKeys), 'Unsupported chat message field.');
    if (!roles.has(m.role) || (m.role === 'tool' && !allowToolCalls)) invalid('Unsupported chat message role.');
    let content = m.content;
    if (Array.isArray(content)) {
      if (!content.length || content.length > 64) invalid('Invalid content part count.');
      const normalizedParts = [];
      let hasImage = false;
      for (const part of content) {
        if (!object(part) || typeof part.type !== 'string') invalid('Unsupported chat content part.');
        if (part.type === 'text') {
          keysOnly(part, textPartKeys, 'Unsupported chat content part; text parts may only include type and text.');
          if (typeof part.text !== 'string' || !part.text.isWellFormed()) invalid('Invalid chat text.');
          normalizedParts.push({ type: 'text', text: part.text });
          continue;
        }
        if (allowMultimodalInputs && part.type === 'image_url') {
          keysOnly(part, imagePartKeys, 'Unsupported image_url content part field.');
          keysOnly(part.image_url, imageUrlKeys, 'Unsupported image_url payload field.');
          if (typeof part.image_url.url !== 'string') invalid('Invalid image_url value.');
          const match = RASTER_DATA_URL_RE.exec(part.image_url.url.trim());
          if (!match) invalid('Only inline raster data:image/(png|jpeg|gif|webp);base64 URLs are allowed.');
          const decodedBytes = estimateBase64Bytes(match[2]);
          if (decodedBytes <= 0 || decodedBytes > maxDataUrlBytes) invalid('Inline image data URL size is invalid or exceeds limit.');
          const imageBytes = Buffer.from(match[2], 'base64');
          if (imageBytes.length !== decodedBytes || imageBytes.toString('base64') !== match[2]
              || !matchesRasterMagic(match[1], imageBytes)) {
            invalid('Inline image MIME type must match canonical base64 raster bytes.');
          }
          if (part.image_url.detail !== undefined && !imageDetailValues.has(part.image_url.detail)) {
            invalid('Unsupported image_url detail value.');
          }
          totalImages += 1;
          if (totalImages > maxImageParts) invalid(`Exceeded maximum inline image parts (${maxImageParts}).`);
          hasImage = true;
          const cleanImageUrl = { url: part.image_url.url.trim() };
          if (part.image_url.detail !== undefined) cleanImageUrl.detail = part.image_url.detail;
          normalizedParts.push({ type: 'image_url', image_url: cleanImageUrl });
          continue;
        }
        invalid(
          allowMultimodalInputs
            ? 'Unsupported chat content part.'
            : 'Unsupported chat content part; the current proxy profile supports text only.',
        );
      }
      content = hasImage ? normalizedParts : normalizedParts.map(p => p.text).join('\n');
    } else if (allowToolCalls && m.role === 'assistant' && m.tool_calls !== undefined && content === null) {
      // Assistant tool-call turns may carry a null content alongside tool_calls.
    } else if (typeof content !== 'string' || !content.isWellFormed()) {
      invalid('Invalid chat text.');
    }
    if (allowToolCalls && m.role === 'tool') {
      if (typeof m.tool_call_id !== 'string' || !m.tool_call_id.length || m.tool_call_id.length > 128
          || !m.tool_call_id.isWellFormed()) invalid('Tool message requires a valid tool_call_id.');
      return { role: 'tool', content, tool_call_id: m.tool_call_id };
    }
    if (allowToolCalls && m.role === 'assistant' && m.tool_calls !== undefined) {
      return { role: 'assistant', content, tool_calls: validateToolCallList(m.tool_calls, 'tool_calls') };
    }
    return { role: m.role, content };
  });
  if (raw.stream !== undefined && typeof raw.stream !== 'boolean') invalid('Invalid stream flag.');
  if (raw.n !== undefined && raw.n !== 1) invalid('Only one response choice is supported.');
  const result = { model: raw.model, messages, stream: raw.stream === true };
  if (allowToolCalls) {
    if (raw.tools !== undefined) result.tools = normalizeToolsField(raw.tools);
    if (raw.tool_choice !== undefined) {
      if (typeof raw.tool_choice === 'string') {
        if (!toolChoiceModes.has(raw.tool_choice)) invalid('Unsupported tool_choice value.');
        result.tool_choice = raw.tool_choice;
      } else {
        keysOnly(raw.tool_choice, toolChoiceObjectKeys, 'Unsupported tool_choice field.');
        if (raw.tool_choice.type !== 'function') invalid('Only function tool_choice is supported.');
        keysOnly(raw.tool_choice.function, toolChoiceNameKeys, 'Unsupported tool_choice function field.');
        if (typeof raw.tool_choice.function.name !== 'string' || !toolNameId.test(raw.tool_choice.function.name)) {
          invalid('Invalid tool_choice function name.');
        }
        if (!result.tools || !result.tools.some(def => def.function.name === raw.tool_choice.function.name)) {
          invalid('tool_choice function must reference a declared tool.');
        }
        result.tool_choice = { type: 'function', function: { name: raw.tool_choice.function.name } };
      }
    }
  }
  const ranges = {
    temperature: [0, 2, false], top_p: [0, 1, false],
    frequency_penalty: [-2, 2, false], presence_penalty: [-2, 2, false],
    max_tokens: [1, 32768, true], max_completion_tokens: [1, 32768, true],
    seed: [-2147483648, 2147483647, true],
  };
  for (const [key, args] of Object.entries(ranges)) {
    if (raw[key] === undefined) continue;
    if (!finiteNumber(raw[key], ...args)) invalid('Invalid generation option: ' + key);
    result[key] = raw[key];
  }
  return result;
}

export function normalizeTextChatRequest(raw) {
  return normalizeChatCompletionRequest(raw, { allowMultimodalInputs: false });
}


function normalizeReasoningText(value) {
  if (typeof value === 'string') return value;
  if (Array.isArray(value)) {
    const parts = [];
    for (const item of value) {
      if (typeof item === 'string') {
        if (item) parts.push(item);
        continue;
      }
      if (!item || typeof item !== 'object' || Array.isArray(item)) return null;
      const text = [item.text, item.summary, item.content].find(candidate => typeof candidate === 'string' && candidate.length);
      if (text) parts.push(text);
    }
    return parts.join('\n');
  }
  if (value && typeof value === 'object' && !Array.isArray(value)) {
    const text = [value.text, value.summary, value.content].find(candidate => typeof candidate === 'string' && candidate.length);
    return text || null;
  }
  return null;
}

function hasUnsupportedFields(value, allowed) {
  return Object.entries(value).some(([key, v]) => !allowed.has(key) && v !== null && v !== undefined
    && !(Array.isArray(v) && v.length === 0));
}

export function normalizeTextChatResponse(raw, { requestId, model, created = Math.floor(Date.now() / 1000), allowToolCalls = false }) {
  if (!object(raw) || !Array.isArray(raw.choices) || raw.choices.length !== 1) invalid('Unsupported upstream response.', 502);
  const c = raw.choices[0];
  const messageKeySet = allowToolCalls ? new Set([...responseMessageKeys, 'tool_calls']) : responseMessageKeys;
  const finishSet = allowToolCalls ? new Set([...finishes, 'tool_calls']) : finishes;
  const hasToolCalls = allowToolCalls && Array.isArray(c.message?.tool_calls);
  if (!object(c) || c.index !== 0 || !object(c.message) || c.message.role !== 'assistant'
      || (hasToolCalls ? (c.message.content !== null && (typeof c.message.content !== 'string' || !c.message.content.isWellFormed()))
        : (typeof c.message.content !== 'string' || !c.message.content.isWellFormed()))
      || !finishSet.has(c.finish_reason)
      || hasUnsupportedFields(c, new Set(['index', 'message', 'finish_reason']))
      || hasUnsupportedFields(c.message, messageKeySet)) invalid('Unsupported upstream response choice.', 502);
  const reasoningCandidates = [c.message.reasoning_content, c.message.reasoning, c.message.reasoning_details];
  let reasoning = null;
  for (const raw of reasoningCandidates) {
    if (raw === undefined || raw === null) continue;
    const text = normalizeReasoningText(raw);
    if (typeof text !== 'string' || !text.isWellFormed() || text.length > MAX_REASONING_CONTENT_CHARS) {
      invalid('Unsupported upstream reasoning content.', 502);
    }
    if (reasoning === null && text.length > 0) reasoning = text;
  }
  const message = { role: 'assistant', content: c.message.content };
  if (reasoning !== null) message.reasoning_content = reasoning;
  if (hasToolCalls) message.tool_calls = normalizeUpstreamToolCalls(c.message.tool_calls);
  const result = {
    id: 'chatcmpl-' + requestId, object: 'chat.completion', created, model,
    choices: [{ index: 0, message, finish_reason: c.finish_reason }],
  };
  if (object(raw.usage)) {
    const usage = {};
    for (const name of ['prompt_tokens', 'completion_tokens', 'total_tokens']) {
      if (Number.isSafeInteger(raw.usage[name]) && raw.usage[name] >= 0) usage[name] = raw.usage[name];
    }
    if (Object.keys(usage).length) result.usage = usage;
  }
  return result;
}

function normalizeUpstreamToolCalls(toolCalls) {
  if (toolCalls.length < 1 || toolCalls.length > MAX_TOOL_CALLS_PER_MESSAGE) {
    invalid('Unsupported upstream tool_calls payload.', 502);
  }
  return toolCalls.map(call => {
    if (!object(call) || hasUnsupportedFields(call, toolCallKeys)
        || call.type !== 'function' || !object(call.function)
        || hasUnsupportedFields(call.function, toolCallFunctionKeys)
        || typeof call.function.name !== 'string' || !toolNameId.test(call.function.name)
        || typeof call.function.arguments !== 'string' || !call.function.arguments.isWellFormed()
        || Buffer.byteLength(call.function.arguments, 'utf8') > MAX_TOOL_ARGUMENTS_BYTES
        || (call.id !== undefined && call.id !== null
          && (typeof call.id !== 'string' || call.id.length > 128 || !call.id.isWellFormed()))) {
      invalid('Unsupported upstream tool_calls entry.', 502);
    }
    const normalized = { type: 'function', function: { name: call.function.name, arguments: call.function.arguments } };
    if (typeof call.id === 'string') normalized.id = call.id;
    return normalized;
  });
}

export function normalizeTextStreamDelta(raw) {
  if (!object(raw) || !Array.isArray(raw.choices) || raw.choices.length !== 1) invalid('Unsupported upstream stream event.', 502);
  const c = raw.choices[0];
  if (!object(c) || c.index !== 0 || !object(c.delta)
      || hasUnsupportedFields(c, new Set(['index', 'delta', 'finish_reason']))
      || hasUnsupportedFields(c.delta, new Set(['role', 'content', 'reasoning_content', 'reasoning', 'reasoning_details']))
      || (c.delta.role !== undefined && c.delta.role !== null && c.delta.role !== 'assistant')
      || (c.delta.content !== undefined && c.delta.content !== null
        && (typeof c.delta.content !== 'string' || !c.delta.content.isWellFormed()))
      || (c.finish_reason !== null && c.finish_reason !== undefined && !finishes.has(c.finish_reason))) invalid('Unsupported upstream stream delta.', 502);
  let reasoningText = '';
  for (const raw of [c.delta.reasoning_content, c.delta.reasoning, c.delta.reasoning_details]) {
    if (raw === undefined || raw === null) continue;
    const text = normalizeReasoningText(raw);
    if (typeof text !== 'string' || !text.isWellFormed() || text.length > MAX_REASONING_CONTENT_CHARS) {
      invalid('Unsupported upstream stream delta.', 502);
    }
    if (!reasoningText && text.length > 0) reasoningText = text;
  }
  return { text: c.delta.content || '', reasoningText, finishReason: c.finish_reason ?? null };
}

export function normalizeModelsListResponse(raw) {
  if (!object(raw) || !Array.isArray(raw.data)) invalid('Unsupported upstream models response.', 502);
  const data = [];
  for (const item of raw.data) {
    if (!object(item) || typeof item.id !== 'string' || !modelId.test(item.id)) continue;
    const entry = { id: item.id, object: 'model' };
    if (Number.isSafeInteger(item.created) && item.created >= 0) entry.created = item.created;
    if (typeof item.owned_by === 'string' && item.owned_by.length > 0 && item.owned_by.length <= 128 && item.owned_by.isWellFormed()) {
      entry.owned_by = item.owned_by;
    }
    data.push(entry);
    if (data.length >= 1024) break;
  }
  return { object: 'list', data };
}
