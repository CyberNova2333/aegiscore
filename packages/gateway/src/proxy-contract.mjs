// SPDX-License-Identifier: AGPL-3.0-only
// A deliberately bounded chat transport profile. Unsupported content shapes
// must not be silently passed around the inspection pipeline.
const object = value => value !== null && typeof value === 'object' && !Array.isArray(value);
const roles = new Set(['system', 'developer', 'user', 'assistant']);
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
const messageKeys = new Set(['role', 'content']);
const textPartKeys = new Set(['type', 'text']);
const imagePartKeys = new Set(['type', 'image_url']);
const imageUrlKeys = new Set(['url', 'detail']);
const imageDetailValues = new Set(['auto', 'low', 'high']);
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
  const maxImageParts = Number.isInteger(options?.maxImageParts) && options.maxImageParts > 0
    ? Math.min(16, options.maxImageParts)
    : 4;
  const maxDataUrlBytes = Number.isInteger(options?.maxDataUrlBytes) && options.maxDataUrlBytes > 0
    ? Math.min(16 * 1024 * 1024, options.maxDataUrlBytes)
    : (4 * 1024 * 1024);

  keysOnly(raw, requestKeys, 'Unsupported chat request field.');
  if (typeof raw.model !== 'string' || !modelId.test(raw.model)) invalid('Invalid model identifier.');
  if (!Array.isArray(raw.messages) || raw.messages.length < 1 || raw.messages.length > 128) invalid('Invalid chat message count.');
  let totalImages = 0;
  const messages = raw.messages.map(m => {
    keysOnly(m, messageKeys, 'Unsupported chat message field.');
    if (!roles.has(m.role)) invalid('Unsupported chat message role.');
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
    } else if (typeof content !== 'string' || !content.isWellFormed()) {
      invalid('Invalid chat text.');
    }
    return { role: m.role, content };
  });
  if (raw.stream !== undefined && typeof raw.stream !== 'boolean') invalid('Invalid stream flag.');
  if (raw.n !== undefined && raw.n !== 1) invalid('Only one response choice is supported.');
  const result = { model: raw.model, messages, stream: raw.stream === true };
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

function hasUnsupportedFields(value, allowed) {
  return Object.entries(value).some(([key, v]) => !allowed.has(key) && v !== null && v !== undefined
    && !(Array.isArray(v) && v.length === 0));
}

export function normalizeTextChatResponse(raw, { requestId, model, created = Math.floor(Date.now() / 1000) }) {
  if (!object(raw) || !Array.isArray(raw.choices) || raw.choices.length !== 1) invalid('Unsupported upstream response.', 502);
  const c = raw.choices[0];
  if (!object(c) || c.index !== 0 || !object(c.message) || c.message.role !== 'assistant'
      || typeof c.message.content !== 'string' || !c.message.content.isWellFormed()
      || !finishes.has(c.finish_reason)
      || hasUnsupportedFields(c, new Set(['index', 'message', 'finish_reason']))
      || hasUnsupportedFields(c.message, messageKeys)) invalid('Unsupported upstream response choice.', 502);
  const result = {
    id: 'chatcmpl-' + requestId, object: 'chat.completion', created, model,
    choices: [{ index: 0, message: { role: 'assistant', content: c.message.content }, finish_reason: c.finish_reason }],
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

export function normalizeTextStreamDelta(raw) {
  if (!object(raw) || !Array.isArray(raw.choices) || raw.choices.length !== 1) invalid('Unsupported upstream stream event.', 502);
  const c = raw.choices[0];
  if (!object(c) || c.index !== 0 || !object(c.delta)
      || hasUnsupportedFields(c, new Set(['index', 'delta', 'finish_reason']))
      || hasUnsupportedFields(c.delta, new Set(['role', 'content']))
      || (c.delta.role !== undefined && c.delta.role !== null && c.delta.role !== 'assistant')
      || (c.delta.content !== undefined && c.delta.content !== null
        && (typeof c.delta.content !== 'string' || !c.delta.content.isWellFormed()))
      || (c.finish_reason !== null && c.finish_reason !== undefined && !finishes.has(c.finish_reason))) invalid('Unsupported upstream stream delta.', 502);
  return { text: c.delta.content || '', finishReason: c.finish_reason ?? null };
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
