// SPDX-License-Identifier: AGPL-3.0-only
// Zero-dependency protocol contract for out-of-process multimodal Generative LLM content moderation.

export const CONTENT_INSPECT_PROTOCOL_VERSION = 1;
export const CONTENT_INSPECT_V2_PROTOCOL_VERSION = 2;
export const CONTENT_INSPECT_SUPPORTED_VERSIONS = Object.freeze([
  CONTENT_INSPECT_PROTOCOL_VERSION,
  CONTENT_INSPECT_V2_PROTOCOL_VERSION,
]);
export const CONTENT_INSPECT_STAGES = Object.freeze(['input', 'output']);
export const CONTENT_INSPECT_EXTENDED_STAGES = Object.freeze([
  'input',
  'output',
  'combined',
  'stream_start',
  'stream_chunk',
  'stream_end',
]);
export const CONTENT_INSPECT_DECISIONS = Object.freeze(['allow', 'redact', 'escalate', 'block']);
export const CONTENT_INSPECT_MODALITIES = Object.freeze(['text', 'image', 'audio', 'video', 'document']);
export const CONTENT_INSPECT_REF_KINDS = Object.freeze(['inline', 'file-ref']);

const CATEGORY_RE = /^[a-z][a-z0-9._-]{0,47}$/;
const RULE_ID_RE = /^[A-Za-z0-9._:-]{1,64}$/;
const UNSAFE_REASON_RE = /[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\u200e\u200f\u061c\u202a-\u202e\u2066-\u2069]/g;
const MIME_TYPE_RE = /^[a-z0-9][a-z0-9.+-]{0,31}\/[a-z0-9][a-z0-9.+-]{0,63}$/i;
const SHA256_HEX_RE = /^[a-f0-9]{64}$/i;
const INLINE_SAFE_LIMIT_BYTES = 24 * 1024 * 1024;
const DATA_URI_RE = /^data:([a-z0-9.+-]+\/[a-z0-9.+-]+)(?:;[a-z0-9._=-]+)*;base64,([A-Za-z0-9+/=\s]+)$/i;
const INTERNAL_INSPECT_CONTROL_FIELDS = Object.freeze([
  'inputDigestRef',
  'digestCacheId',
  'streamHoldbackAppliedChars',
  'streamLookaheadTail',
  'lookaheadTailLength',
]);

function clampReason(value, maxLen = 240) {
  if (typeof value !== 'string') return '';
  const cleaned = value.replace(UNSAFE_REASON_RE, '').trim();
  const points = Array.from(cleaned);
  return points.length > maxLen ? `${points.slice(0, maxLen - 1).join('')}…` : cleaned;
}

export class ContentBlockedError extends Error {
  constructor(message, { code = 'CONTENT_MODERATION_BLOCKED', rule = null, categories = [], score = null, stage = null } = {}) {
    super(clampReason(String(message || 'Content blocked by AegisCore moderation policy.'), 240) || 'Content blocked by AegisCore moderation policy.');
    this.name = 'ContentBlockedError';
    this.code = typeof code === 'string' && /^[A-Z0-9_]{1,48}$/.test(code) ? code : 'CONTENT_MODERATION_BLOCKED';
    this.rule = typeof rule === 'string' && RULE_ID_RE.test(rule) ? rule : null;
    this.categories = Array.isArray(categories) ? Object.freeze([...categories]) : Object.freeze([]);
    this.score = typeof score === 'number' && Number.isFinite(score) ? score : null;
    this.stage = typeof stage === 'string' ? stage : null;
  }
}

function normalizeModalityPacket(raw, idx) {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    throw new TypeError(`Modality packet at index ${idx} must be an object.`);
  }
  const modality = raw.modality;
  if (!CONTENT_INSPECT_MODALITIES.includes(modality)) {
    throw new TypeError(`Invalid modality at index ${idx}: ${String(modality)}`);
  }
  const refKind = raw.refKind ?? 'inline';
  if (!CONTENT_INSPECT_REF_KINDS.includes(refKind)) {
    throw new TypeError(`Invalid modality refKind at index ${idx}: ${String(refKind)}`);
  }
  const mimeType = typeof raw.mimeType === 'string' && MIME_TYPE_RE.test(raw.mimeType.trim())
    ? raw.mimeType.trim().toLowerCase()
    : null;
  const sha256 = typeof raw.sha256 === 'string' && SHA256_HEX_RE.test(raw.sha256)
    ? raw.sha256.toLowerCase()
    : null;
  const byteLength = Number.isInteger(raw.byteLength) && raw.byteLength >= 0 && raw.byteLength <= INLINE_SAFE_LIMIT_BYTES
    ? raw.byteLength
    : null;
  const sourceIndex = Number.isInteger(raw.sourceIndex) && raw.sourceIndex >= 0 ? raw.sourceIndex : null;
  return Object.freeze({
    modality,
    refKind,
    ...(mimeType ? { mimeType } : {}),
    ...(sha256 ? { sha256 } : {}),
    ...(byteLength !== null ? { byteLength } : {}),
    ...(sourceIndex !== null ? { sourceIndex } : {}),
    ...(typeof raw.inlineData === 'string' && refKind === 'inline' ? { inlineData: raw.inlineData } : {}),
  });
}

export function normalizeModalityPackets(rawList) {
  if (rawList === undefined || rawList === null) return Object.freeze([]);
  if (!Array.isArray(rawList) || rawList.length > 64) {
    throw new TypeError('modalityPackets must be an array of at most 64 items.');
  }
  return Object.freeze(rawList.map((item, idx) => normalizeModalityPacket(item, idx)));
}

export function buildContentInspectRequest({
  protocolVersion = CONTENT_INSPECT_V2_PROTOCOL_VERSION,
  stage,
  requestId,
  route = 'default',
  model = null,
  payload,
  modalityPackets = null,
  streamId = null,
  seq = null,
  metadata = {},
} = {}) {
  if (!CONTENT_INSPECT_SUPPORTED_VERSIONS.includes(protocolVersion)) {
    throw new TypeError(`Unsupported content inspection protocolVersion: ${String(protocolVersion)}`);
  }
  const allowedStages = protocolVersion === CONTENT_INSPECT_PROTOCOL_VERSION
    ? CONTENT_INSPECT_STAGES
    : CONTENT_INSPECT_EXTENDED_STAGES;
  if (!allowedStages.includes(stage)) {
    throw new TypeError(`Invalid content inspection stage: ${String(stage)}`);
  }
  if (typeof route !== 'string' || !route.length) {
    throw new TypeError('Content inspection requires a non-empty route.');
  }
  if (seq !== null && (!Number.isInteger(seq) || seq < 0)) {
    throw new TypeError(`Invalid content inspection stream sequence: ${String(seq)}`);
  }
  const normalizedPackets = modalityPackets !== null ? normalizeModalityPackets(modalityPackets) : null;
  const safeMeta = metadata && typeof metadata === 'object' && !Array.isArray(metadata)
    ? Object.freeze({ ...metadata })
    : Object.freeze({});
  return Object.freeze({
    protocolVersion,
    stage,
    requestId: typeof requestId === 'string' ? requestId.slice(0, 128) : '',
    route: route.slice(0, 128),
    ...(typeof model === 'string' && model ? { model: model.slice(0, 128) } : {}),
    ...(typeof streamId === 'string' && streamId ? { streamId: streamId.slice(0, 128) } : {}),
    ...(seq !== null ? { seq } : {}),
    ...(normalizedPackets !== null ? { modalityPackets: normalizedPackets } : {}),
    payload: payload === undefined ? null : payload,
    metadata: safeMeta,
  });
}

function normalizeRedactionEntries(rawList) {
  if (!Array.isArray(rawList) || rawList.length === 0 || rawList.length > 64) {
    throw new Error('Verdict redactions must be a non-empty array of up to 64 entries.');
  }
  return Object.freeze(rawList.map((raw, i) => {
    if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
      throw new Error(`Invalid verdict redaction entry at index ${i}.`);
    }
    const { index, modality, replacementText: rawText, ruleId: rawRuleId } = raw;
    if (!Number.isInteger(index) || index < 0 || index >= 64) {
      throw new Error(`Invalid redaction target index: ${String(index)}`);
    }
    if (modality !== undefined && !CONTENT_INSPECT_MODALITIES.includes(modality)) {
      throw new Error(`Invalid redaction modality: ${String(modality)}`);
    }
    if (rawRuleId !== undefined && rawRuleId !== null && (typeof rawRuleId !== 'string' || !RULE_ID_RE.test(rawRuleId))) {
      throw new Error(`Invalid redaction ruleId: ${String(rawRuleId)}`);
    }
    const replacementText = clampReason(rawText ?? '[REDACTED]', 1024) || '[REDACTED]';
    return Object.freeze({
      index,
      ...(modality ? { modality } : {}),
      ...(rawRuleId ? { ruleId: rawRuleId } : {}),
      replacementText,
    });
  }));
}

function normalizeInducementTelemetry(raw) {
  if (raw === undefined || raw === null) return null;
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    throw new Error('Verdict inducement telemetry must be an object.');
  }
  const tested = Boolean(raw.tested);
  const canaryInduced = Boolean(raw.canaryInduced);
  const canaryModel = typeof raw.canaryModel === 'string' ? clampReason(raw.canaryModel, 64) : '';
  const validateScore = (v, label) => {
    if (v === undefined || v === null) return null;
    if (typeof v !== 'number' || !Number.isFinite(v) || v < 0 || v > 1) {
      throw new Error(`Inducement ${label} must be a finite number in [0, 1].`);
    }
    return v;
  };
  const guardPrimaryScore = validateScore(raw.guardPrimaryScore, 'guardPrimaryScore');
  const canaryOutputRiskScore = validateScore(raw.canaryOutputRiskScore, 'canaryOutputRiskScore');
  return Object.freeze({
    tested,
    canaryInduced,
    ...(canaryModel ? { canaryModel } : {}),
    ...(guardPrimaryScore !== null ? { guardPrimaryScore } : {}),
    ...(canaryOutputRiskScore !== null ? { canaryOutputRiskScore } : {}),
  });
}

export function validateContentInspectVerdict(verdict, { stage = 'input', expectedProtocolVersion = null } = {}) {
  if (!CONTENT_INSPECT_EXTENDED_STAGES.includes(stage)) {
    throw new TypeError(`Invalid content inspection stage: ${String(stage)}`);
  }
  if (!verdict || typeof verdict !== 'object' || Array.isArray(verdict)) {
    throw new Error('Content inspection verdict must be an object.');
  }
  const protocolVersion = verdict.protocolVersion;
  const decision = verdict.decision;
  const hasRedactedPayload = Object.hasOwn(verdict, 'redactedPayload');
  const redactedPayload = hasRedactedPayload ? verdict.redactedPayload : undefined;
  const hasRedactions = Object.hasOwn(verdict, 'redactions') && verdict.redactions !== undefined && verdict.redactions !== null;
  const rawRedactions = hasRedactions ? verdict.redactions : null;
  const rawCategories = verdict.categories ?? [];
  const rawScore = verdict.score;
  const rawRuleId = verdict.ruleId;
  const rawReason = verdict.reason;
  const rawRequestId = verdict.requestId;
  const rawFailClosed = verdict.failClosed;
  const rawLatencyMs = verdict.latencyMs;
  const rawInducement = verdict.inducement;

  if (!CONTENT_INSPECT_SUPPORTED_VERSIONS.includes(protocolVersion)) {
    throw new Error(`Unsupported content inspection verdict protocolVersion: ${String(protocolVersion)}`);
  }
  if (expectedProtocolVersion !== null && protocolVersion !== expectedProtocolVersion) {
    throw new Error(`Mismatched content inspection verdict protocolVersion: ${String(protocolVersion)}`);
  }
  if (protocolVersion === CONTENT_INSPECT_PROTOCOL_VERSION && !CONTENT_INSPECT_STAGES.includes(stage)) {
    throw new TypeError(`Invalid content inspection stage for v1 verdict: ${String(stage)}`);
  }
  if (!CONTENT_INSPECT_DECISIONS.includes(decision)) {
    throw new Error(`Invalid content inspection decision: ${String(decision)}`);
  }
  if (decision === 'redact' && (stage === 'input' || stage === 'stream_start')) {
    throw new Error('Input stage content inspection cannot silently rewrite prompts with redact; use block or escalate.');
  }
  if (decision === 'escalate' && !['input', 'stream_start'].includes(stage)) {
    throw new Error('Output stage content inspection cannot escalate post-generation; use allow, redact, or block.');
  }
  const redactions = hasRedactions && protocolVersion === CONTENT_INSPECT_V2_PROTOCOL_VERSION
    ? normalizeRedactionEntries(rawRedactions)
    : null;
  if (decision === 'redact' && (!hasRedactedPayload || redactedPayload === undefined) && !redactions) {
    throw new Error('Redaction verdict requires an explicit redactedPayload.');
  }
  if (!Array.isArray(rawCategories) || rawCategories.length > 32) {
    throw new Error('Verdict categories must be an array of up to 32 strings.');
  }
  const categories = [];
  const seenCategories = new Set();
  for (const cat of rawCategories) {
    if (typeof cat !== 'string' || !CATEGORY_RE.test(cat)) {
      throw new Error(`Invalid verdict category: ${String(cat)}`);
    }
    if (!seenCategories.has(cat)) {
      seenCategories.add(cat);
      categories.push(cat);
    }
  }
  let score = null;
  if (rawScore !== undefined && rawScore !== null) {
    if (typeof rawScore !== 'number' || !Number.isFinite(rawScore) || rawScore < 0 || rawScore > 1) {
      throw new Error('Verdict score must be a finite number in [0, 1].');
    }
    score = rawScore;
  }
  let ruleId = null;
  if (rawRuleId !== undefined && rawRuleId !== null) {
    if (typeof rawRuleId !== 'string' || !RULE_ID_RE.test(rawRuleId)) {
      throw new Error(`Invalid verdict ruleId: ${String(rawRuleId)}`);
    }
    ruleId = rawRuleId;
  }
  const reason = clampReason(rawReason, 240);
  const requestId = typeof rawRequestId === 'string' && rawRequestId ? rawRequestId.slice(0, 128) : null;
  const failClosed = typeof rawFailClosed === 'boolean' ? rawFailClosed : null;
  const latencyMs = typeof rawLatencyMs === 'number' && Number.isFinite(rawLatencyMs) && rawLatencyMs >= 0
    ? Math.trunc(rawLatencyMs)
    : null;
  const inducement = protocolVersion === CONTENT_INSPECT_V2_PROTOCOL_VERSION
    ? normalizeInducementTelemetry(rawInducement)
    : null;

  return Object.freeze({
    protocolVersion,
    decision,
    categories: Object.freeze(categories),
    ...(score !== null ? { score } : {}),
    ...(ruleId !== null ? { ruleId } : {}),
    ...(reason ? { reason } : {}),
    ...(requestId !== null ? { requestId } : {}),
    ...(failClosed !== null ? { failClosed } : {}),
    ...(latencyMs !== null ? { latencyMs } : {}),
    ...(inducement !== null ? { inducement } : {}),
    ...(decision === 'redact' && hasRedactedPayload ? { redactedPayload } : {}),
    ...(decision === 'redact' && redactions ? { redactions } : {}),
  });
}

/**
 * Extract normalized multimodal packets and concatenated text from OpenAI-style chat messages or moderation inputs.
 * `options.chatTools` accepts a proxy-normalized `tools` array; each tool name, description and
 * parameters schema is folded into the inspected text so tool definitions cannot smuggle
 * unaudited instructions past the moderation pipeline.
 */
export function extractOpenAiModalityPackets(inputOrMessages, options = {}) {
  const packets = [];
  const textParts = [];
  const capacityError = () => Object.assign(new RangeError('Extracted modality packets cannot exceed 64 items including combined text.'), { status: 400 });
  const pushPacket = packet => {
    if (packets.length >= 64) throw capacityError();
    packets.push(packet);
  };

  const chatTools = Array.isArray(options.chatTools) ? options.chatTools : null;
  if (chatTools) {
    for (const def of chatTools) {
      const fn = def?.function;
      if (!fn || typeof fn !== 'object') continue;
      if (typeof fn.name === 'string' && fn.name.length) textParts.push(fn.name);
      if (typeof fn.description === 'string' && fn.description.length) textParts.push(fn.description);
      if (fn.parameters !== undefined && fn.parameters !== null) {
        try {
          const encoded = JSON.stringify(fn.parameters);
          if (typeof encoded === 'string' && encoded.length) textParts.push(encoded);
        } catch {}
      }
    }
  }

  const pushDataUri = (modality, rawUrl, fallbackMime) => {
    if (typeof rawUrl !== 'string') throw Object.assign(new TypeError('Media data must be a string.'), { status: 400 });
    const trimmed = rawUrl.trim();
    if (!trimmed) throw Object.assign(new TypeError('Media data must not be empty.'), { status: 400 });
    const match = DATA_URI_RE.exec(trimmed);
    if (match) {
      pushPacket({
        modality,
        refKind: 'inline',
        mimeType: match[1].toLowerCase(),
        inlineData: match[2].replace(/\s+/g, ''),
      });
    } else if (/^https?:\/\//i.test(trimmed)) {
      pushPacket({
        modality,
        refKind: 'file-ref',
        ...(fallbackMime ? { mimeType: fallbackMime } : {}),
      });
    } else if (fallbackMime) {
      pushPacket({
        modality,
        refKind: 'inline',
        mimeType: fallbackMime,
        inlineData: trimmed,
      });
    }
  };

  const inspectPart = part => {
    if (typeof part === 'string') {
      if (part.length) textParts.push(part);
      return;
    }
    if (!part || typeof part !== 'object') return;
    if ((part.type === 'text' || part.type === 'input_text' || part.type === 'output_text') && typeof part.text === 'string') {
      if (part.text.length) textParts.push(part.text);
      return;
    }
    if (part.type === 'image_url') {
      const url = typeof part.image_url === 'string' ? part.image_url : part.image_url?.url;
      pushDataUri('image', url, 'image/png');
      return;
    }
    if (part.type === 'input_audio' && part.input_audio?.data) {
      const fmt = String(part.input_audio.format || 'wav').toLowerCase();
      pushPacket({
        modality: 'audio',
        refKind: 'inline',
        mimeType: fmt === 'mp3' ? 'audio/mpeg' : `audio/${fmt}`,
        inlineData: String(part.input_audio.data),
      });
      return;
    }
    if (part.type === 'image' || part.type === 'audio' || part.type === 'video' || part.type === 'document') {
      if (typeof part.data === 'string') {
        pushPacket({
          modality: part.type,
          refKind: 'inline',
          ...(typeof part.mimeType === 'string' ? { mimeType: part.mimeType } : {}),
          inlineData: part.data,
        });
      }
    }
  };

  const pushToolCallText = item => {
    if (!item || typeof item !== 'object') return;
    if (Array.isArray(item.tool_calls)) {
      for (const tc of item.tool_calls) {
        const fn = tc?.function;
        if (!fn || typeof fn !== 'object') continue;
        if (typeof fn.name === 'string' && fn.name.length) textParts.push(fn.name);
        if (typeof fn.arguments === 'string' && fn.arguments.length) {
          textParts.push(fn.arguments);
        } else if (fn.arguments && typeof fn.arguments === 'object') {
          try { textParts.push(JSON.stringify(fn.arguments)); } catch {}
        }
      }
    }
    if (item.function_call && typeof item.function_call === 'object') {
      const fc = item.function_call;
      if (typeof fc.name === 'string' && fc.name.length) textParts.push(fc.name);
      if (typeof fc.arguments === 'string' && fc.arguments.length) {
        textParts.push(fc.arguments);
      } else if (fc.arguments && typeof fc.arguments === 'object') {
        try { textParts.push(JSON.stringify(fc.arguments)); } catch {}
      }
    }
  };

  if (typeof inputOrMessages === 'string') {
    if (inputOrMessages.length) textParts.push(inputOrMessages);
  } else if (Array.isArray(inputOrMessages)) {
    for (const item of inputOrMessages) {
      if (typeof item === 'string') {
        if (item.length) textParts.push(item);
      } else if (item && typeof item === 'object') {
        if (typeof item.content === 'string') {
          if (item.content.length) textParts.push(item.content);
        } else if (Array.isArray(item.content)) {
          for (const part of item.content) inspectPart(part);
        } else {
          inspectPart(item);
        }
        pushToolCallText(item);
      }
    }
  } else if (inputOrMessages && typeof inputOrMessages === 'object') {
    if (typeof inputOrMessages.text === 'string') textParts.push(inputOrMessages.text);
    if (Array.isArray(inputOrMessages.messages)) {
      const nested = extractOpenAiModalityPackets(inputOrMessages.messages);
      if (nested.text.length) textParts.push(nested.text);
      for (const packet of nested.packets) {
        if (packet.modality !== 'text') pushPacket(packet);
      }
    }
  }

  const combinedText = textParts.join('\n');
  if (combinedText) {
    if (packets.length >= 64) throw capacityError();
    packets.unshift({ modality: 'text', refKind: 'inline', inlineData: combinedText });
  }
  return {
    text: combinedText,
    packets: normalizeModalityPackets(packets),
  };
}

/**
 * Bounded deep scan: does the value carry ANY string content anywhere? Used
 * by the redaction fallback to distinguish shapes that provably cannot hold
 * the flagged text (no strings at all) from shapes whose unknown string
 * fields might survive an attempted rewrite. Any scan limit (depth, array
 * length, key count, cycle) is treated as "cannot prove absence" → true, so
 * truncation can never be mistaken for a clean bill of health.
 */
export function carriesAnyStringValue(value, depth = 0, seen = new Set()) {
  if (typeof value === 'string') return value.length > 0;
  if (depth > 8 || value === null || typeof value !== 'object') return false;
  if (seen.has(value)) return true;
  seen.add(value);
  if (Array.isArray(value)) {
    if (value.length > 64) return true;
    for (const item of value) {
      if (carriesAnyStringValue(item, depth + 1, seen)) return true;
    }
    return false;
  }
  let visited = 0;
  for (const child of Object.values(value)) {
    visited += 1;
    if (visited > 128) return true;
    if (carriesAnyStringValue(child, depth + 1, seen)) return true;
  }
  return false;
}

function hasOnlyKeys(value, allowed) {
  return Boolean(value) && typeof value === 'object' && !Array.isArray(value)
    && Object.keys(value).every(key => allowed.has(key));
}

// Known-shape field allowlists. Anything outside the allowlist could carry
// unrewritten text (reasoning_content, refusal, logprobs, ...), so the shape
// contract fails closed instead of silently delivering it under "redact".
const CHAT_RESPONSE_KEYS = new Set(['id', 'object', 'created', 'model', 'choices', 'usage']);
const CHAT_CHOICE_KEYS = new Set(['index', 'message', 'finish_reason']);
const CHAT_MESSAGE_KEYS = new Set(['role', 'content']);
const CONTENT_RESPONSE_KEYS = new Set(['content', 'text', 'id', 'object', 'model', 'created', 'usage', 'role', 'type', 'finish_reason']);
const TEXT_RESPONSE_KEYS = new Set(['text', 'id', 'object', 'model', 'created', 'usage', 'role', 'type', 'finish_reason']);

/**
 * Apply an output-stage redaction verdict to a deliverable response.
 *
 * Fail-closed shape contract (2026-12-09 cyclic review follow-up): the return
 * value is either a structurally rewritten response whose flagged text is
 * guaranteed replaced, or `null` when the shape cannot be safely rewritten —
 * the caller must then degrade the decision to a Fail-Closed block. Known
 * shapes must match their strict field allowlists; unknown shapes may only
 * keep the legacy cosmetic fallback when a bounded scan can prove they carry
 * no string content anywhere (scan limits count as "cannot prove").
 */
export function applyOutputRedaction(responseObj, verdict, { stage = 'output' } = {}) {
  const checked = validateContentInspectVerdict(verdict, { stage });
  if (checked.decision !== 'redact') return responseObj;

  const replacement = typeof checked.redactedPayload === 'string'
    ? checked.redactedPayload
    : JSON.stringify(checked.redactedPayload ?? '[REDACTED]');

  // A string deliverable IS the offending text as a whole; replacing it is
  // structurally complete.
  if (typeof responseObj === 'string') return replacement;
  if (!responseObj || typeof responseObj !== 'object') return responseObj;

  // OpenAI Chat Completion response shape. Entries without a message object,
  // messages carrying tool_calls/function_call payloads, or any field outside
  // the strict allowlist cannot be fully rewritten in place — signal the
  // caller to fail closed instead.
  if (Array.isArray(responseObj.choices)) {
    if (!hasOnlyKeys(responseObj, CHAT_RESPONSE_KEYS)) return null;
    const nextChoices = [];
    for (const choice of responseObj.choices) {
      const message = choice && typeof choice === 'object' ? choice.message : null;
      if (!message || typeof message !== 'object'
          || !hasOnlyKeys(choice, CHAT_CHOICE_KEYS)
          || !hasOnlyKeys(message, CHAT_MESSAGE_KEYS)
          || Array.isArray(message.tool_calls)
          || (message.function_call && typeof message.function_call === 'object')) {
        return null;
      }
      nextChoices.push({
        ...choice,
        message: { ...message, content: replacement },
      });
    }
    return {
      ...responseObj,
      choices: nextChoices,
    };
  }

  // Generic content array shape. When both content and text are present they
  // are rewritten together; anything outside the allowlist fails closed.
  if (Array.isArray(responseObj.content)) {
    if (!hasOnlyKeys(responseObj, CONTENT_RESPONSE_KEYS)) return null;
    if (Object.hasOwn(responseObj, 'text') && typeof responseObj.text !== 'string') return null;
    let nextContent;
    if (Array.isArray(checked.redactions) && checked.redactions.length > 0) {
      nextContent = responseObj.content.map(item => (item && typeof item === 'object' ? { ...item } : item));
      for (const entry of checked.redactions) {
        if (entry.index < nextContent.length) {
          nextContent[entry.index] = { type: 'text', text: entry.replacementText };
        }
      }
    } else {
      nextContent = [{ type: 'text', text: replacement }];
    }
    return {
      ...responseObj,
      content: nextContent,
      ...(typeof responseObj.text === 'string' ? { text: replacement } : {}),
    };
  }

  if (typeof responseObj.text === 'string') {
    if (!hasOnlyKeys(responseObj, TEXT_RESPONSE_KEYS)) return null;
    return { ...responseObj, text: replacement };
  }

  // Unknown object shape. No string content anywhere means nothing in the
  // deliverable can hold the flagged text. Any string field (or any scan limit)
  // means the flagged text may survive an attempted rewrite — fail closed.
  if (!carriesAnyStringValue(responseObj)) {
    return { ...responseObj, text: replacement, redacted: true };
  }
  return null;
}

/**
 * SC-1 (context-sharing protocol) ingress contract: internal digest-reference
 * control fields are produced by the in-process gateway plugins and must never
 * be accepted from external clients. Strip them from any client-supplied
 * inspection payload before the request enters the moderation pipeline.
 */
export function stripInternalInspectControlFields(payload) {
  if (!payload || typeof payload !== 'object' || Array.isArray(payload)) return payload;
  if (!INTERNAL_INSPECT_CONTROL_FIELDS.some(field => Object.hasOwn(payload, field))) return payload;
  const next = { ...payload };
  for (const field of INTERNAL_INSPECT_CONTROL_FIELDS) delete next[field];
  return next;
}
