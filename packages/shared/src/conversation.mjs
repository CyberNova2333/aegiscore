// SPDX-License-Identifier: AGPL-3.0-only
// Zero-dependency conversation attribution header & option normalizer for prompt-injection alerts.

export const CONVERSATION_TYPES = Object.freeze(['group', 'private']);
export const CONVERSATION_TYPE_HEADER = 'x-aegis-conversation-type';
export const CONVERSATION_ID_HEADER = 'x-aegis-conversation-id';
export const CHANNEL_ID_HEADER = 'x-aegis-channel-id';

const CONVERSATION_ID_RE = /^[A-Za-z0-9._:@/-]{1,256}$/;

export function normalizeConversationContext(raw) {
  if (!raw || typeof raw !== 'object') return null;
  const type = typeof raw.type === 'string' ? raw.type.trim().toLowerCase() : '';
  const id = typeof raw.id === 'string' ? raw.id.trim() : '';
  if (!type && !id) return null;
  if (!CONVERSATION_TYPES.includes(type) || !CONVERSATION_ID_RE.test(id)) {
    return null;
  }
  return Object.freeze({ type, id });
}

export function extractConversationFromHeaders(headers = {}) {
  if (!headers || typeof headers !== 'object') return { channelId: 'default', conversation: null };
  const get = name => {
    const val = headers[name];
    return typeof val === 'string' ? val.trim() : '';
  };
  const rawChannel = get(CHANNEL_ID_HEADER);
  const channelId = rawChannel && CONVERSATION_ID_RE.test(rawChannel) ? rawChannel : 'default';
  const conversation = normalizeConversationContext({
    type: get(CONVERSATION_TYPE_HEADER),
    id: get(CONVERSATION_ID_HEADER),
  });
  return { channelId, conversation };
}
