// SPDX-License-Identifier: AGPL-3.0-only
import assert from 'node:assert/strict';
import test from 'node:test';
import { DEFAULT_FENCE_CONFIG, DEFAULT_MODERATION_CONFIG } from '@aegis-core/shared';
import { createFenceEditorDraft, buildFenceEditorConfig, createModerationEditorDraft, buildModerationEditorConfig } from '../web/console/config-drafts.mjs';
import { verifyHostForPort, verifyOriginForPort } from '../src/http-security.mjs';

test('policy editor round-trips rule IDs, arrows, empty replacement and streaming settings', () => {
  const config = { ...DEFAULT_FENCE_CONFIG, streaming: { holdbackChars: 320 }, redactPatterns: [{ pattern: 'token=>secret', replacement: 'safe=>value', ruleId: 'MY-RULE' }, { pattern: 'erase', replacement: '', ruleId: 'ERASE' }] };
  const draft = createFenceEditorDraft(config);
  draft.keywordsText = 'pending keyword\nsecond';
  const rebuilt = buildFenceEditorConfig(draft);
  assert.deepEqual(rebuilt.redactPatterns, config.redactPatterns);
  assert.deepEqual(rebuilt.streaming, config.streaming);
  assert.deepEqual(rebuilt.blockedKeywords, ['pending keyword', 'second']);
  assert.deepEqual(config.blockedKeywords, DEFAULT_FENCE_CONFIG.blockedKeywords);
  assert.deepEqual(buildFenceEditorConfig(createFenceEditorDraft(rebuilt)), rebuilt);
});

test('route editor preserves zero overrides and rejects duplicates and reserved keys', () => {
  const draft = createModerationEditorDraft({ ...DEFAULT_MODERATION_CONFIG, perRouteOverrides: { '/test': { holdbackChars: 0, policyProfile: 'strict', scope: 'combined' } } });
  assert.equal(buildModerationEditorConfig(draft).perRouteOverrides['/test'].holdbackChars, 0);
  draft.routes.push({ route: '/test', policy: {} });
  assert.throws(() => buildModerationEditorConfig(draft), /重复/);
  draft.routes[1].route = '__proto__';
  assert.throws(() => buildModerationEditorConfig(draft), /保留/);
});

test('console allows its bound loopback alias without trusting other loopback or external origins', () => {
  const req = value => ({ headers: { host: value, origin: `http://${value}` } });
  assert.equal(verifyHostForPort(req('127.0.0.2:1234'), 1234, '127.0.0.2'), true);
  assert.equal(verifyOriginForPort(req('127.0.0.2:1234'), 1234, '127.0.0.2'), true);
  for (const host of ['127.0.0.3:1234', 'evil.example:1234', '127.0.0.2:1235']) {
    assert.equal(verifyHostForPort(req(host), 1234, '127.0.0.2'), false);
    assert.equal(verifyOriginForPort(req(host), 1234, '127.0.0.2'), false);
  }
});
