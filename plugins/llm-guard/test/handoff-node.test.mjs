// SPDX-License-Identifier: AGPL-3.0-only
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import test from 'node:test';
import { validateModerationConfig } from '@aegis/shared';
import { apply } from '../src/index.mjs';
import { createModerationEngineClient } from '../src/service-manager.mjs';
import { StreamInspectSession } from '../src/stream-session.mjs';

const allowed = () => ({ verdict: { protocolVersion: 2, decision: 'allow', categories: [] } });

test('handoff: primitive final stream results are inspected and redacted before release', async () => {
  for (const decision of ['block', 'redact', 'allow']) {
    const seen = [];
    const session = new StreamInspectSession();
    const result = await session.finalize('LLM_ONLY_SECRET', async request => {
      seen.push(request);
      return { protocolVersion: 2, decision, redactedPayload: '[MASKED]', categories: [] };
    });
    assert.equal(seen.length, 1);
    assert.equal(seen[0].stage, 'stream_end');
    assert.equal(seen[0].payload, 'LLM_ONLY_SECRET');
    assert.deepEqual(seen[0].modalityPackets, [{ modality: 'text', refKind: 'inline', inlineData: 'LLM_ONLY_SECRET' }]);
    assert.equal(result.blocked, decision === 'block');
    if (decision === 'redact') assert.equal(result.result, '[MASKED]');
    if (decision === 'allow') assert.equal(result.result, 'LLM_ONLY_SECRET');
  }
  const strict = new StreamInspectSession({ redactPolicy: 'strict-block' });
  const result = await strict.finalize('LLM_ONLY_SECRET', async () => ({ decision: 'redact', redactedPayload: '' }));
  assert.equal(result.blocked, true);
});

async function harness(initialConfig) {
  const inspect = { before: [], after: [] }, stream = { before: [], after: [] }, disposers = [], seen = [];
  let config = initialConfig;
  await apply({
    get(slot) {
      const hooks = slot === 'content:inspect@1' ? inspect : slot === 'content:stream@1' ? stream : null;
      return hooks ? { hook(phase, fn) { hooks[phase].push(fn); } } : null;
    },
    effect(fn) { disposers.push(fn()); },
  }, { readStoredConfig: () => validateModerationConfig(config), inspectTransport: async body => { seen.push(body); return allowed(); } });
  return {
    inspect, stream, seen,
    setConfig(next) { config = next; },
    close: async () => { for (const fn of disposers.reverse()) await fn(); },
  };
}

test('handoff: configured holdback is independent and recomputed after live updates', async () => {
  let config = { enabled: true, defaultScope: 'output-only', streaming: { holdbackChars: 64, deduplicateUpstreamHoldback: true } };
  const h = await harness(config);
  const meta = { streamId: 'live', requestId: 'live', route: '/test' };
  const after = h.stream.after[0];
  try {
    await after({}, { ...meta, phase: 'stream_start' });
    const one = await after({ releaseChunks: [{ type: 'text', text: 'a'.repeat(80) }], streamHoldbackAppliedChars: 64 }, { ...meta, phase: 'stream_chunk' });
    assert.equal(one.releaseChunks.map(c => c.text).join('').length, 16);
    config = { ...config, streaming: { holdbackChars: 128, deduplicateUpstreamHoldback: false } };
    h.setConfig(config);
    const two = await after({ type: 'text', text: 'b'.repeat(80) }, { ...meta, phase: 'stream_chunk' });
    assert.equal(two.releaseChunks.map(c => c.text).join('').length, 16);
    const before = h.seen.length;
    const end = await after({ releaseChunks: [{ type: 'text', text: 'tail'.repeat(40) }], result: undefined }, { ...meta, phase: 'stream_end' });
    assert.equal(h.seen.length - before, 1, 'large final text tail must be inspected once, then released');
    assert.equal(end.releaseChunks.map(c => c.text).join('').length, 288);
    assert.equal(h.seen.at(-1).request.stage, 'stream_end');
  } finally { await h.close(); }
});

test('handoff: hot enabling or switching scope retains disabled stream identity until the next stream', async () => {
  for (const initial of [{ enabled: false }, { defaultScope: 'input-only' }]) {
    const h = await harness(initial);
    const after = h.stream.after[0];
    const meta = { streamId: 'disabled', requestId: 'disabled', route: '/test' };
    try {
      await after({}, { ...meta, phase: 'stream_start' });
      const first = { type: 'text', text: 'original policy applied' };
      assert.equal(await after(first, { ...meta, phase: 'stream_chunk' }), first);
      h.setConfig({ enabled: true, defaultScope: 'output-only' });
      const later = { type: 'text', text: 'new policy starts with next stream' };
      assert.equal(await after(later, { ...meta, phase: 'stream_chunk' }), later);
      await after({ result: undefined }, { ...meta, phase: 'stream_end' });
      assert.equal(h.seen.length, 0);
      await after({}, { ...meta, streamId: 'next', phase: 'stream_start' });
      await after({ type: 'text', text: 'x'.repeat(64) }, { ...meta, streamId: 'next', phase: 'stream_chunk' });
      assert.equal(h.seen.length, 1);
      const prior = h.seen.length;
      await h.inspect.after[0]({ streamHandled: true, response: { text: 'already streamed' } }, { requestId: 'missing-correlation', route: '/test' });
      assert.equal(h.seen.length, prior, 'streamHandled avoids redundant full-output inspection');
    } finally { await h.close(); }
  }
});

test('handoff: combined input correlation survives more than 256 concurrent streams', async () => {
  const h = await harness({ defaultScope: 'combined' });
  try {
    for (let n = 0; n < 300; n += 1) {
      await h.inspect.before[0]({ requestId: `req-${n}`, route: '/test', text: `context-${n}` });
      await h.stream.after[0]({}, { streamId: `stream-${n}`, requestId: `req-${n}`, route: '/test', phase: 'stream_start' });
    }
    await h.stream.after[0]({ text: 'safe '.repeat(20) }, { streamId: 'stream-0', requestId: 'req-0', route: '/test', phase: 'stream_chunk' });
    assert.equal(h.seen.at(-1).request.payload.inputDigest, 'context-0');
  } finally { await h.close(); }
});

test('handoff: engine client forwards current blocked origins, rejects malformed policy and validates RSS limits', async () => {
  for (const value of [false, true, '', '  ', -1, Infinity, 0.0001]) {
    assert.throws(() => createModerationEngineClient({ maxWorkerRssBytes: value }), /RSS/);
  }
  let origins = ['http://127.0.0.1:18800'];
  const bodies = [];
  const client = createModerationEngineClient({ getBlockedOrigins: () => origins, inspectTransport: async body => { bodies.push(body); return allowed(); } });
  const req = { protocolVersion: 2, stage: 'input', payload: { text: 'safe' } };
  try {
    await client.inspect(req, {});
    origins = ['http://127.0.0.1:19999'];
    await client.inspect(req, {});
    assert.deepEqual(bodies.map(b => b.networkPolicy.blockedOrigins), [['http://127.0.0.1:18800'], ['http://127.0.0.1:19999']]);
    origins = [null];
    const rejected = await client.inspect(req, {});
    assert.equal(rejected.verdict.failClosed, true);
    assert.equal(bodies.length, 2);
  } finally { await client.close(); }
  assert.equal(await client.getHealth(), null);
  const external = createModerationEngineClient({ baseUrl: 'http://127.0.0.1:1', spawnService: false });
  assert.equal(external.getMetrics().managed, false);
  assert.equal(external.getMetrics().running, false);
  await external.getHealth();
  assert.equal(external.getMetrics().running, false);
  await external.close();
});

test('handoff: a normally spawned worker receives the PDF sandbox opt-in', async t => {
  const pythonBin = process.env.AEGIS_PYTHON_PATH?.trim() || 'python3';
  const generated = spawnSync(pythonBin, ['-B', '-c', `import io,base64
from pypdf import PdfWriter
from pypdf.generic import DictionaryObject,NameObject,DecodedStreamObject
w=PdfWriter();p=w.add_blank_page(100,100)
font=DictionaryObject({NameObject('/Type'):NameObject('/Font'),NameObject('/Subtype'):NameObject('/Type1'),NameObject('/BaseFont'):NameObject('/Helvetica')})
p[NameObject('/Resources')]=DictionaryObject({NameObject('/Font'):DictionaryObject({NameObject('/F1'):w._add_object(font)})})
s=DecodedStreamObject();s.set_data(b'BT /F1 10 Tf 10 40 Td (OK) Tj ET');p[NameObject('/Contents')]=w._add_object(s)
b=io.BytesIO();w.write(b);print(base64.b64encode(b.getvalue()).decode())`], { encoding: 'utf8', timeout: 10000 });
  if (generated.status !== 0 && /No module named ['"]pypdf/.test(generated.stderr || '')) { t.skip('optional pypdf unavailable'); return; }
  assert.equal(generated.status, 0, generated.stderr);
  const imagePdf = spawnSync(pythonBin, ['-B', '-c', `import io,base64
from pypdf import PdfWriter
from pypdf.generic import DictionaryObject,NameObject,DecodedStreamObject,NumberObject
w=PdfWriter();p=w.add_blank_page(100,100)
font=DictionaryObject({NameObject('/Type'):NameObject('/Font'),NameObject('/Subtype'):NameObject('/Type1'),NameObject('/BaseFont'):NameObject('/Helvetica')})
p[NameObject('/Resources')]=DictionaryObject({NameObject('/Font'):DictionaryObject({NameObject('/F1'):w._add_object(font)})})
s=DecodedStreamObject();s.set_data(b'BT /F1 10 Tf 10 40 Td (OK) Tj ET');p[NameObject('/Contents')]=w._add_object(s)
img=DecodedStreamObject();img.set_data(b'\\xff\\x00\\x00')
img.update({NameObject('/Type'):NameObject('/XObject'),NameObject('/Subtype'):NameObject('/Image'),NameObject('/Width'):NumberObject(1),NameObject('/Height'):NumberObject(1),NameObject('/BitsPerComponent'):NumberObject(8),NameObject('/ColorSpace'):NameObject('/DeviceRGB')})
p[NameObject('/Resources')][NameObject('/XObject')]=DictionaryObject({NameObject('/Im1'):w._add_object(img)})
b=io.BytesIO();w.write(b);print(base64.b64encode(b.getvalue()).decode())`], { encoding: 'utf8', timeout: 10000 });
  if (imagePdf.status !== 0) { t.skip('optional pypdf image fixture unavailable'); return; }
  assert.equal(imagePdf.status, 0, imagePdf.stderr);
  const old = process.env.AEGIS_SANDBOX_PDF_EXTRACT;
  const oldImages = process.env.AEGIS_SANDBOX_PDF_IMAGES;
  try {
    for (const enabled of ['0', '1']) {
      process.env.AEGIS_SANDBOX_PDF_EXTRACT = enabled;
      delete process.env.AEGIS_SANDBOX_PDF_IMAGES;
      const client = createModerationEngineClient({ timeoutMs: 10000 });
      try {
        await client.ensureRunning();
        assert.ok(client.getMetrics().lastWorkerRssBytes > 0, 'initial authenticated readiness refreshes RSS');
        const res = await client.inspect({ protocolVersion: 2, stage: 'input', payload: {}, modalityPackets: [
          { modality: 'document', refKind: 'inline', mimeType: 'application/pdf', inlineData: generated.stdout.trim() },
        ] }, { mode: 'local-only', policyProfile: 'strict' });
        assert.equal(res.verdict.decision, enabled === '1' ? 'allow' : 'block', JSON.stringify(res.verdict));
      } finally { await client.close(); }
      assert.equal(client.getMetrics().lastWorkerRssBytes, 0);
      assert.equal(client.getMetrics().pid, null);
    }
    // Image opt-in: the worker receives the normalized switch and extracts the
    // embedded image; the strict local profile then fails closed on the image
    // packet when no image-capable guard exists, and blocks without the opt-in.
    for (const imagesEnabled of ['0', '1']) {
      process.env.AEGIS_SANDBOX_PDF_EXTRACT = '1';
      if (imagesEnabled === '1') process.env.AEGIS_SANDBOX_PDF_IMAGES = 'yes';
      else delete process.env.AEGIS_SANDBOX_PDF_IMAGES;
      const client = createModerationEngineClient({ timeoutMs: 10000 });
      try {
        await client.ensureRunning();
        const res = await client.inspect({ protocolVersion: 2, stage: 'input', payload: {}, modalityPackets: [
          { modality: 'document', refKind: 'inline', mimeType: 'application/pdf', inlineData: imagePdf.stdout.trim() },
        ] }, { mode: 'local-only', policyProfile: 'strict' });
        assert.equal(res.verdict.decision, 'block', JSON.stringify(res.verdict));
        if (imagesEnabled === '1') {
          assert.equal(res.verdict.ruleId, 'MODALITY-DEPENDENCY-MISSING', JSON.stringify(res.verdict));
        }
      } finally { await client.close(); }
    }
  } finally {
    if (old === undefined) delete process.env.AEGIS_SANDBOX_PDF_EXTRACT;
    else process.env.AEGIS_SANDBOX_PDF_EXTRACT = old;
    if (oldImages === undefined) delete process.env.AEGIS_SANDBOX_PDF_IMAGES;
    else process.env.AEGIS_SANDBOX_PDF_IMAGES = oldImages;
  }
});
