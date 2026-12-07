// SPDX-License-Identifier: AGPL-3.0-only
// SSRF-safe, DNS-pinned outbound alert dispatcher supporting Webhook, Feishu, DingTalk, WeCom, and Slack.
import crypto from 'node:crypto';
import dns from 'node:dns';
import http from 'node:http';
import https from 'node:https';
import { outboundTlsOptions } from './outbound-tls.mjs';
import {
  assertSafeTargetUrl,
  classifyIpLiteral,
  isBlockedResolvedTarget,
} from '@aegis-core/shared';
import { redactSecretsFromText } from './host-safety.mjs';

const MAX_RESPONSE_BYTES = 64 * 1024;
const MAX_INFLIGHT_DELIVERIES = 32;

const SCOPE_LABELS_ZH = Object.freeze({
  global: '全局 (Global)',
  channel: '指定渠道 (Channel)',
  conversation: '指定会话 (Conversation)',
});

const SEVERITY_LABELS = Object.freeze({
  info: 'INFO',
  warn: 'WARN',
  high: 'HIGH',
  critical: 'CRITICAL',
});

function formatTimeIso(ts) {
  const d = new Date(Number.isFinite(ts) ? ts : Date.now());
  return Number.isNaN(d.getTime()) ? new Date().toISOString() : d.toISOString();
}

function formatWindowHuman(sec) {
  const s = Math.max(1, Math.trunc(Number(sec) || 600));
  if (s % 3600 === 0) return `${s / 3600} 小时 (${s}s)`;
  if (s % 60 === 0) return `${s / 60} 分钟 (${s}s)`;
  return `${s} 秒`;
}

function summarizeSamples(samples) {
  if (!Array.isArray(samples) || samples.length === 0) return '无近期命中样本';
  return samples
    .slice(0, 5)
    .map(s => `[${s.action || 'block'}/${s.stage || 'input'}] ${s.rule || 'MODERATION'} @ ${s.route || '/'}`)
    .join('\n');
}

export function buildSanitizedAlertEnvelope(alert, { isTest = false } = {}) {
  return {
    event: isTest ? 'aegis.alert.test' : 'aegis.alert.triggered',
    service: 'aegis-core',
    test: Boolean(isTest),
    alertId: alert.alertId ?? null,
    ruleId: String(alert.ruleId || 'unknown'),
    scope: String(alert.scope || 'global'),
    label: String(alert.label || alert.scope || 'global'),
    severity: String(alert.severity || 'high'),
    channelRef: alert.channelRef || null,
    conversationRef: alert.conversationRef || null,
    hitCount: Number(alert.hitCount ?? 0),
    threshold: Number(alert.threshold ?? 1),
    windowSeconds: Number(alert.windowSeconds ?? 600),
    notifyCount: Number(alert.notifyCount ?? 1),
    isReAlert: Boolean(alert.isReAlert),
    openedAt: formatTimeIso(alert.openedAt),
    updatedAt: formatTimeIso(alert.updatedAt),
    activeUntil: alert.activeUntil ? formatTimeIso(alert.activeUntil) : null,
    recentSamples: Array.isArray(alert.samples)
      ? alert.samples.slice(0, 5).map(s => ({
          route: String(s.route || '/').slice(0, 64),
          rule: String(s.rule || 'MODERATION').slice(0, 64),
          action: String(s.action || 'block').slice(0, 24),
          stage: String(s.stage || 'input').slice(0, 24),
          source: String(s.source || 'input').slice(0, 24),
        }))
      : [],
  };
}

export function formatAlertPayloadForTarget(target, envelope, { secret = null, nowMs = Date.now() } = {}) {
  const sev = SEVERITY_LABELS[envelope.severity] || 'HIGH';
  const scopeLabel = SCOPE_LABELS_ZH[envelope.scope] || envelope.scope;
  const titlePrefix = envelope.test ? '[测试告警]' : `[${sev} 告警]`;
  const title = `${titlePrefix} AegisCore ${scopeLabel} 触发阈值 (${envelope.hitCount}/${envelope.threshold})`;
  const windowLabel = formatWindowHuman(envelope.windowSeconds);
  const sampleLines = summarizeSamples(envelope.recentSamples);

  if (target.kind === 'feishu') {
    const body = {
      msg_type: 'interactive',
      card: {
        header: {
          title: { tag: 'plain_text', content: title },
          template: envelope.severity === 'critical' || envelope.severity === 'high' ? 'red' : 'orange',
        },
        elements: [
          {
            tag: 'markdown',
            content: [
              `**规则 ID**: \`${envelope.ruleId}\``,
              `**作用域**: ${scopeLabel} · \`${envelope.label}\``,
              `**触发统计**: 过去 **${windowLabel}** 内命中 **${envelope.hitCount}** 次（阈值 ${envelope.threshold}）`,
              `**触发时间**: ${envelope.updatedAt}`,
              `**近期命中摘要（零明文）**:\n\`\`\`\n${sampleLines}\n\`\`\``,
            ].join('\n'),
          },
        ],
      },
    };
    if (secret) {
      const ts = String(Math.floor(nowMs / 1000));
      const sign = crypto.createHmac('sha256', `${ts}\n${secret}`).update('').digest('base64');
      body.timestamp = ts;
      body.sign = sign;
    }
    return { url: target.url, headers: {}, body };
  }

  if (target.kind === 'dingtalk') {
    let url = target.url;
    if (secret) {
      const ts = String(Math.trunc(nowMs));
      const sign = crypto.createHmac('sha256', secret).update(`${ts}\n${secret}`).digest('base64');
      const u = new URL(url);
      u.searchParams.set('timestamp', ts);
      u.searchParams.set('sign', sign);
      url = u.toString();
    }
    const md = [
      `### ${title}`,
      `- **规则 ID**: \`${envelope.ruleId}\``,
      `- **作用域**: ${scopeLabel} (\`${envelope.label}\`)`,
      `- **统计窗口**: 过去 ${windowLabel} 内命中 **${envelope.hitCount}** / 阈值 **${envelope.threshold}**`,
      `- **触发时间**: ${envelope.updatedAt}`,
      `- **近期命中摘要（零明文）**:`,
      sampleLines.split('\n').map(l => `  - ${l}`).join('\n'),
    ].join('\n');
    return {
      url,
      headers: {},
      body: { msgtype: 'markdown', markdown: { title, text: md } },
    };
  }

  if (target.kind === 'wecom') {
    const md = [
      `### ${title}`,
      `> 规则 ID：<font color="comment">${envelope.ruleId}</font>`,
      `> 作用域：${scopeLabel}（${envelope.label}）`,
      `> 统计窗口：过去 ${windowLabel} 内命中 <font color="warning">${envelope.hitCount}</font> 次（阈值 ${envelope.threshold}）`,
      `> 触发时间：${envelope.updatedAt}`,
      `> 近期命中摘要：`,
      ...sampleLines.split('\n').map(l => `> - ${l}`),
    ].join('\n');
    return {
      url: target.url,
      headers: {},
      body: { msgtype: 'markdown', markdown: { content: md } },
    };
  }

  if (target.kind === 'slack') {
    const text = `${title} | 规则 ${envelope.ruleId} | 作用域 ${envelope.label} | ${windowLabel} 内命中 ${envelope.hitCount}/${envelope.threshold}`;
    return {
      url: target.url,
      headers: {},
      body: {
        text,
        blocks: [
          { type: 'header', text: { type: 'plain_text', text: title.slice(0, 150) } },
          {
            type: 'section',
            fields: [
              { type: 'mrkdwn', text: `*规则 ID*\n\`${envelope.ruleId}\`` },
              { type: 'mrkdwn', text: `*作用域*\n${scopeLabel} (\`${envelope.label}\`)` },
              { type: 'mrkdwn', text: `*命中 / 阈值*\n*${envelope.hitCount}* / ${envelope.threshold} (${windowLabel})` },
              { type: 'mrkdwn', text: `*触发时间*\n${envelope.updatedAt}` },
            ],
          },
          {
            type: 'section',
            text: { type: 'mrkdwn', text: `*近期命中摘要（零明文）*\n\`\`\`\n${sampleLines}\n\`\`\`` },
          },
        ],
      },
    };
  }

  // Generic JSON Webhook
  const ts = String(Math.floor(nowMs / 1000));
  const rawBody = JSON.stringify(envelope);
  const headers = {
    'X-Aegis-Event': envelope.event,
    'X-Aegis-Timestamp': ts,
    'X-Aegis-Delivery-Id': crypto.randomUUID(),
  };
  if (secret) {
    const sig = crypto.createHmac('sha256', secret).update(`${ts}.${rawBody}`, 'utf8').digest('hex');
    headers['X-Aegis-Signature-256'] = `sha256=${sig}`;
  }
  return { url: target.url, headers, body: envelope, rawBody };
}

async function resolvePinnedAlertTarget(urlStr, { allowLoopbackHttp, allowPrivateNetwork, blockedOrigins, dnsLookup = dns.promises.lookup }) {
  const { parsed, bareHost, ipClass, isLoopback, isHttps } = assertSafeTargetUrl(urlStr, {
    allowLoopbackHttp,
    allowPrivateNetwork,
    blockedOrigins,
  });
  const targetPort = parsed.port ? Number(parsed.port) : (isHttps ? 443 : 80);
  const checkBlocked = address => {
    if (isBlockedResolvedTarget({ protocol: parsed.protocol, address, port: targetPort, blockedOrigins })) {
      throw new Error(`Alert target ${bareHost} resolved to a blocked origin (${address}:${targetPort}).`);
    }
  };
  if (ipClass !== 'domain') {
    checkBlocked(bareHost);
    return { parsed, address: bareHost, family: bareHost.includes(':') ? 6 : 4, servername: null, isHttps, port: targetPort };
  }
  if (isLoopback) {
    checkBlocked('127.0.0.1');
    return { parsed, address: '127.0.0.1', family: 4, servername: 'localhost', isHttps, port: targetPort };
  }
  const records = await dnsLookup(bareHost, { all: true });
  const list = Array.isArray(records) ? records : [records];
  if (!list.length) throw new Error(`DNS lookup returned no addresses for alert target ${bareHost}.`);
  for (const rec of list) {
    const cls = classifyIpLiteral(rec.address);
    if (cls === 'blocked') throw new Error(`Blocked resolved IP (${rec.address}) for alert target ${bareHost}.`);
    if (cls === 'loopback') {
      if (!allowLoopbackHttp && !allowPrivateNetwork) {
        throw new Error(`Resolved loopback IP (${rec.address}) is blocked for alert target ${bareHost}.`);
      }
      checkBlocked(rec.address);
      continue;
    }
    if (cls === 'private') {
      if (!allowPrivateNetwork) {
        throw new Error(`Resolved private IP (${rec.address}) requires allowPrivateNetwork.`);
      }
      checkBlocked(rec.address);
      continue;
    }
    if (!isHttps) {
      throw new Error(`Plaintext http:// alert target cannot connect to public IP (${rec.address}).`);
    }
    checkBlocked(rec.address);
  }
  return { parsed, address: list[0].address, family: list[0].family === 6 ? 6 : 4, servername: bareHost, isHttps, port: targetPort };
}

async function postPinnedJson(urlStr, { rawBody, headers, timeoutMs, allowLoopbackHttp, allowPrivateNetwork, blockedOrigins, dnsLookup }) {
  const pinned = await resolvePinnedAlertTarget(urlStr, {
    allowLoopbackHttp,
    allowPrivateNetwork,
    blockedOrigins,
    dnsLookup,
  });
  const payloadBuf = Buffer.from(rawBody, 'utf8');
  const transport = pinned.isHttps ? https : http;
  const tlsOptions = pinned.isHttps ? outboundTlsOptions(pinned.servername) : {};
  const targetPort = pinned.port;

  return new Promise((resolve, reject) => {
    let settled = false;
    let timer = null;
    const done = (err, val) => {
      if (settled) return;
      settled = true;
      if (timer) clearTimeout(timer);
      if (err) reject(err);
      else resolve(val);
    };

    const req = transport.request({
      host: pinned.address,
      family: pinned.family,
      port: targetPort,
      path: pinned.parsed.pathname + pinned.parsed.search,
      method: 'POST',
      ...tlsOptions,
      headers: {
        Host: pinned.parsed.host,
        'Content-Type': 'application/json; charset=utf-8',
        'Content-Length': String(payloadBuf.length),
        'User-Agent': 'AegisCore-AlertNotifier/1.0',
        ...headers,
      },
      timeout: timeoutMs,
    }, res => {
      if (res.statusCode >= 300 && res.statusCode < 400) {
        res.resume();
        done(new Error(`Outbound alert redirect HTTP ${res.statusCode} rejected.`));
        return;
      }
      const chunks = [];
      let bytes = 0;
      res.on('data', chunk => {
        if (settled) return;
        bytes += chunk.length;
        if (bytes > MAX_RESPONSE_BYTES) {
          req.destroy();
          done(new Error(`Alert response exceeded ${MAX_RESPONSE_BYTES} byte limit.`));
          return;
        }
        chunks.push(chunk);
      });
      res.on('end', () => {
        if (settled) return;
        const text = Buffer.concat(chunks).toString('utf8');
        done(null, { status: res.statusCode || 0, body: text });
      });
      res.on('error', err => done(err));
    });

    timer = setTimeout(() => {
      req.destroy();
      done(new Error(`Alert delivery timed out after ${timeoutMs}ms.`));
    }, timeoutMs);
    timer.unref?.();
    req.on('error', err => done(err));
    req.write(payloadBuf);
    req.end();
  });
}

export function createAlertNotifier({
  getAlertConfig,
  getSecret = () => null,
  getBlockedOrigins = () => [],
  onDeliveryRecord = () => {},
  onNotifyEvent = () => {},
  dnsLookup = dns.promises.lookup,
  now = Date.now,
} = {}) {
  const inflight = new Set();

  function selectTargetsForAlert(cfg, alert) {
    const allEnabled = (cfg?.targets || []).filter(t => t && t.enabled !== false);
    if (!allEnabled.length) return [];
    const ruleTargetIds = Array.isArray(alert?.targetIds) && alert.targetIds.length > 0
      ? new Set(alert.targetIds)
      : null;
    if (!ruleTargetIds) return allEnabled;
    return allEnabled.filter(t => ruleTargetIds.has(t.id));
  }

  async function deliverToTarget(target, alert, { isTest = false } = {}) {
    const started = Date.now();
    const envelope = buildSanitizedAlertEnvelope(alert, { isTest });
    const secret = target.secretKey ? getSecret(target.secretKey) : null;
    const formatted = formatAlertPayloadForTarget(target, envelope, { secret, nowMs: now() });
    const rawBody = formatted.rawBody ?? JSON.stringify(formatted.body);

    let result;
    try {
      const resp = await postPinnedJson(formatted.url, {
        rawBody,
        headers: formatted.headers,
        timeoutMs: target.timeoutMs || 8000,
        allowLoopbackHttp: target.allowLoopbackHttp === true,
        allowPrivateNetwork: target.allowPrivateNetwork === true,
        blockedOrigins: getBlockedOrigins(),
        dnsLookup,
      });
      const ok = resp.status >= 200 && resp.status < 300;
      result = {
        ok,
        alertId: alert.alertId ?? null,
        ruleId: envelope.ruleId,
        scope: envelope.scope,
        targetId: target.id,
        targetName: target.name,
        targetKind: target.kind,
        status: ok ? 'sent' : 'failed',
        httpStatus: resp.status,
        latencyMs: Date.now() - started,
        error: ok ? null : redactSecretsFromText(`HTTP ${resp.status}: ${resp.body.slice(0, 160)}`),
        createdAt: now(),
      };
    } catch (err) {
      result = {
        ok: false,
        alertId: alert.alertId ?? null,
        ruleId: envelope.ruleId,
        scope: envelope.scope,
        targetId: target.id,
        targetName: target.name,
        targetKind: target.kind,
        status: 'failed',
        httpStatus: null,
        latencyMs: Date.now() - started,
        error: redactSecretsFromText(err?.message || 'Alert delivery failed.'),
        createdAt: now(),
      };
    }

    try { onDeliveryRecord(result); } catch {}
    try {
      onNotifyEvent({
        type: result.ok ? 'alert.delivered' : 'alert.delivery_failed',
        alertId: result.alertId,
        ruleId: result.ruleId,
        scope: result.scope,
        targetId: result.targetId,
        targetKind: result.targetKind,
        status: result.status,
        httpStatus: result.httpStatus,
      });
    } catch {}
    return result;
  }

  function dispatchAlert(alert) {
    const cfg = typeof getAlertConfig === 'function' ? getAlertConfig() : null;
    if (!cfg || cfg.enabled === false) return Promise.resolve([]);
    const targets = selectTargetsForAlert(cfg, alert);
    try {
      onNotifyEvent({
        type: 'alert.triggered',
        alertId: alert.alertId ?? null,
        ruleId: alert.ruleId,
        scope: alert.scope,
        label: alert.label,
        severity: alert.severity,
        hitCount: alert.hitCount,
        threshold: alert.threshold,
        windowSeconds: alert.windowSeconds,
        targetCount: targets.length,
      });
    } catch {}
    if (!targets.length) return Promise.resolve([]);

    const jobs = targets.map(target => {
      if (inflight.size >= MAX_INFLIGHT_DELIVERIES) {
        const skipped = {
          ok: false,
          alertId: alert.alertId ?? null,
          ruleId: alert.ruleId,
          scope: alert.scope,
          targetId: target.id,
          targetName: target.name,
          targetKind: target.kind,
          status: 'skipped',
          httpStatus: null,
          latencyMs: 0,
          error: 'Alert delivery queue saturated (max in-flight reached).',
          createdAt: now(),
        };
        try { onDeliveryRecord(skipped); } catch {}
        return Promise.resolve(skipped);
      }
      const p = deliverToTarget(target, alert, { isTest: false }).finally(() => {
        inflight.delete(p);
      });
      inflight.add(p);
      return p;
    });
    return Promise.all(jobs);
  }

  async function sendTestAlert({ targetId = null, target = null } = {}) {
    const cfg = typeof getAlertConfig === 'function' ? getAlertConfig() : null;
    const resolvedTarget = target || (cfg?.targets || []).find(t => t.id === targetId);
    if (!resolvedTarget) {
      throw new Error(`Alert target not found: ${String(targetId || '')}`);
    }
    const sampleAlert = {
      alertId: null,
      scope: 'global',
      ruleId: 'test-probe',
      label: '控制台测试探针',
      severity: 'info',
      channelRef: null,
      conversationRef: null,
      hitCount: 1,
      threshold: 1,
      windowSeconds: 60,
      notifyCount: 1,
      isReAlert: false,
      openedAt: now(),
      updatedAt: now(),
      samples: [{ route: '/console/alerts/test', rule: 'ALERT-TEST-PROBE', action: 'block', stage: 'input', source: 'input' }],
    };
    return deliverToTarget(resolvedTarget, sampleAlert, { isTest: true });
  }

  async function drain() {
    if (!inflight.size) return;
    await Promise.allSettled([...inflight]);
  }

  return Object.freeze({
    dispatchAlert,
    sendTestAlert,
    drain,
    inflightCount: () => inflight.size,
  });
}
