// SPDX-License-Identifier: AGPL-3.0-only
// SSRF-safe, DNS-pinned outbound alert dispatcher supporting Webhook, Feishu, DingTalk, WeCom, Slack, and PQC TLS SMTP.
import crypto from 'node:crypto';
import dns from 'node:dns';
import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import tls from 'node:tls';
import { outboundTlsOptions } from './outbound-tls.mjs';
import {
  assertSafeTargetUrl,
  assertValidHostname,
  classifyIpLiteral,
  isBlockedResolvedTarget,
  isBlockedSmtpTarget,
  isIpLiteralVersion,
  isLoopbackHost,
} from '@aegis-core/shared';
import { redactSecretsFromText } from './host-safety.mjs';

const MAX_RESPONSE_BYTES = 64 * 1024;
const MAX_SMTP_RESPONSE_BYTES = 16 * 1024;
const MAX_SMTP_RESPONSE_LINES = 64;
const MAX_INFLIGHT_DELIVERIES = 32;
const BRAND_MAIL_NAME = 'AegisCore';
const BRAND_MAIL_DOMAIN = 'aegiscore.local';
const BRAND_USER_AGENT = 'AegisCore-AlertNotifier/1.0';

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

function sanitizeHeaderLine(value) {
  return String(value ?? '').replace(/[\r\n\x00-\x1f\x7f]+/g, ' ').trim();
}

function encodeMimeWordUtf8(text) {
  const clean = sanitizeHeaderLine(text);
  return `=?UTF-8?B?${Buffer.from(clean, 'utf8').toString('base64')}?=`;
}

function wrapBase64Lines(buf) {
  const b64 = buf.toString('base64');
  if (!b64) return '';
  const chunks = [];
  for (let i = 0; i < b64.length; i += 76) {
    chunks.push(b64.slice(i, i + 76));
  }
  return chunks.join('\r\n');
}

function scrubSmtpError(message, secret, username = null) {
  let out = String(message ?? 'Alert delivery failed.');
  if (typeof secret === 'string' && secret.length > 0) {
    const tokens = new Set([secret]);
    const secB64 = Buffer.from(secret, 'utf8').toString('base64');
    if (secB64) {
      tokens.add(secB64);
      const secNoPad = secB64.replace(/=+$/, '');
      if (secNoPad.length >= 4) tokens.add(secNoPad);
    }
    // AUTH PLAIN places '\0' right before secret; depending on username UTF-8 byte length mod 3,
    // secret can be encoded across any 3-byte boundary inside base64('\0' + user + '\0' + secret).
    const nullSecB64 = Buffer.from(`\0${secret}`, 'utf8').toString('base64').replace(/=+$/, '');
    if (nullSecB64.length >= 6) tokens.add(nullSecB64.slice(1));
    if (typeof username === 'string' && username.length > 0) {
      const plainB64 = Buffer.from(`\0${username}\0${secret}`, 'utf8').toString('base64');
      if (plainB64) {
        tokens.add(plainB64);
        const plainNoPad = plainB64.replace(/=+$/, '');
        if (plainNoPad.length >= 6) tokens.add(plainNoPad);
        // Inner slice covering secret's own Base64 body starting past prefix bytes:
        const prefixB64Len = Math.floor((Buffer.byteLength(`\0${username}\0`, 'utf8') * 4) / 3);
        const alignedBody = plainNoPad.slice(prefixB64Len);
        if (alignedBody.length >= 6) tokens.add(alignedBody);
      }
    }
    const ordered = [...tokens].sort((a, b) => b.length - a.length);
    for (const tok of ordered) {
      out = out.split(tok).join('[REDACTED]');
    }
  }
  return redactSecretsFromText(out);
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

  if (target.kind === 'smtp') {
    const smtp = target.smtp || {};
    const prefix = smtp.subjectPrefix ? `[${sanitizeHeaderLine(smtp.subjectPrefix)}] ` : '';
    const subject = sanitizeHeaderLine(`${prefix}${title}`);
    const bodyLines = [
      `${BRAND_MAIL_NAME} 自动安全告警通知（零明文上下文）`,
      `事件类型: ${envelope.event}`,
      `告警级别: ${sev}`,
      `规则 ID: ${envelope.ruleId}`,
      `作用域: ${scopeLabel} (${envelope.label})`,
      ...(envelope.channelRef ? [`渠道引用: ${envelope.channelRef}`] : []),
      ...(envelope.conversationRef ? [`会话引用: ${envelope.conversationRef}`] : []),
      `命中统计: 过去 ${windowLabel} 内命中 ${envelope.hitCount} 次（阈值 ${envelope.threshold}，累计通知 #${envelope.notifyCount}）`,
      `首次开启: ${envelope.openedAt}`,
      `触发时间: ${envelope.updatedAt}`,
      '',
      '近期命中摘要（仅脱敏元数据，绝不包含提示词或响应明文）:',
      ...sampleLines.split('\n').map(l => `- ${l}`),
    ];
    const text = bodyLines.join('\n');
    const dateStr = new Date(Number.isFinite(nowMs) ? nowMs : Date.now()).toUTCString();
    const fromAddr = sanitizeHeaderLine(smtp.from || 'alerts@aegiscore.local');
    const toAddrs = Array.isArray(smtp.to) && smtp.to.length > 0
      ? smtp.to.map(a => `<${sanitizeHeaderLine(a)}>`).join(', ')
      : `<${fromAddr}>`;
    const mimeHeaders = [
      `From: <${fromAddr}>`,
      `To: ${toAddrs}`,
      `Subject: ${encodeMimeWordUtf8(subject)}`,
      `Date: ${dateStr}`,
      `Message-ID: <${crypto.randomUUID()}@${BRAND_MAIL_DOMAIN}>`,
      'MIME-Version: 1.0',
      'Content-Type: text/plain; charset=UTF-8',
      'Content-Transfer-Encoding: base64',
      `X-Mailer: ${BRAND_USER_AGENT}`,
      `X-Aegis-Event: ${sanitizeHeaderLine(envelope.event)}`,
      `X-Aegis-Severity: ${sanitizeHeaderLine(sev)}`,
      `X-Aegis-Rule-Id: ${sanitizeHeaderLine(envelope.ruleId)}`,
    ];
    const rawMessage = `${mimeHeaders.join('\r\n')}\r\n\r\n${wrapBase64Lines(Buffer.from(text, 'utf8'))}`;
    return { url: target.url, smtp, subject, text, rawMessage };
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
      if (!allowLoopbackHttp) {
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

function isSmtpAddressBlocked({ address, port, security, blockedOrigins }) {
  return isBlockedSmtpTarget({ address, port, security, blockedOrigins });
}

async function resolvePinnedSmtpTarget(
  smtp,
  { allowLoopbackHttp, allowPrivateNetwork, blockedOrigins, dnsLookup = dns.promises.lookup },
) {
  const bareHost = assertValidHostname(smtp?.host, 'smtp alert');
  const port = Number(smtp?.port);
  const security = String(smtp?.security || 'smtps').toLowerCase();
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new Error(`Invalid SMTP port for alert target ${bareHost}.`);
  }
  const ipClass = classifyIpLiteral(bareHost);
  const loopback = isLoopbackHost(bareHost) || ipClass === 'loopback';

  const checkBlocked = address => {
    if (isSmtpAddressBlocked({ address, port, security, blockedOrigins })) {
      throw new Error(`SMTP alert target ${bareHost} resolved to a blocked origin (${address}:${port}).`);
    }
  };

  if (ipClass === 'blocked') {
    throw new Error(`SMTP alert target ${bareHost} targets a blocked IP address.`);
  }
  if ((loopback || ipClass === 'loopback') && !allowLoopbackHttp) {
    throw new Error(`SMTP alert target ${bareHost} targets a loopback address; enable allowLoopbackHttp explicitly.`);
  }
  if (ipClass === 'private' && !allowPrivateNetwork) {
    throw new Error(`SMTP alert target ${bareHost} targets a private IP; enable allowPrivateNetwork explicitly.`);
  }
  if (security === 'plain' && !(allowLoopbackHttp && loopback)) {
    throw new Error(`Plaintext SMTP is restricted to explicitly allowed loopback targets; use smtps or starttls with TLS 1.3 + X25519MLKEM768.`);
  }

  if (ipClass !== 'domain') {
    checkBlocked(bareHost);
    return {
      address: bareHost,
      family: isIpLiteralVersion(bareHost) === 6 ? 6 : 4,
      servername: null,
      port,
      security,
    };
  }
  if (isLoopbackHost(bareHost)) {
    checkBlocked('127.0.0.1');
    return { address: '127.0.0.1', family: 4, servername: 'localhost', port, security };
  }

  const records = await dnsLookup(bareHost, { all: true });
  const list = Array.isArray(records) ? records : [records];
  if (!list.length) {
    throw new Error(`DNS lookup returned no addresses for SMTP alert target ${bareHost}.`);
  }
  for (const rec of list) {
    const cls = classifyIpLiteral(rec.address);
    if (cls === 'blocked') {
      throw new Error(`Blocked resolved IP (${rec.address}) for SMTP alert target ${bareHost}.`);
    }
    if (cls === 'loopback') {
      if (!allowLoopbackHttp) {
        throw new Error(`Resolved loopback IP (${rec.address}) is blocked for SMTP alert target ${bareHost}.`);
      }
      checkBlocked(rec.address);
      continue;
    }
    if (cls === 'private') {
      if (!allowPrivateNetwork) {
        throw new Error(`Resolved private IP (${rec.address}) requires allowPrivateNetwork for SMTP alert target ${bareHost}.`);
      }
      checkBlocked(rec.address);
      continue;
    }
    if (security === 'plain') {
      throw new Error(`Plaintext SMTP cannot connect to public IP (${rec.address}).`);
    }
    checkBlocked(rec.address);
  }
  return {
    address: list[0].address,
    family: list[0].family === 6 ? 6 : 4,
    servername: bareHost,
    port,
    security,
  };
}

function wrapSmtpTlsError(err, smtp) {
  const msg = String(err?.message || 'TLS handshake failed');
  if (/version|cipher|curve|ecdh|mlkem|handshake|unsupported protocol|alert|tlsv1|wrong version/i.test(msg)) {
    return new Error(
      `SMTP TLS 1.3 (X25519MLKEM768) handshake failed for ${smtp.host}:${smtp.port}: ${msg}. No silent downgrade to classical TLS is permitted.`,
      { cause: err },
    );
  }
  return err instanceof Error ? err : new Error(msg);
}

async function sendPinnedSmtpMail(
  target,
  formatted,
  { secret, timeoutMs, allowLoopbackHttp, allowPrivateNetwork, blockedOrigins, dnsLookup, smtpTlsCa = null },
) {
  const smtp = target?.smtp;
  if (!smtp || !smtp.host || !smtp.from || !Array.isArray(smtp.to) || smtp.to.length === 0) {
    throw new Error(`SMTP configuration is incomplete for alert target ${target?.id || 'unknown'}.`);
  }
  if (smtp.username && (!secret || !String(secret).trim())) {
    const keyHint = target.secretKey || 'ALERT_SMTP_PASSWORD';
    throw new Error(
      `SMTP authentication password secret "${keyHint}" is not configured in unit "alert-notifier".`,
    );
  }

  const pinned = await resolvePinnedSmtpTarget(smtp, {
    allowLoopbackHttp,
    allowPrivateNetwork,
    blockedOrigins,
    dnsLookup,
  });
  const baseTlsOpts = outboundTlsOptions(pinned.servername);
  const tlsOpts = {
    ...baseTlsOpts,
    ...(!pinned.servername ? { host: pinned.address } : {}),
    ...(smtpTlsCa ? { ca: smtpTlsCa } : {}),
  };

  let activeSocket = null;
  let leftover = '';
  const lineQueue = [];
  const lineWaiters = [];
  let fatalErr = null;
  let totalRespBytes = 0;

  const failSession = err => {
    const wrapped = err instanceof Error ? err : new Error(String(err || 'SMTP connection error.'));
    if (!fatalErr) fatalErr = wrapped;
    while (lineWaiters.length > 0) {
      lineWaiters.shift().reject(fatalErr);
    }
  };

  const onData = chunk => {
    totalRespBytes += chunk.length;
    if (totalRespBytes > MAX_SMTP_RESPONSE_BYTES) {
      const err = new Error(`SMTP server response exceeded ${MAX_SMTP_RESPONSE_BYTES} byte limit.`);
      try { activeSocket?.destroy(err); } catch {}
      failSession(err);
      return;
    }
    leftover += chunk.toString('utf8');
    let nlIdx;
    while ((nlIdx = leftover.indexOf('\n')) !== -1) {
      const rawLine = leftover.slice(0, nlIdx).replace(/\r$/, '');
      leftover = leftover.slice(nlIdx + 1);
      if (lineWaiters.length > 0) {
        lineWaiters.shift().resolve(rawLine);
      } else {
        lineQueue.push(rawLine);
      }
    }
  };
  const onError = err => failSession(err);
  const onClose = () => failSession(new Error('SMTP connection closed unexpectedly.'));

  const attachSocket = sock => {
    if (activeSocket) {
      activeSocket.off('data', onData);
      activeSocket.off('error', onError);
      activeSocket.off('close', onClose);
    }
    activeSocket = sock;
    sock.on('data', onData);
    sock.on('error', onError);
    sock.on('close', onClose);
  };

  const detachSocket = () => {
    if (!activeSocket) return;
    activeSocket.off('data', onData);
    activeSocket.off('error', onError);
    activeSocket.off('close', onClose);
  };

  const deadlineTimer = setTimeout(() => {
    const err = new Error(`SMTP alert delivery timed out after ${timeoutMs}ms.`);
    try { activeSocket?.destroy(err); } catch {}
    failSession(err);
  }, timeoutMs);
  deadlineTimer.unref?.();

  const nextLine = () => {
    if (lineQueue.length > 0) return Promise.resolve(lineQueue.shift());
    if (fatalErr) return Promise.reject(fatalErr);
    return new Promise((resolve, reject) => {
      lineWaiters.push({ resolve, reject });
    });
  };

  const readResponse = async (expectedCodes, stepLabel) => {
    const isAuthStep = /^AUTH\b/i.test(String(stepLabel || ''));
    const lines = [];
    let code = 0;
    while (true) {
      if (lines.length >= MAX_SMTP_RESPONSE_LINES) {
        throw new Error(`SMTP ${stepLabel} response exceeded ${MAX_SMTP_RESPONSE_LINES} lines.`);
      }
      const line = await nextLine();
      const match = /^(\d{3})([ -])(.*)$/.exec(line);
      if (!match) {
        const detail = isAuthStep ? '[redacted auth response]' : scrubSmtpError(line, secret, smtp.username).slice(0, 120);
        throw new Error(`Malformed SMTP ${stepLabel} response line: ${detail}`);
      }
      code = Number(match[1]);
      lines.push(match[3]);
      if (match[2] === ' ') break;
    }
    if (!expectedCodes.includes(code)) {
      if (isAuthStep) {
        throw new Error(`SMTP ${stepLabel} failed with code ${code}.`);
      }
      const detail = scrubSmtpError(lines.join(' '), secret, smtp.username).slice(0, 160);
      throw new Error(`SMTP ${stepLabel} failed with code ${code}: ${detail}`);
    }
    return { code, lines };
  };

  const writeCommand = payload => new Promise((resolve, reject) => {
    if (!activeSocket || activeSocket.destroyed) {
      reject(fatalErr || new Error('SMTP socket is closed.'));
      return;
    }
    activeSocket.write(payload, 'utf8', err => {
      if (err) reject(err);
      else resolve();
    });
  });

  const command = async (cmdLine, expectedCodes, stepLabel) => {
    await writeCommand(`${cmdLine}\r\n`);
    return readResponse(expectedCodes, stepLabel);
  };

  const parseEhloExtensions = lines => {
    let supportsStartTls = false;
    const authMechanisms = new Set();
    for (const text of lines) {
      const upper = text.trim().toUpperCase();
      if (upper === 'STARTTLS') supportsStartTls = true;
      if (upper === 'AUTH' || upper.startsWith('AUTH ') || upper.startsWith('AUTH=')) {
        const rest = upper.slice(4).replace(/^=/, '').trim();
        for (const mech of rest.split(/\s+/)) {
          if (mech) authMechanisms.add(mech);
        }
      }
    }
    return { supportsStartTls, authMechanisms };
  };

  const connectSmtpSocket = (sock, readyEvent, mapErr = err => err) => {
    attachSocket(sock);
    return new Promise((resolve, reject) => {
      const cleanup = () => {
        sock.off(readyEvent, onReady);
        sock.off('error', onPreErr);
        sock.off('close', onPreClose);
      };
      const onReady = () => { cleanup(); resolve(); };
      const onPreErr = err => { cleanup(); reject(mapErr(err)); };
      const onPreClose = () => { cleanup(); reject(mapErr(new Error('SMTP connection closed during handshake.'))); };
      sock.once(readyEvent, onReady);
      sock.once('error', onPreErr);
      sock.once('close', onPreClose);
    });
  };

  try {
    if (pinned.security === 'smtps') {
      await connectSmtpSocket(
        tls.connect({ host: pinned.address, family: pinned.family, port: pinned.port, ...tlsOpts }),
        'secureConnect',
        err => wrapSmtpTlsError(err, smtp),
      );
    } else {
      await connectSmtpSocket(
        net.connect({ host: pinned.address, family: pinned.family, port: pinned.port }),
        'connect',
      );
    }

    await readResponse([220], 'banner');
    const ehlo1 = await command(`EHLO ${BRAND_MAIL_DOMAIN}`, [250], 'EHLO');
    let caps = parseEhloExtensions(ehlo1.lines);

    if (pinned.security === 'starttls') {
      if (!caps.supportsStartTls) {
        throw new Error(
          `SMTP server ${smtp.host}:${smtp.port} does not advertise STARTTLS; refusing plaintext fallback.`,
        );
      }
      await command('STARTTLS', [220], 'STARTTLS');
      if (leftover.length > 0 || lineQueue.length > 0) {
        throw new Error('Unexpected pipelined plaintext bytes received after SMTP STARTTLS response.');
      }
      const plainSock = activeSocket;
      detachSocket();
      await connectSmtpSocket(
        tls.connect({ socket: plainSock, ...tlsOpts }),
        'secureConnect',
        err => wrapSmtpTlsError(err, smtp),
      );
      const ehlo2 = await command(`EHLO ${BRAND_MAIL_DOMAIN}`, [250], 'EHLO (post-STARTTLS)');
      caps = parseEhloExtensions(ehlo2.lines);
    }

    if (smtp.username) {
      if (caps.authMechanisms.has('PLAIN')) {
        const token = Buffer.from(`\0${smtp.username}\0${secret}`, 'utf8').toString('base64');
        await command(`AUTH PLAIN ${token}`, [235], 'AUTH PLAIN');
      } else if (caps.authMechanisms.has('LOGIN')) {
        await command('AUTH LOGIN', [334], 'AUTH LOGIN');
        await command(Buffer.from(smtp.username, 'utf8').toString('base64'), [334], 'AUTH LOGIN username');
        await command(Buffer.from(String(secret), 'utf8').toString('base64'), [235], 'AUTH LOGIN password');
      } else {
        throw new Error(
          `SMTP server ${smtp.host}:${smtp.port} does not advertise AUTH PLAIN or AUTH LOGIN.`,
        );
      }
    }

    await command(`MAIL FROM:<${smtp.from}>`, [250], 'MAIL FROM');
    for (const rcpt of smtp.to) {
      await command(`RCPT TO:<${rcpt}>`, [250, 251], `RCPT TO <${rcpt}>`);
    }
    await command('DATA', [354], 'DATA');
    const finalResp = await command(`${formatted.rawMessage}\r\n.`, [250], 'DATA end');
    try {
      await command('QUIT', [221, 250], 'QUIT');
    } catch {}

    return { status: finalResp.code, message: finalResp.lines[0] || 'OK' };
  } finally {
    clearTimeout(deadlineTimer);
    detachSocket();
    try { activeSocket?.destroy(); } catch {}
  }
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
        'User-Agent': BRAND_USER_AGENT,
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
  smtpTlsCa = null,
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
    let secret = null;

    let result;
    try {
      secret = target.secretKey ? getSecret(target.secretKey) : null;
      const formatted = formatAlertPayloadForTarget(target, envelope, { secret, nowMs: now() });
      const blockedOrigins = getBlockedOrigins();

      if (target.kind === 'smtp') {
        const resp = await sendPinnedSmtpMail(target, formatted, {
          secret,
          timeoutMs: target.timeoutMs || 8000,
          allowLoopbackHttp: target.allowLoopbackHttp === true,
          allowPrivateNetwork: target.allowPrivateNetwork === true,
          blockedOrigins,
          dnsLookup,
          smtpTlsCa,
        });
        result = {
          ok: true,
          alertId: alert.alertId ?? null,
          ruleId: envelope.ruleId,
          scope: envelope.scope,
          targetId: target.id,
          targetName: target.name,
          targetKind: target.kind,
          status: 'sent',
          httpStatus: resp.status,
          latencyMs: Date.now() - started,
          error: null,
          createdAt: now(),
        };
      } else {
        const rawBody = formatted.rawBody ?? JSON.stringify(formatted.body);
        const resp = await postPinnedJson(formatted.url, {
          rawBody,
          headers: formatted.headers,
          timeoutMs: target.timeoutMs || 8000,
          allowLoopbackHttp: target.allowLoopbackHttp === true,
          allowPrivateNetwork: target.allowPrivateNetwork === true,
          blockedOrigins,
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
          error: ok ? null : `HTTP ${resp.status}: ${redactSecretsFromText(resp.body).slice(0, 160)}`,
          createdAt: now(),
        };
      }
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
        error: scrubSmtpError(err?.message || 'Alert delivery failed.', secret, target?.smtp?.username),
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
    const cfg = target ? null : (typeof getAlertConfig === 'function' ? getAlertConfig() : null);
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
