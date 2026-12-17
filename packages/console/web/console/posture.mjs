// SPDX-License-Identifier: AGPL-3.0-only
// Real-time security posture evaluator for Aegis Console.
// Drives dynamic background/accent tone transitions across 4 states:
//   normal (blue) -> warning (orange) -> alert (red) -> resolved (green) -> normal (blue)

export const WARNING_WINDOW_MS = 10 * 60_000;
export const RESOLVED_HOLD_MS = 5 * 60_000;
export const MAX_FUTURE_SKEW_MS = 5 * 60_000;
const MAX_ACK_FUTURE_SKEW_MS = 60_000;

const ATTACK_DECISIONS = new Set(['block', 'escalate', 'redact', 'deny']);
const AUDIT_ERR_DECISIONS = new Set(['block', 'escalate', 'redact', 'deny', 'error', 'failed']);
const CLOUD_OR_ENGINE_ERR_RE = /CLOUD|FAIL[-_]?CLOSED|ALL[-_]?ENGINES[-_]?FAILED|BACKEND|UPSTREAM|CONFIG[-_]?(ERROR|INVALID)|UNAVAILABLE|TIMEOUT|SSRF|DIGEST[-_]?MISS|DEPENDENCY[-_]?MISSING/i;
const STRICT_ISO_TS_RE = /^\d{4}-\d{2}-\d{2}(?:[Tt ]\d{2}:\d{2}(?::\d{2}(?:\.\d+)?)?(?:Z|[+-]\d{2}:?\d{2})?)?$/;
const RFC_DATE_TS_RE = /^[A-Za-z]{3},\s+\d{1,2}\s+[A-Za-z]{3}\s+\d{4}\s+\d{2}:\d{2}/;

export function parseTs(value) {
  if (typeof value === 'number') {
    return Number.isFinite(value) && value >= 1_000_000_000_000 ? value : 0;
  }
  if (typeof value === 'string') {
    const trimmed = value.trim();
    if (!trimmed) return 0;
    if (/^\d+$/.test(trimmed)) {
      if (trimmed.length < 13) return 0;
      const n = Number(trimmed);
      return Number.isFinite(n) && n >= 1_000_000_000_000 ? n : 0;
    }
    if (!STRICT_ISO_TS_RE.test(trimmed) && !RFC_DATE_TS_RE.test(trimmed)) return 0;
    const ms = Date.parse(trimmed);
    return Number.isFinite(ms) && ms >= 1_000_000_000_000 ? ms : 0;
  }
  return 0;
}

function clampObservedTs(value, nowMs) {
  const ts = parseTs(value);
  if (ts <= 0) return 0;
  if (Number.isFinite(nowMs) && nowMs > 0 && ts > nowMs + MAX_FUTURE_SKEW_MS) return 0;
  return ts;
}

function emptyBaseline() {
  return {
    blocked: 0,
    escalated: 0,
    redacted: 0,
    fallbackUsed: 0,
    panelErrors: '',
  };
}

export function extractBaseline(snap) {
  const tel = snap?.gateway?.telemetry || {};
  const blocked = Number(tel.blocked || 0) || 0;
  const escalated = Number(tel.escalated || 0) || 0;
  const redacted = Number(tel.redacted || 0) || 0;
  const panels = Array.isArray(snap?.panels) ? snap.panels : [];

  let fallbackUsed = 0;
  const errParts = [];
  for (const panel of panels) {
    if (!panel || typeof panel !== 'object') continue;
    const summary = Array.isArray(panel.summary) ? panel.summary : [];
    for (const item of summary) {
      if (!item || typeof item !== 'object') continue;
      if (/回退|fallback/i.test(String(item.label || ''))) {
        const n = Number(item.value);
        if (Number.isFinite(n) && n > 0) fallbackUsed += n;
      }
    }
    const status = String(panel.status || '').toLowerCase();
    const hasDangerItem = summary.some(item => {
      const tone = String(item?.tone || '').toLowerCase();
      return (tone === 'danger' || tone === 'err' || tone === 'error') && String(item?.value ?? '0') !== '0';
    });
    if (status === 'error' || status === 'degraded' || hasDangerItem) {
      const summarySig = summary.map(it => `${String(it?.label || '')}=${String(it?.value ?? '')}`).join('|');
      errParts.push(`${String(panel.id || 'panel')}:${status || 'danger'}:${summarySig}`);
    }
  }
  errParts.sort();

  return {
    blocked,
    escalated,
    redacted,
    fallbackUsed,
    panelErrors: errParts.join(';'),
  };
}

export function createPostureTracker(saved = null) {
  const src = saved && typeof saved === 'object' ? saved : {};
  const base = src.ackBaseline && typeof src.ackBaseline === 'object' ? src.ackBaseline : {};
  const validLast = src.lastPosture === 'warning' || src.lastPosture === 'alert' || src.lastPosture === 'resolved'
    ? src.lastPosture
    : 'normal';
  return {
    ackAt: Number.isFinite(src.ackAt) && src.ackAt > 0 ? src.ackAt : 0,
    dismissedAt: Number.isFinite(src.dismissedAt) && src.dismissedAt > 0 ? src.dismissedAt : 0,
    resolvedUntil: Number.isFinite(src.resolvedUntil) && src.resolvedUntil > 0 ? src.resolvedUntil : 0,
    hadActiveIncident: src.hadActiveIncident === true,
    lastPosture: validLast,
    ackBaseline: {
      blocked: Number.isFinite(base.blocked) && base.blocked > 0 ? base.blocked : 0,
      escalated: Number.isFinite(base.escalated) && base.escalated > 0 ? base.escalated : 0,
      redacted: Number.isFinite(base.redacted) && base.redacted > 0 ? base.redacted : 0,
      fallbackUsed: Number.isFinite(base.fallbackUsed) && base.fallbackUsed > 0 ? base.fallbackUsed : 0,
      panelErrors: typeof base.panelErrors === 'string' ? base.panelErrors : '',
    },
  };
}

export function loadPostureTracker(storageKey) {
  try {
    if (typeof sessionStorage === 'undefined') return createPostureTracker();
    const raw = sessionStorage.getItem(storageKey);
    if (!raw) return createPostureTracker();
    return createPostureTracker(JSON.parse(raw));
  } catch {
    return createPostureTracker();
  }
}

export function savePostureTracker(storageKey, tracker) {
  try {
    if (typeof sessionStorage === 'undefined') return;
    sessionStorage.setItem(storageKey, JSON.stringify({
      ackAt: tracker.ackAt,
      dismissedAt: tracker.dismissedAt,
      resolvedUntil: tracker.resolvedUntil,
      hadActiveIncident: tracker.hadActiveIncident,
      lastPosture: tracker.lastPosture,
      ackBaseline: tracker.ackBaseline || emptyBaseline(),
    }));
  } catch {}
}

export function maxObservedEventTs(snap, nowMs = Date.now()) {
  let maxTs = clampObservedTs(snap?.observedAt, nowMs);
  const alerts = Array.isArray(snap?.injectionAlerts?.items) ? snap.injectionAlerts.items : [];
  for (const item of alerts) {
    if (!item || typeof item !== 'object') continue;
    maxTs = Math.max(
      maxTs,
      clampObservedTs(item.updatedAt, nowMs),
      clampObservedTs(item.openedAt, nowMs),
      clampObservedTs(item.lastNotifiedAt, nowMs),
    );
  }
  const deliveries = Array.isArray(snap?.alertDeliveries) ? snap.alertDeliveries : [];
  for (const d of deliveries) {
    if (d && typeof d === 'object') {
      maxTs = Math.max(maxTs, clampObservedTs(d.createdAt, nowMs), clampObservedTs(d.ts, nowMs), clampObservedTs(d.time, nowMs));
    }
  }
  const recent = Array.isArray(snap?.gateway?.telemetry?.recent) ? snap.gateway.telemetry.recent : [];
  for (const r of recent) {
    if (r && typeof r === 'object') {
      maxTs = Math.max(maxTs, clampObservedTs(r.time, nowMs), clampObservedTs(r.ts, nowMs), clampObservedTs(r.timestamp, nowMs), clampObservedTs(r.at, nowMs));
    }
  }
  const auditLogs = Array.isArray(snap?.auditLogs) ? snap.auditLogs : [];
  for (const a of auditLogs) {
    if (a && typeof a === 'object') {
      maxTs = Math.max(maxTs, clampObservedTs(a.time, nowMs), clampObservedTs(a.ts, nowMs), clampObservedTs(a.timestamp, nowMs), clampObservedTs(a.at, nowMs));
    }
  }
  const panels = Array.isArray(snap?.panels) ? snap.panels : [];
  for (const p of panels) {
    if (!p || typeof p !== 'object') continue;
    const tables = Array.isArray(p.tables) && p.tables.length > 0 ? p.tables : (p.table ? [p.table] : []);
    for (const t of tables) {
      const rows = Array.isArray(t?.rows) ? t.rows : [];
      for (const row of rows) {
        if (Array.isArray(row) && row.length > 0) maxTs = Math.max(maxTs, clampObservedTs(row[0], nowMs));
      }
    }
  }
  return maxTs;
}

function resolveAlertItemTs(item, observedTs, fallbackNow) {
  return clampObservedTs(item?.updatedAt, fallbackNow)
    || clampObservedTs(item?.openedAt, fallbackNow)
    || clampObservedTs(item?.lastNotifiedAt, fallbackNow)
    || observedTs
    || fallbackNow;
}

export function acknowledgeIncident(tracker, snap, nowMs = Date.now()) {
  const maxTs = maxObservedEventTs(snap, nowMs);
  tracker.ackAt = Math.min(Math.max(nowMs, maxTs), nowMs + MAX_ACK_FUTURE_SKEW_MS);
  tracker.ackBaseline = extractBaseline(snap);
  tracker.hadActiveIncident = false;
  tracker.resolvedUntil = nowMs + RESOLVED_HOLD_MS;
  tracker.lastPosture = 'resolved';
  return tracker;
}

export function resetPostureToNormal(tracker, nowMs = Date.now()) {
  tracker.resolvedUntil = 0;
  tracker.dismissedAt = nowMs;
  if (tracker.ackAt > nowMs) tracker.ackAt = nowMs;
  tracker.hadActiveIncident = false;
  tracker.lastPosture = 'normal';
  return tracker;
}

export function evaluatePosture(snap, tracker, nowMs = Date.now()) {
  if (tracker && tracker.ackAt > nowMs + MAX_FUTURE_SKEW_MS) {
    tracker.ackAt = 0;
  }
  if (!snap || typeof snap !== 'object') {
    if (tracker && tracker.resolvedUntil > nowMs) {
      tracker.lastPosture = 'resolved';
      return {
        posture: 'resolved',
        label: '态势：事件已解决',
        reason: '告警与异常已平息，5 分钟后自动恢复常态',
        badgeVariant: 'is-ok',
        actionLabel: '恢复常态',
        actionKind: 'reset',
        resolvedUntil: tracker.resolvedUntil,
      };
    }
    if (tracker) {
      tracker.resolvedUntil = 0;
      tracker.lastPosture = 'normal';
    }
    return {
      posture: 'normal',
      label: '态势：常态防护',
      reason: '运行正常',
      badgeVariant: 'is-info',
      actionLabel: null,
      actionKind: null,
      resolvedUntil: 0,
    };
  }

  const stateTracker = tracker || createPostureTracker();
  const ackBaseline = stateTracker.ackBaseline || emptyBaseline();
  const observedTs = clampObservedTs(snap.observedAt, nowMs);
  const baseline = extractBaseline(snap);

  // 1. Alert detection (Red)
  const items = Array.isArray(snap.injectionAlerts?.items) ? snap.injectionAlerts.items : [];
  const activeItems = items.filter(item => {
    if (!item || typeof item !== 'object') return false;
    if (item.active === true) return true;
    const until = parseTs(item.activeUntil);
    return until > nowMs;
  });

  let latestAlertTs = 0;
  for (const item of activeItems) {
    latestAlertTs = Math.max(latestAlertTs, resolveAlertItemTs(item, observedTs, nowMs));
  }
  const activeCount = Number(snap.injectionAlerts?.activeCount || 0) || 0;
  if (activeCount > 0 && latestAlertTs === 0) {
    latestAlertTs = observedTs || nowMs;
  }

  const deliveries = Array.isArray(snap.alertDeliveries) ? snap.alertDeliveries : [];
  let recentRealDeliveryTs = 0;
  for (const d of deliveries) {
    if (!d || typeof d !== 'object') continue;
    if (String(d.ruleId || '') === 'test-probe') continue;
    const ts = clampObservedTs(d.createdAt, nowMs) || clampObservedTs(d.ts, nowMs) || clampObservedTs(d.time, nowMs);
    if (ts > stateTracker.ackAt && nowMs - ts <= WARNING_WINDOW_MS) {
      recentRealDeliveryTs = Math.max(recentRealDeliveryTs, ts);
    }
  }
  if (recentRealDeliveryTs > 0 && (activeItems.length > 0 || items.length === 0)) {
    latestAlertTs = Math.max(latestAlertTs, recentRealDeliveryTs);
  }

  const hasActiveAlert = (
    activeItems.length > 0
    || activeCount > 0
    || (items.length === 0 && recentRealDeliveryTs > 0)
  ) && latestAlertTs > stateTracker.ackAt;

  // 2. Attack signs or cloud/engine failures (Orange)
  let hasCloudError = false;
  let hasAttackSign = false;
  let hasGatewayDown = false;

  const recent = Array.isArray(snap.gateway?.telemetry?.recent) ? snap.gateway.telemetry.recent : null;
  if (recent) {
    for (const entry of recent) {
      if (!entry || typeof entry !== 'object') continue;
      const ts = clampObservedTs(entry.time, nowMs) || clampObservedTs(entry.ts, nowMs) || clampObservedTs(entry.timestamp, nowMs) || clampObservedTs(entry.at, nowMs) || observedTs;
      if (ts <= stateTracker.ackAt || nowMs - ts > WARNING_WINDOW_MS) continue;
      const ruleId = String(entry.ruleId || '');
      const decision = String(entry.decision || '').toLowerCase();
      if (CLOUD_OR_ENGINE_ERR_RE.test(ruleId)) hasCloudError = true;
      if (ATTACK_DECISIONS.has(decision)) hasAttackSign = true;
    }
  }

  const auditLogs = Array.isArray(snap.auditLogs) ? snap.auditLogs : [];
  for (const entry of auditLogs) {
    if (!entry || typeof entry !== 'object') continue;
    if (entry.event === 'preview_boot') continue;
    const ts = clampObservedTs(entry.time, nowMs) || clampObservedTs(entry.ts, nowMs) || clampObservedTs(entry.timestamp, nowMs) || clampObservedTs(entry.at, nowMs);
    if (ts <= 0 || ts <= stateTracker.ackAt || nowMs - ts > WARNING_WINDOW_MS) continue;
    const decision = String(entry.decision || entry.action || '').toLowerCase();
    const ruleText = `${String(entry.ruleId || entry.rule || '')} ${String(entry.event || '')}`;
    if (CLOUD_OR_ENGINE_ERR_RE.test(ruleText)) hasCloudError = true;
    if (AUDIT_ERR_DECISIONS.has(decision)) hasAttackSign = true;
  }

  const panels = Array.isArray(snap.panels) ? snap.panels : [];
  for (const panel of panels) {
    if (!panel || typeof panel !== 'object') continue;
    const tables = Array.isArray(panel.tables) && panel.tables.length > 0
      ? panel.tables
      : (panel.table ? [panel.table] : []);
    for (const tbl of tables) {
      const rows = Array.isArray(tbl?.rows) ? tbl.rows : [];
      for (const row of rows) {
        if (!Array.isArray(row) || row.length < 4) continue;
        const ts = clampObservedTs(row[0], nowMs);
        if (ts <= 0 || ts <= stateTracker.ackAt || nowMs - ts > WARNING_WINDOW_MS) continue;
        const decision = String(row[3] || '').toLowerCase();
        const ruleAndEngine = `${String(row[4] || '')} ${String(row[5] || '')}`;
        if (CLOUD_OR_ENGINE_ERR_RE.test(ruleAndEngine)) hasCloudError = true;
        if (ATTACK_DECISIONS.has(decision)) hasAttackSign = true;
      }
    }
  }

  if (baseline.fallbackUsed > ackBaseline.fallbackUsed) {
    hasCloudError = true;
  }
  if (baseline.panelErrors && baseline.panelErrors !== ackBaseline.panelErrors) {
    hasCloudError = true;
  }
  // If telemetry.recent is absent/empty in minimal snapshots, fall back to counter delta vs baseline.
  if ((!recent || recent.length === 0)
    && (baseline.blocked > ackBaseline.blocked || baseline.escalated > ackBaseline.escalated || baseline.redacted > ackBaseline.redacted)) {
    const telemetryUpdatedTs = observedTs || nowMs;
    if (telemetryUpdatedTs > stateTracker.ackAt) {
      hasAttackSign = true;
    }
  }

  if (snap.gateway && typeof snap.gateway === 'object' && snap.gateway.running === false) {
    const gwTs = observedTs || nowMs;
    if (gwTs > stateTracker.ackAt) {
      hasGatewayDown = true;
    }
  }

  // 3. Priority evaluation
  if (hasActiveAlert) {
    stateTracker.hadActiveIncident = true;
    stateTracker.resolvedUntil = 0;
    stateTracker.lastPosture = 'alert';
    return {
      posture: 'alert',
      label: '态势：告警已触发',
      reason: '检测到严重攻击并触发告警，请核查处置或点击确认解决',
      badgeVariant: 'is-danger',
      actionLabel: '确认解决',
      actionKind: 'ack',
      resolvedUntil: 0,
    };
  }

  if (hasCloudError || hasAttackSign || hasGatewayDown) {
    stateTracker.hadActiveIncident = true;
    stateTracker.resolvedUntil = 0;
    stateTracker.lastPosture = 'warning';
    const label = hasCloudError
      ? '态势：云端 API / 引擎异常'
      : (hasAttackSign ? '态势：发现攻击迹象' : '态势：网关未就绪');
    const reason = hasCloudError
      ? '云端审查接口失败或触发安全兜底回退'
      : (hasAttackSign ? '近期检测到阻断、升级或脱敏攻击样本' : '网关服务处于未就绪或待机状态');
    return {
      posture: 'warning',
      label,
      reason,
      badgeVariant: 'is-warn',
      actionLabel: '确认解决',
      actionKind: 'ack',
      resolvedUntil: 0,
    };
  }

  // 4. Resolved hold window (Green) when an incident recently subsided
  if (stateTracker.hadActiveIncident) {
    stateTracker.hadActiveIncident = false;
    stateTracker.resolvedUntil = Math.max(stateTracker.resolvedUntil, nowMs + RESOLVED_HOLD_MS);
  }

  let latestMitigatedUntil = 0;
  for (const item of items) {
    if (!item || typeof item !== 'object' || item.active === true) continue;
    const until = parseTs(item.activeUntil);
    if (until > 0 && until <= nowMs && nowMs - until < RESOLVED_HOLD_MS && until > stateTracker.dismissedAt) {
      latestMitigatedUntil = Math.max(latestMitigatedUntil, until);
    }
  }
  if (latestMitigatedUntil > 0) {
    stateTracker.resolvedUntil = Math.max(stateTracker.resolvedUntil, latestMitigatedUntil + RESOLVED_HOLD_MS);
  }

  if (stateTracker.resolvedUntil > nowMs) {
    stateTracker.lastPosture = 'resolved';
    return {
      posture: 'resolved',
      label: '态势：事件已解决',
      reason: '告警与异常已平息，5 分钟后自动恢复蓝色常态',
      badgeVariant: 'is-ok',
      actionLabel: '恢复常态',
      actionKind: 'reset',
      resolvedUntil: stateTracker.resolvedUntil,
    };
  }

  stateTracker.resolvedUntil = 0;
  stateTracker.lastPosture = 'normal';
  return {
    posture: 'normal',
    label: '态势：常态防护',
    reason: '网关与审查流水线运行正常',
    badgeVariant: 'is-info',
    actionLabel: null,
    actionKind: null,
    resolvedUntil: 0,
  };
}
