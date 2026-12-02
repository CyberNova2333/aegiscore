// SPDX-License-Identifier: AGPL-3.0-only
// Built-in node:sqlite sliding-window alert store supporting global, targeted channel, and targeted conversation rules
// with customizable time windows, thresholds, anti-storm cooldowns, and delivery audit logs (metadata-only, zero plaintext).
import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import {
  DEFAULT_ALERT_CONFIG,
  matchTargetedChannelRules,
  matchTargetedConversationRules,
} from '@aegis-core/shared';
import { assertPrivateFile, assertPrivateState, ensurePrivateDirSync, sha256Hex } from './host-safety.mjs';

const DEFAULT_WINDOW_SEC = 600;
const HISTORY_MS = 24 * 60 * 60_000;
const MAX_DELIVERIES_RETAINED = 200;
const sourceBits = { input: 1, output: 2, combined: 4 };

const SCHEMA = `
  CREATE TABLE IF NOT EXISTS hits (
    channel TEXT NOT NULL,
    conversation TEXT NOT NULL,
    request TEXT NOT NULL,
    firstAt INTEGER NOT NULL,
    sources INTEGER NOT NULL,
    source TEXT NOT NULL,
    route TEXT NOT NULL,
    rule TEXT NOT NULL,
    action TEXT NOT NULL,
    stage TEXT NOT NULL,
    PRIMARY KEY (channel, conversation, request)
  );
  CREATE INDEX IF NOT EXISTS hits_time ON hits(firstAt);
  CREATE INDEX IF NOT EXISTS hits_channel_time ON hits(channel, firstAt);
  CREATE INDEX IF NOT EXISTS hits_chat_time ON hits(conversation, firstAt);
  CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scopeKey TEXT NOT NULL,
    threshold INTEGER NOT NULL,
    openedAt INTEGER NOT NULL,
    updatedAt INTEGER NOT NULL,
    activeUntil INTEGER NOT NULL,
    details TEXT NOT NULL
  );
  CREATE INDEX IF NOT EXISTS alerts_updated ON alerts(updatedAt);
  CREATE INDEX IF NOT EXISTS alerts_scope ON alerts(scopeKey, id);
  CREATE TABLE IF NOT EXISTS alert_deliveries (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    alertId INTEGER,
    ruleId TEXT NOT NULL,
    scope TEXT NOT NULL,
    targetId TEXT NOT NULL,
    targetName TEXT NOT NULL,
    targetKind TEXT NOT NULL,
    status TEXT NOT NULL,
    httpStatus INTEGER,
    latencyMs INTEGER NOT NULL,
    error TEXT,
    createdAt INTEGER NOT NULL
  );
  CREATE INDEX IF NOT EXISTS alert_deliveries_time ON alert_deliveries(createdAt);
`;

function openDbFile(stateDir, { readOnly = false, requirePrivateState = true } = {}) {
  const file = path.join(path.resolve(stateDir), 'injection-alerts.sqlite');
  if (readOnly && !fs.lstatSync(file, { throwIfNoEntry: false })) return null;
  if (!readOnly) ensurePrivateDirSync(stateDir, { requirePrivateState });
  else if (requirePrivateState) assertPrivateState(stateDir, { requirePrivateState });
  if (!readOnly) {
    try { fs.closeSync(fs.openSync(file, 'wx', 0o600)); }
    catch (error) { if (error.code !== 'EEXIST') throw error; }
  }
  if (requirePrivateState) {
    assertPrivateFile(file, { requirePrivateState });
    for (const suffix of ['-journal', '-wal', '-shm']) {
      if (fs.lstatSync(file + suffix, { throwIfNoEntry: false })) {
        try { assertPrivateFile(file + suffix, { requirePrivateState }); }
        catch (error) { if (error.code !== 'ENOENT') throw error; }
      }
    }
  }
  return new DatabaseSync(file, { readOnly });
}

function inferScopeFromKey(key, detailsObj) {
  if (detailsObj?.scope && ['global', 'channel', 'conversation'].includes(detailsObj.scope)) {
    return detailsObj.scope;
  }
  if (key === 'global') return 'global';
  if (key.startsWith('conv-rule:') || (key.includes(':') && !key.startsWith('chan-rule:'))) return 'conversation';
  return 'channel';
}

function alertDetails(row, time) {
  const parsed = JSON.parse(row.details);
  const {
    channels = 0,
    conversations = 0,
    samples = [],
    scope: storedScope,
    ruleId = null,
    label = null,
    windowSeconds = DEFAULT_WINDOW_SEC,
    cooldownSeconds = 300,
    severity = 'high',
    targetIds = [],
    lastNotifiedAt = null,
    lastNotifiedCount = 0,
    notifyCount = 0,
    channelRef = null,
    conversationRef = null,
    ...counts
  } = parsed;
  const key = row.scopeKey;
  const scope = inferScopeFromKey(key, { scope: storedScope });
  const effectiveChannel = channelRef || (scope === 'channel' ? key : (scope === 'conversation' ? samples[0]?.channel || null : null));
  const effectiveConversation = conversationRef || (scope === 'conversation' ? key : null);

  return {
    id: row.id,
    scope,
    scopeKey: key,
    ruleId: ruleId || `default-${scope}`,
    label: label || (scope === 'global' ? '全局' : (effectiveConversation || effectiveChannel || scope)),
    channel: effectiveChannel,
    conversation: effectiveConversation,
    threshold: row.threshold,
    windowSeconds,
    cooldownSeconds,
    severity,
    targetIds: Array.isArray(targetIds) ? targetIds : [],
    openedAt: row.openedAt,
    updatedAt: row.updatedAt,
    activeUntil: row.activeUntil,
    active: row.activeUntil > time,
    lastNotifiedAt,
    lastNotifiedCount,
    notifyCount,
    hits: counts.count ?? 0,
    channels,
    conversations,
    ...counts,
    samples: samples.map(({ conversation, ...hit }) => ({
      ...hit,
      conversation: conversation && conversation !== '-' ? conversation : null,
    })),
  };
}

function normalizeEvalPlan(configOrLimits, { channelRef, channelId, conversationRef, conversationObj }) {
  // Full alertConfig shape
  if (configOrLimits && typeof configOrLimits === 'object' && ('globalRule' in configOrLimits || 'channelRules' in configOrLimits || 'conversationRules' in configOrLimits)) {
    const cfg = configOrLimits;
    if (cfg.enabled === false) return { enabled: false, triggerOnDecisions: cfg.triggerOnDecisions || ['block', 'escalate'], rules: [] };
    const rules = [];

    // 1. Conversation scope (targeted overrides take precedence over defaultConversationRule)
    if (conversationRef && conversationRef !== '-') {
      const targetedConv = matchTargetedConversationRules(cfg, { channelId, conversation: conversationObj });
      if (targetedConv.length > 0) {
        for (const r of targetedConv) {
          rules.push({
            scope: 'conversation',
            ruleId: r.id,
            scopeKey: `conv-rule:${r.id}:${conversationRef}`,
            filterColumn: 'conversation',
            filterValue: conversationRef,
            label: r.label || `${r.conversationType}:${r.conversationId}`,
            threshold: r.threshold,
            windowSeconds: r.windowSeconds,
            cooldownSeconds: r.cooldownSeconds,
            severity: r.severity,
            targetIds: r.targetIds || [],
          });
        }
      } else if (cfg.defaultConversationRule?.enabled !== false) {
        const r = cfg.defaultConversationRule || DEFAULT_ALERT_CONFIG.defaultConversationRule;
        rules.push({
          scope: 'conversation',
          ruleId: 'default-conversation',
          scopeKey: conversationRef,
          filterColumn: 'conversation',
          filterValue: conversationRef,
          label: conversationRef,
          threshold: r.threshold,
          windowSeconds: r.windowSeconds,
          cooldownSeconds: r.cooldownSeconds,
          severity: r.severity,
          targetIds: r.targetIds || [],
        });
      }
    }

    // 2. Channel scope (targeted overrides take precedence over defaultChannelRule)
    const targetedChan = matchTargetedChannelRules(cfg, channelId);
    if (targetedChan.length > 0) {
      for (const r of targetedChan) {
        rules.push({
          scope: 'channel',
          ruleId: r.id,
          scopeKey: `chan-rule:${r.id}:${channelRef}`,
          filterColumn: 'channel',
          filterValue: channelRef,
          label: r.label || r.channelId,
          threshold: r.threshold,
          windowSeconds: r.windowSeconds,
          cooldownSeconds: r.cooldownSeconds,
          severity: r.severity,
          targetIds: r.targetIds || [],
        });
      }
    } else if (cfg.defaultChannelRule?.enabled !== false) {
      const r = cfg.defaultChannelRule || DEFAULT_ALERT_CONFIG.defaultChannelRule;
      rules.push({
        scope: 'channel',
        ruleId: 'default-channel',
        scopeKey: channelRef,
        filterColumn: 'channel',
        filterValue: channelRef,
        label: channelRef,
        threshold: r.threshold,
        windowSeconds: r.windowSeconds,
        cooldownSeconds: r.cooldownSeconds,
        severity: r.severity,
        targetIds: r.targetIds || [],
      });
    }

    // 3. Global scope
    if (cfg.globalRule?.enabled !== false) {
      const r = cfg.globalRule || DEFAULT_ALERT_CONFIG.globalRule;
      rules.push({
        scope: 'global',
        ruleId: 'global',
        scopeKey: 'global',
        filterColumn: null,
        filterValue: null,
        label: '全局 (global)',
        threshold: r.threshold,
        windowSeconds: r.windowSeconds,
        cooldownSeconds: r.cooldownSeconds,
        severity: r.severity,
        targetIds: r.targetIds || [],
      });
    }

    return {
      enabled: true,
      triggerOnDecisions: Array.isArray(cfg.triggerOnDecisions) ? cfg.triggerOnDecisions : ['block', 'escalate'],
      rules,
    };
  }

  // Legacy limits shape: { conversationThreshold, channelThreshold, globalThreshold, windowSeconds? }
  const limits = configOrLimits || {};
  const windowSeconds = Number.isInteger(limits.windowSeconds) && limits.windowSeconds >= 10
    ? limits.windowSeconds
    : DEFAULT_WINDOW_SEC;
  const cooldownSeconds = Number.isInteger(limits.cooldownSeconds) && limits.cooldownSeconds >= 0
    ? limits.cooldownSeconds
    : 300;
  const convThreshold = Number.isInteger(limits.conversationThreshold) ? limits.conversationThreshold : 2;
  const chanThreshold = Number.isInteger(limits.channelThreshold) ? limits.channelThreshold : 3;
  const globThreshold = Number.isInteger(limits.globalThreshold) ? limits.globalThreshold : 10;
  const rules = [];
  if (conversationRef && conversationRef !== '-') {
    rules.push({
      scope: 'conversation',
      ruleId: 'default-conversation',
      scopeKey: conversationRef,
      filterColumn: 'conversation',
      filterValue: conversationRef,
      label: conversationRef,
      threshold: convThreshold,
      windowSeconds,
      cooldownSeconds,
      severity: 'warn',
      targetIds: [],
    });
  }
  rules.push({
    scope: 'channel',
    ruleId: 'default-channel',
    scopeKey: channelRef,
    filterColumn: 'channel',
    filterValue: channelRef,
    label: channelRef,
    threshold: chanThreshold,
    windowSeconds,
    cooldownSeconds,
    severity: 'high',
    targetIds: [],
  });
  rules.push({
    scope: 'global',
    ruleId: 'global',
    scopeKey: 'global',
    filterColumn: null,
    filterValue: null,
    label: '全局 (global)',
    threshold: globThreshold,
    windowSeconds,
    cooldownSeconds,
    severity: 'high',
    targetIds: [],
  });
  return { enabled: true, triggerOnDecisions: null, rules };
}

export function createInjectionAlertStore({
  stateDir = null,
  readOnly = false,
  requirePrivateState = true,
  now = Date.now,
  onAlertTriggered = null,
} = {}) {
  let db = null;

  function connection() {
    if (db) return db;
    if (readOnly && !stateDir) return null;
    const opened = stateDir
      ? openDbFile(stateDir, { readOnly, requirePrivateState })
      : new DatabaseSync(':memory:');
    if (!opened) return null;
    try {
      opened.exec('PRAGMA trusted_schema=OFF; PRAGMA busy_timeout=2000');
      if (!readOnly) opened.exec(SCHEMA);
      db = opened;
      return db;
    } catch (error) {
      opened.close();
      throw error;
    }
  }

  function updateRule(rule, { channelRef, conversationRef, time, isNewHit = false }) {
    const windowMs = Math.max(10_000, rule.windowSeconds * 1000);
    const cooldownMs = Math.max(0, rule.cooldownSeconds * 1000);
    const where = ' WHERE firstAt > ?' + (rule.filterColumn ? ` AND ${rule.filterColumn} = ?` : '');
    const args = [time - windowMs];
    if (rule.filterColumn) args.push(rule.filterValue);

    const totals = db.prepare(`SELECT count(*) AS count, count(DISTINCT channel) AS channels,
      count(DISTINCT conversation) FILTER (WHERE conversation NOT IN ('','-')) AS conversations,
      count(*) FILTER (WHERE sources & 1) AS inputs, count(*) FILTER (WHERE sources & 2) AS outputs,
      count(*) FILTER (WHERE sources & 4) AS combined FROM hits${where}`).get(...args);

    const last = db.prepare('SELECT id, threshold, openedAt, activeUntil, details FROM alerts WHERE scopeKey=? ORDER BY id DESC LIMIT 1')
      .get(rule.scopeKey);
    const lastDetails = last ? (() => { try { return JSON.parse(last.details); } catch { return {}; } })() : null;
    const sameConfig = Boolean(
      last
      && last.threshold === rule.threshold
      && (lastDetails?.windowSeconds ?? DEFAULT_WINDOW_SEC) === rule.windowSeconds,
    );

    if (last && !sameConfig && last.activeUntil > time) {
      db.prepare('UPDATE alerts SET activeUntil=? WHERE id=?').run(time, last.id);
    }
    if (!totals || totals.count < rule.threshold) return null;

    const cutoff = db.prepare(`SELECT firstAt FROM hits${where} ORDER BY firstAt DESC LIMIT 1 OFFSET ?`)
      .get(...args, rule.threshold - 1);
    const until = (cutoff?.firstAt ?? time) + windowMs;
    const samples = db.prepare(`SELECT channel, conversation, request, route, rule, action, stage, source FROM hits${where} ORDER BY firstAt DESC LIMIT 5`)
      .all(...args);

    const isExistingActive = Boolean(last && last.activeUntil > time && sameConfig);
    const prevNotifiedAt = isExistingActive ? (lastDetails?.lastNotifiedAt ?? null) : null;
    const prevNotifiedCount = isExistingActive ? (lastDetails?.lastNotifiedCount ?? 0) : 0;
    const prevNotifyCount = isExistingActive ? (lastDetails?.notifyCount ?? 0) : 0;

    let hasNewHitSinceNotify = false;
    if (isExistingActive && prevNotifiedAt !== null) {
      if (isNewHit) {
        hasNewHitSinceNotify = true;
      } else {
        const sinceArgs = [Math.max(time - windowMs, prevNotifiedAt)];
        if (rule.filterColumn) sinceArgs.push(rule.filterValue);
        const sinceRow = db.prepare(`SELECT count(*) AS count FROM hits${where}`).get(...sinceArgs);
        hasNewHitSinceNotify = Number(sinceRow?.count || 0) > 0;
      }
    }

    const shouldNotify = !isExistingActive
      || prevNotifiedAt === null
      || (hasNewHitSinceNotify && (time - prevNotifiedAt) >= cooldownMs);

    const nextNotifiedAt = shouldNotify ? time : prevNotifiedAt;
    const nextNotifiedCount = shouldNotify ? totals.count : prevNotifiedCount;
    const nextNotifyCount = shouldNotify ? (prevNotifyCount + 1) : prevNotifyCount;

    const detailsObj = {
      scope: rule.scope,
      ruleId: rule.ruleId,
      label: rule.label,
      windowSeconds: rule.windowSeconds,
      cooldownSeconds: rule.cooldownSeconds,
      severity: rule.severity,
      targetIds: rule.targetIds,
      channelRef: rule.scope === 'global' ? null : channelRef,
      conversationRef: rule.scope === 'conversation' ? conversationRef : null,
      lastNotifiedAt: nextNotifiedAt,
      lastNotifiedCount: nextNotifiedCount,
      notifyCount: nextNotifyCount,
      count: totals.count,
      channels: totals.channels,
      conversations: totals.conversations,
      inputs: totals.inputs,
      outputs: totals.outputs,
      combined: totals.combined,
      samples,
    };
    const detailsJson = JSON.stringify(detailsObj);

    let alertId;
    let openedAt = time;
    if (isExistingActive) {
      alertId = last.id;
      openedAt = last.openedAt;
      db.prepare('UPDATE alerts SET updatedAt=?, activeUntil=?, details=? WHERE id=?')
        .run(time, until, detailsJson, last.id);
    } else {
      const inserted = db.prepare('INSERT INTO alerts(scopeKey, threshold, openedAt, updatedAt, activeUntil, details) VALUES(?,?,?,?,?,?)')
        .run(rule.scopeKey, rule.threshold, time, time, until, detailsJson);
      alertId = Number(inserted.lastInsertRowid);
    }

    if (!shouldNotify) return null;

    return Object.freeze({
      alertId,
      scope: rule.scope,
      scopeKey: rule.scopeKey,
      ruleId: rule.ruleId,
      label: rule.label,
      severity: rule.severity,
      channelRef: rule.scope === 'global' ? null : channelRef,
      conversationRef: rule.scope === 'conversation' ? conversationRef : null,
      hitCount: totals.count,
      threshold: rule.threshold,
      windowSeconds: rule.windowSeconds,
      cooldownSeconds: rule.cooldownSeconds,
      targetIds: rule.targetIds,
      openedAt,
      updatedAt: time,
      activeUntil: until,
      notifyCount: nextNotifyCount,
      isReAlert: isExistingActive,
      samples: samples.map(({ conversation, ...hit }) => ({
        ...hit,
        conversation: conversation && conversation !== '-' ? conversation : null,
      })),
    });
  }

  function record(event, configOrLimits = { conversationThreshold: 2, channelThreshold: 3, globalThreshold: 10 }) {
    if (readOnly || !event) return { recorded: false, triggered: [] };
    const conn = connection();
    if (!conn) return { recorded: false, triggered: [] };
    const time = now();
    const rawChannelId = typeof event.channelId === 'string' && event.channelId.trim() ? event.channelId.trim() : null;
    const channel = typeof event.channelRef === 'string' && event.channelRef
      ? event.channelRef.slice(0, 64)
      : sha256Hex(rawChannelId || event.channel || 'default').slice(0, 24);
    const conversation = typeof event.conversation === 'string' && event.conversation ? event.conversation.slice(0, 64) : '-';
    const conversationObj = event.conversationObj && typeof event.conversationObj === 'object' ? event.conversationObj : null;
    const request = sha256Hex(event.requestId || `${time}-${Math.random()}`).slice(0, 24);
    const source = sourceBits[event.source] ? event.source : 'input';
    const bit = sourceBits[source];
    const route = String(event.route || 'default').slice(0, 64);
    const rule = String(event.rule || 'moderation.hit').slice(0, 64);
    const action = String(event.action || 'block').slice(0, 24);
    const stage = String(event.stage || 'input').slice(0, 24);

    const plan = normalizeEvalPlan(configOrLimits, {
      channelRef: channel,
      channelId: rawChannelId,
      conversationRef: conversation,
      conversationObj,
    });
    if (!plan.enabled) return { recorded: false, triggered: [] };
    if (Array.isArray(plan.triggerOnDecisions) && !plan.triggerOnDecisions.includes(action)) {
      return { recorded: false, triggered: [] };
    }

    const triggered = [];
    conn.exec('BEGIN IMMEDIATE');
    try {
      conn.prepare('DELETE FROM hits WHERE firstAt < ?').run(time - HISTORY_MS);
      conn.prepare('DELETE FROM alerts WHERE updatedAt < ?').run(time - HISTORY_MS);
      const existed = Boolean(conn.prepare('SELECT 1 FROM hits WHERE channel=? AND conversation=? AND request=?').get(channel, conversation, request));
      const isNewHit = !existed;
      conn.prepare(`INSERT INTO hits(channel, conversation, request, firstAt, sources, source, route, rule, action, stage)
        VALUES(?,?,?,?,?,?,?,?,?,?)
        ON CONFLICT(channel, conversation, request) DO UPDATE SET
          sources = sources | excluded.sources,
          source = excluded.source,
          action = excluded.action,
          stage = excluded.stage`)
        .run(channel, conversation, request, time, bit, source, route, rule, action, stage);

      for (const evalRule of plan.rules) {
        const fired = updateRule(evalRule, { channelRef: channel, conversationRef: conversation, time, isNewHit });
        if (fired) triggered.push(fired);
      }
      conn.exec('COMMIT');
    } catch (error) {
      conn.exec('ROLLBACK');
      throw error;
    }

    if (triggered.length > 0 && typeof onAlertTriggered === 'function') {
      for (const alert of triggered) {
        try { onAlertTriggered(alert); } catch {}
      }
    }
    return { recorded: true, triggered };
  }

  function list() {
    const conn = connection();
    if (!conn) return { activeCount: 0, items: [] };
    const time = now();
    const rows = conn.prepare('SELECT id, scopeKey, threshold, openedAt, updatedAt, activeUntil, details FROM alerts WHERE updatedAt >= ? ORDER BY updatedAt DESC LIMIT 50')
      .all(time - HISTORY_MS);
    const items = rows.map(row => alertDetails(row, time));
    return {
      activeCount: items.filter(item => item.active).length,
      items,
    };
  }

  function recordDelivery(entry) {
    if (readOnly || !entry) return null;
    const conn = connection();
    if (!conn) return null;
    const time = Number.isFinite(entry.createdAt) ? Math.trunc(entry.createdAt) : now();
    const res = conn.prepare(`INSERT INTO alert_deliveries(alertId, ruleId, scope, targetId, targetName, targetKind, status, httpStatus, latencyMs, error, createdAt)
      VALUES(?,?,?,?,?,?,?,?,?,?,?)`)
      .run(
        Number.isInteger(entry.alertId) ? entry.alertId : null,
        String(entry.ruleId || 'unknown').slice(0, 64),
        String(entry.scope || 'global').slice(0, 24),
        String(entry.targetId || 'unknown').slice(0, 64),
        String(entry.targetName || entry.targetId || 'unknown').slice(0, 80),
        String(entry.targetKind || 'webhook').slice(0, 24),
        String(entry.status || 'sent').slice(0, 24),
        Number.isInteger(entry.httpStatus) ? entry.httpStatus : null,
        Number.isFinite(entry.latencyMs) ? Math.max(0, Math.trunc(entry.latencyMs)) : 0,
        entry.error ? String(entry.error).slice(0, 240) : null,
        time,
      );
    conn.prepare('DELETE FROM alert_deliveries WHERE id NOT IN (SELECT id FROM alert_deliveries ORDER BY id DESC LIMIT ?)')
      .run(MAX_DELIVERIES_RETAINED);
    return Number(res.lastInsertRowid);
  }

  function listDeliveries({ limit = 50 } = {}) {
    const conn = connection();
    if (!conn) return [];
    const safeLimit = Math.max(1, Math.min(200, Math.trunc(Number(limit) || 50)));
    try {
      return conn.prepare(`SELECT id, alertId, ruleId, scope, targetId, targetName, targetKind, status, httpStatus, latencyMs, error, createdAt
        FROM alert_deliveries ORDER BY id DESC LIMIT ?`).all(safeLimit);
    } catch (err) {
      if (readOnly && /no such table:\s*alert_deliveries/i.test(String(err?.message || ''))) {
        return [];
      }
      throw err;
    }
  }

  function close() {
    if (db) {
      try { db.close(); } catch {}
      db = null;
    }
  }

  return Object.freeze({ record, list, recordDelivery, listDeliveries, close });
}
