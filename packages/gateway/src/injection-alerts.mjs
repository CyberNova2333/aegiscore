// SPDX-License-Identifier: AGPL-3.0-only
// Built-in node:sqlite sliding-window prompt-injection & canary inducement alert store (metadata-only, zero plaintext).
import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { assertPrivateFile, assertPrivateState, ensurePrivateDirSync, sha256Hex } from './host-safety.mjs';

const WINDOW_MS = 10 * 60_000;
const HISTORY_MS = 24 * 60 * 60_000;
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

function alertDetails(row, time) {
  const { channels = 0, conversations = 0, samples = [], ...counts } = JSON.parse(row.details);
  const key = row.scopeKey;
  const scope = key === 'global' ? 'global' : key.includes(':') ? 'conversation' : 'channel';
  return {
    id: row.id,
    scope,
    channel: scope === 'channel' ? key : (scope === 'conversation' ? samples[0]?.channel || null : null),
    conversation: scope === 'conversation' ? key : null,
    threshold: row.threshold,
    openedAt: row.openedAt,
    updatedAt: row.updatedAt,
    active: row.activeUntil > time,
    channels,
    conversations,
    ...counts,
    samples: samples.map(({ conversation, ...hit }) => ({
      ...hit,
      conversation: conversation && conversation !== '-' ? conversation : null,
    })),
  };
}

export function createInjectionAlertStore({
  stateDir = null,
  readOnly = false,
  requirePrivateState = true,
  now = Date.now,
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

  function updateScope(key, threshold, time) {
    const column = key.includes(':') ? 'conversation' : 'channel';
    const where = ' WHERE firstAt > ?' + (key === 'global' ? '' : ` AND ${column} = ?`);
    const args = [time - WINDOW_MS];
    if (key !== 'global') args.push(key);
    const totals = db.prepare(`SELECT count(*) AS count, count(DISTINCT channel) AS channels,
      count(DISTINCT conversation) FILTER (WHERE conversation NOT IN ('','-')) AS conversations,
      count(*) FILTER (WHERE sources & 1) AS inputs, count(*) FILTER (WHERE sources & 2) AS outputs,
      count(*) FILTER (WHERE sources & 4) AS combined FROM hits${where}`).get(...args);
    const last = db.prepare('SELECT id, threshold, activeUntil FROM alerts WHERE scopeKey=? ORDER BY id DESC LIMIT 1').get(key);
    if (last && last.threshold !== threshold && last.activeUntil > time) {
      db.prepare('UPDATE alerts SET activeUntil=? WHERE id=?').run(time, last.id);
    }
    if (!totals || totals.count < threshold) return;

    const cutoff = db.prepare(`SELECT firstAt FROM hits${where} ORDER BY firstAt DESC LIMIT 1 OFFSET ?`).get(...args, threshold - 1);
    const until = (cutoff?.firstAt ?? time) + WINDOW_MS;
    const samples = db.prepare(`SELECT channel, conversation, request, route, rule, action, stage, source FROM hits${where} ORDER BY firstAt DESC LIMIT 5`).all(...args);
    const details = JSON.stringify({
      count: totals.count,
      channels: totals.channels,
      conversations: totals.conversations,
      inputs: totals.inputs,
      outputs: totals.outputs,
      combined: totals.combined,
      samples,
    });
    if (last && last.activeUntil > time && last.threshold === threshold) {
      db.prepare('UPDATE alerts SET updatedAt=?, activeUntil=?, details=? WHERE id=?').run(time, until, details, last.id);
    } else {
      db.prepare('INSERT INTO alerts(scopeKey, threshold, openedAt, updatedAt, activeUntil, details) VALUES(?,?,?,?,?,?)')
        .run(key, threshold, time, time, until, details);
    }
  }

  function record(event, limits = { conversationThreshold: 2, channelThreshold: 3, globalThreshold: 10 }) {
    if (readOnly || !event) return;
    const conn = connection();
    if (!conn) return;
    const time = now();
    const channel = typeof event.channelRef === 'string' && event.channelRef ? event.channelRef.slice(0, 64) : sha256Hex('default').slice(0, 24);
    const conversation = typeof event.conversation === 'string' && event.conversation ? event.conversation.slice(0, 64) : '-';
    const request = sha256Hex(event.requestId || `${time}`).slice(0, 24);
    const source = sourceBits[event.source] ? event.source : 'input';
    const bit = sourceBits[source];
    const route = String(event.route || 'default').slice(0, 64);
    const rule = String(event.rule || 'prompt.injection').slice(0, 64);
    const action = String(event.action || 'block').slice(0, 24);
    const stage = String(event.stage || 'input').slice(0, 24);

    conn.exec('BEGIN IMMEDIATE');
    try {
      conn.prepare('DELETE FROM hits WHERE firstAt < ?').run(time - HISTORY_MS);
      conn.prepare('DELETE FROM alerts WHERE updatedAt < ?').run(time - HISTORY_MS);
      conn.prepare(`INSERT INTO hits(channel, conversation, request, firstAt, sources, source, route, rule, action, stage)
        VALUES(?,?,?,?,?,?,?,?,?,?)
        ON CONFLICT(channel, conversation, request) DO UPDATE SET
          sources = sources | excluded.sources,
          source = excluded.source,
          action = excluded.action,
          stage = excluded.stage`)
        .run(channel, conversation, request, time, bit, source, route, rule, action, stage);

      const convThreshold = Number.isInteger(limits?.conversationThreshold) ? limits.conversationThreshold : 2;
      const chanThreshold = Number.isInteger(limits?.channelThreshold) ? limits.channelThreshold : 3;
      const globThreshold = Number.isInteger(limits?.globalThreshold) ? limits.globalThreshold : 10;

      if (conversation !== '-') updateScope(conversation, convThreshold, time);
      updateScope(channel, chanThreshold, time);
      updateScope('global', globThreshold, time);
      conn.exec('COMMIT');
    } catch (error) {
      conn.exec('ROLLBACK');
      throw error;
    }
  }

  function list() {
    const conn = connection();
    if (!conn) return { activeCount: 0, items: [] };
    const time = now();
    const rows = conn.prepare('SELECT id, scopeKey, threshold, openedAt, updatedAt, activeUntil, details FROM alerts WHERE updatedAt >= ? ORDER BY updatedAt DESC LIMIT 30')
      .all(time - HISTORY_MS);
    const items = rows.map(row => alertDetails(row, time));
    return {
      activeCount: items.filter(item => item.active).length,
      items,
    };
  }

  function close() {
    if (db) {
      try { db.close(); } catch {}
      db = null;
    }
  }

  return Object.freeze({ record, list, close });
}
