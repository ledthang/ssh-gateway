'use strict';
const { rollbackAndThrow } = require('../core/storage');
const { createLease } = require('./leases');

const { randomUUID } = require('node:crypto');
const { canResolveAccess, accessReviewer } = require('../approval/owner-inbox');
const ttl = 15 * 60_000;
const purposes = ['monitoring', 'diagnostics', 'maintenance', 'other'];
const idPattern = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const fail = (message, status = 400) => {
  throw Object.assign(Error(message), { status });
};
function validate(input, keys) {
  if (!input || typeof input !== 'object' || Array.isArray(input) || Object.keys(input).some(k => !keys.includes(k)))
    fail('Invalid access request fields');
}
function install({ db, one, webAuth, exec, audit, allowed, admit = () => {} }) {
  const schema = `CREATE TABLE IF NOT EXISTS access_requests(
  id TEXT PRIMARY KEY,agent_id INTEGER NOT NULL,identity_id INTEGER NOT NULL,
  minutes INTEGER NOT NULL,purpose TEXT NOT NULL,created INTEGER NOT NULL,expires INTEGER NOT NULL,
  status TEXT NOT NULL CHECK(status IN ('pending','approved','denied','reviewed','dismissed','expired','revoked')),
  lease_id TEXT, CHECK(status<>'approved' OR lease_id IS NOT NULL)
 );`;
  // Preserve historical acknowledgments without inventing a lease or approval.
  transaction(() => {
    db.exec(schema);
    if (
      !db
        .prepare('PRAGMA table_info(access_requests)')
        .all()
        .some(c => c.name === 'lease_id')
    ) {
      db.exec('ALTER TABLE access_requests RENAME TO access_requests_legacy');
      db.exec(schema);
      db.exec(
        'INSERT INTO access_requests(id,agent_id,identity_id,minutes,purpose,created,expires,status) SELECT id,agent_id,identity_id,minutes,purpose,created,expires,status FROM access_requests_legacy'
      );
      db.exec('DROP TABLE access_requests_legacy');
    }
    db.exec(
      "CREATE INDEX IF NOT EXISTS access_requests_agent_created ON access_requests(agent_id,created); CREATE UNIQUE INDEX IF NOT EXISTS access_requests_pending_pair ON access_requests(agent_id,identity_id) WHERE status='pending';"
    );
  });
  function transaction(fn) {
    db.exec('BEGIN IMMEDIATE');
    try {
      const value = fn();
      db.exec('COMMIT');
      return value;
    } catch (e) {
      rollbackAndThrow(db, e);
    }
  }
  function expire(now) {
    exec("UPDATE access_requests SET status='expired' WHERE status='pending' AND expires<=?", now);
  }
  function view(row) {
    const result = {
      request_id: row.id,
      identity_id: row.identity_id,
      minutes: row.minutes,
      purpose: row.purpose,
      status: row.status,
      created: row.created,
      expires: row.expires
    };
    if (row.status === 'approved') {
      const lease = one(
        'SELECT expires,revoked FROM leases WHERE id=? AND agent_id=? AND identity_id=?',
        row.lease_id,
        row.agent_id,
        row.identity_id
      );
      return {
        ...result,
        lease_expires: lease?.expires ?? null,
        lease_active: !!lease && !lease.revoked && lease.expires > Date.now()
      };
    }
    return result;
  }
  function submit(agent, input) {
    validate(input, ['identity_id', 'minutes', 'purpose']);
    const { identity_id: id, minutes, purpose } = input;
    if (
      !Number.isSafeInteger(id) ||
      id < 1 ||
      !Number.isInteger(minutes) ||
      minutes < 1 ||
      minutes > 240 ||
      !purposes.includes(purpose)
    )
      fail('Specify an identity, 1–240 minutes and a supported purpose');
    if (!allowed(agent, id)) fail('SSH identity not granted', 403);
    admit();
    return transaction(() => {
      const now = Date.now();
      if (!accessReviewer({ one, webAuth }, agent, id, now))
        fail('No eligible host owner available to review access requests', 409);
      expire(now);
      exec("DELETE FROM access_requests WHERE status<>'pending' AND created<?", now - 7 * 86400_000);
      const current = one(
        "SELECT * FROM access_requests WHERE agent_id=? AND identity_id=? AND status='pending'",
        agent,
        id
      );
      if (current) {
        if (!accessReviewer({ one, webAuth }, agent, id, current.created))
          fail('Pending access request no longer has an eligible host owner', 409);
        if (current.minutes === minutes && current.purpose === purpose) return view(current);
        fail('An access request is already pending for this identity', 409);
      }
      if (
        one('SELECT COUNT(*) n FROM access_requests WHERE agent_id=? AND created>?', agent, now - 3600_000).n >= 10 ||
        one("SELECT COUNT(*) n FROM access_requests WHERE agent_id=? AND status='pending'", agent).n >= 5 ||
        one("SELECT COUNT(*) n FROM access_requests WHERE status='pending'").n >= 200 ||
        one('SELECT COUNT(*) n FROM access_requests').n >= 10000
      )
        fail('Access request limit reached', 429);
      const request = {
        id: randomUUID(),
        identity_id: id,
        minutes,
        purpose,
        created: now,
        expires: now + ttl,
        status: 'pending'
      };
      exec(
        'INSERT INTO access_requests(id,agent_id,identity_id,minutes,purpose,created,expires,status) VALUES(?,?,?,?,?,?,?,?)',
        request.id,
        agent,
        id,
        minutes,
        purpose,
        now,
        request.expires,
        request.status
      );
      audit('agent:' + agent, 'access.request', request.id);
      return view(request);
    });
  }
  function lookup(agent, input) {
    validate(input, ['request_id']);
    if (!idPattern.test(typeof input.request_id === 'string' ? input.request_id : ''))
      fail('Invalid request identifier');
    expire(Date.now());
    const row = one('SELECT * FROM access_requests WHERE id=? AND agent_id=?', input.request_id, agent);
    if (!row || !allowed(agent, row.identity_id)) fail('Access request not found', 404);
    return view(row);
  }
  function resolveWith(actor, input, authorize, source) {
    validate(input, ['request_id', 'decision', 'minutes']);
    const { request_id: id, decision, minutes } = input;
    if (
      !idPattern.test(typeof id === 'string' ? id : '') ||
      !['approved', 'denied'].includes(decision) ||
      (decision === 'approved' ? !Number.isInteger(minutes) || minutes < 1 || minutes > 240 : minutes !== undefined)
    )
      fail('Invalid access request resolution');
    if (decision === 'approved') admit();
    return transaction(() => {
      const row = one('SELECT * FROM access_requests WHERE id=?', id);
      if (!row || !authorize(row) || !allowed(row.agent_id, row.identity_id))
        fail('Access request is no longer pending', 409);
      if (decision === 'approved' && minutes > row.minutes) fail('Duration cannot exceed the requested access');
      const actorName = 'user:' + actor.id;
      const lease =
        decision === 'approved'
          ? createLease({ one, exec, audit, allowed }, actorName, row.agent_id, row.identity_id, minutes)
          : null;
      const result = exec(
        "UPDATE access_requests SET status=?,lease_id=? WHERE id=? AND status='pending' AND expires>?",
        decision,
        lease?.id ?? null,
        id,
        Date.now()
      );
      if (result.changes !== 1) fail('Access request is no longer pending', 409);
      audit(actorName, 'access.request.' + decision, id);
      if (source === 'discord') audit(actorName, 'access.request.discord.' + decision, id);
      return view({ ...row, status: decision, lease_id: lease?.id ?? null });
    });
  }
  function resolve(actor, input) {
    return resolveWith(actor, input, row => canResolveAccess({ one, webAuth }, actor, row.id), 'webui');
  }
  // Internal adapter only. The Discord bridge supplies a live, message-bound
  // authorization check, evaluated inside the same transaction as lease creation.
  function resolveDiscord(record, minutes, authorize) {
    if (typeof record?.approve !== 'boolean' || typeof authorize !== 'function' || !record.job_id?.startsWith('lease:'))
      fail('Invalid Discord lease decision', 403);
    const id = record.job_id.slice(6),
      actor = { id: record.user_id };
    const input = {
      request_id: id,
      decision: record.approve ? 'approved' : 'denied',
      ...(record.approve ? { minutes } : {})
    };
    return resolveWith(
      actor,
      input,
      row => {
        const owner = webAuth.user(actor.id);
        return (
          !!owner?.mfa_enabled &&
          accessReviewer({ one, webAuth }, row.agent_id, row.identity_id, row.created) === actor.id &&
          row.status === 'pending' &&
          row.expires > Date.now() &&
          allowed(row.agent_id, row.identity_id) &&
          (!record.approve || minutes === row.minutes) &&
          authorize(row)
        );
      },
      'discord'
    );
  }
  function revoke(agent, identity) {
    if (agent !== null && identity !== null)
      exec(
        "UPDATE access_requests SET status='revoked' WHERE status='pending' AND agent_id=? AND identity_id=?",
        agent,
        identity
      );
    else if (agent !== null)
      exec("UPDATE access_requests SET status='revoked' WHERE status='pending' AND agent_id=?", agent);
    else if (identity !== null)
      exec("UPDATE access_requests SET status='revoked' WHERE status='pending' AND identity_id=?", identity);
  }
  return { submit, lookup, resolve, resolveDiscord, revoke };
}
module.exports = { install, purposes };
