'use strict';
const test = require('node:test'),
  assert = require('node:assert/strict');
const { DatabaseSync } = require('node:sqlite');
const { install } = require('../src/access/requests');
test('legacy request acknowledgments migrate without granting access and pending uniqueness survives', t => {
  const db = new DatabaseSync(':memory:');
  t.after(() => db.close());
  db.exec(`CREATE TABLE access_requests(id TEXT PRIMARY KEY,agent_id INTEGER NOT NULL,identity_id INTEGER NOT NULL,minutes INTEGER NOT NULL,purpose TEXT NOT NULL,created INTEGER NOT NULL,expires INTEGER NOT NULL,status TEXT NOT NULL CHECK(status IN ('pending','reviewed','dismissed','expired','revoked')));
 CREATE INDEX access_requests_agent_created ON access_requests(agent_id,created);
 CREATE UNIQUE INDEX access_requests_pending_pair ON access_requests(agent_id,identity_id) WHERE status='pending';
 CREATE TABLE leases(id TEXT PRIMARY KEY,agent_id INTEGER,identity_id INTEGER,expires INTEGER,revoked INTEGER DEFAULT 0);`);
  const one = (q, ...a) => db.prepare(q).get(...a),
    exec = (q, ...a) => db.prepare(q).run(...a);
  const now = Date.now(),
    old = '11111111-1111-4111-8111-111111111111',
    pending = '22222222-2222-4222-8222-222222222222';
  for (const [id, status] of [
    [old, 'reviewed'],
    [pending, 'pending']
  ])
    exec("INSERT INTO access_requests VALUES(?,1,1,5,'other',?,?,?)", id, now, now + 60000, status);
  const deps = { db, one, exec, allowed: () => true, audit: () => {} };
  const requests = install(deps);
  install(deps);
  assert.equal(requests.lookup(1, { request_id: old }).status, 'reviewed');
  assert.equal(Object.hasOwn(requests.lookup(1, { request_id: old }), 'lease_active'), false);
  assert.equal(requests.lookup(1, { request_id: pending }).status, 'pending');
  assert.equal(one('SELECT count(*) n FROM leases').n, 0);
  assert.throws(() => exec("UPDATE access_requests SET status='approved' WHERE id=?", pending));
  assert.throws(() =>
    exec(
      "INSERT INTO access_requests(id,agent_id,identity_id,minutes,purpose,created,expires,status) VALUES('duplicate',1,1,5,'other',?,?,'pending')",
      now,
      now + 60000
    )
  );
});
