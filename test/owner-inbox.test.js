'use strict';
const test = require('node:test'),
  assert = require('node:assert/strict');
const fs = require('node:fs'),
  path = require('node:path'),
  os = require('node:os');
const { openStorage, migrateAccountAccess } = require('../src/core/storage');
const { createAuthorization } = require('../src/core/authorization');
const { ownerInbox } = require('../src/approval/owner-inbox');

test('owner inbox filters by live ownership, key provenance, effective access and original lease', t => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'owner-inbox-'));
  const storage = openStorage(dir),
    { db, exec, one } = storage;
  t.after(() => {
    db.close();
    fs.rmSync(dir, { recursive: true, force: true });
  });
  const webAuth = require('../src/auth/identity').install(db, () => {}, undefined, undefined, dir);
  migrateAccountAccess(storage);
  const auth = createAuthorization({ ...storage, webAuth });
  require('../src/access/requests').install({ ...storage, webAuth, allowed: auth.allowed });
  const now = Date.now(),
    end = now + 60000;
  db.exec(`UPDATE web_users SET must_change=0 WHERE id=1;
 INSERT INTO web_users(id,username,kind,role) VALUES(2,'owner','human','operator'),(3,'worker','service','operator'),(4,'other','human','operator');
 INSERT INTO hosts(id,name,address,port,enabled) VALUES(1,'fixture','example.com',22,1);
 INSERT INTO identities(id,host_id,username,key_path,enabled) VALUES(1,1,'operator','fixture',1);
 INSERT INTO host_ownership VALUES(1,2,1);
 INSERT INTO web_permissions VALUES(1,'user',3,8);`);
  function session(id) {
    exec('INSERT INTO web_sessions VALUES(?,?,?,?)', 'fixture-' + id, id, 'fixture', end);
    return { ...one('SELECT * FROM web_users WHERE id=?', id), source: 'session', sessionHash: 'fixture-' + id };
  }
  const admin = session(1),
    owner = session(2),
    other = session(4);
  const key = webAuth.api(admin, '/api/keys/create', {
    user_id: 3,
    name: 'fixture',
    scopes: ['mcp:call'],
    issuer_id: 4
  });
  const agent = key.agent_id;
  assert.equal(one('SELECT issuer_id FROM review_key_issuers WHERE key_id=?', key.id).issuer_id, 1);
  exec("INSERT INTO leases VALUES('original',?,1,?,0)", agent, end);
  exec(
    "INSERT INTO jobs(id,agent_id,identity_id,command,status,created,expires,lease_id) VALUES('job',?,1,'fixture','pending',?,?,'original')",
    agent,
    now,
    end
  );
  exec(
    "INSERT INTO access_requests(id,agent_id,identity_id,minutes,purpose,created,expires,status) VALUES('request',?,1,5,'other',?,?,'pending')",
    agent,
    now,
    end
  );
  const pending = one("SELECT * FROM jobs WHERE id='job'");
  const target = auth.allowed(agent, 1);
  const binding = auth.requestBinding(pending, target);
  exec("UPDATE jobs SET request_binding=? WHERE id='job'", binding);
  const approved = { ...pending, request_binding: binding, approval_user: owner.id };
  assert.ok(auth.validJob(approved, target));
  assert.equal(auth.validJob({ ...approved, command: 'different' }, target), false);
  assert.equal(auth.validJob(approved, { ...target, port: 2222 }), false);
  assert.equal(auth.validJob({ ...approved, approval_user: admin.id }, target), false);
  const inbox = a =>
    ownerInbox(
      {
        ...storage,
        webAuth,
        ...auth,
        approvalReuseOptions: () => null,
        describeApproval: r => ({ phase: r.status === 'pending' ? 'waiting_for_owner' : 'unavailable' })
      },
      a
    );
  const empty = { commands: [], access_requests: [] };
  assert.deepEqual(inbox(admin), empty);
  assert.deepEqual(inbox(other), empty);
  assert.throws(() => inbox({ ...owner, source: 'key' }), { status: 403 });
  const expected = { host: 'fixture', account: 'operator', requester: 'worker', created: now, expires: end };
  const full = {
    commands: [
      {
        ...expected,
        id: 'job',
        command: 'fixture',
        address: 'example.com',
        port: 22,
        key: 'fixture',
        mode: 'temporary',
        approval_phase: 'waiting_for_owner',
        reuse_options: null
      }
    ],
    access_requests: [
      { ...expected, id: 'request', minutes: 5, purpose: 'other', key: 'fixture', address: 'example.com', port: 22 }
    ]
  };
  assert.deepEqual(inbox(owner), full);
  // A human owner may review a service key they issued, but not a human key they issued.
  exec('UPDATE review_key_issuers SET issuer_id=? WHERE key_id=?', owner.id, key.id);
  assert.deepEqual(inbox(owner), full);
  assert.equal(auth.reviewOwner(agent, 1, owner.id, now), true);
  assert.ok(auth.validJob(approved, target));
  // Changing only the synthetic recipient kind exercises the human restriction.
  db.exec("UPDATE web_users SET kind='human' WHERE id=3");
  assert.deepEqual(inbox(owner), { commands: [], access_requests: full.access_requests });
  assert.equal(auth.reviewOwner(agent, 1, owner.id, now), false);
  assert.equal(auth.validJob(approved, target), false);
  db.exec("UPDATE web_users SET kind='service' WHERE id=3");
  exec('UPDATE review_key_issuers SET issuer_id=? WHERE key_id=?', admin.id, key.id);
  assert.deepEqual(inbox(owner), full);
  db.exec('UPDATE leases SET revoked=1');
  exec("INSERT INTO leases VALUES('replacement',?,1,?,0)", agent, end);
  assert.deepEqual(inbox(owner), { ...full, commands: [] });
  db.exec('UPDATE leases SET revoked=0; UPDATE web_permissions SET capabilities=2');
  assert.deepEqual(inbox(owner), empty);
  db.exec('UPDATE web_permissions SET capabilities=8; UPDATE host_ownership SET owner_id=1');
  assert.deepEqual(inbox(owner), empty);
  assert.deepEqual(inbox(admin), { commands: [], access_requests: full.access_requests });
  assert.equal(auth.validJob(approved, auth.allowed(agent, 1)), false);
  db.exec('UPDATE host_ownership SET owner_id=2; UPDATE hosts SET suspended=1');
  assert.deepEqual(inbox(owner), empty);
  db.exec('UPDATE hosts SET suspended=0; UPDATE web_keys SET revoked=1');
  assert.deepEqual(inbox(owner), empty);
  db.exec('UPDATE web_keys SET revoked=0');
  exec('UPDATE host_ownership SET owner_id=4,assigned_at=?', now + 1);
  assert.deepEqual(inbox(other), empty);
  db.exec('UPDATE host_ownership SET owner_id=2,assigned_at=1');
  assert.deepEqual(inbox(owner), full);
  const ownKey = webAuth.api(admin, '/api/keys/create', { user_id: 2, name: 'owner-key', scopes: ['mcp:call'] });
  exec("INSERT INTO web_permissions VALUES(1,'user',2,8)");
  exec(
    "INSERT INTO access_requests(id,agent_id,identity_id,minutes,purpose,created,expires,status) VALUES('self',?,1,5,'other',?,?,'pending')",
    ownKey.agent_id,
    now,
    end
  );
  const both = [
    ...full.access_requests,
    {
      ...expected,
      requester: 'owner',
      id: 'self',
      minutes: 5,
      purpose: 'other',
      key: 'owner-key',
      address: 'example.com',
      port: 22
    }
  ];
  assert.deepEqual(inbox(owner), { commands: full.commands, access_requests: both });
  assert.equal(auth.reviewOwner(ownKey.agent_id, 1, owner.id, now), false);
  db.exec('DELETE FROM review_key_issuers');
  assert.deepEqual(inbox(owner), { commands: [], access_requests: both });
  // Pagination advances through ineligible rows, not only visible results.
  db.exec('DELETE FROM jobs; DELETE FROM access_requests');
  exec(
    'INSERT INTO review_key_issuers(key_id,agent_id,recipient_id,issuer_id) VALUES(?,?,?,?)',
    key.id,
    agent,
    3,
    admin.id
  );
  db.exec("UPDATE leases SET revoked=1 WHERE id='original'");
  const addJob = (id, lease) => {
    exec(
      "INSERT INTO jobs(id,agent_id,identity_id,command,status,created,expires,lease_id) VALUES(?,?,1,'fixture','pending',?,?,?)",
      id,
      agent,
      now,
      end,
      lease
    );
    const row = one('SELECT * FROM jobs WHERE id=?', id);
    exec('UPDATE jobs SET request_binding=? WHERE id=?', auth.requestBinding(row, auth.allowed(agent, 1)), id);
  };
  for (let n = 0; n < 201; n++) addJob('a-' + String(n).padStart(3, '0'), 'original');
  for (let n = 0; n < 55; n++) addJob('b-' + String(n).padStart(3, '0'), 'replacement');
  for (let n = 0; n < 55; n++) {
    const identity = n + 2;
    exec(
      "INSERT INTO identities(id,host_id,username,key_path,enabled) VALUES(?,1,?,'fixture',1)",
      identity,
      'operator-' + identity
    );
    exec("INSERT INTO web_permissions VALUES(?,'user',3,8)", identity);
    exec(
      "INSERT INTO access_requests(id,agent_id,identity_id,minutes,purpose,created,expires,status) VALUES(?,?,?,5,'other',?,?,'pending')",
      'r-' + String(n).padStart(3, '0'),
      agent,
      identity,
      now,
      end
    );
  }
  const paged = (actor, cursor) =>
    ownerInbox(
      {
        ...storage,
        webAuth,
        ...auth,
        approvalReuseOptions: () => null,
        describeApproval: () => ({ phase: 'waiting_for_owner' })
      },
      actor,
      { cursor }
    );
  const first = paged(owner, null);
  assert.equal(first.commands.length, 0);
  assert.equal(first.access_requests.length, 50);
  assert.ok(first.next_cursor);
  assert.throws(() => paged(other, first.next_cursor), { status: 400 });
  assert.throws(() => paged(owner, 'invalid!'), { status: 400 });
  const second = paged(owner, first.next_cursor);
  assert.equal(second.commands.length, 50);
  assert.equal(second.commands[0].id, 'b-000');
  assert.equal(second.access_requests.length, 5);
  assert.equal(second.access_requests[0].id, 'r-050');
  assert.ok(second.next_cursor);
  const third = paged(owner, second.next_cursor);
  assert.deepEqual(
    third.commands.map(r => r.id),
    ['b-050', 'b-051', 'b-052', 'b-053', 'b-054']
  );
  assert.deepEqual(third.access_requests, []);
  assert.equal(third.next_cursor, undefined);
  assert.deepEqual(paged(other, null), empty);
  // A formerly visible row is still checked against current ownership on replay.
  db.exec('UPDATE host_ownership SET owner_id=4');
  assert.deepEqual(paged(owner, first.next_cursor), empty);
  db.exec('UPDATE host_ownership SET owner_id=2');
  db.exec('UPDATE web_users SET enabled=0 WHERE id=2');
  assert.throws(() => inbox(owner), { status: 403 });
});
