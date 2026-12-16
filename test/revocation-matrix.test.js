'use strict';
const test = require('node:test'),
  assert = require('node:assert/strict');
const { asUser } = require('./principal-fixture');
const fs = require('node:fs'),
  os = require('node:os'),
  path = require('node:path');

// Every revocation path must clear the same execution artifacts, and only for the affected agent or identity.
test('every revocation path clears all execution artifacts without touching bystanders', async t => {
  const { createApplication } = require('../src/application'),
    { loadConfig } = require('../src/config');
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'revocation-matrix-'));
  const app = createApplication(loadConfig({ DATA_DIR: dir }));
  t.after(async () => {
    await app.close();
    fs.rmSync(dir, { recursive: true, force: true });
  });
  const { db, server, adminAPI } = app,
    auth = server.auth;
  db.prepare('UPDATE web_users SET must_change=0 WHERE id=1').run();
  const admin = {
    ...db.prepare('SELECT * FROM web_users WHERE id=1').get(),
    source: 'session',
    sessionHash: 'matrix-admin'
  };
  db.prepare("INSERT INTO web_sessions(hash,user_id,csrf,expires) VALUES(?,1,'fixture',?)").run(
    admin.sessionHash,
    Date.now() + 3600000
  );
  let serial = 0;

  function fixture() {
    const n = ++serial,
      user = name =>
        Number(
          db.prepare("INSERT INTO web_users(username,kind,role,must_change) VALUES(?,'human','operator',0)").run(name)
            .lastInsertRowid
        );
    const owner = user('matrix-owner-' + n),
      peer = user('matrix-peer-' + n);
    const key = uid =>
      auth.api(admin, '/api/keys/create', { user_id: uid, name: 'matrix-' + n, scopes: ['mcp:call'], expires_days: 1 });
    const ownerKey = key(owner),
      peerKey = key(peer);
    const account = suffix => {
      const host = adminAPI(
        'POST',
        '/api/hosts',
        { name: 'matrix-host-' + n + suffix, address: 'host-' + n + suffix + '.example.com' },
        asUser(1)
      ).id;
      const identity = adminAPI('POST', '/api/identities', {
        host_id: host,
        username: 'operator',
        key_path: '/fixture/key'
      }).id;
      for (const [type, id] of [
        ['host', host],
        ['identity', identity]
      ])
        adminAPI('POST', '/api/toggle', { type, id, enabled: true });
      for (const uid of [owner, peer])
        auth.api(admin, '/api/users/grant', {
          identity_id: identity,
          subject_type: 'user',
          subject_id: uid,
          enabled: true,
          capabilities: ['mcp:call']
        });
      return { host, identity };
    };
    return { owner, peer, ownerKey, peerKey, primary: account('a'), secondary: account('b') };
  }

  function seed(agent, identity) {
    const id = agent + '-' + identity + '-' + ++serial,
      expires = Date.now() + 600000;
    db.prepare(
      "INSERT INTO grants(agent_id,identity_id,enabled,mode) VALUES(?,?,0,'standing') ON CONFLICT(agent_id,identity_id) DO UPDATE SET enabled=0,mode='standing'"
    ).run(agent, identity);
    db.prepare('INSERT INTO leases(id,agent_id,identity_id,expires,revoked) VALUES(?,?,?,?,0)').run(
      'lease-' + id,
      agent,
      identity,
      expires
    );
    db.prepare('INSERT INTO command_grants(agent_id,identity_id,command_hash,expires,lease_id) VALUES(?,?,?,?,?)').run(
      agent,
      identity,
      app.hash('uptime' + id),
      expires,
      'lease-' + id
    );
    for (const status of ['pending', 'queued', 'completed'])
      db.prepare(
        'INSERT INTO jobs(id,agent_id,identity_id,command,status,created,expires,lease_id,stdout) VALUES(?,?,?,?,?,?,?,?,?)'
      ).run(status + '-' + id, agent, identity, 'uptime', status, Date.now(), expires, 'lease-' + id, 'fixture');
    db.prepare(
      "INSERT INTO access_requests(id,agent_id,identity_id,minutes,purpose,created,expires,status) VALUES(?,?,?,10,'fixture',?,?,'pending')"
    ).run('request-' + id, agent, identity, Date.now(), expires);
  }

  function pair(agent, identity) {
    const rows = sql => db.prepare(sql).all(agent, identity);
    return {
      activeLeases: rows('SELECT 1 FROM leases WHERE agent_id=? AND identity_id=? AND revoked=0').length,
      commandGrants: rows('SELECT 1 FROM command_grants WHERE agent_id=? AND identity_id=?').length,
      standing: rows("SELECT 1 FROM grants WHERE agent_id=? AND identity_id=? AND mode='standing'").length,
      openJobs: rows("SELECT 1 FROM jobs WHERE agent_id=? AND identity_id=? AND status IN ('pending','queued')").length,
      visibleResults: rows('SELECT 1 FROM jobs WHERE agent_id=? AND identity_id=? AND result_revoked=0').length,
      pendingRequests: rows("SELECT 1 FROM access_requests WHERE agent_id=? AND identity_id=? AND status='pending'")
        .length
    };
  }
  const cleared = {
    activeLeases: 0,
    commandGrants: 0,
    standing: 0,
    openJobs: 0,
    visibleResults: 0,
    pendingRequests: 0
  };
  const untouched = {
    activeLeases: 1,
    commandGrants: 1,
    standing: 1,
    openJobs: 2,
    visibleResults: 3,
    pendingRequests: 1
  };

  const agentPaths = {
    'key revoke': f => auth.api(admin, '/api/keys/revoke', { id: f.ownerKey.id }),
    'user disable': f => auth.api(admin, '/api/users/update', { id: f.owner, enabled: false }),
    'role change': f => auth.api(admin, '/api/users/update', { id: f.owner, role: 'admin' }),
    'password reset': f => auth.api(admin, '/api/users/reset', { id: f.owner })
  };
  for (const [name, revoke] of Object.entries(agentPaths)) {
    const f = fixture(),
      agent = f.ownerKey.agent_id,
      bystander = f.peerKey.agent_id;
    seed(agent, f.primary.identity);
    seed(agent, f.secondary.identity);
    seed(bystander, f.primary.identity);
    revoke(f);
    assert.deepEqual(pair(agent, f.primary.identity), cleared, name);
    assert.deepEqual(pair(agent, f.secondary.identity), cleared, name);
    assert.deepEqual(pair(bystander, f.primary.identity), untouched, name + ' bystander');
    assert.equal(db.prepare('SELECT enabled FROM agents WHERE id=?').get(agent).enabled, 0, name);
    assert.equal(db.prepare('SELECT revoked FROM web_keys WHERE id=?').get(f.ownerKey.id).revoked, 1, name);
  }

  const disable = f =>
    adminAPI('POST', '/api/toggle', { type: 'identity', id: f.primary.identity, enabled: false }, asUser(1));
  const identityPaths = {
    'identity disable': disable,
    'host disable': f =>
      adminAPI('POST', '/api/toggle', { type: 'host', id: f.primary.host, enabled: false }, asUser(1)),
    'ownership transfer': f =>
      adminAPI(
        'POST',
        '/api/hosts/transfer',
        {
          host_id: f.primary.host,
          owner_id: f.peer,
          expected_owner_id: 1,
          expected_ownership_revision: db.prepare('SELECT ownership_revision FROM hosts WHERE id=?').get(f.primary.host)
            .ownership_revision,
          confirm: true
        },
        asUser(1)
      ),
    'identity archive': f =>
      adminAPI('POST', '/api/identities/archive', { id: f.primary.identity, confirm: true }, asUser(1)),
    'mounted key replacement': f =>
      adminAPI(
        'POST',
        '/api/identities/update',
        { id: f.primary.identity, key_path: '/fixture/replacement-key' },
        asUser(1)
      )
  };
  for (const [name, revoke] of Object.entries(identityPaths)) {
    const f = fixture(),
      identity = f.primary.identity;
    if (name === 'identity archive' || name === 'mounted key replacement') disable(f);
    seed(f.ownerKey.agent_id, identity);
    seed(f.peerKey.agent_id, identity);
    seed(f.ownerKey.agent_id, f.secondary.identity);
    revoke(f);
    assert.deepEqual(pair(f.ownerKey.agent_id, identity), cleared, name);
    assert.deepEqual(pair(f.peerKey.agent_id, identity), cleared, name);
    assert.deepEqual(pair(f.ownerKey.agent_id, f.secondary.identity), untouched, name + ' bystander');
    assert.equal(db.prepare('SELECT enabled FROM agents WHERE id=?').get(f.ownerKey.agent_id).enabled, 1, name);
  }
});
