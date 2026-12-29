'use strict';
const test = require('node:test'),
  assert = require('node:assert/strict');
const { asUser } = require('./principal-fixture');
const { createDenialAudit } = require('../src/http/denial-audit');
test('denial audit sanitizes targets, deduplicates and respects the global write budget', () => {
  let now = 0,
    blocked = false,
    faults = 0;
  const entries = [],
    record = createDenialAudit({
      clock: () => now,
      limit: 2,
      audit: (...args) => entries.push(args),
      retention: {
        admitWrite() {
          if (blocked) throw Error('fixture pressure');
        },
        fault() {
          faults++;
        }
      }
    });
  const actor = { id: 2, source: 'key', key_id: 7 },
    session = { id: 3, source: 'session' };
  record(actor, 'POST', '/api/sftp/download', { identity_id: 1, path: 'fixture-private-path' }, 403);
  record(actor, 'POST', '/api/sftp/download', { identity_id: 1, path: 'different-private-path' }, 403);
  record(actor, 'GET', '/api/unknown-fixture-secret', {}, 403);
  record(null, 'POST', '/api/sftp/download', { identity_id: 1 }, 403);
  record(session, 'POST', '/api/console/cancel', { job_id: 'fixture-private-command' }, 404);
  record(session, 'POST', '/api/toggle', { id: 2 }, 403);
  assert.equal(entries.length, 2);
  assert.deepEqual(entries[0], [
    'key:7:user:2',
    'web.operation.denied',
    JSON.stringify({ method: 'POST', operation: '/api/sftp/download', resource_id: 1, status: 403 })
  ]);
  assert.deepEqual(JSON.parse(entries[1][2]), {
    method: 'POST',
    operation: '/api/console/cancel',
    resource_id: null,
    status: 404
  });
  assert.equal(entries[1][0], 'user:3');
  now += 60000;
  blocked = true;
  record(actor, 'POST', '/api/toggle', { id: 2 }, 403);
  blocked = false;
  record(actor, 'POST', '/api/toggle', { id: 2 }, 403);
  assert.equal(entries.length, 2);
  record(session, 'GET', '/api/console/jobs/11111111-2222-4333-8444-555555555555', {}, 404);
  assert.equal(entries.length, 3);
  assert.equal(JSON.parse(entries[2][2]).operation, '/api/console/jobs/:id');
  assert.equal(faults, 0);
});
test('denial audit storage write failures mark a fault without changing the denial', () => {
  let faults = 0,
    writes = 0;
  const record = createDenialAudit({
    retention: {
      admitWrite() {},
      fault() {
        faults++;
      }
    },
    audit() {
      writes++;
      throw Error('fixture failure');
    }
  });
  const actor = { id: 1, source: 'session' };
  for (let i = 0; i < 3; i++) assert.doesNotThrow(() => record(actor, 'POST', '/api/toggle', { id: 1 }, 403));
  assert.equal(faults, 1);
  assert.equal(writes, 1);
});
test('authenticated HTTP denials preserve actor identity and omit request secrets', async () => {
  const fs = require('node:fs'),
    os = require('node:os'),
    path = require('node:path'),
    crypto = require('node:crypto');
  const { createApplication } = require('../src/application'),
    { loadConfig } = require('../src/config');
  const DIR = fs.mkdtempSync(path.join(os.tmpdir(), 'denial-audit-fixture-'));
  let app;
  try {
    app = createApplication(loadConfig({ DATA_DIR: DIR }));
    const { db, server, adminAPI } = app;
    db.exec(
      "UPDATE web_users SET must_change=0 WHERE id=1; INSERT INTO web_users(username,kind,role,must_change) VALUES('fixture-operator','human','operator',0)"
    );
    const digest = v => crypto.createHash('sha256').update(v).digest('hex');
    const session = id => {
      const token = crypto.randomBytes(32).toString('base64url'),
        csrf = digest('ssh-gateway/csrf/v2:' + token);
      db.prepare('INSERT INTO web_sessions VALUES(?,?,?,?)').run(digest(token), id, digest(csrf), Date.now() + 60000);
      return { cookie: 'sg_session=' + token, 'x-csrf-token': csrf, 'content-type': 'application/json' };
    };
    const admin = session(1),
      operator = session(2),
      actor = server.auth.authenticate({ headers: admin });
    const key = server.auth.api(actor, '/api/keys/create', { name: 'fixture-key', scopes: ['web:read'] });
    const host = adminAPI('POST', '/api/hosts', { name: 'fixture-host', address: 'example.com' }, asUser(1)).id;
    const identity = adminAPI('POST', '/api/identities', {
      host_id: host,
      username: 'operator',
      key_path: '/fixture/key'
    }).id;
    await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
    const base = 'http://127.0.0.1:' + server.address().port;
    const post = (route, headers, body) =>
      fetch(base + route, {
        method: 'POST',
        headers: { 'content-type': 'application/json', ...headers },
        body: JSON.stringify(body)
      });
    const denied = { identity_id: identity, path: '/fixture-private-path', data: 'fixture-private-data' };
    for (let i = 0; i < 3; i++)
      assert.equal((await post('/api/sftp/download', { authorization: 'Bearer ' + key.token }, denied)).status, 403);
    assert.equal(
      (
        await post('/api/hosts/share', operator, {
          identity_id: identity,
          subject_type: 'user',
          subject_id: 2,
          enabled: true
        })
      ).status,
      403
    );
    assert.equal((await post('/api/sftp/download', { ...operator, 'x-csrf-token': 'invalid' }, denied)).status, 403);
    assert.equal((await post('/api/sftp/download', {}, denied)).status, 401);
    const entries = db.prepare("SELECT actor,target FROM audit WHERE action='web.operation.denied' ORDER BY id").all();
    assert.equal(entries.length, 2);
    assert.equal(entries[0].actor, 'key:' + key.id + ':user:1');
    assert.equal(entries[1].actor, 'user:2');
    assert.equal(JSON.parse(entries[0].target).resource_id, identity);
    assert.equal(JSON.parse(entries[1].target).resource_id, identity);
    assert.ok(!JSON.stringify(entries).includes('fixture-private'));
  } finally {
    if (app) await app.close();
    fs.rmSync(DIR, { recursive: true, force: true });
  }
});
