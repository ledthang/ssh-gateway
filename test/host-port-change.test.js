'use strict';
const test = require('node:test'),
  assert = require('node:assert/strict');
const { asUser } = require('./principal-fixture');
const fs = require('node:fs'),
  os = require('node:os'),
  path = require('node:path'),
  crypto = require('node:crypto');
const { createApplication } = require('../src/application'),
  { loadConfig } = require('../src/config');
const { snapshot } = require('../src/ssh/trust');

test('owned managed host port edit preserves the key and shares but revokes old execution evidence', async t => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'host-port-fixture-'));
  const app = createApplication(loadConfig({ DATA_DIR: dir }));
  t.after(async () => {
    await app.close();
    fs.rmSync(dir, { recursive: true, force: true });
  });
  const { db, server, adminAPI, hash } = app,
    run = (sql, ...args) => db.prepare(sql).run(...args),
    one = (sql, ...args) => db.prepare(sql).get(...args);
  db.exec(
    "UPDATE web_users SET must_change=0 WHERE id=1; INSERT INTO web_users(id,username,kind,role) VALUES(2,'operator','human','operator')"
  );
  function session(id) {
    const token = crypto.randomBytes(32).toString('base64url'),
      csrf = hash('ssh-gateway/csrf/v2:' + token);
    run('INSERT INTO web_sessions VALUES(?,?,?,?)', hash(token), id, hash(csrf), Date.now() + 120000);
    return { cookie: 'sg_session=' + token, 'x-csrf-token': csrf, 'content-type': 'application/json' };
  }
  const owner = session(1),
    other = session(2);
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  const post = (route, data, headers = owner) =>
    fetch('http://127.0.0.1:' + server.address().port + route, { method: 'POST', headers, body: JSON.stringify(data) });
  const h = adminAPI('POST', '/api/hosts', { name: 'example-host', address: 'example.com' }, asUser(1)).id;
  const created = await post('/api/managed-ssh/generate', { host_id: h, username: 'operator' });
  assert.equal(created.status, 200);
  const account = await created.json(),
    i = account.id;
  const keyPath = one('SELECT key_path FROM identities WHERE id=?', i).key_path;
  const pin = path.join(path.dirname(keyPath), 'known_hosts'),
    pub = account.public_key.split(' ').slice(0, 2).join(' ');
  fs.writeFileSync(pin, 'example.com ' + pub + '\n', { mode: 0o600 });
  run("UPDATE managed_ssh SET status='active',verified=? WHERE identity_id=?", Date.now(), i);
  run('UPDATE identities SET enabled=1 WHERE id=?', i);
  run('UPDATE hosts SET enabled=1 WHERE id=?', h);
  run("INSERT INTO web_permissions VALUES(?,'user',1,9)", i);
  const agent = server.auth.api(server.auth.authenticate({ headers: owner }), '/api/keys/create', {
    name: 'fixture',
    scopes: ['mcp:call']
  }).agent_id;
  const lease = adminAPI('POST', '/api/leases', { agent_id: agent, identity_id: i, minutes: 5 });
  run(
    "INSERT INTO jobs(id,agent_id,identity_id,command,status,created,expires,lease_id) VALUES(?,?,?,'uptime','pending',?,?,?)",
    'fixture-job',
    agent,
    i,
    Date.now(),
    lease.expires,
    lease.id
  );
  run(
    'INSERT INTO command_grants(agent_id,identity_id,command_hash,expires,lease_id) VALUES(?,?,?,?,?)',
    agent,
    i,
    hash('uptime'),
    lease.expires,
    lease.id
  );
  const update = { id: h, name: 'example-host', address: 'example.com', folder: '', port: 2223, expected_port: 22 };
  assert.equal((await post('/api/hosts/update', update, other)).status, 403);
  assert.equal((await post('/api/hosts/update', { ...update, address: 'other.example.com' })).status, 409);
  assert.equal((await post('/api/hosts/update', { ...update, expected_port: 21 })).status, 409);
  const reserved = adminAPI(
    'POST',
    '/api/hosts',
    { name: 'reserved-fixture', address: 'example.com', port: 2223 },
    asUser(1)
  ).id;
  assert.equal((await post('/api/hosts/update', update)).status, 409);
  run('UPDATE hosts SET archived=1 WHERE id=?', reserved);
  assert.equal((await post('/api/hosts/update', update)).status, 200);
  assert.equal(one('SELECT port FROM hosts WHERE id=?', h).port, 2223);
  assert.equal(one('SELECT key_path FROM identities WHERE id=?', i).key_path, keyPath);
  assert.equal(one('SELECT verified FROM managed_ssh WHERE identity_id=?', i).verified, 0);
  assert.equal(one('SELECT revoked FROM leases WHERE id=?', lease.id).revoked, 1);
  assert.equal(one('SELECT status FROM jobs WHERE id=?', 'fixture-job').status, 'denied');
  assert.equal(one('SELECT result_revoked FROM jobs WHERE id=?', 'fixture-job').result_revoked, 1);
  assert.equal(one('SELECT count(*) n FROM command_grants WHERE identity_id=?', i).n, 0);
  assert.equal(one('SELECT capabilities FROM web_permissions WHERE identity_id=?', i).capabilities, 9);
  assert.equal(fs.readFileSync(pin, 'utf8'), 'example.com ' + pub + '\n');
  const trust = snapshot(pin, 'example.com', 2223, { managedPort: true });
  try {
    assert.deepEqual(trust.keys, [pub.split(' ')[1]]);
  } finally {
    trust.cleanup();
  }
  assert.equal((await post('/api/hosts/update', { ...update, port: 22, expected_port: 2223 })).status, 200);
  assert.equal(one('SELECT revoked FROM leases WHERE id=?', lease.id).revoked, 1);
  const delegated = adminAPI(
    'POST',
    '/api/hosts',
    { name: 'delegated-fixture', address: 'delegated.example.com' },
    asUser(1)
  ).id;
  run(
    'INSERT INTO enrollment_policy(id,recipient,address,port,username,fingerprint,host_id) VALUES(?,?,?,?,?,?,?)',
    'fixture-enrollment',
    1,
    'delegated.example.com',
    22,
    'operator',
    'SHA256:' + 'A'.repeat(43),
    delegated
  );
  assert.equal(
    (
      await post('/api/hosts/update', {
        ...update,
        id: delegated,
        name: 'delegated-fixture',
        address: 'delegated.example.com'
      })
    ).status,
    409
  );
  const mounted = adminAPI(
    'POST',
    '/api/hosts',
    { name: 'mounted-fixture', address: 'mounted.example.com' },
    asUser(1)
  ).id;
  adminAPI('POST', '/api/identities', { host_id: mounted, username: 'operator', key_path: '/fixture/key' });
  assert.equal(
    (
      await post('/api/hosts/update', {
        ...update,
        id: mounted,
        name: 'mounted-fixture',
        address: 'mounted.example.com'
      })
    ).status,
    409
  );
});
