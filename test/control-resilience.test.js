'use strict';
const test = require('node:test'),
  assert = require('node:assert/strict');
const { asUser } = require('./principal-fixture');
const { reservedControl, isGrowth } = require('../src/http/control');
test('reserved capacity requires authenticated scoped administrator and CSRF', () => {
  let actor = null,
    scope = true,
    csrf = true;
  const auth = {
    authenticate: (_req, touch) => {
      assert.equal(touch, false);
      return actor;
    },
    stillActive: () => true,
    scope: () => scope,
    csrf: () => csrf,
    hasOwnedHost: () => false
  };
  const req = { method: 'POST' };
  assert.equal(reservedControl('/api/auth/login', req, auth), false);
  assert.equal(reservedControl('/api/toggle', req, auth), false);
  actor = { role: 'operator' };
  assert.equal(reservedControl('/api/toggle', req, auth), false);
  actor = { role: 'admin' };
  assert.equal(reservedControl('/api/toggle', req, auth), true);
  scope = false;
  assert.equal(reservedControl('/api/toggle', req, auth), false);
  scope = true;
  csrf = false;
  assert.equal(reservedControl('/api/toggle', req, auth), false);
  assert.equal(isGrowth('/api/toggle', { enabled: false }), false);
  assert.equal(isGrowth('/api/toggle', { enabled: true }), true);
  assert.equal(isGrowth('/api/sftp/upload', {}), true);
  assert.equal(isGrowth('/api/keys/revoke', {}), false);
});

test('audited host mutation rolls back on a synthetic audit write failure', async () => {
  const fs = require('node:fs'),
    os = require('node:os'),
    path = require('node:path');
  const { createApplication } = require('../src/application'),
    { loadConfig } = require('../src/config');
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'control-audit-fixture-'));
  let app;
  try {
    app = createApplication(loadConfig({ DATA_DIR: dir }));
    app.db.exec(
      "CREATE TEMP TRIGGER fail_fixture_audit BEFORE INSERT ON audit WHEN NEW.action='host.create' BEGIN SELECT RAISE(ABORT,'fixture audit failure'); END"
    );
    assert.throws(
      () => app.adminAPI('POST', '/api/hosts', { name: 'example-host', address: 'example.com' }, asUser(1)),
      /fixture audit failure/
    );
    assert.equal(app.db.prepare('SELECT COUNT(*) n FROM hosts').get().n, 0);
  } finally {
    if (app) await app.close();
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('login audit failure rolls back new session and never issues a session cookie', async () => {
  const fs = require('node:fs'),
    os = require('node:os'),
    path = require('node:path');
  const { createApplication } = require('../src/application'),
    { loadConfig } = require('../src/config'),
    { hashPassword } = require('../src/auth/identity');
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'login-audit-fixture-'));
  let app;
  try {
    app = createApplication(loadConfig({ DATA_DIR: dir }));
    const password = 'Synthetic_fixture_password_1234';
    app.db.prepare('UPDATE web_users SET password=?,must_change=0 WHERE id=1').run(hashPassword(password));
    app.db.exec(
      "CREATE TEMP TRIGGER fail_login_audit BEFORE INSERT ON audit WHEN NEW.action='web.login' BEGIN SELECT RAISE(ABORT,'fixture audit failure'); END"
    );
    await new Promise(r => app.server.listen(0, '127.0.0.1', r));
    const url = 'http://127.0.0.1:' + app.server.address().port + '/api/auth/login';
    const login = () =>
      fetch(url, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ username: 'admin', password })
      });
    const failed = await login();
    assert.equal(failed.status, 500);
    assert.equal(failed.headers.get('set-cookie'), null);
    assert.equal(app.db.prepare('SELECT COUNT(*) n FROM web_sessions').get().n, 0);
    app.db.exec('DROP TRIGGER fail_login_audit');
    const ok = await login();
    assert.equal(ok.status, 200);
    assert.ok(ok.headers.get('set-cookie'));
    assert.equal(app.db.prepare('SELECT COUNT(*) n FROM web_sessions').get().n, 1);
  } finally {
    if (app) await app.close();
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('online login rejects excess work, preserves control access and rechecks password after derivation', async () => {
  const fs = require('node:fs'),
    os = require('node:os'),
    path = require('node:path');
  const { createApplication } = require('../src/application'),
    { loadConfig } = require('../src/config'),
    { hashPassword } = require('../src/auth/identity');
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'auth-budget-fixture-'));
  let app;
  try {
    app = createApplication(loadConfig({ DATA_DIR: dir }));
    const { db, server } = app,
      auth = server.auth;
    const password = 'Synthetic_fixture_password_1234',
      replacement = hashPassword('Synthetic_replacement_1234');
    db.prepare('UPDATE web_users SET password=?,must_change=0 WHERE id=1').run(hashPassword(password));
    let cookie;
    await auth.login(
      { headers: {} },
      {
        setHeader(_k, v) {
          cookie = [].concat(v)[0].split(';')[0];
        }
      },
      { username: 'admin', password }
    );
    await new Promise(r => server.listen(0, '127.0.0.1', r));
    const res = {
      setHeader() {
        assert.fail('Stale password must not issue a cookie');
      }
    };
    const login = () => auth.login({ headers: {} }, res, { username: 'admin', password });
    const first = assert.rejects(login(), { status: 401 }),
      second = assert.rejects(login(), { status: 401 });
    await assert.rejects(login(), { status: 429 });
    db.prepare('UPDATE web_users SET password=? WHERE id=1').run(replacement);
    const control = await fetch('http://127.0.0.1:' + server.address().port + '/api/auth/me', { headers: { cookie } });
    assert.equal(control.status, 200);
    await Promise.all([first, second]);
    await assert.rejects(login(), { status: 401 });
  } finally {
    if (app) await app.close();
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('human host enrollment records the creator atomically and refuses API-key enrollment', async () => {
  const fs = require('node:fs'),
    os = require('node:os'),
    path = require('node:path');
  const { createApplication } = require('../src/application'),
    { loadConfig } = require('../src/config'),
    { hashPassword } = require('../src/auth/identity');
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ownership-fixture-'));
  let app;
  try {
    app = createApplication(loadConfig({ DATA_DIR: dir }));
    const { db, server } = app,
      auth = server.auth;
    const password = 'Synthetic_fixture_password_1234';
    db.prepare('UPDATE web_users SET password=?,must_change=0 WHERE id=1').run(hashPassword(password));
    let cookie;
    const login = await auth.login(
      { headers: {} },
      {
        setHeader(_k, v) {
          cookie = [].concat(v)[0].split(';')[0];
        }
      },
      { username: 'admin', password }
    );
    const actor = auth.authenticate({ headers: { cookie } });
    const key = auth.api(actor, '/api/keys/create', { name: 'fixture-host-management', scopes: ['hosts:manage'] });
    const service = auth.api(actor, '/api/users', { username: 'fixture-service', kind: 'service' }).user;
    await new Promise(r => server.listen(0, '127.0.0.1', r));
    const endpoint = 'http://127.0.0.1:' + server.address().port + '/api/hosts';
    const post = (headers, name) =>
      fetch(endpoint, {
        method: 'POST',
        headers: { ...headers, 'content-type': 'application/json' },
        body: JSON.stringify({ name, address: 'example.com', owner_id: service.id })
      });
    const denied = await post({ authorization: 'Bearer ' + key.token }, 'key-fixture');
    assert.equal(denied.status, 403);
    assert.equal(db.prepare('SELECT COUNT(*) n FROM hosts').get().n, 0);
    const created = await post({ cookie, 'x-csrf-token': login.csrf }, 'human-fixture');
    assert.equal(created.status, 200);
    const { id } = await created.json();
    assert.equal(db.prepare('SELECT owner_id FROM host_ownership WHERE host_id=?').get(id).owner_id, actor.id);
    assert.throws(
      () => db.prepare('UPDATE host_ownership SET owner_id=? WHERE host_id=?').run(service.id, id),
      /Invalid host ownership change/
    );
    db.exec(
      "CREATE TEMP TRIGGER fail_owner_audit BEFORE INSERT ON audit WHEN NEW.action='host.owner.assign' BEGIN SELECT RAISE(ABORT,'fixture ownership audit failure'); END"
    );
    const failed = await post({ cookie, 'x-csrf-token': login.csrf }, 'rollback-fixture');
    assert.equal(failed.status, 500);
    assert.equal(db.prepare('SELECT COUNT(*) n FROM hosts').get().n, 1);
    assert.equal(db.prepare('SELECT COUNT(*) n FROM host_ownership').get().n, 1);
  } finally {
    if (app) await app.close();
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('administrator and host owner need an explicit SSH assignment; revocation is account scoped', async () => {
  const fs = require('node:fs'),
    os = require('node:os'),
    path = require('node:path');
  const { createApplication } = require('../src/application'),
    { loadConfig } = require('../src/config'),
    { hashPassword } = require('../src/auth/identity');
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'explicit-access-fixture-'));
  let app;
  try {
    app = createApplication(loadConfig({ DATA_DIR: dir }));
    const { db, server, adminAPI } = app,
      auth = server.auth;
    const password = 'Synthetic_fixture_password_1234';
    db.prepare('UPDATE web_users SET password=?,must_change=0 WHERE id=1').run(hashPassword(password));
    let cookie;
    const login = await auth.login(
      { headers: {} },
      {
        setHeader(_k, v) {
          cookie = [].concat(v)[0].split(';')[0];
        }
      },
      { username: 'admin', password }
    );
    const actor = auth.authenticate({ headers: { cookie } });
    const key = auth.api(actor, '/api/keys/create', {
      name: 'fixture-ssh',
      scopes: ['ssh:connect', 'sftp:read', 'mcp:call']
    });
    const host = adminAPI('POST', '/api/hosts', { name: 'fixture-owned', address: 'example.com' }, asUser(1)).id;
    const identity = adminAPI('POST', '/api/identities', {
      host_id: host,
      username: 'operator',
      key_path: '/fixture/key'
    }).id;
    const other = adminAPI('POST', '/api/identities', {
      host_id: host,
      username: 'other',
      key_path: '/fixture/key'
    }).id;
    for (const [type, id] of [
      ['host', host],
      ['identity', identity],
      ['identity', other]
    ])
      adminAPI('POST', '/api/toggle', { type, id, enabled: true });
    await new Promise(r => server.listen(0, '127.0.0.1', r));
    const base = 'http://127.0.0.1:' + server.address().port;
    const sessionHeaders = { cookie, 'x-csrf-token': login.csrf },
      keyHeaders = { authorization: 'Bearer ' + key.token };
    const post = (route, headers, body) =>
      fetch(base + route, {
        method: 'POST',
        headers: { ...headers, 'content-type': 'application/json' },
        body: JSON.stringify(body)
      });
    for (const headers of [sessionHeaders, keyHeaders]) {
      assert.equal((await post('/api/terminal/ticket', headers, { identity_id: identity })).status, 403);
      assert.equal((await post('/api/sftp/list', headers, { identity_id: identity, path: '.' })).status, 403);
      assert.equal((await post('/api/console/execute', headers, { identity_id: identity, command: 'id' })).status, 403);
    }
    assert.equal(app.allowed(key.agent_id, identity), null);
    const grant = (id, enabled) =>
      auth.api(actor, '/api/users/grant', { identity_id: id, subject_type: 'user', subject_id: actor.id, enabled });
    grant(identity, true);
    grant(other, true);
    const group = auth.api(actor, '/api/groups', { name: 'fixture-overlap' });
    auth.api(actor, '/api/groups/member', { user_id: actor.id, group_id: group.id, enabled: true });
    auth.api(actor, '/api/users/grant', {
      identity_id: identity,
      subject_type: 'group',
      subject_id: group.id,
      enabled: true
    });
    const ticket = await post('/api/terminal/ticket', sessionHeaders, { identity_id: identity });
    assert.equal(ticket.status, 200);
    assert.ok(app.allowed(key.agent_id, identity));
    grant(identity, false);
    assert.equal(auth.canIdentity(actor, identity), true);
    // Previously delivered output must not revive after loss and regrant.
    db.prepare(
      "INSERT INTO console_jobs(id,identity_id,status,created,owner_id,credential_source,credential_ref,stdout) VALUES(?,?,'completed',?,?,'session',?,'fixture')"
    ).run('fixture-result', identity, Date.now(), actor.id, actor.sessionHash);
    auth.api(actor, '/api/groups/member', { user_id: actor.id, group_id: group.id, enabled: false });
    assert.equal(auth.canIdentity(actor, identity), false);
    assert.equal(auth.canIdentity(actor, other), true);
    assert.equal(app.allowed(key.agent_id, identity), null);
    assert.equal((await post('/api/terminal/ticket', sessionHeaders, { identity_id: identity })).status, 403);
    assert.equal((await post('/api/terminal/ticket', sessionHeaders, { identity_id: other })).status, 200);
    grant(identity, true);
    const result = db.prepare('SELECT stdout,result_revoked FROM console_jobs WHERE id=?').get('fixture-result');
    assert.equal(result.stdout, null);
    assert.equal(result.result_revoked, 1);
  } finally {
    if (app) await app.close();
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('SSH capabilities are independent and overlapping grants preserve only effective permissions', async () => {
  const fs = require('node:fs'),
    os = require('node:os'),
    path = require('node:path');
  const { createApplication } = require('../src/application'),
    { loadConfig } = require('../src/config'),
    { hashPassword } = require('../src/auth/identity');
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'capability-fixture-'));
  let app;
  try {
    app = createApplication(loadConfig({ DATA_DIR: dir }));
    const { db, server, adminAPI } = app,
      auth = server.auth;
    const password = 'Synthetic_fixture_password_1234';
    db.prepare('UPDATE web_users SET password=?,must_change=0 WHERE id=1').run(hashPassword(password));
    let cookie;
    await auth.login(
      { headers: {} },
      {
        setHeader(_k, v) {
          cookie = [].concat(v)[0].split(';')[0];
        }
      },
      { username: 'admin', password }
    );
    const actor = auth.authenticate({ headers: { cookie } });
    const key = auth.api(actor, '/api/keys/create', {
      name: 'fixture-capabilities',
      scopes: ['ssh:connect', 'sftp:read', 'sftp:write', 'mcp:call']
    });
    const keyActor = auth.authenticate({ headers: { authorization: 'Bearer ' + key.token } });
    const host = adminAPI('POST', '/api/hosts', { name: 'fixture-capability', address: 'example.com' }, asUser(1)).id;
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
    const grant = capabilities =>
      auth.api(actor, '/api/users/grant', {
        identity_id: identity,
        subject_type: 'user',
        subject_id: actor.id,
        enabled: true,
        capabilities
      });
    grant(['sftp:read']);
    assert.equal(auth.canIdentity(keyActor, identity, 'ssh:connect'), false);
    assert.equal(auth.canIdentity(keyActor, identity, 'sftp:read'), true);
    assert.equal(auth.canIdentity(keyActor, identity, 'sftp:write'), false);
    assert.equal(app.allowed(key.agent_id, identity), null);
    assert.throws(() => grant(['unknown']), { status: 400 });
    assert.throws(() => grant([]), { status: 400 });
    const group = auth.api(actor, '/api/groups', { name: 'fixture-capability-group' });
    auth.api(actor, '/api/groups/member', { user_id: actor.id, group_id: group.id, enabled: true });
    auth.api(actor, '/api/users/grant', {
      identity_id: identity,
      subject_type: 'group',
      subject_id: group.id,
      enabled: true,
      capabilities: ['ssh:connect']
    });
    grant(['sftp:read', 'mcp:call']);
    assert.equal(auth.canIdentity(keyActor, identity, 'ssh:connect'), true);
    assert.ok(app.allowed(key.agent_id, identity));
    const lease = adminAPI('POST', '/api/leases', { agent_id: key.agent_id, identity_id: identity, minutes: 5 });
    grant(['sftp:read']);
    assert.equal(app.allowed(key.agent_id, identity), null);
    assert.equal(db.prepare('SELECT revoked FROM leases WHERE id=?').get(lease.id).revoked, 1);
    assert.equal(auth.canIdentity(keyActor, identity, 'ssh:connect'), true);
    auth.api(actor, '/api/groups/member', { user_id: actor.id, group_id: group.id, enabled: false });
    assert.equal(auth.canIdentity(keyActor, identity, 'ssh:connect'), false);
    assert.equal(auth.canIdentity(keyActor, identity, 'sftp:read'), true);
    assert.equal(auth.visibleIdentity(keyActor, identity), true);
    await new Promise(r => server.listen(0, '127.0.0.1', r));
    const post = (route, body) =>
      fetch('http://127.0.0.1:' + server.address().port + route, {
        method: 'POST',
        headers: { authorization: 'Bearer ' + key.token, 'content-type': 'application/json' },
        body: JSON.stringify(body)
      });
    assert.equal((await post('/api/terminal/ticket', { identity_id: identity })).status, 403);
    assert.equal((await post('/api/sftp/mkdir', { identity_id: identity, path: '/fixture' })).status, 403);
  } finally {
    if (app) await app.close();
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('pre-capability database cannot resurrect old leases, approvals or results on regrant', async () => {
  const fs = require('node:fs'),
    os = require('node:os'),
    path = require('node:path');
  const { createApplication } = require('../src/application'),
    { loadConfig } = require('../src/config');
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'capability-reset-fixture-'));
  let app;
  try {
    app = createApplication(loadConfig({ DATA_DIR: dir }));
    let { db, server, adminAPI } = app;
    db.prepare('UPDATE web_users SET must_change=0 WHERE id=1').run();
    const cookie = require('node:crypto').randomBytes(32).toString('base64url');
    db.prepare('INSERT INTO web_sessions(hash,user_id,csrf,expires) VALUES(?,?,?,?)').run(
      require('node:crypto').createHash('sha256').update(cookie).digest('hex'),
      1,
      'fixture',
      Date.now() + 3600000
    );
    const admin = server.auth.authenticate({ headers: { cookie: 'sg_session=' + cookie } });
    assert.ok(admin);
    const key = server.auth.api(admin, '/api/keys/create', { name: 'fixture-old-mcp', scopes: ['mcp:call'] });
    const h = adminAPI('POST', '/api/hosts', { name: 'fixture-old-host', address: 'example.com' }).id;
    const i = adminAPI('POST', '/api/identities', { host_id: h, username: 'operator', key_path: '/fixture/key' }).id;
    const j = adminAPI('POST', '/api/identities', { host_id: h, username: 'other', key_path: '/fixture/key' }).id;
    for (const [type, id] of [
      ['host', h],
      ['identity', i],
      ['identity', j]
    ])
      adminAPI('POST', '/api/toggle', { type, id, enabled: true });
    const grant = id =>
      server.auth.api(admin, '/api/users/grant', {
        identity_id: id,
        subject_type: 'user',
        subject_id: 1,
        enabled: true,
        capabilities: ['mcp:call']
      });
    grant(i);
    grant(j);
    const lease = adminAPI('POST', '/api/leases', { agent_id: key.agent_id, identity_id: i, minutes: 30 });
    adminAPI('POST', '/api/grants', { agent_id: key.agent_id, identity_id: j, mode: 'standing' }, asUser(1));
    db.prepare('INSERT INTO command_grants(agent_id,identity_id,command_hash,expires,lease_id) VALUES(?,?,?,?,?)').run(
      key.agent_id,
      i,
      require('node:crypto').createHash('sha256').update('uptime').digest('hex'),
      lease.expires,
      lease.id
    );
    db.prepare(
      "INSERT INTO jobs(id,agent_id,identity_id,command,status,created,expires,lease_id,stdout) VALUES(?,?,?,?,'completed',?,?,?,'fixture')"
    ).run('fixture-old-result', key.agent_id, i, 'uptime', Date.now(), lease.expires, lease.id);
    db.prepare(
      "INSERT INTO jobs(id,agent_id,identity_id,command,status,created,expires,lease_id) VALUES(?,?,?,?,'pending',?,?,?)"
    ).run('fixture-old-pending', key.agent_id, i, 'uptime', Date.now(), lease.expires, lease.id);
    assert.ok(db.prepare("SELECT 1 FROM gateway_meta WHERE name='account-access-v1'").get());
    // A pre-capability database also predates schema versioning.
    db.exec('ALTER TABLE web_permissions DROP COLUMN capabilities; PRAGMA user_version=0');
    await app.close();
    app = null;
    app = createApplication(loadConfig({ DATA_DIR: dir }));
    ({ db, server, adminAPI } = app);
    assert.equal(app.allowed(key.agent_id, i), null);
    assert.equal(db.prepare('SELECT revoked FROM leases WHERE id=?').get(lease.id).revoked, 1);
    assert.equal(db.prepare('SELECT COUNT(*) n FROM command_grants').get().n, 0);
    assert.equal(
      db.prepare('SELECT mode FROM grants WHERE agent_id=? AND identity_id=?').get(key.agent_id, j).mode,
      'denied'
    );
    assert.equal(db.prepare('SELECT status FROM jobs WHERE id=?').get('fixture-old-pending').status, 'denied');
    grant(i);
    grant(j);
    assert.equal(app.allowed(key.agent_id, j), null);
    const job = db.prepare('SELECT result_revoked FROM jobs WHERE id=?').get('fixture-old-result');
    assert.equal(job.result_revoked, 1);
    assert.equal(db.prepare('SELECT revoked FROM leases WHERE id=?').get(lease.id).revoked, 1);
  } finally {
    if (app) await app.close();
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('host owner only may share, read settings and manage credentials; admin suspension is independent', async () => {
  const fs = require('node:fs'),
    os = require('node:os'),
    path = require('node:path');
  const { createApplication } = require('../src/application'),
    { loadConfig } = require('../src/config'),
    { hashPassword } = require('../src/auth/identity');
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'owner-boundary-fixture-'));
  let app;
  try {
    app = createApplication(loadConfig({ DATA_DIR: dir }));
    const { db, server, adminAPI } = app,
      auth = server.auth;
    const password = 'Synthetic_fixture_password_1234',
      hash = hashPassword(password);
    db.prepare('UPDATE web_users SET password=?,must_change=0 WHERE id=1').run(hash);
    const create = db.prepare(
      "INSERT INTO web_users(username,password,kind,role,must_change) VALUES(?,?,'human','operator',0)"
    );
    const owner = Number(create.run('fixture-owner', hash).lastInsertRowid),
      shared = Number(create.run('fixture-shared', hash).lastInsertRowid);
    const login = async username => {
      let cookie;
      const result = await auth.login(
        { headers: {} },
        {
          setHeader(_k, v) {
            cookie = [].concat(v)[0].split(';')[0];
          }
        },
        { username, password }
      );
      return { cookie, 'x-csrf-token': result.csrf };
    };
    const adminHeaders = await login('admin'),
      ownerHeaders = await login('fixture-owner'),
      sharedHeaders = await login('fixture-shared');
    const adminActor = auth.authenticate({ headers: adminHeaders });
    const key = auth.api(adminActor, '/api/keys/create', {
      name: 'fixture-manager',
      scopes: ['hosts:manage', 'users:manage']
    });
    const h = adminAPI('POST', '/api/hosts', { name: 'owned-fixture', address: 'example.com' }, asUser(owner)).id;
    const other = adminAPI('POST', '/api/hosts', { name: 'admin-fixture', address: 'other.example.com' }, asUser(1)).id;
    const id = adminAPI('POST', '/api/identities', { host_id: h, username: 'operator', key_path: '/fixture/key' }).id;
    const root = adminAPI('POST', '/api/identities', { host_id: h, username: 'root', key_path: '/fixture/key' }).id;
    const otherId = adminAPI('POST', '/api/identities', {
      host_id: other,
      username: 'operator',
      key_path: '/fixture/key'
    }).id;
    await new Promise(r => server.listen(0, '127.0.0.1', r));
    const base = 'http://127.0.0.1:' + server.address().port;
    const post = (route, headers, body) =>
      fetch(base + route, {
        method: 'POST',
        headers: { ...headers, 'content-type': 'application/json' },
        body: JSON.stringify(body)
      });
    const grant = {
      identity_id: id,
      subject_type: 'user',
      subject_id: shared,
      enabled: true,
      capabilities: ['ssh:connect']
    };
    for (const headers of [adminHeaders, sharedHeaders, { authorization: 'Bearer ' + key.token }]) {
      assert.equal((await post('/api/users/grant', headers, grant)).status, 403);
      assert.equal(
        (await post('/api/managed-ssh/generate', headers, { host_id: h, username: 'fixture-new' })).status,
        403
      );
      assert.equal((await fetch(base + '/api/hosts/settings?host_id=' + h, { headers })).status, 403);
    }
    assert.equal((await post('/api/hosts/share', ownerHeaders, { ...grant, identity_id: otherId })).status, 403);
    assert.equal((await post('/api/hosts/share', ownerHeaders, { ...grant, identity_id: root })).status, 403);
    assert.equal((await post('/api/hosts/share', ownerHeaders, grant)).status, 200);
    assert.equal(auth.hasIdentityPermission(shared, id, 'ssh:connect'), true);
    assert.equal(auth.hasIdentityPermission(owner, id, 'ssh:connect'), false);
    assert.equal(
      (await post('/api/groups/member', ownerHeaders, { group_id: 1, user_id: shared, enabled: true })).status,
      403
    );
    const settings = await (await fetch(base + '/api/hosts/settings?host_id=' + h, { headers: ownerHeaders })).json();
    assert.equal(settings.host.owner_id, owner);
    assert.equal(
      settings.identities.some(i => i.id === otherId),
      false
    );
    assert.equal(settings.grants.length, 1);
    assert.equal(
      (
        await post('/api/hosts/update', adminHeaders, {
          id: h,
          name: 'changed',
          address: 'example.com',
          port: 22,
          folder: ''
        })
      ).status,
      403
    );
    assert.equal(
      (
        await post('/api/hosts/update', ownerHeaders, {
          id: h,
          name: 'changed',
          address: 'other.example.com',
          port: 22,
          folder: ''
        })
      ).status,
      409
    );
    assert.equal(
      (
        await post('/api/hosts/update', ownerHeaders, {
          id: h,
          name: 'changed',
          address: 'example.com',
          port: 22,
          folder: ''
        })
      ).status,
      200
    );
    const organize = { id: h, folder: 'fixture-shared-folder', favorite: true };
    for (const headers of [adminHeaders, sharedHeaders, { authorization: 'Bearer ' + key.token }])
      assert.equal((await post('/api/hosts/organize', headers, organize)).status, 403);
    assert.equal((await post('/api/hosts/organize', ownerHeaders, organize)).status, 200);
    assert.equal(
      (await post('/api/hosts/group-rename', adminHeaders, { from: organize.folder, to: 'fixture-other-folder' }))
        .status,
      403
    );
    assert.equal((await post('/api/hosts/organize', adminHeaders, { ...organize, id: other })).status, 200);
    assert.equal(
      (await post('/api/hosts/group-rename', ownerHeaders, { from: organize.folder, to: 'fixture-other-folder' }))
        .status,
      403
    );
    assert.equal(db.prepare('SELECT COUNT(*) n FROM hosts WHERE folder=?').get(organize.folder).n, 2);
    assert.equal(
      (await post('/api/hosts/organize', adminHeaders, { ...organize, id: other, folder: 'fixture-admin-folder' }))
        .status,
      200
    );
    assert.equal(
      (await post('/api/hosts/group-rename', ownerHeaders, { from: organize.folder, to: 'fixture-other-folder' }))
        .status,
      200
    );
    assert.equal(db.prepare('SELECT folder FROM hosts WHERE id=?').get(h).folder, 'fixture-other-folder');
    assert.equal((await post('/api/toggle', adminHeaders, { type: 'host', id: h, enabled: false })).status, 200);
    assert.equal((await post('/api/toggle', ownerHeaders, { type: 'host', id: h, enabled: true })).status, 403);
    assert.equal((await post('/api/toggle', ownerHeaders, { type: 'identity', id, enabled: true })).status, 403);
    assert.equal(db.prepare('SELECT suspended FROM hosts WHERE id=?').get(h).suspended, 1);
    assert.equal((await post('/api/hosts/share', ownerHeaders, { ...grant, enabled: false })).status, 200);
    assert.equal(auth.hasIdentityPermission(shared, id), false);
  } finally {
    if (app) await app.close();
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('ownership transfer resets host authority and execution evidence without affecting other hosts', async () => {
  const fs = require('node:fs'),
    os = require('node:os'),
    path = require('node:path');
  const { createApplication } = require('../src/application'),
    { loadConfig } = require('../src/config'),
    { hashPassword } = require('../src/auth/identity');
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'owner-transfer-fixture-'));
  let app;
  try {
    app = createApplication(loadConfig({ DATA_DIR: dir }));
    const { db, server, adminAPI } = app,
      auth = server.auth;
    const password = 'Synthetic_transfer_fixture_password_1234',
      hash = hashPassword(password);
    db.prepare('UPDATE web_users SET password=?,must_change=0 WHERE id=1').run(hash);
    const create = db.prepare(
      "INSERT INTO web_users(username,password,kind,role,must_change) VALUES(?,?,'human','operator',0)"
    );
    const old = Number(create.run('fixture-old-owner', hash).lastInsertRowid),
      next = Number(create.run('fixture-next-owner', hash).lastInsertRowid);
    const login = async username => {
      let cookie;
      const result = await auth.login(
        { headers: {} },
        {
          setHeader(_k, v) {
            cookie = [].concat(v)[0].split(';')[0];
          }
        },
        { username, password }
      );
      return { cookie, 'x-csrf-token': result.csrf };
    };
    const adminHeaders = await login('admin'),
      oldHeaders = await login('fixture-old-owner'),
      nextHeaders = await login('fixture-next-owner');
    const admin = auth.authenticate({ headers: adminHeaders });
    const key = auth.api(admin, '/api/keys/create', {
      name: 'fixture-transfer-agent',
      scopes: ['mcp:call', 'ssh:connect', 'hosts:manage']
    });
    const svc = auth.api(admin, '/api/users', { username: 'fixture-service', kind: 'service' }).user.id;
    const h = adminAPI('POST', '/api/hosts', { name: 'fixture-transfer-host', address: 'example.com' }, asUser(old)).id;
    const other = adminAPI(
      'POST',
      '/api/hosts',
      { name: 'fixture-other-host', address: 'other.example.com' },
      asUser(1)
    ).id;
    const i = adminAPI('POST', '/api/identities', { host_id: h, username: 'operator', key_path: '/fixture/key' }).id;
    const j = adminAPI('POST', '/api/identities', {
      host_id: other,
      username: 'operator',
      key_path: '/fixture/key'
    }).id;
    for (const [type, id] of [
      ['host', h],
      ['host', other],
      ['identity', i],
      ['identity', j]
    ])
      adminAPI('POST', '/api/toggle', { type, id, enabled: true });
    for (const id of [i, j])
      auth.api(admin, '/api/users/grant', {
        identity_id: id,
        subject_type: 'user',
        subject_id: 1,
        enabled: true,
        capabilities: ['mcp:call', 'ssh:connect']
      });
    auth.api(admin, '/api/users/grant', {
      identity_id: i,
      subject_type: 'user',
      subject_id: old,
      enabled: true,
      capabilities: ['ssh:connect']
    });
    const lease = adminAPI('POST', '/api/leases', { agent_id: key.agent_id, identity_id: i, minutes: 10 });
    const otherLease = adminAPI('POST', '/api/leases', { agent_id: key.agent_id, identity_id: j, minutes: 10 });
    db.prepare('INSERT INTO command_grants(agent_id,identity_id,command_hash,expires,lease_id) VALUES(?,?,?,?,?)').run(
      key.agent_id,
      i,
      app.hash('uptime'),
      lease.expires,
      lease.id
    );
    db.prepare(
      "INSERT INTO jobs(id,agent_id,identity_id,command,status,created,expires,lease_id) VALUES(?,?,?,?,'pending',?,?,?)"
    ).run('fixture-transfer-job', key.agent_id, i, 'uptime', Date.now(), lease.expires, lease.id);
    db.prepare(
      "INSERT INTO jobs(id,agent_id,identity_id,command,status,created,expires,lease_id,stdout) VALUES(?,?,?,?,'completed',?,?,?,'fixture')"
    ).run('fixture-transfer-result', key.agent_id, i, 'uptime', Date.now(), lease.expires, lease.id);
    await new Promise(r => server.listen(0, '127.0.0.1', r));
    const base = 'http://127.0.0.1:' + server.address().port;
    const post = (route, headers, body) =>
      fetch(base + route, {
        method: 'POST',
        headers: { ...headers, 'content-type': 'application/json' },
        body: JSON.stringify(body)
      });
    const revision = id => db.prepare('SELECT ownership_revision FROM hosts WHERE id=?').get(id).ownership_revision;
    const initial = revision(h),
      otherRevision = revision(other);
    const inventory = await fetch(base + '/api/state', { headers: adminHeaders });
    assert.equal(inventory.status, 200);
    assert.equal((await inventory.json()).hosts.find(host => host.id === h).ownership_revision, initial);
    const transfer = {
      host_id: h,
      owner_id: next,
      expected_owner_id: old,
      expected_ownership_revision: initial,
      confirm: true
    };
    assert.equal(
      (await post('/api/hosts/transfer', adminHeaders, { ...transfer, expected_ownership_revision: undefined })).status,
      400
    );
    for (const headers of [oldHeaders, nextHeaders, { authorization: 'Bearer ' + key.token }])
      assert.equal((await post('/api/hosts/transfer', headers, transfer)).status, 403);
    assert.equal((await post('/api/hosts/transfer', adminHeaders, { ...transfer, owner_id: svc })).status, 403);
    assert.equal(
      (await post('/api/hosts/transfer', adminHeaders, { ...transfer, expected_owner_id: null })).status,
      409
    );
    assert.equal((await post('/api/hosts/transfer', adminHeaders, { ...transfer, confirm: false })).status, 400);
    // A failed audit write rolls back SQL authority and evidence changes.
    db.exec(
      "CREATE TRIGGER fixture_transfer_audit_failure BEFORE INSERT ON audit WHEN NEW.action='host.owner.transfer' BEGIN SELECT RAISE(ABORT,'fixture audit failure'); END"
    );
    assert.equal((await post('/api/hosts/transfer', adminHeaders, transfer)).status, 500);
    assert.equal(db.prepare('SELECT owner_id FROM host_ownership WHERE host_id=?').get(h).owner_id, old);
    assert.equal(revision(h), initial);
    assert.equal(db.prepare('SELECT revoked FROM leases WHERE id=?').get(lease.id).revoked, 0);
    assert.equal(auth.hasIdentityPermission(old, i, 'ssh:connect'), true);
    db.exec('DROP TRIGGER fixture_transfer_audit_failure');
    assert.equal((await post('/api/hosts/transfer', adminHeaders, transfer)).status, 200);
    assert.equal((await post('/api/hosts/transfer', adminHeaders, transfer)).status, 409);
    assert.equal(db.prepare('SELECT owner_id FROM host_ownership WHERE host_id=?').get(h).owner_id, next);
    assert.equal(db.prepare('SELECT revoked FROM leases WHERE id=?').get(lease.id).revoked, 1);
    assert.equal(db.prepare('SELECT revoked FROM leases WHERE id=?').get(otherLease.id).revoked, 0);
    assert.equal(db.prepare('SELECT COUNT(*) n FROM command_grants WHERE identity_id=?').get(i).n, 0);
    assert.equal(db.prepare('SELECT status FROM jobs WHERE id=?').get('fixture-transfer-job').status, 'denied');
    assert.equal(
      db.prepare('SELECT result_revoked FROM jobs WHERE id=?').get('fixture-transfer-result').result_revoked,
      1
    );
    assert.equal(auth.hasIdentityPermission(old, i), false);
    assert.equal(auth.hasIdentityPermission(next, i), false);
    assert.equal(auth.hasIdentityPermission(1, i), false);
    assert.equal(auth.hasIdentityPermission(1, j), true);
    assert.equal((await fetch(base + '/api/hosts/settings?host_id=' + h, { headers: oldHeaders })).status, 403);
    assert.equal((await fetch(base + '/api/hosts/settings?host_id=' + h, { headers: nextHeaders })).status, 200);
    assert.equal((await post('/api/terminal/ticket', nextHeaders, { identity_id: i })).status, 403);
    assert.equal(
      (
        await post('/api/hosts/share', nextHeaders, {
          identity_id: i,
          subject_type: 'user',
          subject_id: 1,
          enabled: true,
          capabilities: ['mcp:call']
        })
      ).status,
      200
    );
    assert.equal(revision(h), initial + 1);
    // A -> B -> A must invalidate the original confirmation even if the
    // owner ID matches again. Ordinary metadata writes leave it unchanged.
    const back = {
      host_id: h,
      owner_id: old,
      expected_owner_id: next,
      expected_ownership_revision: revision(h),
      confirm: true
    };
    assert.equal((await post('/api/hosts/transfer', adminHeaders, back)).status, 200);
    assert.equal(revision(h), initial + 2);
    assert.equal((await post('/api/hosts/transfer', adminHeaders, transfer)).status, 409);
    assert.equal(db.prepare('SELECT owner_id FROM host_ownership WHERE host_id=?').get(h).owner_id, old);
    db.prepare('UPDATE hosts SET name=? WHERE id=?').run('fixture-renamed', h);
    assert.equal(revision(h), initial + 2);
    assert.equal(revision(other), otherRevision);
    const fresh = await post('/api/hosts/transfer', adminHeaders, {
      ...transfer,
      expected_ownership_revision: revision(h)
    });
    assert.equal(fresh.status, 200);
    assert.equal((await fresh.json()).ownership_revision, initial + 3);
    assert.equal(db.prepare('SELECT revoked FROM leases WHERE id=?').get(lease.id).revoked, 1);
    assert.equal(
      db.prepare('SELECT result_revoked FROM jobs WHERE id=?').get('fixture-transfer-result').result_revoked,
      1
    );
  } finally {
    if (app) await app.close();
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('workspace inventory exposes owned and explicitly shared hosts without global history or credential data', async () => {
  const fs = require('node:fs'),
    os = require('node:os'),
    path = require('node:path');
  const { createApplication } = require('../src/application'),
    { loadConfig } = require('../src/config'),
    { hashPassword } = require('../src/auth/identity');
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'workspace-scope-fixture-'));
  let app;
  try {
    app = createApplication(loadConfig({ DATA_DIR: dir }));
    const { db, server, adminAPI } = app,
      auth = server.auth;
    const password = 'Synthetic_inventory_fixture_password_1234',
      hash = hashPassword(password);
    db.prepare('UPDATE web_users SET password=?,must_change=0 WHERE id=1').run(hash);
    const create = db.prepare(
      "INSERT INTO web_users(username,password,kind,role,must_change) VALUES(?,?,'human','operator',0)"
    );
    const owner = Number(create.run('fixture-inventory-owner', hash).lastInsertRowid),
      shared = Number(create.run('fixture-inventory-shared', hash).lastInsertRowid);
    const login = async username => {
      let cookie;
      const result = await auth.login(
        { headers: {} },
        {
          setHeader(_k, v) {
            cookie = [].concat(v)[0].split(';')[0];
          }
        },
        { username, password }
      );
      return { cookie, 'x-csrf-token': result.csrf };
    };
    const adminHeaders = await login('admin'),
      ownerHeaders = await login('fixture-inventory-owner'),
      sharedHeaders = await login('fixture-inventory-shared');
    const admin = auth.authenticate({ headers: adminHeaders });
    const key = auth.api(admin, '/api/keys/create', {
      name: 'fixture-inventory-key',
      scopes: ['web:read', 'sftp:read', 'hosts:manage', 'agents:manage']
    });
    const h = adminAPI('POST', '/api/hosts', { name: 'fixture-owned', address: 'example.com' }, asUser(owner)).id;
    const draft = adminAPI(
      'POST',
      '/api/hosts',
      { name: 'fixture-draft', address: 'draft.example.com' },
      asUser(owner)
    ).id;
    const other = adminAPI('POST', '/api/hosts', { name: 'fixture-other', address: 'other.example.com' }, asUser(1)).id;
    const i = adminAPI('POST', '/api/identities', { host_id: h, username: 'operator', key_path: '/fixture/key' }).id;
    const hidden = adminAPI('POST', '/api/identities', { host_id: h, username: 'hidden', key_path: '/fixture/key' }).id;
    const j = adminAPI('POST', '/api/identities', {
      host_id: other,
      username: 'operator',
      key_path: '/fixture/key'
    }).id;
    const grant = (uid, id, capabilities) =>
      auth.api(admin, '/api/users/grant', {
        identity_id: id,
        subject_type: 'user',
        subject_id: uid,
        enabled: true,
        capabilities
      });
    grant(shared, i, ['ssh:connect']);
    grant(1, i, ['sftp:read', 'ssh:connect']);
    await new Promise(r => server.listen(0, '127.0.0.1', r));
    const base = 'http://127.0.0.1:' + server.address().port;
    const state = async (headers, route = '/api/workspace/state') => {
      const res = await fetch(base + route, { headers });
      assert.equal(res.status, 200);
      const result = await res.json();
      for (const field of ['agents', 'grants', 'leases', 'jobs', 'audit', 'managed_ssh'])
        assert.deepEqual(result[field], [], field);
      assert.equal(result.storage, undefined);
      return result;
    };
    const o = await state(ownerHeaders);
    assert.deepEqual(
      o.hosts.map(x => x.id).sort((a, b) => a - b),
      [h, draft].sort((a, b) => a - b)
    );
    assert.ok(o.hosts.every(x => x.can_manage));
    assert.ok(o.identities.every(x => x.can_manage && x.capabilities.length === 0));
    assert.deepEqual(
      o.identities.map(x => x.id).sort((a, b) => a - b),
      [i, hidden].sort((a, b) => a - b)
    );
    const v = await state(sharedHeaders);
    assert.deepEqual(
      v.hosts.map(x => x.id),
      [h]
    );
    assert.equal(v.hosts[0].can_manage, false);
    assert.deepEqual(
      v.identities.map(x => x.id),
      [i]
    );
    assert.deepEqual(v.identities[0].capabilities, ['ssh:connect']);
    assert.equal(v.identities[0].key_path, undefined);
    const a = await state(adminHeaders);
    assert.deepEqual(
      a.hosts.map(x => x.id).sort((a, b) => a - b),
      [h, other].sort((a, b) => a - b)
    );
    assert.equal(
      a.identities.some(x => x.id === hidden),
      false
    );
    assert.deepEqual(a.identities.find(x => x.id === j).capabilities, []);
    const k = await state({ authorization: 'Bearer ' + key.token }, '/api/state');
    assert.deepEqual(
      k.hosts.map(x => x.id),
      [h]
    );
    assert.equal(k.hosts[0].can_manage, false);
    assert.deepEqual(k.identities[0].capabilities, ['sftp:read']);
    assert.equal(k.identities[0].can_manage, false);
    auth.api(admin, '/api/users/grant', { identity_id: i, subject_type: 'user', subject_id: shared, enabled: false });
    assert.deepEqual((await state(sharedHeaders)).hosts, []);
  } finally {
    if (app) await app.close();
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test(
  'owner control survives ordinary HTTP saturation without consuming the final admin reserve',
  { timeout: 20000 },
  async () => {
    const fs = require('node:fs'),
      os = require('node:os'),
      path = require('node:path'),
      http = require('node:http'),
      crypto = require('node:crypto');
    const { createApplication } = require('../src/application'),
      { loadConfig } = require('../src/config');
    const DIR = fs.mkdtempSync(path.join(os.tmpdir(), 'owner-control-fixture-'));
    const held = [];
    let app;
    try {
      app = createApplication(loadConfig({ DATA_DIR: DIR }));
      const { server, db, adminAPI } = app;
      db.exec(
        "UPDATE web_users SET must_change=0 WHERE id=1; INSERT INTO web_users(username,kind,role,must_change) VALUES('fixture-owner','human','operator',0),('fixture-other','human','operator',0)"
      );
      const digest = value => crypto.createHash('sha256').update(value).digest('hex');
      const session = id => {
        const token = crypto.randomBytes(32).toString('base64url'),
          csrf = digest('ssh-gateway/csrf/v2:' + token);
        db.prepare('INSERT INTO web_sessions VALUES(?,?,?,?)').run(digest(token), id, digest(csrf), Date.now() + 60000);
        return { cookie: 'sg_session=' + token, 'x-csrf-token': csrf, 'content-type': 'application/json' };
      };
      const admin = session(1),
        owner = session(2),
        other = session(3);
      const host = adminAPI('POST', '/api/hosts', { name: 'owner-fixture', address: 'example.com' }, asUser(2)).id;
      const identity = adminAPI('POST', '/api/identities', {
        host_id: host,
        username: 'operator',
        key_path: '/fixture/key'
      }).id;
      const foreignHost = adminAPI(
        'POST',
        '/api/hosts',
        { name: 'foreign-fixture', address: 'other.example.com' },
        asUser(1)
      ).id;
      const foreign = adminAPI('POST', '/api/identities', {
        host_id: foreignHost,
        username: 'operator',
        key_path: '/fixture/key'
      }).id;
      const grant = {
        identity_id: identity,
        subject_type: 'user',
        subject_id: 3,
        enabled: true,
        capabilities: ['ssh:connect']
      };
      await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
      const base = 'http://127.0.0.1:' + server.address().port;
      const post = (route, headers, body) =>
        fetch(base + route, { method: 'POST', headers, body: JSON.stringify(body) });
      assert.equal((await post('/api/hosts/share', owner, grant)).status, 200);
      // Hold incomplete, bounded request bodies until the real listener reaches its ceiling.
      async function saturate(count, route, headers = {}) {
        let seen = 0,
          listener;
        const observed = new Promise(resolve => {
          listener = req => {
            if (req.headers['x-fixture-hold'] === 'yes' && ++seen === count) resolve();
          };
          server.on('request', listener);
        });
        try {
          for (let i = 0; i < count; i++) {
            const req = http.request(
              base + route,
              {
                method: 'POST',
                agent: false,
                headers: {
                  ...headers,
                  'content-type': 'application/json',
                  'content-length': 2,
                  'x-fixture-hold': 'yes'
                }
              },
              res => res.resume()
            );
            req.on('error', () => {});
            held.push(req);
            req.write('{');
          }
          await observed;
        } finally {
          server.off('request', listener);
        }
      }
      await saturate(24, '/api/auth/login');
      assert.equal((await fetch(base + '/api/workspace/state', { headers: other })).status, 429);
      assert.equal((await fetch(base + '/api/owner/inbox', { headers: owner })).status, 200);
      assert.equal(
        (await post('/api/hosts/share', owner, { ...grant, identity_id: foreign, enabled: false })).status,
        403
      );
      assert.equal(
        (await post('/api/hosts/share', { ...owner, 'x-csrf-token': 'invalid' }, { ...grant, enabled: false })).status,
        429
      );
      assert.equal((await post('/api/hosts/share', owner, { ...grant, enabled: false })).status, 200);
      assert.equal(server.auth.hasIdentityPermission(3, identity, 'ssh:connect'), false);
      await saturate(4, '/api/hosts/share', owner);
      assert.equal((await fetch(base + '/api/owner/inbox', { headers: owner })).status, 429);
      assert.equal((await fetch(base + '/api/state', { headers: admin })).status, 200);
    } finally {
      for (const req of held) req.destroy();
      if (app) await app.close();
      fs.rmSync(DIR, { recursive: true, force: true });
    }
  }
);

test('SQLite page exhaustion blocks mutations, preserves audit and enters observable degraded mode', async () => {
  const fs = require('node:fs'),
    os = require('node:os'),
    path = require('node:path'),
    crypto = require('node:crypto');
  const { createApplication } = require('../src/application'),
    { loadConfig } = require('../src/config');
  const DIR = fs.mkdtempSync(path.join(os.tmpdir(), 'sqlite-full-fixture-'));
  let app;
  try {
    app = createApplication(loadConfig({ DATA_DIR: DIR }));
    const { db, server } = app;
    db.exec('UPDATE web_users SET must_change=0 WHERE id=1');
    const digest = v => crypto.createHash('sha256').update(v).digest('hex'),
      token = crypto.randomBytes(32).toString('base64url'),
      csrf = digest('ssh-gateway/csrf/v2:' + token);
    db.prepare('INSERT INTO web_sessions VALUES(?,?,?,?)').run(digest(token), 1, digest(csrf), Date.now() + 60000);
    db.exec(
      "INSERT INTO audit(ts,actor,action,target) VALUES(0,'fixture','fixture.evidence','example'); CREATE TABLE fixture_pressure(data BLOB);"
    );
    db.exec(
      "CREATE TEMP TRIGGER fixture_full AFTER INSERT ON audit WHEN NEW.action='host.create' BEGIN INSERT INTO fixture_pressure VALUES(zeroblob(1048576)); END"
    );
    const pageCount = db.prepare('PRAGMA page_count').get().page_count;
    assert.equal(db.prepare('PRAGMA max_page_count=' + pageCount).get().max_page_count, pageCount);
    await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
    const base = 'http://127.0.0.1:' + server.address().port,
      headers = { cookie: 'sg_session=' + token, 'x-csrf-token': csrf, 'content-type': 'application/json' };
    const create = () =>
      fetch(base + '/api/hosts', {
        method: 'POST',
        headers,
        body: JSON.stringify({ name: 'example-host', address: 'example.com' })
      });
    assert.equal((await create()).status, 500);
    assert.equal(db.prepare('SELECT COUNT(*) n FROM hosts').get().n, 0);
    assert.equal(db.prepare('SELECT COUNT(*) n FROM host_ownership').get().n, 0);
    assert.equal(db.prepare("SELECT COUNT(*) n FROM audit WHERE action='fixture.evidence'").get().n, 1);
    const state = await fetch(base + '/api/state', { headers });
    assert.equal(state.status, 200);
    assert.ok((await state.json()).storage.reasons.includes('storage_fault'));
    db.exec('DROP TRIGGER fixture_full; PRAGMA max_page_count=1073741823;');
    assert.equal((await create()).status, 503, 'Removing the fault must not bypass maintenance recovery');
  } finally {
    if (app) await app.close();
    fs.rmSync(DIR, { recursive: true, force: true });
  }
});

test('transaction preserves original error after SQLite automatically rolls back', () => {
  const fs = require('node:fs'),
    os = require('node:os'),
    path = require('node:path');
  const { openStorage } = require('../src/core/storage');
  const DIR = fs.mkdtempSync(path.join(os.tmpdir(), 'sqlite-rollback-fixture-')),
    s = openStorage(DIR);
  try {
    s.db.exec(
      "CREATE TEMP TRIGGER fixture_auto_rollback BEFORE INSERT ON audit BEGIN SELECT RAISE(ROLLBACK,'fixture automatic rollback'); END"
    );
    assert.throws(
      () =>
        s.transaction(() => {
          s.exec("INSERT INTO hosts(name,address,port) VALUES('example-host','example.com',22)");
          s.audit('fixture', 'fixture.event', 'example');
        }),
      /fixture automatic rollback/
    );
    assert.equal(s.one('SELECT COUNT(*) n FROM hosts').n, 0);
    s.db.exec('DROP TRIGGER fixture_auto_rollback');
    assert.doesNotThrow(() => s.transaction(() => s.audit('fixture', 'fixture.recovered', 'example')));
  } finally {
    s.db.close();
    fs.rmSync(DIR, { recursive: true, force: true });
  }
});

test('explicit host suspension attributes console revocation to the administrator, not the result owner or system', async () => {
  const fs = require('node:fs'),
    os = require('node:os'),
    path = require('node:path'),
    crypto = require('node:crypto');
  const { createApplication } = require('../src/application'),
    { loadConfig } = require('../src/config');
  const DIR = fs.mkdtempSync(path.join(os.tmpdir(), 'audit-principal-fixture-'));
  let app;
  try {
    app = createApplication(loadConfig({ DATA_DIR: DIR }));
    const { db, server, adminAPI } = app;
    db.exec(
      "UPDATE web_users SET must_change=0 WHERE id=1; INSERT INTO web_users(username,kind,role,must_change) VALUES('fixture-owner','human','operator',0)"
    );
    const digest = v => crypto.createHash('sha256').update(v).digest('hex'),
      token = crypto.randomBytes(32).toString('base64url'),
      csrf = digest('ssh-gateway/csrf/v2:' + token);
    db.prepare('INSERT INTO web_sessions VALUES(?,?,?,?)').run(digest(token), 1, digest(csrf), Date.now() + 60000);
    const host = adminAPI('POST', '/api/hosts', { name: 'example-host', address: 'example.com' }, asUser(2)).id;
    const identity = adminAPI('POST', '/api/identities', {
      host_id: host,
      username: 'operator',
      key_path: '/fixture/key'
    }).id;
    const other = adminAPI('POST', '/api/hosts', { name: 'other-host', address: 'other.example.com' }, asUser(1)).id;
    const otherIdentity = adminAPI('POST', '/api/identities', {
      host_id: other,
      username: 'operator',
      key_path: '/fixture/key'
    }).id;
    const insert = db.prepare(
      "INSERT INTO console_jobs(id,identity_id,status,created,owner_id,credential_source,credential_ref,stdout) VALUES(?,?,'completed',?,?,'key',?,'fixture-output')"
    );
    // Keep the unrelated result live even if the background monitor runs.
    const actor = server.auth.authenticate({ headers: { cookie: 'sg_session=' + token } });
    const key = server.auth.api(actor, '/api/keys/create', { name: 'fixture-console', scopes: ['ssh:connect'] });
    adminAPI('POST', '/api/toggle', { type: 'host', id: other, enabled: true });
    adminAPI('POST', '/api/toggle', { type: 'identity', id: otherIdentity, enabled: true });
    server.auth.api(actor, '/api/users/grant', {
      identity_id: otherIdentity,
      subject_type: 'user',
      subject_id: 1,
      enabled: true
    });
    insert.run('fixture-result', identity, Date.now(), 2, '99');
    insert.run('fixture-unrelated', otherIdentity, Date.now(), 1, String(key.id));
    await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
    const suspend = () =>
      fetch('http://127.0.0.1:' + server.address().port + '/api/toggle', {
        method: 'POST',
        headers: { cookie: 'sg_session=' + token, 'x-csrf-token': csrf, 'content-type': 'application/json' },
        body: JSON.stringify({ type: 'host', id: host, enabled: false })
      });
    assert.equal((await suspend()).status, 200);
    const result = db.prepare('SELECT result_revoked,stdout FROM console_jobs WHERE id=?').get('fixture-result');
    assert.equal(result.result_revoked, 1);
    assert.equal(result.stdout, null);
    assert.equal(
      db.prepare('SELECT result_revoked FROM console_jobs WHERE id=?').get('fixture-unrelated').result_revoked,
      0
    );
    assert.equal((await suspend()).status, 200);
    const audit = db.prepare("SELECT actor,target FROM audit WHERE action='console.revoke'").all();
    assert.equal(audit.length, 1);
    assert.equal(audit[0].actor, 'user:1');
    assert.equal(audit[0].target, 'fixture-result');
  } finally {
    if (app) await app.close();
    fs.rmSync(DIR, { recursive: true, force: true });
  }
});
