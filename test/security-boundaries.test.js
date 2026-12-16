'use strict';
const test = require('node:test'),
  assert = require('node:assert/strict'),
  http = require('node:http'),
  fs = require('node:fs'),
  os = require('node:os'),
  path = require('node:path');
const { asUser } = require('./principal-fixture');
const { createApplication } = require('../src/application'),
  { loadConfig } = require('../src/config');
const createSftp = require('./sftp-fixture').withHumanAccess(require('../src/ssh/sftp').createSftp);
test('revoked key cannot finish a partially received management request; key creation is atomic', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'gateway-race-'));
  let app;
  try {
    app = createApplication(loadConfig({ DATA_DIR: dir }));
    const { db, server } = app;
    db.prepare("UPDATE web_users SET must_change=0 WHERE username='admin'").run();
    const admin = { id: 1, role: 'admin', kind: 'human', source: 'session', enabled: 1, must_change: 0 };
    const key = server.auth.api(admin, '/api/keys/create', { name: 'fixture-race', scopes: ['hosts:manage'] });
    db.exec(
      "CREATE TRIGGER reject_fixture_agent BEFORE INSERT ON agents BEGIN SELECT RAISE(ABORT,'fixture rollback'); END"
    );
    const before = db.prepare('SELECT COUNT(*) n FROM web_keys').get().n;
    assert.throws(
      () => server.auth.api(admin, '/api/keys/create', { name: 'fixture-mcp', scopes: ['mcp:call'] }),
      /fixture rollback/
    );
    assert.equal(db.prepare('SELECT COUNT(*) n FROM web_keys').get().n, before);
    await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
    const response = new Promise((resolve, reject) => {
      const req = http.request(
        {
          hostname: '127.0.0.1',
          port: server.address().port,
          path: '/api/hosts',
          method: 'POST',
          headers: { authorization: 'Bearer ' + key.token, 'content-type': 'application/json' }
        },
        res => {
          res.resume();
          resolve(res.statusCode);
        }
      );
      req.on('error', reject);
      req.write('{"name":"fixture-race",');
      setTimeout(() => {
        server.auth.api(admin, '/api/keys/revoke', { id: key.id });
        req.end('"address":"192.0.2.15"}');
      }, 50);
    });
    assert.equal(await response, 401);
    assert.equal(db.prepare('SELECT COUNT(*) n FROM hosts').get().n, 0);
  } finally {
    if (app) await app.close();
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
test('independent SFTP revalidates permission after async SSH handshake', async () => {
  let active = true,
    open = 0,
    closed = 0,
    release;
  const connected = new Promise(resolve => {
    release = resolve;
  });
  const actor = { id: 1, source: 'key' };
  const handler = createSftp({
    DIR: '/fixture',
    knownHosts: '/fixture',
    getTarget: () => ({ id: 1 }),
    exec: () => {},
    sessions: new Map(),
    authorized: () => true,
    webAuth: { stillActive: () => active, scope: () => true, canIdentity: () => true },
    required: id => id,
    safeAudit: () => {},
    connect: () => connected
  });
  const pending = handler('/api/sftp/mkdir', { identity_id: 1, path: '/fixture' }, actor);
  active = false;
  release({
    conn: {
      end() {
        closed++;
      },
      sftp() {
        open++;
      }
    },
    t: { host_id: 1 }
  });
  await assert.rejects(pending, /revoked/);
  assert.equal(open, 0);
  assert.ok(closed > 0);
});

test('SFTP directory EOF status ends listing normally', async () => {
  const actor = { id: 1, source: 'key' };
  let reads = 0;
  const channel = {
    opendir(_p, cb) {
      cb(null, Buffer.from('handle'));
    },
    readdir(_h, cb) {
      if (reads++) cb(Object.assign(Error('EOF'), { code: 1 }));
      else cb(null, [{ filename: 'fixture.txt', attrs: { size: 1 } }]);
    },
    close(_h, cb) {
      cb();
    },
    end() {}
  };
  const handler = createSftp({
    DIR: '/fixture',
    knownHosts: '/fixture',
    getTarget: () => ({ id: 1 }),
    exec: () => {},
    sessions: new Map(),
    authorized: () => true,
    webAuth: { stillActive: () => true, scope: () => true, canIdentity: () => true },
    required: id => id,
    safeAudit: () => {},
    connect: async () => ({
      conn: {
        sftp(cb) {
          cb(null, channel);
        },
        end() {}
      },
      t: { host_id: 1 }
    })
  });
  const result = await handler('/api/sftp/list', { identity_id: 1, path: '/fixture' }, actor);
  assert.equal(result.entries.length, 1);
  assert.equal(result.entries[0].name, 'fixture.txt');
});

test('bounded download closes handle before connection and rejects growing file', async () => {
  const actor = { id: 1, source: 'key' };
  let pos = 0,
    closed = false,
    ended = false;
  const channel = {
    stat(_p, cb) {
      cb(null, { size: 1 });
    },
    open(_p, _f, cb) {
      cb(null, Buffer.from('handle'));
    },
    read(_h, buf, _o, n, p, cb) {
      assert.equal(p, pos);
      buf.fill(1);
      pos += n;
      cb(null, n, buf, p);
    },
    close(_h, cb) {
      closed = true;
      cb();
    },
    end() {
      assert.equal(closed, true);
    }
  };
  const handler = createSftp({
    DIR: '/fixture',
    knownHosts: '/fixture',
    getTarget: () => ({ id: 1 }),
    exec: () => {},
    sessions: new Map(),
    authorized: () => true,
    webAuth: { stillActive: () => true, scope: () => true, canIdentity: () => true },
    required: id => id,
    safeAudit: () => {},
    connect: async () => ({
      conn: {
        sftp(cb) {
          cb(null, channel);
        },
        end() {
          ended = true;
        }
      },
      t: { host_id: 1 }
    })
  });
  await assert.rejects(handler('/api/sftp/download', { identity_id: 1, path: '/fixture' }, actor), { status: 413 });
  assert.equal(pos, 8 * 1024 * 1024 + 1);
  assert.equal(closed, true);
  assert.equal(ended, true);
});

test('administrator API keys receive only scoped workspace inventory, never administrative history', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'gateway-state-scope-'));
  let app;
  try {
    app = createApplication(loadConfig({ DATA_DIR: dir }));
    const { db, server, adminAPI } = app;
    db.prepare("UPDATE web_users SET must_change=0 WHERE username='admin'").run();
    const admin = { id: 1, role: 'admin', kind: 'human', source: 'session', enabled: 1, must_change: 0 };
    const key = server.auth.api(admin, '/api/keys/create', { name: 'fixture-inventory', scopes: ['web:read'] });
    const manager = server.auth.api(admin, '/api/keys/create', {
      name: 'fixture-operations',
      scopes: ['web:read', 'agents:manage']
    });
    const host = adminAPI('POST', '/api/hosts', { name: 'example-host', address: '192.0.2.10' }).id;
    const account = adminAPI('POST', '/api/identities', {
      host_id: host,
      username: 'operator',
      key_path: '/nonexistent/fixture-key'
    }).id;
    db.prepare("INSERT INTO jobs(id,identity_id,command,status,created,expires) VALUES(?,?,?,'denied',?,?)").run(
      'fixture-job',
      account,
      'fixture-private-command',
      Date.now(),
      Date.now() + 60000
    );
    await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
    const state = async token => {
      const res = await fetch('http://127.0.0.1:' + server.address().port + '/api/state', {
        headers: { authorization: 'Bearer ' + token }
      });
      assert.equal(res.status, 200);
      return res.json();
    };
    for (const token of [key.token, manager.token]) {
      const result = await state(token);
      assert.deepEqual(result.hosts, []);
      assert.deepEqual(result.identities, []);
      for (const field of ['agents', 'grants', 'leases', 'jobs', 'audit', 'managed_ssh'])
        assert.deepEqual(result[field], [], field);
      assert.equal(result.storage, undefined);
    }
  } finally {
    if (app) await app.close();
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
test('browser SFTP fails closed for missing, connecting, foreign, mismatched, closed and revoked sessions', async () => {
  const actor = { id: 1, source: 'session', sessionHash: 'fixture-session' },
    sessions = new Map();
  let active = true,
    scope = true,
    opens = 0,
    independent = 0;
  const channel = {
    opendir(_p, cb) {
      cb(null, Buffer.from('handle'));
    },
    readdir(_h, cb) {
      cb(null, false);
    },
    close(_h, cb) {
      cb();
    },
    end() {}
  };
  const session = {
    actor: { ...actor },
    identity: 1,
    ws: { readyState: 1 },
    channel: null,
    conn: {
      sftp(cb) {
        opens++;
        cb(null, channel);
      }
    }
  };
  const handle = createSftp({
    DIR: '/fixture',
    knownHosts: '/fixture',
    getTarget: () => ({ id: 1 }),
    exec: () => {},
    sessions,
    authorized: () => active,
    webAuth: { stillActive: () => active, scope: () => scope, canIdentity: () => true },
    required: id => id,
    safeAudit: () => {},
    connect: async () => {
      independent++;
      throw Error('browser must never open independent connection');
    }
  });
  const list = (a = actor, id = 1) =>
    handle('/api/sftp/list', { identity_id: id, session_id: 'fixture', path: '.' }, a);
  await assert.rejects(list(), { status: 403 });
  sessions.set('fixture', session);
  await assert.rejects(list(), { status: 403 });
  session.channel = {};
  await assert.rejects(list({ ...actor, sessionHash: 'foreign' }), { status: 403 });
  await assert.rejects(list(actor, 2), { status: 403 });
  assert.deepEqual(await list(), { path: '.', entries: [], transfer_limit: 10 * 2 ** 30 });
  assert.equal(opens, 1);
  session.ws.readyState = 3;
  await assert.rejects(list(), { status: 403 });
  session.ws.readyState = 1;
  scope = false;
  await assert.rejects(list(), { status: 403 });
  scope = true;
  active = false;
  await assert.rejects(list(), { status: 403 });
  sessions.delete('fixture');
  active = true;
  await assert.rejects(list(), { status: 403 });
  assert.equal(opens, 1);
  assert.equal(independent, 0);
});

test('host disable cancels in-flight managed SSH pinning and activation even if already disabled', async () => {
  const crypto = require('node:crypto'),
    { hashPassword } = require('../src/auth/identity');
  const module = require('../src/ssh/managed'),
    original = module.install;
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'gateway-managed-race-'));
  let app,
    service,
    reply,
    block = false,
    publicKey;
  module.install = options => {
    service = original({
      ...options,
      runCommand: async binary => {
        if (block)
          await new Promise(resolve => {
            reply = resolve;
          });
        return { stdout: binary.endsWith('ssh-keyscan') ? 'example.com ' + publicKey + '\n' : '' };
      }
    });
    return service;
  };
  try {
    app = createApplication(loadConfig({ DATA_DIR: dir }));
    module.install = original;
    const { db, server, adminAPI } = app,
      auth = server.auth;
    const password = 'Synthetic_fixture_password_1234';
    db.prepare("UPDATE web_users SET password=?,must_change=0 WHERE username='admin'").run(hashPassword(password));
    let cookie;
    await auth.login(
      { headers: {} },
      {
        setHeader(_k, value) {
          cookie = [].concat(value)[0].split(';')[0];
        }
      },
      { username: 'admin', password }
    );
    const actor = auth.authenticate({ headers: { cookie } });
    const host = adminAPI('POST', '/api/hosts', { name: 'example-host', address: 'example.com' }, asUser(actor.id)).id;
    const generated = await service.handle('/api/managed-ssh/generate', { host_id: host, username: 'operator' }, actor);
    publicKey = generated.public_key.split(' ').slice(0, 2).join(' ');
    const fingerprint =
      'SHA256:' +
      crypto
        .createHash('sha256')
        .update(Buffer.from(publicKey.split(' ')[1], 'base64'))
        .digest('base64')
        .replace(/=+$/, '');
    block = true;
    const pin = service.handle('/api/managed-ssh/pin', { id: generated.id, fingerprint }, actor);
    assert.throws(() => adminAPI('POST', '/api/toggle', { type: 'host', id: host, enabled: true }), /in progress/);
    assert.deepEqual(adminAPI('POST', '/api/toggle', { type: 'host', id: host, enabled: false }), { ok: true });
    reply();
    await assert.rejects(pin, { status: 409 });
    block = false;
    await service.handle('/api/managed-ssh/pin', { id: generated.id, fingerprint }, actor);
    await service.handle('/api/managed-ssh/test', { id: generated.id }, actor);
    await assert.rejects(service.handle('/api/managed-ssh/activate', { id: generated.id, enable_host: true }, actor), {
      status: 403
    });
    adminAPI('POST', '/api/toggle', { type: 'host', id: host, enabled: true });
    block = true;
    const activate = service.handle('/api/managed-ssh/activate', { id: generated.id, enable_host: true }, actor);
    assert.deepEqual(adminAPI('POST', '/api/toggle', { type: 'host', id: host, enabled: false }), { ok: true });
    reply();
    await assert.rejects(activate, { status: 409 });
    assert.equal(db.prepare('SELECT enabled FROM hosts WHERE id=?').get(host).enabled, 0);
    assert.equal(db.prepare('SELECT enabled FROM identities WHERE id=?').get(generated.id).enabled, 0);
    assert.equal(db.prepare('SELECT status FROM managed_ssh WHERE identity_id=?').get(generated.id).status, 'draft');
  } finally {
    module.install = original;
    if (app) await app.close();
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('host archive preserves history and prevents reactivation; mounted replacement drops grants', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'gateway-host-lifecycle-'));
  let app;
  try {
    app = createApplication(loadConfig({ DATA_DIR: dir }));
    const { db, adminAPI, server } = app;
    db.prepare("UPDATE web_users SET must_change=0 WHERE username='admin'").run();
    const a = { id: 1, role: 'admin', kind: 'human', enabled: 1, must_change: 0, source: 'session' };
    const h = adminAPI('POST', '/api/hosts', { name: 'fixture-host', address: 'example.com', folder: 'old' }).id;
    const i = adminAPI('POST', '/api/identities', { host_id: h, username: 'operator', key_path: '/fixture/key' }).id;
    const owner = server.auth.api(a, '/api/users', {
      username: 'fixture-service',
      kind: 'service',
      role: 'operator'
    }).user;
    server.auth.api(a, '/api/users/grant', {
      identity_id: i,
      subject_type: 'user',
      subject_id: owner.id,
      enabled: true
    });
    assert.throws(
      () =>
        adminAPI('POST', '/api/hosts/update', {
          id: h,
          name: 'fixture-host',
          address: 'other.example.com',
          port: 22,
          folder: 'old'
        }),
      { status: 409 }
    );
    adminAPI('POST', '/api/hosts/update', {
      id: h,
      name: 'fixture-renamed',
      address: 'example.com',
      port: 22,
      folder: 'old'
    });
    assert.equal(adminAPI('POST', '/api/hosts/group-rename', { from: 'old', to: 'new' }).changed, 1);
    adminAPI('POST', '/api/identities/update', { id: i, key_path: '/fixture/new-key' });
    assert.equal(db.prepare('SELECT COUNT(*) n FROM web_permissions WHERE identity_id=?').get(i).n, 0);
    db.prepare("INSERT INTO jobs(id,identity_id,command,status,created,expires) VALUES(?,?,?,'completed',?,?)").run(
      'fixture-history',
      i,
      'uptime',
      Date.now(),
      Date.now() + 60000
    );
    assert.throws(() => adminAPI('POST', '/api/hosts/archive', { id: h }), { status: 400 });
    adminAPI('POST', '/api/hosts/archive', { id: h, confirm: true });
    assert.equal(db.prepare('SELECT archived FROM identities WHERE id=?').get(i).archived, 1);
    assert.equal(db.prepare('SELECT identity_id FROM jobs WHERE id=?').get('fixture-history').identity_id, i);
    assert.equal(db.prepare('SELECT result_revoked FROM jobs WHERE id=?').get('fixture-history').result_revoked, 1);
    assert.throws(() => adminAPI('POST', '/api/toggle', { type: 'host', id: h, enabled: true }), { status: 404 });
    assert.throws(() => adminAPI('POST', '/api/toggle', { type: 'identity', id: i, enabled: true }), { status: 404 });
    assert.throws(() => db.prepare('UPDATE identities SET enabled=1 WHERE id=?').run(i), /Archived resource/);
    assert.equal(adminAPI('GET', '/api/state', {}).hosts.length, 0);
    assert.equal(adminAPI('GET', '/api/state', {}).identities.length, 0);
  } finally {
    if (app) await app.close();
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('temporary WebUI approval rejects the owner of the requesting API key', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'gateway-self-approval-'));
  let app;
  try {
    app = createApplication(loadConfig({ DATA_DIR: dir }));
    const { db, server, adminAPI } = app;
    const password = 'Synthetic_fixture_password_1234',
      hashPassword = require('../src/auth/identity').hashPassword;
    db.prepare("UPDATE web_users SET must_change=0,password=? WHERE username='admin'").run(hashPassword(password));
    let cookie;
    const login = await server.auth.login(
      { headers: {} },
      {
        setHeader(_k, v) {
          cookie = [].concat(v)[0].split(';')[0];
        }
      },
      { username: 'admin', password }
    );
    const a = server.auth.authenticate({ headers: { cookie } });
    assert.ok(a);
    const key = server.auth.api(a, '/api/keys/create', { name: 'fixture-owner', scopes: ['mcp:call'] });
    const h = adminAPI('POST', '/api/hosts', { name: 'fixture-host', address: 'example.com' }).id;
    const i = adminAPI('POST', '/api/identities', { host_id: h, username: 'operator', key_path: '/fixture/key' }).id;
    adminAPI('POST', '/api/toggle', { type: 'host', id: h, enabled: true });
    adminAPI('POST', '/api/toggle', { type: 'identity', id: i, enabled: true });
    server.auth.api(a, '/api/users/grant', { identity_id: i, subject_type: 'user', subject_id: 1, enabled: true });
    adminAPI('POST', '/api/leases', { agent_id: key.agent_id, identity_id: i, minutes: 5 });
    const job = app.request(key.agent_id, i, 'example-review-command');
    await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
    const response = await fetch('http://127.0.0.1:' + server.address().port + '/api/approvals', {
      method: 'POST',
      headers: { cookie, 'x-csrf-token': login.csrf, 'content-type': 'application/json' },
      body: JSON.stringify({ job_id: job.job_id, approve: true })
    });
    assert.equal(response.status, 403);
    assert.equal(db.prepare('SELECT status FROM jobs WHERE id=?').get(job.job_id).status, 'pending');
  } finally {
    if (app) await app.close();
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('global outstanding job cap prevents aggregate pressure across keys', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'gateway-aggregate-cap-'));
  let app;
  try {
    app = createApplication(loadConfig({ DATA_DIR: dir }));
    const { db, server, adminAPI } = app;
    const password = 'Synthetic_cap_fixture_password_1234';
    db.prepare("UPDATE web_users SET must_change=0,password=? WHERE username='admin'").run(
      require('../src/auth/identity').hashPassword(password)
    );
    let cookie;
    await server.auth.login(
      { headers: {} },
      {
        setHeader(_k, v) {
          cookie = [].concat(v)[0].split(';')[0];
        }
      },
      { username: 'admin', password }
    );
    const admin = server.auth.authenticate({ headers: { cookie } });
    assert.ok(admin);
    const owner = server.auth.api(admin, '/api/users', {
      username: 'fixture-service',
      kind: 'service',
      role: 'operator'
    }).user;
    const key = server.auth.api(admin, '/api/keys/create', {
      name: 'fixture-key',
      user_id: owner.id,
      scopes: ['mcp:call']
    });
    const host = adminAPI('POST', '/api/hosts', { name: 'fixture-host', address: 'example.com' }).id;
    const identity = adminAPI('POST', '/api/identities', {
      host_id: host,
      username: 'operator',
      key_path: '/fixture/key'
    }).id;
    adminAPI('POST', '/api/toggle', { type: 'host', id: host, enabled: true });
    adminAPI('POST', '/api/toggle', { type: 'identity', id: identity, enabled: true });
    server.auth.api(admin, '/api/users/grant', {
      identity_id: identity,
      subject_type: 'user',
      subject_id: owner.id,
      enabled: true
    });
    adminAPI('POST', '/api/leases', { agent_id: key.agent_id, identity_id: identity, minutes: 5 });
    const insert = db.prepare(
      "INSERT INTO jobs(id,agent_id,identity_id,command,status,created,expires) VALUES(?,?,?,'fixture','pending',?,?)"
    );
    for (let n = 0; n < 500; n++) insert.run('fixture-' + n, 1000 + n, identity, Date.now(), Date.now() + 60000);
    assert.throws(() => app.request(key.agent_id, identity, 'uptime'), {
      status: 429,
      message: 'Gateway outstanding command limit reached'
    });
  } finally {
    if (app) await app.close();
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('explicit SFTP revocation cancels a pending handshake even if authority is immediately restored', async () => {
  let finish,
    signal,
    opened = 0,
    closed = 0;
  const handler = createSftp({
    DIR: '/fixture',
    knownHosts: '/fixture',
    getTarget: () => ({ id: 1 }),
    exec: () => {},
    sessions: new Map(),
    authorized: () => true,
    webAuth: { stillActive: () => true, scope: () => true, canIdentity: () => true },
    required: id => id,
    safeAudit: () => {},
    connect: (_i, _g, _k, _d, s) => {
      signal = s;
      return new Promise(resolve => {
        finish = resolve;
      });
    }
  });
  const pending = handler('/api/sftp/mkdir', { identity_id: 1, path: '/fixture' }, { id: 1, source: 'key', key_id: 7 });
  handler.revoke(entry => entry.identity === 1);
  assert.equal(signal.aborted, true);
  await assert.rejects(pending, { status: 403 });
  finish({
    conn: {
      end() {
        closed++;
      },
      sftp() {
        opened++;
      }
    },
    t: { host_id: 1 }
  });
  await new Promise(resolve => setImmediate(resolve));
  assert.equal(opened, 0);
  assert.ok(closed > 0);
});

test('browser SFTP timeout closes only its own channel, leaving terminal usable', async () => {
  const actor = { id: 1, source: 'session', sessionHash: 'fixture-session' };
  let connectionCloses = 0,
    channelCloses = 0,
    lateCallback;
  const hung = {
    mkdir(_p, cb) {
      lateCallback = cb;
    },
    end() {
      channelCloses++;
    }
  };
  const healthy = {
    mkdir(_p, cb) {
      cb();
    },
    end() {
      channelCloses++;
    }
  };
  let opens = 0;
  const session = {
    actor,
    identity: 1,
    ws: { readyState: 1 },
    channel: {},
    conn: {
      sftp(cb) {
        cb(null, opens++ ? healthy : hung);
      },
      end() {
        connectionCloses++;
      }
    }
  };
  const handler = createSftp({
    DIR: '/fixture',
    knownHosts: '/fixture',
    getTarget: () => ({ id: 1 }),
    exec: () => {},
    sessions: new Map([['fixture', session]]),
    authorized: () => true,
    webAuth: { stillActive: () => true, scope: () => true, canIdentity: () => true },
    required: id => id,
    safeAudit: () => {},
    timeoutMs: 20
  });
  const request = () => handler('/api/sftp/mkdir', { identity_id: 1, session_id: 'fixture', path: '/fixture' }, actor);
  await assert.rejects(request(), { status: 504 });
  assert.equal(connectionCloses, 0);
  assert.equal(session.fileBusy, false);
  lateCallback();
  assert.deepEqual(await request(), { ok: true });
  assert.equal(connectionCloses, 0);
  assert.ok(channelCloses >= 2);
});
test('late SFTP channel after timeout never dispatches work or closes live PTY transport', async () => {
  const actor = { id: 1, source: 'session', sessionHash: 'fixture-session' };
  let openCallback,
    connectionCloses = 0,
    channelCloses = 0,
    writes = 0;
  const session = {
    actor,
    identity: 1,
    ws: { readyState: 1 },
    channel: {},
    conn: {
      sftp(cb) {
        openCallback = cb;
      },
      end() {
        connectionCloses++;
      }
    }
  };
  const handler = createSftp({
    DIR: '/fixture',
    knownHosts: '/fixture',
    getTarget: () => ({ id: 1 }),
    exec: () => {},
    sessions: new Map([['fixture', session]]),
    authorized: () => true,
    webAuth: { stillActive: () => true, scope: () => true, canIdentity: () => true },
    required: id => id,
    safeAudit: () => {},
    timeoutMs: 20
  });
  await assert.rejects(handler('/api/sftp/mkdir', { identity_id: 1, session_id: 'fixture', path: '/fixture' }, actor), {
    status: 504
  });
  openCallback(null, {
    mkdir() {
      writes++;
    },
    end() {
      channelCloses++;
    }
  });
  await new Promise(r => setImmediate(r));
  assert.equal(writes, 0);
  assert.equal(channelCloses, 1);
  assert.equal(connectionCloses, 0);
});

test('closing one PTY immediately aborts only the SFTP operation bound to it', async () => {
  const actor = { id: 1, source: 'session', sessionHash: 'fixture-session' },
    callbacks = [],
    ended = [];
  const sessions = new Map();
  for (const id of ['a', 'b'])
    sessions.set(id, {
      actor,
      identity: 1,
      ws: { readyState: 1 },
      channel: {},
      conn: {
        sftp(cb) {
          cb(null, {
            mkdir(_p, done) {
              callbacks.push(done);
            },
            end() {
              ended.push(id);
            }
          });
        },
        end() {
          assert.fail('SFTP must not close healthy transport');
        }
      }
    });
  const handler = createSftp({
    DIR: '/fixture',
    knownHosts: '/fixture',
    getTarget: () => ({ id: 1 }),
    exec: () => {},
    sessions,
    authorized: () => true,
    webAuth: { stillActive: () => true, scope: () => true, canIdentity: () => true },
    required: id => id,
    safeAudit: () => {}
  });
  const request = id => handler('/api/sftp/mkdir', { identity_id: 1, session_id: id, path: '/fixture' }, actor);
  const first = request('a'),
    second = request('b');
  await new Promise(r => setImmediate(r));
  const a = sessions.get('a');
  sessions.delete('a');
  handler.revoke(slot => slot.session === a);
  await assert.rejects(first, { status: 403 });
  assert.ok(ended.includes('a'));
  assert.ok(!ended.includes('b'));
  callbacks[1]();
  assert.deepEqual(await second, { ok: true });
  callbacks[0]();
});

test('independent SFTP revocation and expiry isolate credentials and suppress late results', async () => {
  const callbacks = new Map(),
    closed = new Set(),
    audited = [],
    inactive = new Set();
  let next = 0;
  const handler = createSftp({
    DIR: '/fixture',
    knownHosts: '/fixture',
    getTarget: () => ({ id: 1 }),
    exec: () => {},
    sessions: new Map(),
    authorized: () => true,
    webAuth: { stillActive: a => !inactive.has(a.key_id), scope: () => true, canIdentity: () => true },
    required: id => id,
    safeAudit: (...args) => audited.push(args),
    connect: async () => {
      const id = ++next;
      return {
        t: { host_id: 1 },
        conn: {
          end() {
            closed.add(id);
          },
          sftp(cb) {
            cb(null, {
              stat(_p, done) {
                callbacks.set(id, done);
              },
              end() {}
            });
          }
        }
      };
    }
  });
  const start = id =>
    handler('/api/sftp/stat', { identity_id: 1, path: '/fixture' }, { id: 1, source: 'key', key_id: id });
  const revoked = start(7),
    expired = start(8),
    survivor = start(9);
  await new Promise(resolve => setImmediate(resolve));
  assert.equal(callbacks.size, 3);
  const revokedCheck = assert.rejects(revoked, { status: 403 }),
    expiredCheck = assert.rejects(expired, { status: 403 });
  inactive.add(7);
  handler.revoke(slot => slot.actor.key_id === 7);
  await revokedCheck;
  assert.ok(closed.has(1));
  assert.ok(!closed.has(3));
  inactive.add(8);
  await expiredCheck;
  assert.ok(closed.has(2));
  assert.ok(!closed.has(3));
  const attrs = { size: 1, mode: 0, mtime: 0 };
  callbacks.get(1)(null, attrs);
  callbacks.get(2)(null, attrs);
  callbacks.get(3)(null, attrs);
  assert.equal((await survivor).size, 1);
  assert.equal(audited.length, 1);
  assert.match(audited[0][0], /key:9:/);
});
