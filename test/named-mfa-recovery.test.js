'use strict';
const test = require('node:test'),
  assert = require('node:assert/strict');
const fs = require('node:fs'),
  os = require('node:os'),
  path = require('node:path');
const { execFileSync } = require('node:child_process');
const { createApplication } = require('../src/application'),
  { loadConfig } = require('../src/config');
const { hashPassword, verifyPassword } = require('../src/auth/identity');
const { hotp } = require('../src/auth/mfa');

test('offline named recovery isolates human accounts and forces password and MFA setup', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'gateway-named-recovery-'));
  const oldPolicy = process.env.REQUIRE_ADMIN_MFA;
  process.env.REQUIRE_ADMIN_MFA = 'false';
  let app;
  const start = () => createApplication(loadConfig({ DATA_DIR: dir }));
  const cli = (...args) =>
    execFileSync(process.execPath, [path.resolve(__dirname, '../bin/reset-admin.js'), ...args], {
      env: { ...process.env, DATA_DIR: dir },
      encoding: 'utf8',
      stdio: 'pipe'
    });
  const named = (name, confirm = name) => cli('--reset-mfa', '--user', name, '--confirm', confirm);
  const password = 'Synthetic_old_password_1234',
    next = 'Synthetic_new_password_5678';
  const login = async (username, p, otp) => {
    let cookie;
    const auth = app.server.auth;
    const result = await auth.login(
      { headers: {} },
      {
        setHeader(_k, v) {
          cookie = [].concat(v)[0].split(';')[0];
        }
      },
      { username, password: p, otp }
    );
    return { result, actor: auth.authenticate({ headers: { cookie } }) };
  };
  try {
    app = start();
    let db = app.db;
    const insert = db.prepare('INSERT INTO web_users(username,password,kind,role,enabled) VALUES(?,?,?,?,?)');
    const id = Number(insert.run('operator', hashPassword(password), 'human', 'operator', 1).lastInsertRowid);
    const other = Number(insert.run('other-owner', hashPassword(password), 'human', 'operator', 1).lastInsertRowid);
    insert.run('service-user', null, 'service', 'operator', 1);
    insert.run('disabled-user', hashPassword(password), 'human', 'operator', 0);
    const old = await login('operator', password);
    const otherSession = await login('other-owner', password);
    const { secret } = await app.server.auth.apiHTTP(old.actor, '/api/auth/mfa/start', { password });
    const decode = value => {
      let bits = 0,
        acc = 0;
      const bytes = [];
      for (const char of value) {
        acc = (acc << 5) | 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'.indexOf(char);
        bits += 5;
        if (bits >= 8) {
          bytes.push((acc >>> (bits - 8)) & 255);
          bits -= 8;
        }
      }
      return Buffer.from(bytes);
    };
    const codes = await app.server.auth.apiHTTP(old.actor, '/api/auth/mfa/confirm', {
      otp: hotp(decode(secret), Math.floor(Date.now() / 30000))
    });
    const previous = await login('operator', password, codes.recovery_codes[0]);
    const otherFactor = await app.server.auth.apiHTTP(otherSession.actor, '/api/auth/mfa/start', { password });
    const otherCodes = await app.server.auth.apiHTTP(otherSession.actor, '/api/auth/mfa/confirm', {
      otp: hotp(decode(otherFactor.secret), Math.floor(Date.now() / 30000))
    });
    const otherLive = await login('other-owner', password, otherCodes.recovery_codes[0]);
    const key = app.server.auth.api(previous.actor, '/api/keys/create', {
      name: 'fixture-key',
      scopes: ['web:read', 'mcp:call']
    });
    const otherKey = app.server.auth.api(otherLive.actor, '/api/keys/create', {
      name: 'other-key',
      scopes: ['web:read', 'mcp:call']
    });
    const host = Number(
      db.prepare("INSERT INTO hosts(name,address,port) VALUES('example-host','192.0.2.10',22)").run().lastInsertRowid
    );
    db.prepare('INSERT INTO host_ownership(host_id,owner_id,assigned_at) VALUES(?,?,?)').run(host, id, Date.now());
    const group = Number(db.prepare("INSERT INTO web_groups(name) VALUES('fixture-group')").run().lastInsertRowid);
    db.prepare('INSERT INTO web_members(user_id,group_id) VALUES(?,?)').run(id, group);
    db.prepare('INSERT INTO discord_owner_links(user_id,discord_id,bot_id) VALUES(?,?,?)').run(
      id,
      '111111111111111111',
      '222222222222222222'
    );
    db.prepare('INSERT INTO discord_owner_links(user_id,discord_id,bot_id) VALUES(?,?,?)').run(
      other,
      '333333333333333333',
      '222222222222222222'
    );
    const otherBefore = db.prepare('SELECT * FROM web_users WHERE id=?').get(other);
    const adminBefore = db.prepare("SELECT * FROM web_users WHERE username='admin'").get();
    await app.close();
    app = null;
    for (const [name, confirm] of [
      ['operator', 'other-owner'],
      ['missing-user', 'missing-user'],
      ['service-user', 'service-user'],
      ['disabled-user', 'disabled-user']
    ])
      assert.throws(() => named(name, confirm));
    const output = named('operator');
    const temporary = /Temporary password: ([^\r\n]+)/.exec(output)?.[1];
    assert.ok(temporary);
    app = start();
    db = app.db;
    const row = db.prepare('SELECT * FROM web_users WHERE id=?').get(id);
    assert.deepEqual([row.role, row.kind, row.enabled, row.must_change], ['operator', 'human', 1, 1]);
    assert.ok(verifyPassword(temporary, row.password));
    assert.deepEqual(db.prepare('SELECT * FROM web_users WHERE id=?').get(other), otherBefore);
    assert.deepEqual(db.prepare("SELECT * FROM web_users WHERE username='admin'").get(), adminBefore);
    assert.equal(db.prepare('SELECT owner_id FROM host_ownership WHERE host_id=?').get(host).owner_id, id);
    assert.ok(db.prepare('SELECT 1 FROM web_members WHERE user_id=? AND group_id=?').get(id, group));
    assert.equal(db.prepare('SELECT 1 FROM web_mfa WHERE user_id=?').get(id), undefined);
    assert.equal(db.prepare('SELECT COUNT(*) n FROM web_mfa_recovery WHERE user_id=?').get(id).n, 0);
    assert.equal(db.prepare('SELECT 1 FROM discord_owner_links WHERE user_id=?').get(id), undefined);
    assert.ok(db.prepare('SELECT 1 FROM discord_owner_links WHERE user_id=?').get(other));
    assert.equal(db.prepare('SELECT revoked FROM web_keys WHERE id=?').get(key.id).revoked, 1);
    assert.equal(db.prepare('SELECT enabled FROM agents WHERE id=?').get(key.agent_id).enabled, 0);
    assert.equal(db.prepare('SELECT revoked FROM web_keys WHERE id=?').get(otherKey.id).revoked, 0);
    assert.equal(app.server.auth.stillActive(previous.actor), false);
    assert.equal(app.server.auth.stillActive(otherLive.actor), true);
    assert.equal(app.server.auth.user(other).mfa_enabled, true);
    assert.equal(app.server.auth.user(id).mfa_required, true);
    await assert.rejects(login('operator', password), /Invalid username/);
    const first = await login('operator', temporary);
    const auth = app.server.auth;
    assert.equal(auth.scope(first.actor, 'web:read'), false);
    await auth.apiHTTP(first.actor, '/api/auth/password', { current_password: temporary, new_password: next });
    const after = await login('operator', next);
    assert.equal(after.result.user.must_change, 0);
    assert.equal(after.result.user.mfa_required, true);
    assert.equal(auth.scope(after.actor, 'web:read'), false);
    const fresh = await auth.apiHTTP(after.actor, '/api/auth/mfa/start', { password: next });
    const enrolled = await auth.apiHTTP(after.actor, '/api/auth/mfa/confirm', {
      otp: hotp(decode(fresh.secret), Math.floor(Date.now() / 30000))
    });
    assert.equal(enrolled.recovery_codes.length, 8);
    assert.equal(auth.user(id).mfa_required, false);
    assert.equal(auth.stillActive(after.actor), false);
    await assert.rejects(login('operator', next, codes.recovery_codes[1]), /Invalid username/);
    const clean = await login('operator', next, enrolled.recovery_codes[0]);
    assert.equal(auth.scope(clean.actor, 'web:read'), true);
    assert.equal(auth.scope(clean.actor, 'users:manage'), false);
    assert.equal(
      db.prepare("SELECT COUNT(*) n FROM audit WHERE action='auth.recover.mfa' AND target=?").get(String(id)).n,
      1
    );
  } finally {
    if (app) await app.close();
    if (oldPolicy === undefined) delete process.env.REQUIRE_ADMIN_MFA;
    else process.env.REQUIRE_ADMIN_MFA = oldPolicy;
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('offline recovery help is non-mutating and works without a database', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'gateway-recovery-help-'));
  try {
    for (const flag of ['--help', '-h']) {
      const output = execFileSync(process.execPath, [path.resolve(__dirname, '../bin/reset-admin.js'), flag], {
        env: { ...process.env, DATA_DIR: dir },
        encoding: 'utf8',
        stdio: 'pipe'
      });
      assert.match(output, /Usage:/);
      assert.match(output, /--confirm USER/);
      assert.match(output, /DATA_DIR/);
      assert.deepEqual(fs.readdirSync(dir), []);
    }
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('an invalid offline recovery does not commit a legacy schema upgrade', () => {
  const { DatabaseSync } = require('node:sqlite');
  const { openStorage } = require('../src/core/storage');
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'gateway-recovery-migration-'));
  let db;
  try {
    db = openStorage(dir).db;
    db.exec("PRAGMA user_version=0; INSERT INTO agents(name,hash,enabled) VALUES('fixture-orphan','fixture-hash',1)");
    db.close();
    db = null;
    assert.throws(
      () =>
        execFileSync(
          process.execPath,
          [
            path.resolve(__dirname, '../bin/reset-admin.js'),
            '--reset-mfa',
            '--user',
            'missing-user',
            '--confirm',
            'missing-user'
          ],
          { env: { ...process.env, DATA_DIR: dir }, encoding: 'utf8', stdio: 'pipe' }
        ),
      /Eligible human account not found/
    );
    db = new DatabaseSync(path.join(dir, 'gateway.sqlite'));
    assert.equal(db.prepare('PRAGMA user_version').get().user_version, 0);
    assert.equal(db.prepare("SELECT enabled FROM agents WHERE name='fixture-orphan'").get().enabled, 1);
  } finally {
    db?.close();
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
