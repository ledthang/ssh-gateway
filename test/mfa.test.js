'use strict';
const { migrate } = require('../src/core/schema');
const test = require('node:test'),
  assert = require('node:assert/strict'),
  crypto = require('node:crypto');
const fs = require('node:fs'),
  os = require('node:os'),
  path = require('node:path');
const { createApplication } = require('../src/application'),
  { loadConfig } = require('../src/config'),
  { hashPassword } = require('../src/auth/identity');
const { hotp, match, base32 } = require('../src/auth/mfa');
test('RFC 6238 vector and replay rejection', () => {
  const secret = Buffer.from('12345678901234567890');
  assert.equal(hotp(secret, 1, 8), '94287082');
  assert.equal(base32(Buffer.from('foo')), 'MZXW6');
  assert.equal(match(secret, hotp(secret, 1), -1, 59000), 1);
  assert.equal(match(secret, hotp(secret, 1), 1, 59000), null);
});
test('administrator MFA gate, enrollment, replay and one-time recovery', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'gateway-mfa-'));
  process.env.REQUIRE_ADMIN_MFA = 'true';
  let app;
  try {
    app = createApplication(loadConfig({ DATA_DIR: dir }));
    const auth = app.server.auth,
      db = app.db;
    const password = 'Synthetic_fixture_password_1234';
    db.prepare("UPDATE web_users SET must_change=0,password=? WHERE username='admin'").run(hashPassword(password));
    const login = async otp => {
      let cookie;
      const res = {
        setHeader(_k, v) {
          cookie = [].concat(v)[0].split(';')[0];
        }
      };
      const result = await auth.login({ headers: {} }, res, { username: 'admin', password, otp });
      return { result, actor: auth.authenticate({ headers: { cookie } }) };
    };
    const first = await login();
    assert.equal(first.result.user.mfa_required, true);
    assert.equal(auth.scope(first.actor, 'hosts:manage'), false);
    await assert.rejects(auth.apiHTTP(first.actor, '/api/auth/mfa/start', { password: 'wrong' }));
    const { secret } = await auth.apiHTTP(first.actor, '/api/auth/mfa/start', { password });
    let bits = 0,
      value = 0,
      bytes = [];
    for (const char of secret) {
      value = (value << 5) | 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'.indexOf(char);
      bits += 5;
      if (bits >= 8) {
        bytes.push((value >>> (bits - 8)) & 255);
        bits -= 8;
      }
    }
    const key = Buffer.from(bytes),
      step = Math.floor(Date.now() / 30000),
      otp = hotp(key, step);
    const confirmed = await auth.apiHTTP(first.actor, '/api/auth/mfa/confirm', { otp });
    assert.equal(confirmed.recovery_codes.length, 8);
    assert.equal(auth.stillActive(first.actor), false);
    const promptLogin = (pass, otp) =>
      auth.login(
        { headers: {} },
        {
          setHeader() {
            assert.fail('No cookie before MFA');
          }
        },
        { username: 'admin', password: pass, prompt_mfa: true, otp },
        () => assert.fail('No successful login before MFA')
      );
    await assert.rejects(promptLogin('wrong'), /Invalid username/);
    assert.deepEqual(await promptLogin(password), { factor_required: true });
    await assert.rejects(promptLogin('wrong', confirmed.recovery_codes[0]), /Invalid username/);
    assert.equal(db.prepare('SELECT COUNT(*) n FROM web_sessions').get().n, 0);
    assert.equal(db.prepare('SELECT COUNT(*) n FROM web_mfa_recovery').get().n, 8);
    await assert.rejects(login(), /Invalid username/);
    await assert.rejects(login(otp), /Invalid username/);
    const second = await login(confirmed.recovery_codes[0]);
    assert.equal(second.result.user.mfa_enabled, true);
    assert.equal(auth.scope(second.actor, 'hosts:manage'), true);
    await assert.rejects(login(confirmed.recovery_codes[0]), /Invalid username/);
    assert.equal(db.prepare('SELECT COUNT(*) n FROM web_mfa_recovery').get().n, 7);
    assert.equal(Buffer.from(db.prepare('SELECT secret FROM web_mfa').get().secret).includes(key), false);
    key.fill(0);
    // Trusted local recovery must preserve MFA unless explicitly requested.
    const { execFileSync } = require('node:child_process');
    const recovery = (...args) =>
      execFileSync(process.execPath, [path.resolve(__dirname, '../bin/reset-admin.js'), ...args], {
        env: { ...process.env, DATA_DIR: dir },
        stdio: 'pipe'
      });
    db.prepare('INSERT INTO discord_owner_links(user_id,discord_id,bot_id) VALUES(?,?,?)').run(
      1,
      '111111111111111111',
      '222222222222222222'
    );
    recovery();
    assert.equal(db.prepare('SELECT COUNT(*) n FROM web_mfa').get().n, 1);
    assert.equal(db.prepare('SELECT 1 FROM discord_owner_links WHERE user_id=1').get(), undefined);
    assert.equal(auth.stillActive(second.actor), false);
    recovery('--reset-mfa');
    assert.equal(db.prepare('SELECT COUNT(*) n FROM web_mfa').get().n, 0);
    assert.equal(db.prepare('SELECT COUNT(*) n FROM web_mfa_recovery').get().n, 0);
    assert.equal(auth.user(1).mfa_required, true);
    assert.equal(auth.user(1).must_change, 1);
  } finally {
    delete process.env.REQUIRE_ADMIN_MFA;
    if (app) await app.close();
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('exhausted enrollment requires a fresh challenge on the fifth failed verification', () => {
  const { DatabaseSync } = require('node:sqlite');
  const db = new DatabaseSync(':memory:');
  try {
    migrate(db);
    const mfa = require('../src/auth/mfa').install(db, '');
    const actor = { id: 1, sessionHash: 'fixture' };
    mfa.start(actor);
    for (let i = 0; i < 4; i++) assert.throws(() => mfa.confirm(actor, ''), { status: 401 });
    assert.throws(() => mfa.confirm(actor, ''), { status: 409, message: /exhausted/ });
    assert.throws(() => mfa.confirm(actor, ''), { status: 409, message: /expired/ });
    assert.equal(mfa.enabled(1), false);
  } finally {
    db.close();
  }
});

test('pending MFA enrollment is retired at expiry, revocation, logout and shutdown', () => {
  const { DatabaseSync } = require('node:sqlite');
  const db = new DatabaseSync(':memory:');
  migrate(db);
  let now = 1000;
  const mfa = require('../src/auth/mfa').install(db, '', () => {}, { now: () => now });
  const first = { id: 1, sessionHash: 'fixture-first' },
    second = { id: 2, sessionHash: 'fixture-second' };
  try {
    mfa.start(first);
    now += 299999;
    assert.equal(mfa.sweep(), 0);
    now++;
    assert.equal(mfa.sweep(), 1);
    assert.throws(() => mfa.confirm(first, ''), { status: 409 });
    mfa.start(first);
    mfa.start(second);
    assert.equal(
      mfa.sweep((id, session) => id === 2 && session === second.sessionHash),
      1
    );
    assert.throws(() => mfa.confirm(first, ''), { status: 409 });
    assert.throws(() => mfa.confirm(second, ''), { status: 401 });
    mfa.discardSession(second.sessionHash);
    assert.throws(() => mfa.confirm(second, ''), { status: 409 });
    mfa.start(first);
    mfa.shutdown();
    assert.equal(mfa.sweep(), 0);
    assert.throws(() => mfa.confirm(first, ''), { status: 409 });
    assert.throws(() => mfa.start(first), { status: 503 });
  } finally {
    mfa.shutdown();
    db.close();
  }
});

test('MFA confirmation rolls back enrollment and preserves retry on audit failure', async t => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mfa-audit-fixture-'));
  let app;
  t.after(async () => {
    if (app) await app.close();
    fs.rmSync(dir, { recursive: true, force: true });
  });
  app = createApplication(loadConfig({ DATA_DIR: dir }));
  const { db, server } = app,
    auth = server.auth;
  const password = 'Synthetic_fixture_password_1234';
  db.prepare('UPDATE web_users SET must_change=0,password=? WHERE id=1').run(hashPassword(password));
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
  assert.ok(actor);
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  const base = 'http://127.0.0.1:' + server.address().port + '/api/auth/mfa/';
  const post = (action, data) =>
    fetch(base + action, {
      method: 'POST',
      headers: { cookie, 'x-csrf-token': login.csrf, 'content-type': 'application/json' },
      body: JSON.stringify(data)
    });
  const started = await post('start', { password });
  assert.equal(started.status, 200);
  const { secret } = await started.json();
  let bits = 0,
    value = 0;
  const bytes = [];
  for (const char of secret) {
    value = (value << 5) | 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'.indexOf(char);
    bits += 5;
    if (bits >= 8) {
      bytes.push((value >>> (bits - 8)) & 255);
      bits -= 8;
    }
  }
  const key = Buffer.from(bytes);
  const confirm = () => post('confirm', { otp: hotp(key, Math.floor(Date.now() / 30000)) });
  const count = table => db.prepare('SELECT COUNT(*) n FROM ' + table).get().n;
  const auditRows = () =>
    db
      .prepare("SELECT actor,target FROM audit WHERE action='web.mfa.enrolled'")
      .all()
      .map(r => ({ ...r }));
  db.exec(
    "CREATE TEMP TRIGGER fail_mfa_audit BEFORE INSERT ON audit WHEN NEW.action='web.mfa.enrolled' BEGIN SELECT RAISE(ABORT,'fixture audit failure'); END"
  );
  const failed = await confirm();
  assert.equal(failed.status, 500);
  assert.equal(Object.hasOwn(await failed.json(), 'recovery_codes'), false);
  assert.equal(count('web_mfa'), 0);
  assert.equal(count('web_mfa_recovery'), 0);
  assert.equal(auth.stillActive(actor), true);
  assert.deepEqual(auditRows(), []);
  db.exec('DROP TRIGGER fail_mfa_audit');
  const success = await confirm();
  assert.equal(success.status, 200);
  const { recovery_codes } = await success.json();
  assert.equal(recovery_codes.length, 8);
  assert.equal(new Set(recovery_codes).size, 8);
  assert.equal(count('web_mfa'), 1);
  assert.equal(count('web_mfa_recovery'), 8);
  assert.deepEqual(auditRows(), [{ actor: 'user:1', target: '1' }]);
  assert.equal(auth.stillActive(actor), false);
  for (const code of recovery_codes) {
    const digest = crypto.createHash('sha256').update(code).digest('hex');
    assert.ok(db.prepare('SELECT 1 FROM web_mfa_recovery WHERE user_id=1 AND digest=?').get(digest));
  }
  const repeated = await confirm();
  assert.equal(repeated.status, 401);
  assert.equal(Object.hasOwn(await repeated.json(), 'recovery_codes'), false);
  assert.equal(count('web_mfa_recovery'), 8);
  assert.equal(auditRows().length, 1);
  key.fill(0);
});
