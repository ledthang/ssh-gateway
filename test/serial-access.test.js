'use strict';

const test = require('node:test'),
  assert = require('node:assert/strict');
const fs = require('node:fs'),
  os = require('node:os'),
  path = require('node:path');
const { openStorage } = require('../src/core/storage');
const { install, hashPassword } = require('../src/auth/identity');
const { loadSerialPort, createSerialAccess } = require('../src/services/serial-access');

const config = { id: 'example-port', label: 'Example console', enrollment: 'baf7ee5b-ba2e-45ea-987e-c8025dfaa6b8' };
const replacement = { ...config, enrollment: 'b655312c-415a-4d76-aa21-2db1a064775c' };

test('serial enrollment is operator-provided, one port only, and absent by default', () => {
  assert.equal(loadSerialPort(undefined), null);
  assert.deepEqual(loadSerialPort(JSON.stringify(config)), config);
  for (const entry of [
    [],
    null,
    { ...config, id: 'bad\n' },
    { ...config, label: 'Bad\n' },
    { ...config, enrollment: config.enrollment + '\n' },
    { ...config, enrollment: 'example' },
    { ...config, device: '/example/device' },
    { ...config, group: 'operator' }
  ]) {
    assert.throws(() => loadSerialPort(JSON.stringify(entry)), /Invalid SERIAL_PORT_JSON/);
  }
});

test('serial authority requires a live MFA browser credential and explicit revision-bound grant', async t => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sg-serial-access-'));
  const store = openStorage(dir),
    { db, one, exec, hash } = store;
  t.after(() => {
    db.close();
    fs.rmSync(dir, { recursive: true, force: true });
  });
  const webAuth = install(
    db,
    () => {},
    () => {},
    () => {},
    dir
  );
  const password = 'Example_Login_Password_2026',
    encoded = hashPassword(password);
  exec('UPDATE web_users SET password=?,must_change=0 WHERE id=1', encoded);
  exec(
    "INSERT INTO web_users(id,username,kind,role,password) VALUES(2,'operator','human','operator',?),(3,'automation','service','operator',NULL)",
    encoded
  );

  async function login(username, otp) {
    let cookie;
    await webAuth.login(
      { headers: {} },
      {
        setHeader(_name, value) {
          cookie = [].concat(value)[0].split(';')[0];
        }
      },
      { username, password, otp }
    );
    return webAuth.authenticate({ headers: { cookie } });
  }
  function mfa(id, code) {
    // Inject an enrolled authenticator and a synthetic one-use recovery factor.
    exec("INSERT OR IGNORE INTO web_mfa(user_id,secret,last_step) VALUES(?,x'00',-1)", id);
    exec('INSERT INTO web_mfa_recovery(user_id,digest) VALUES(?,?)', id, hash(code));
  }
  const passwordOnly = await login('operator');
  assert.equal(webAuth.liveMfaHuman(passwordOnly), false);
  mfa(1, '1'.repeat(32));
  mfa(2, '2'.repeat(32));
  mfa(2, '3'.repeat(32));
  // Even a live credential predating enrollment is not enough.
  assert.equal(webAuth.liveMfaHuman({ ...passwordOnly, mfa_verified: true }), false);
  await assert.rejects(login('operator', '0'.repeat(32)), { status: 401 });

  const admin = await login('admin', '1'.repeat(32));
  const operator = await login('operator', '2'.repeat(32));
  const otherSession = await login('operator', '3'.repeat(32));
  assert.ok(webAuth.liveMfaHuman(admin));
  assert.ok(webAuth.liveMfaHuman(operator));

  let now = 1000;
  const create = serialPort =>
    createSerialAccess({ ...store, webAuth, serialPort, retention: { admitWrite() {} }, now: () => now });
  const serial = create(config);
  const port = config.id,
    grant = (enabled = true) => ({ port_id: port, user_id: 2, enabled });
  assert.equal(serial.visiblePort(admin), null);
  assert.throws(() => serial.issueTicket(admin, port), { status: 404 });
  assert.throws(() => serial.setGrant(operator, grant()), { status: 403 });
  assert.throws(() => serial.setGrant({ ...admin, source: 'key' }, grant()), { status: 403 });
  assert.throws(() => serial.setGrant(admin, { ...grant(), user_id: 3 }), { status: 404 });
  assert.throws(() => serial.setGrant(admin, { ...grant(), port_id: 'another-port' }), { status: 404 });
  serial.setGrant(admin, grant());
  const selected = serial.visiblePort(operator);
  assert.deepEqual(selected, { id: port, label: config.label, selection: selected.selection });
  assert.match(selected.selection, /^[a-f0-9]{64}$/);
  assert.throws(() => serial.issueTicket(operator, port), { status: 409 });
  const issue = () => serial.issueTicket(operator, port, serial.visiblePort(operator).selection);
  assert.equal(serial.visiblePort(passwordOnly), null);
  assert.equal(serial.visiblePort({ ...operator, source: 'key' }), null);
  assert.throws(() => serial.issueTicket(operator, 'another-port'), { status: 404 });

  const first = issue();
  assert.equal(first.expires_in, 15);
  assert.equal(serial.consumeTicket(otherSession, port, first.ticket), null);
  assert.equal(serial.consumeTicket(operator, 'another-port', first.ticket), null);
  const binding = serial.consumeTicket(operator, port, first.ticket);
  assert.ok(serial.stillAuthorized(operator, binding));
  assert.equal(serial.stillAuthorized(otherSession, binding), false);
  assert.equal(serial.consumeTicket(operator, port, first.ticket), null);
  const older = issue();
  const next = issue();
  assert.equal(serial.consumeTicket(operator, port, older.ticket), null);
  now += 15000;
  assert.equal(serial.consumeTicket(operator, port, next.ticket), null);

  const stale = issue();
  serial.setGrant(admin, grant(false));
  assert.equal(serial.stillAuthorized(operator, binding), false);
  serial.setGrant(admin, grant());
  assert.equal(serial.consumeTicket(operator, port, stale.ticket), null);
  assert.throws(() => serial.issueTicket(operator, port, selected.selection), { status: 409 });
  assert.equal(serial.stillAuthorized(operator, binding), false);
  assert.equal(one("SELECT COUNT(*) n FROM audit WHERE action IN ('serial.grant','serial.revoke')").n, 3);

  const loggedOut = issue();
  webAuth.logout({ setHeader() {} }, operator);
  assert.equal(one('SELECT 1 FROM web_mfa_sessions WHERE session_hash=?', operator.sessionHash), undefined);
  assert.equal(serial.consumeTicket(operator, port, loggedOut.ticket), null);
  assert.equal(serial.visiblePort(operator), null);

  const reconfigured = create(replacement);
  assert.equal(reconfigured.visiblePort(otherSession), null);
  reconfigured.setGrant(admin, grant());
  const fresh = reconfigured.visiblePort(otherSession);
  assert.equal(fresh.id, selected.id);
  assert.equal(fresh.label, selected.label);
  assert.notEqual(fresh.selection, selected.selection);
  assert.throws(() => reconfigured.issueTicket(otherSession, port, selected.selection), { status: 409 });
  assert.ok(reconfigured.issueTicket(otherSession, port, fresh.selection).ticket);
  assert.equal(create(config).visiblePort(otherSession), null, 'reverting enrollment must not restore a grant');
});
