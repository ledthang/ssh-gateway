'use strict';

const assert = require('node:assert/strict'),
  test = require('node:test');
const { asUser } = require('./principal-fixture');
const fs = require('node:fs'),
  os = require('node:os'),
  path = require('node:path'),
  crypto = require('node:crypto');
const { loadRecoveryDestinations } = require('../src/services/recovery');
const { loadConfig } = require('../src/config');
const { createApplication } = require('../src/application');

const serialPort = {
  id: 'example-console',
  label: 'Example console',
  enrollment: 'd2753586-a40a-4995-9cb9-b11297759c64'
};
const destination = { host_id: 1, address: 'example-host.example.com', port: 22, kvm: 'https://console.example.com/' };

test('recovery console destinations admit only deployment-pinned HTTPS origins', () => {
  const parse = (...rows) => loadRecoveryDestinations(JSON.stringify(rows));
  assert.deepEqual(parse(destination).get(1), {
    address: destination.address,
    port: 22,
    links: { kvm: 'https://console.example.com/' }
  });
  for (const url of [
    'http://console.example.com',
    'https://user:password@console.example.com',
    'https://console.example.com/?key=example',
    'https://console.example.com/#session',
    'https://console.example.com/session/path',
    'https://console.example.com\\@other.example.com',
    'https://console.example.com/%2f',
    ' https://console.example.com',
    'https://console.example.com:99999',
    'https://console.example.com?',
    'https://console.example.com#'
  ]) {
    assert.throws(() => parse({ ...destination, kvm: url }), /Invalid RECOVERY_CONSOLES_JSON/);
  }
  assert.throws(() => parse(destination, destination), /Invalid RECOVERY_CONSOLES_JSON/);
  assert.throws(() => parse({ ...destination, port: '22' }), /Invalid RECOVERY_CONSOLES_JSON/);
  const serial = { host_id: 3, address: destination.address, port: 22, serial_enrollment: serialPort.enrollment };
  assert.deepEqual(parse(serial).get(3), {
    address: serial.address,
    port: 22,
    links: {},
    serial: serialPort.enrollment
  });
  for (const value of [null, '', serialPort.enrollment + '\n', 42])
    assert.throws(() => parse({ ...serial, serial_enrollment: value }), /Invalid RECOVERY_CONSOLES_JSON/);
});

test('recovery API isolates hosts and owners, requires explicit sharing, and clears on transfer', async t => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'gateway-recovery-'));
  const app = createApplication(
    loadConfig({
      DATA_DIR: dir,
      SERIAL_BROWSER_ENABLED: 'true',
      WEB_SECURE_COOKIE: 'true',
      SERIAL_PORT_JSON: JSON.stringify(serialPort),
      RECOVERY_CONSOLES_JSON: JSON.stringify([
        { ...destination, serial_enrollment: serialPort.enrollment },
        { host_id: 2, address: 'other.example.com', port: 22, hypervisor: 'https://hypervisor.example.com:8443/' }
      ])
    })
  );
  t.after(async () => {
    await app.close();
    fs.rmSync(dir, { recursive: true, force: true });
  });
  const { server, db, adminAPI } = app,
    run = (sql, ...args) => db.prepare(sql).run(...args),
    one = (sql, ...args) => db.prepare(sql).get(...args);
  const hash = value => crypto.createHash('sha256').update(value).digest('hex');
  db.exec(`UPDATE web_users SET must_change=0 WHERE id=1;
 INSERT INTO web_users(id,username,kind,role) VALUES
 (2,'owner','human','operator'),(3,'reader','human','operator'),(4,'other','human','operator'),(5,'service','service','operator');`);
  function session(user, mfa = false) {
    const cookie = crypto.randomBytes(32).toString('base64url'),
      csrf = hash('ssh-gateway/csrf/v2:' + cookie);
    run('INSERT INTO web_sessions VALUES(?,?,?,?)', hash(cookie), user, hash(csrf), Date.now() + 120000);
    if (mfa) {
      run("INSERT OR IGNORE INTO web_mfa VALUES(?,x'00',-1)", user);
      run('INSERT INTO web_mfa_sessions VALUES(?)', hash(cookie));
    }
    return { cookie: 'sg_session=' + cookie, 'x-csrf-token': csrf, 'content-type': 'application/json' };
  }
  const admin = session(1),
    owner = session(2),
    reader = session(3),
    other = session(4);
  const agent = server.auth.api(server.auth.authenticate({ headers: admin }), '/api/keys/create', {
    user_id: 5,
    name: 'fixture',
    scopes: ['web:read']
  });
  const key = { authorization: 'Bearer ' + agent.token, 'content-type': 'application/json' };
  const first = adminAPI('POST', '/api/hosts', { name: 'example-host', address: destination.address }, asUser(2)).id;
  const second = adminAPI('POST', '/api/hosts', { name: 'other', address: 'other.example.com' }, asUser(4)).id;
  assert.equal(first, 1);
  assert.equal(second, 2);
  run('UPDATE hosts SET enabled=1 WHERE id IN (?,?)', first, second);
  run(
    "INSERT INTO identities(id,host_id,username,key_path,enabled) VALUES(10,?,'operator','/fixture/private',1),(20,?,'other','/fixture/private',1)",
    first,
    second
  );
  run("INSERT INTO web_permissions VALUES(10,'user',3,2),(20,'user',4,1),(10,'user',5,1)");
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  const base = 'http://127.0.0.1:' + server.address().port;
  async function request(headers, route, payload) {
    const r = await fetch(base + route, {
      method: payload === undefined ? 'GET' : 'POST',
      headers,
      body: payload === undefined ? undefined : JSON.stringify(payload)
    });
    return { status: r.status, value: await r.json() };
  }
  const read = (headers, id = first) => request(headers, '/api/hosts/recovery?host_id=' + id);
  async function visible(headers, id = first) {
    const result = await request(headers, '/api/workspace/state');
    assert.equal(result.status, 200);
    const host = result.value.hosts.find(h => h.id === id);
    if (!host) return false;
    assert.equal(typeof host.recovery_available, 'boolean');
    for (const field of ['notes', 'links', 'serial', 'shared', 'recovery'])
      assert.equal(Object.hasOwn(host, field), false);
    return host.recovery_available;
  }
  const data = {
    host_id: first,
    notes: 'Use independent sign-in. <plain-text>',
    shared: false,
    kvm: true,
    hypervisor: false
  };
  const link = (headers, id = first, kind = 'kvm') =>
    fetch(base + '/api/hosts/recovery/console?host_id=' + id + '&kind=' + kind, { headers, redirect: 'manual' });
  const update = (headers, payload = data) => request(headers, '/api/hosts/recovery', payload);
  assert.deepEqual((await read(owner)).value, { configured: false });
  assert.equal(await visible(owner), false);
  assert.equal((await update(admin)).status, 403);
  assert.equal((await update(other)).status, 403);
  assert.equal((await update(key)).status, 403);
  assert.equal((await read(key)).status, 403);
  assert.equal((await read({})).status, 401);
  assert.equal((await update(owner, { ...data, url: 'https://other.example.com' })).status, 400);
  assert.equal((await update(owner, { ...data, hypervisor: true })).status, 409);
  assert.equal((await update(owner)).status, 200);
  assert.deepEqual((await read(owner)).value, {
    configured: true,
    links: [{ kind: 'kvm', url: destination.kvm }],
    notes: data.notes
  });
  assert.equal(await visible(owner), true);
  assert.equal(await visible(reader), false, 'SFTP-only access does not expose recovery');
  assert.equal(await visible(other), false);
  assert.equal(await visible(admin), false);
  assert.deepEqual((await request(owner, '/api/hosts/settings?host_id=' + first)).value.recovery, {
    available: ['kvm', 'serial'],
    notes: data.notes,
    shared: false,
    kvm: true,
    hypervisor: false
  });
  assert.equal((await read(owner, second)).status, 404);
  assert.equal((await read(other)).status, 404);
  assert.equal((await read(admin)).status, 404);
  assert.equal((await read(reader)).status, 404);
  run("UPDATE web_permissions SET capabilities=1 WHERE identity_id=10 AND subject_type='user' AND subject_id=3");
  assert.deepEqual((await read(reader)).value, { configured: false });
  assert.equal(await visible(reader), false);
  assert.equal((await update(owner, { ...data, shared: true })).status, 200);
  assert.equal((await read(reader)).value.links[0].url, destination.kvm);
  assert.equal(await visible(reader), true);
  const opened = await link(reader);
  assert.equal(opened.status, 303);
  assert.equal(opened.headers.get('location'), destination.kvm);
  assert.equal(opened.headers.get('referrer-policy'), 'no-referrer');
  assert.equal((await link(other)).status, 404);
  assert.equal((await link(reader, first, 'hypervisor')).status, 404);
  assert.equal((await update(reader)).status, 403);
  const adminMfa = session(1, true),
    ownerMfa = session(2, true),
    readerMfa = session(3, true);
  const serialFor = headers => app.serialAccess.visiblePort(server.auth.authenticate({ headers }));
  const setGrant = (id, enabled) =>
    app.serialAccess.setGrant(server.auth.authenticate({ headers: adminMfa }), {
      port_id: serialPort.id,
      user_id: id,
      enabled
    });
  setGrant(2, true);
  setGrant(3, true);
  setGrant(4, true);
  const serial = serialFor(ownerMfa),
    readerSerial = serialFor(readerMfa);
  assert.match(serial.selection, /^[a-f0-9]{64}$/);
  assert.deepEqual((await read(ownerMfa)).value.serial, serial);
  assert.equal((await read(owner)).value.serial, undefined);
  assert.deepEqual((await read(readerMfa)).value.serial, readerSerial);
  assert.equal((await read(reader)).value.serial, undefined);
  assert.equal((await read(readerMfa, second)).status, 404);
  assert.equal((await read(other, second)).value.serial, undefined);
  assert.equal((await link(ownerMfa, first, 'serial')).status, 404);
  assert.equal((await update(owner, { ...data, notes: '', kvm: false, shared: false })).status, 200);
  assert.deepEqual((await read(ownerMfa)).value, { configured: true, links: [], notes: '', serial });
  assert.deepEqual((await read(readerMfa)).value, { configured: false });
  assert.equal((await update(owner, { ...data, notes: '', kvm: false, shared: true })).status, 200);
  assert.deepEqual((await read(readerMfa)).value, { configured: true, links: [], notes: '', serial: readerSerial });
  assert.equal(await visible(readerMfa), true);
  assert.equal(await visible(reader), false);
  setGrant(3, false);
  assert.deepEqual((await read(readerMfa)).value, { configured: false });
  assert.equal(await visible(readerMfa), false);
  setGrant(3, true);
  assert.equal((await update(owner, { ...data, shared: true })).status, 200);
  run('UPDATE hosts SET suspended=1 WHERE id=?', first);
  assert.equal((await read(reader)).status, 404);
  assert.deepEqual((await read(owner)).value, { configured: false });
  run('UPDATE hosts SET suspended=0,port=2222 WHERE id=?', first);
  assert.deepEqual((await read(readerMfa)).value.links, []);
  assert.equal((await read(readerMfa)).value.serial, undefined);
  run('UPDATE hosts SET port=22 WHERE id=?', first);
  assert.equal(
    one("SELECT target FROM audit WHERE action='host.recovery.update' ORDER BY id DESC").target,
    String(first)
  );
  assert.equal(
    (
      await request(admin, '/api/hosts/transfer', {
        host_id: first,
        owner_id: 4,
        expected_owner_id: 2,
        expected_ownership_revision: one('SELECT ownership_revision FROM hosts WHERE id=?', first).ownership_revision,
        confirm: true
      })
    ).status,
    200
  );
  assert.equal((await read(owner)).status, 404);
  assert.equal((await read(reader)).status, 404);
  assert.equal((await link(reader)).status, 404);
  assert.deepEqual((await read(other)).value, { configured: false });
  assert.equal((await update(other, { ...data, notes: '', kvm: false })).status, 200);
});
