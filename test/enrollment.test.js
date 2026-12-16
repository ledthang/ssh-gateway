'use strict';
const test = require('node:test'),
  assert = require('node:assert/strict');
const crypto = require('node:crypto'),
  fs = require('node:fs'),
  os = require('node:os'),
  path = require('node:path');
const { openStorage, migrateAccountAccess } = require('../src/core/storage');
const { createEnrollment } = require('../src/services/enrollment');
const validation = require('../src/core/validation');
function fixtureKey() {
  const bytes = Buffer.concat([Buffer.from('0000000b7373682d6564323535313900000020', 'hex'), crypto.randomBytes(32)]);
  return {
    blob: bytes.toString('base64'),
    fingerprint: 'SHA256:' + crypto.createHash('sha256').update(bytes).digest('base64').replace(/=+$/, '')
  };
}
test('one-use grants bind a live owner to an exact destination, username and pinned key', async t => {
  const DIR = fs.mkdtempSync(path.join(os.tmpdir(), 'enroll-'));
  const storage = openStorage(DIR),
    { db, one, exec } = storage;
  t.after(() => {
    db.close();
    fs.rmSync(DIR, { recursive: true, force: true });
  });
  const webAuth = require('../src/auth/identity').install(db, () => {}, undefined, undefined, DIR);
  migrateAccountAccess(storage);
  db.exec(`UPDATE web_users SET must_change=0 WHERE id=1;
 INSERT INTO web_users(id,username,kind,role) VALUES(2,'owner','human','operator'),(3,'other','human','operator'),(4,'worker','service','operator')`);
  function session(id) {
    exec('INSERT INTO web_sessions VALUES(?,?,?,?)', 'actor-' + id, id, 'fixture', Date.now() + 60000);
    return { ...one('SELECT * FROM web_users WHERE id=?', id), sessionHash: 'actor-' + id, source: 'session' };
  }
  const admin = session(1),
    owner = session(2),
    other = session(3),
    key = fixtureKey(),
    wrong = fixtureKey();
  let offered = wrong,
    calls = 0;
  const managed = require('../src/ssh/managed').install({
    ...storage,
    webAuth,
    DIR,
    revokeIdentity: () => {},
    runCommand: async (file, args) => {
      calls++;
      if (file.endsWith('ssh-keyscan')) return { stdout: 'fixture ssh-ed25519 ' + offered.blob };
      assert.ok(args.includes('StrictHostKeyChecking=yes'));
      assert.ok(args.includes('operator@192.0.2.10'));
      return { stdout: '' };
    }
  });
  const service = createEnrollment({ ...storage, ...validation, webAuth, managed });
  const rule = {
    user_id: 2,
    enabled: true,
    address: '192.0.2.10',
    port: 22,
    username: 'operator',
    fingerprint: key.fingerprint
  };
  const configure = fields => service.configure(admin, { ...rule, ...fields });
  assert.throws(() => service.configure(owner, rule), { status: 403 });
  assert.throws(() => service.configure({ ...admin, source: 'key' }, rule), { status: 403 });
  for (const fields of [
    { user_id: 4 },
    { address: 'alias.example.com' },
    { address: '192.0.2.010' },
    { username: 'root' },
    { port: 0 },
    { fingerprint: 'unknown' }
  ])
    assert.throws(() => configure(fields));
  const old = configure({});
  assert.equal(service.pending(other), null);
  assert.throws(() => configure({ user_id: 3, address: '192.0.2.11' }), { status: 409 });
  assert.throws(() => configure({ user_id: 3, fingerprint: wrong.fingerprint }), { status: 409 });
  configure({ enabled: false, id: old.id });
  assert.throws(() => service.claim(owner, { ...old, name: 'draft' }), { status: 403 });
  const grant = configure({}),
    claim = { id: grant.id, name: 'example-host' };
  assert.throws(() => service.claim(other, claim), { status: 403 });
  assert.throws(() => service.claim({ ...owner, source: 'key' }, claim), { status: 403 });
  assert.throws(() => service.claim(owner, { ...claim, address: '192.0.2.11' }));
  const host = service.claim(owner, claim).id;
  assert.equal(one('SELECT enabled FROM hosts WHERE id=?', host).enabled, 0);
  assert.equal(webAuth.ownsHost(owner, host), true);
  assert.equal(service.pending(owner), null);
  assert.throws(() => service.claim(owner, claim), { status: 403 });
  assert.throws(() => configure({ enabled: false, id: grant.id }), { status: 409 });
  const call = (action, data) => managed.handle('/api/managed-ssh/' + action, data, owner);
  await assert.rejects(call('generate', { host_id: host, username: 'root' }), { status: 403 });
  const { id } = await call('generate', { host_id: host, username: 'operator' });
  assert.equal(managed.canConnect(id), false);
  await assert.rejects(call('activate', { id, enable_host: true }), { status: 409 });
  await assert.rejects(call('test', { id }), { status: 409 });
  await assert.rejects(call('pin', { id, fingerprint: wrong.fingerprint }), { status: 403 });
  assert.equal(calls, 0);
  await assert.rejects(call('scan', { id }), { status: 422 });
  exec('UPDATE hosts SET port=2222 WHERE id=?', host);
  await assert.rejects(call('scan', { id }), { status: 403 });
  exec('UPDATE hosts SET port=22 WHERE id=?', host);
  offered = key;
  await call('pin', { id, fingerprint: key.fingerprint });
  const pin = path.join(path.dirname(one('SELECT key_path FROM identities WHERE id=?', id).key_path), 'known_hosts');
  const original = fs.readFileSync(pin);
  fs.writeFileSync(pin, '192.0.2.10 ssh-ed25519 ' + wrong.blob + '\n');
  await assert.rejects(call('test', { id }), { status: 403 });
  fs.writeFileSync(pin, original);
  await call('test', { id });
  await call('activate', { id, enable_host: true });
  assert.equal(calls, 4);
  assert.equal(managed.canConnect(id), true);
  assert.equal(webAuth.canIdentity(owner, id), false);
  exec('UPDATE hosts SET port=2222 WHERE id=?', host);
  assert.equal(managed.canConnect(id), false);
  assert.equal(calls, 4);
  exec('UPDATE hosts SET port=22 WHERE id=?', host);
  const file = path.join(path.dirname(one('SELECT key_path FROM identities WHERE id=?', id).key_path), 'known_hosts');
  fs.writeFileSync(file, '192.0.2.10 ssh-ed25519 ' + wrong.blob + '\n');
  assert.equal(managed.canConnect(id), false);
  assert.equal(calls, 4);
});
