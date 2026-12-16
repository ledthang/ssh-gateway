'use strict';
const test = require('node:test'),
  assert = require('node:assert/strict');
const fs = require('node:fs'),
  os = require('node:os'),
  path = require('node:path');
const runFile = require('node:util').promisify(require('node:child_process').execFile);
const { openStorage, migrateAccountAccess } = require('../src/core/storage');
const { install } = require('../src/ssh/managed');

test('key generation has a separate bounded budget and rechecks state after awaiting', async t => {
  const DIR = fs.mkdtempSync(path.join(os.tmpdir(), 'managed-async-'));
  const storage = openStorage(DIR),
    { db, one, exec } = storage;
  t.after(() => {
    db.close();
    fs.rmSync(DIR, { recursive: true, force: true });
  });
  const webAuth = require('../src/auth/identity').install(db, () => {}, undefined, undefined, DIR);
  migrateAccountAccess(storage);
  db.exec(
    "UPDATE web_users SET must_change=0 WHERE id=1; INSERT INTO web_users(id,username,kind,role) VALUES(2,'owner','human','operator'),(3,'successor','human','operator')"
  );
  const owner = { ...one('SELECT * FROM web_users WHERE id=2'), sessionHash: 'fixture-owner', source: 'session' };
  exec('INSERT INTO web_sessions VALUES(?,?,?,?)', owner.sessionHash, 2, 'fixture', Date.now() + 120000);
  for (let i = 1; i <= 3; i++) {
    exec('INSERT INTO hosts(id,name,address,port) VALUES(?,?,?,22)', i, 'example-' + i, 'example-' + i + '.com');
    exec('INSERT INTO host_ownership(host_id,owner_id,assigned_at) VALUES(?,?,?)', i, 2, Date.now());
  }
  let held = false,
    failNext = false;
  const gates = [],
    revoked = [];
  const managed = install({
    ...storage,
    DIR,
    webAuth,
    revokeIdentity: id => revoked.push(id),
    runKeygen: async (...args) => {
      if (held) await new Promise(resolve => gates.push(resolve));
      if (failNext) {
        failNext = false;
        throw Error('synthetic generation failure');
      }
      return runFile(...args);
    }
  });
  const call = (action, data) => managed.handle('/api/managed-ssh/' + action, data, owner);
  const generate = (host, username = 'operator') => call('generate', { host_id: host, username });
  const count = () => fs.readdirSync(path.join(DIR, 'keys')).length;
  const { id } = await generate(3);
  assert.equal(count(), 1);
  held = true;
  const first = generate(1),
    second = generate(2);
  assert.equal(gates.length, 2);
  await assert.rejects(generate(3, 'other'), { status: 409 });
  // Both child operations are still paused, but unrelated setup and revocation
  // must finish without either child returning.
  assert.equal((await call('details', { id })).id, id);
  await call('revoke', { id });
  assert.deepEqual(revoked, [id]);
  exec('UPDATE hosts SET port=2222 WHERE id=1');
  exec('UPDATE host_ownership SET owner_id=3 WHERE host_id=2');
  const rejects = [assert.rejects(first, { status: 409 }), assert.rejects(second, { status: 403 })];
  held = false;
  for (const resume of gates.splice(0)) resume();
  await Promise.all(rejects);
  assert.equal(count(), 1);
  assert.equal(one('SELECT count(*) n FROM identities').n, 1);
  failNext = true;
  await assert.rejects(generate(1), { status: 500 });
  assert.equal(count(), 1);
  const next = await generate(1);
  assert.equal(next.port, 2222);
  assert.equal(count(), 2);
  // An in-flight replacement must not commit after an intervening disable.
  held = true;
  const replacement = call('regenerate', { id });
  assert.equal(gates.length, 1);
  managed.beforeToggle(id, false);
  const rejected = assert.rejects(replacement, { status: 409 });
  held = false;
  gates.shift()();
  await rejected;
  assert.equal(count(), 2);
  assert.equal(one('SELECT status FROM managed_ssh WHERE identity_id=?', id).status, 'revoked');
  const regenerated = await call('regenerate', { id });
  assert.equal(regenerated.status, 'draft');
  assert.equal(count(), 3);
});
