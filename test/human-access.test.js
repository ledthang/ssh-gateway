'use strict';
const test = require('node:test'),
  assert = require('node:assert/strict');
const fs = require('node:fs'),
  path = require('node:path'),
  os = require('node:os');
const { openStorage } = require('../src/core/storage');
const { createAuthorization } = require('../src/core/authorization');
const { createConsole } = require('../src/services/console');
const validation = require('../src/core/validation');

function fixture(t) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'human-access-'));
  const storage = openStorage(dir);
  const webAuth = require('../src/auth/identity').install(storage.db, () => {}, undefined, undefined, dir);
  const state = { failed: false, connectable: true };
  const retention = { failed: () => state.failed, admit() {}, fault() {} };
  const auth = createAuthorization({
    ...storage,
    ...validation,
    webAuth,
    retention,
    canConnect: () => state.connectable
  });
  const consoleService = createConsole({ ...storage, ...validation, ...auth, webAuth, retention, DIR: dir });
  t.after(async () => {
    await consoleService.shutdownConsole();
    storage.db.close();
    fs.rmSync(dir, { recursive: true, force: true });
  });
  storage.db.exec(`UPDATE web_users SET must_change=0 WHERE id=1;
 INSERT INTO web_users(id,username,kind,role) VALUES(2,'operator','human','operator');
 INSERT INTO hosts(id,name,address,port,enabled) VALUES(1,'example-host','192.0.2.10',22,1);
 INSERT INTO identities(id,host_id,username,key_path,enabled) VALUES(1,1,'operator','fixture',1);`);
  const session = id => {
    storage.exec('INSERT INTO web_sessions VALUES(?,?,?,?)', 'fixture-' + id, id, 'fixture', Date.now() + 60000);
    return {
      ...storage.one('SELECT * FROM web_users WHERE id=?', id),
      source: 'session',
      sessionHash: 'fixture-' + id
    };
  };
  const grant = (user, bits) => storage.exec("INSERT INTO web_permissions VALUES(1,'user',?,?)", user, bits);
  return { ...storage, auth, consoleService, state, session, grant };
}

test('human SSH access requires a live credential, an identity grant and an available target', t => {
  const { auth, state, session, grant, exec } = fixture(t);
  const admin = session(1),
    operator = session(2);
  assert.equal(auth.humanAccess(admin, 1), null, 'administrators still need an explicit assignment');
  grant(2, 2);
  assert.equal(auth.humanAccess(operator, 1), null, 'file access does not imply terminal access');
  assert.ok(auth.humanAccess(operator, 1, 'sftp:read'));
  exec('UPDATE web_permissions SET capabilities=3 WHERE subject_id=2');
  assert.equal(auth.humanAccess(operator, 1).host_name, 'example-host');
  for (const [name, change, undo] of [
    ['retention fault', () => (state.failed = true), () => (state.failed = false)],
    ['host trust', () => (state.connectable = false), () => (state.connectable = true)],
    ['disabled host', () => exec('UPDATE hosts SET enabled=0'), () => exec('UPDATE hosts SET enabled=1')],
    [
      'disabled account',
      () => exec('UPDATE web_users SET enabled=0 WHERE id=2'),
      () => exec('UPDATE web_users SET enabled=1 WHERE id=2')
    ]
  ]) {
    change();
    assert.equal(auth.humanAccess(operator, 1), null, name);
    undo();
  }
  exec("DELETE FROM web_sessions WHERE hash='fixture-2'");
  assert.equal(auth.humanAccess(operator, 1), null, 'revoked session');
});

test('console uses the shared access path and rechecks the stored credential on every read', t => {
  const { consoleService, session, grant, exec, one } = fixture(t);
  const admin = session(1),
    operator = session(2);
  grant(2, 1);
  assert.throws(
    () => consoleService.consoleAPI('POST', '/api/console/execute', { identity_id: 1, command: 'true' }, operator),
    { status: 403 },
    'console stays an administrator feature'
  );
  assert.throws(
    () => consoleService.consoleAPI('POST', '/api/console/execute', { identity_id: 1, command: 'true' }, admin),
    { status: 403 },
    'administrator without an assignment'
  );
  grant(1, 1);
  exec(
    "INSERT INTO console_jobs(id,identity_id,command,status,created,owner_id,credential_source,credential_ref) VALUES('job',1,'true','completed',?,1,'session','fixture-1')",
    Date.now()
  );
  assert.equal(consoleService.consoleAPI('GET', '/api/console/jobs/job', {}, admin).status, 'completed');
  exec("DELETE FROM web_permissions WHERE subject_id=1 AND subject_type='user'");
  assert.throws(() => consoleService.consoleAPI('GET', '/api/console/jobs/job', {}, admin), { status: 403 });
  assert.equal(one("SELECT result_revoked FROM console_jobs WHERE id='job'").result_revoked, 1);
});
