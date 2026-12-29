'use strict';
const test = require('node:test'),
  assert = require('node:assert/strict');
const fs = require('node:fs'),
  path = require('node:path'),
  os = require('node:os');
const { openStorage } = require('../src/core/storage');
const { createAuthorization } = require('../src/core/authorization');
const { createAdminAPI } = require('../src/http/admin');
const { principalOf, systemPrincipal } = require('../src/core/principal');
const validation = require('../src/core/validation');

function fixture(t) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'admin-principal-'));
  const storage = openStorage(dir);
  t.after(() => {
    storage.db.close();
    fs.rmSync(dir, { recursive: true, force: true });
  });
  const webAuth = require('../src/auth/identity').install(storage.db, () => {}, undefined, undefined, dir);
  storage.db.exec(`UPDATE web_users SET must_change=0 WHERE id=1;
 INSERT INTO web_users(id,username,kind,role) VALUES(2,'operator','human','operator');`);
  const auth = createAuthorization({ ...storage, ...validation, webAuth });
  const managed = { ensureLegacyPath() {}, beforeToggle() {}, assertEnable() {}, metadata: () => [] };
  const adminAPI = createAdminAPI({ ...storage, ...validation, ...auth, webAuth, managed, revokeIdentity() {} });
  return { ...storage, auth, adminAPI };
}
const session = id => principalOf({ id, source: 'session' });
const key = id => principalOf({ id, key_id: 7, source: 'key' });

test('principal fields, not the audit name, decide human administrator authority', t => {
  const { auth } = fixture(t);
  assert.ok(auth.humanAdmin(session(1)));
  assert.ok(!auth.humanAdmin(key(1)), 'an API key is not a human session');
  assert.ok(!auth.humanAdmin(session(2)), 'operators are not administrators');
  assert.ok(!auth.humanAdmin({ name: 'user:1', userId: null, session: false }), 'a forged audit name grants nothing');
  assert.ok(!auth.humanAdmin(systemPrincipal('admin')));
  assert.ok(!auth.humanAdmin('user:1'), 'legacy string principals are not parsed');
});

test('administrative API refuses string principals and derives host ownership from the session', t => {
  const { adminAPI, one } = fixture(t);
  assert.throws(
    () => adminAPI('POST', '/api/hosts', { name: 'example-host', address: '192.0.2.10' }, 'user:1'),
    TypeError
  );
  assert.equal(one('SELECT COUNT(*) n FROM hosts').n, 0);
  const owned = adminAPI('POST', '/api/hosts', { name: 'example-host', address: '192.0.2.10' }, session(1)).id;
  assert.equal(one('SELECT owner_id FROM host_ownership WHERE host_id=?', owned).owner_id, 1);
  const unowned = adminAPI('POST', '/api/hosts', { name: 'other-host', address: '192.0.2.11' }, key(1)).id;
  assert.equal(one('SELECT owner_id FROM host_ownership WHERE host_id=?', unowned), undefined);
  assert.equal(
    one("SELECT actor FROM audit WHERE action='host.create' AND target=?", String(unowned)).actor,
    'key:7:user:1'
  );
  assert.throws(
    () =>
      adminAPI(
        'POST',
        '/api/hosts/transfer',
        { host_id: owned, owner_id: 2, confirm: true, expected_owner_id: 1, expected_ownership_revision: 0 },
        key(1)
      ),
    { status: 403 }
  );
});
