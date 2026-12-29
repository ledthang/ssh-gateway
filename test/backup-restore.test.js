'use strict';
const test = require('node:test'),
  assert = require('node:assert/strict'),
  fs = require('node:fs'),
  os = require('node:os'),
  path = require('node:path'),
  crypto = require('node:crypto');
const { createApplication } = require('../src/application'),
  { loadConfig } = require('../src/config'),
  { hashPassword } = require('../src/auth/identity');
const vault = require('../src/ssh/key-vault'),
  provider = require('../src/approval/provider');
test('offline synthetic full-volume backup restores account, encrypted SSH and provider secrets', async () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'gateway-backup-')),
    dir = path.join(root, 'data'),
    backup = path.join(root, 'backup');
  let app;
  const password = 'Synthetic_backup_password_1234',
    secret = ['synthetic', 'provider', 'fixture', 'only'].join('-');
  const open = () => createApplication(loadConfig({ DATA_DIR: dir }));
  const login = async auth => {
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
    return auth.authenticate({ headers: { cookie } });
  };
  try {
    app = open();
    app.db.prepare("UPDATE web_users SET password=?,must_change=0 WHERE username='admin'").run(hashPassword(password));
    assert.equal((await login(app.server.auth)).role, 'admin');
    const host = app.adminAPI('POST', '/api/hosts', { name: 'example-host', address: '192.0.2.10' }).id;
    const id = crypto.randomUUID(),
      folder = path.join(dir, 'keys', id),
      file = path.join(folder, 'id_ed25519');
    fs.mkdirSync(folder, { mode: 0o700 });
    const plaintext = Buffer.from('synthetic encrypted backup fixture');
    fs.writeFileSync(file, vault.protect(dir, id, plaintext), { mode: 0o600 });
    const identity = Number(
      app.db.prepare('INSERT INTO identities(host_id,username,key_path) VALUES(?,?,?)').run(host, 'operator', file)
        .lastInsertRowid
    );
    app.db.prepare('INSERT INTO managed_ssh(identity_id,active_key) VALUES(?,?)').run(identity, id);
    const settings = provider.install(app.db, {}, undefined, dir);
    settings.save({
      revision: settings.summary().revision,
      mode: 'custom',
      endpoint: 'https://review.example.com/v1/chat/completions',
      model: 'fixture-model',
      timeout_ms: 1000,
      secret
    });
    await app.close();
    app = null;
    fs.cpSync(dir, backup, { recursive: true, preserveTimestamps: true });
    fs.rmSync(dir, { recursive: true, force: true });
    fs.cpSync(backup, dir, { recursive: true, preserveTimestamps: true });
    app = open();
    assert.equal((await login(app.server.auth)).role, 'admin');
    assert.equal(app.db.prepare('SELECT name FROM hosts WHERE id=?').get(host).name, 'example-host');
    assert.equal(app.db.prepare('SELECT active_key FROM managed_ssh WHERE identity_id=?').get(identity).active_key, id);
    assert.deepEqual(vault.load(dir, file), plaintext);
    assert.equal(fs.readFileSync(file).includes(plaintext), false);
    const restored = provider.install(app.db, {}, undefined, dir).settings();
    assert.equal(restored.enabled, true);
    assert.equal(restored.secret, secret);
    await app.close();
    app = null;
  } finally {
    if (app) await app.close();
    fs.rmSync(root, { recursive: true, force: true });
  }
});
