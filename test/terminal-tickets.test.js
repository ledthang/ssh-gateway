'use strict';
const test = require('node:test'),
  assert = require('node:assert/strict');
const { asUser } = require('./principal-fixture');
const fs = require('node:fs'),
  os = require('node:os'),
  path = require('node:path');

test('one account cannot take more than four of the eight terminal slots', async () => {
  const { createApplication } = require('../src/application'),
    { loadConfig } = require('../src/config'),
    { hashPassword } = require('../src/auth/identity');
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'terminal-ticket-fixture-'));
  let app;
  try {
    app = createApplication(loadConfig({ DATA_DIR: dir }));
    const { db, server, adminAPI } = app,
      auth = server.auth;
    const password = 'Synthetic_fixture_password_1234';
    db.prepare('UPDATE web_users SET password=?,must_change=0 WHERE id=1').run(hashPassword(password));
    db.prepare(
      "INSERT INTO web_users(username,kind,role,password,must_change) VALUES('fixture-peer','human','operator',?,0)"
    ).run(hashPassword(password));
    const signIn = async username => {
      let cookie;
      const login = await auth.login(
        { headers: {} },
        {
          setHeader(_k, v) {
            cookie = [].concat(v)[0].split(';')[0];
          }
        },
        { username, password }
      );
      return { actor: auth.authenticate({ headers: { cookie } }), headers: { cookie, 'x-csrf-token': login.csrf } };
    };
    const admin = await signIn('admin'),
      peer = await signIn('fixture-peer');
    const host = adminAPI('POST', '/api/hosts', { name: 'fixture-shared', address: 'example.com' }, asUser(1)).id;
    const identity = adminAPI('POST', '/api/identities', {
      host_id: host,
      username: 'operator',
      key_path: '/fixture/key'
    }).id;
    for (const [type, id] of [
      ['host', host],
      ['identity', identity]
    ])
      adminAPI('POST', '/api/toggle', { type, id, enabled: true });
    for (const subject of [admin.actor.id, peer.actor.id])
      auth.api(admin.actor, '/api/users/grant', {
        identity_id: identity,
        subject_type: 'user',
        subject_id: subject,
        enabled: true
      });
    await new Promise(r => server.listen(0, '127.0.0.1', r));
    const base = 'http://127.0.0.1:' + server.address().port;
    const ticket = headers =>
      fetch(base + '/api/terminal/ticket', {
        method: 'POST',
        headers: { ...headers, 'content-type': 'application/json' },
        body: JSON.stringify({ identity_id: identity })
      }).then(r => r.status);
    for (let i = 0; i < 4; i++) assert.equal(await ticket(admin.headers), 200, 'ticket ' + i);
    assert.equal(await ticket(admin.headers), 429);
    assert.equal(await ticket(peer.headers), 200);
  } finally {
    if (app) await app.close();
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
