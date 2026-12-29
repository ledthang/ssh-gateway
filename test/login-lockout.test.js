'use strict';
const test = require('node:test'),
  assert = require('node:assert/strict');
const fs = require('node:fs'),
  os = require('node:os'),
  path = require('node:path');

test('failed logins from elsewhere cannot lock an account out of a device it already used', async () => {
  const { createApplication } = require('../src/application'),
    { loadConfig } = require('../src/config'),
    { hashPassword } = require('../src/auth/identity');
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'login-lockout-fixture-'));
  let app;
  try {
    app = createApplication(loadConfig({ DATA_DIR: dir }));
    const { db } = app,
      auth = app.server.auth;
    const password = 'Synthetic_fixture_password_1234';
    db.prepare('UPDATE web_users SET password=?,must_change=0 WHERE id=1').run(hashPassword(password));
    db.prepare(
      "INSERT INTO web_users(username,kind,role,password,must_change) VALUES('fixture-peer','human','operator',?,0)"
    ).run(hashPassword(password));
    const login = async (username, secret, cookie) => {
      let issued = [];
      await auth.login(
        { headers: cookie ? { cookie } : {} },
        {
          setHeader(_k, v) {
            issued = [].concat(v);
          }
        },
        { username, password: secret }
      );
      return issued;
    };
    const failMany = async (username, cookie) => {
      for (let i = 0; i < 8; i++)
        await assert.rejects(login(username, 'wrong-password-fixture', cookie), { status: 401 });
    };

    const [session, device] = await login('admin', password);
    assert.match(session, /^sg_session=/);
    assert.match(device, /^sg_device=[A-Za-z0-9_-]{43}; HttpOnly; SameSite=Strict; Path=\/api\/auth\/login; /);
    const known = device.split(';')[0];
    assert.equal((await login('admin', password, known)).length, 1, 'a known device is not reissued');

    await failMany('admin');
    await assert.rejects(login('admin', password), { status: 429 });
    assert.match((await login('admin', password, known))[0], /^sg_session=/);
    await assert.rejects(login('admin', password, 'sg_device=' + 'x'.repeat(43)), { status: 429 });

    await failMany('admin', known);
    await assert.rejects(login('admin', password, known), { status: 429 });

    await failMany('fixture-peer');
    await assert.rejects(login('fixture-peer', password, known), { status: 429 }, 'devices are bound to one username');

    db.prepare('UPDATE web_devices SET count=0,expires=? WHERE username=?').run(Date.now() - 1, 'admin');
    await assert.rejects(login('admin', password, known), { status: 429 }, 'expired devices are not exempt');
  } finally {
    if (app) await app.close();
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
