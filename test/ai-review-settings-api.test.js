'use strict';
const assert = require('node:assert/strict'),
  test = require('node:test');
const fs = require('node:fs'),
  os = require('node:os'),
  path = require('node:path');
const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'reviewer-api-test-'));
const provider = 'https://review.example.com/v1/chat/completions';
process.env.DATA_DIR = dir;
let networkCalls = 0;
const fetchHttp = globalThis.fetch;
const settingsModule = require('../src/approval/provider'),
  originalInstall = settingsModule.install;
settingsModule.install = (db, env, _fetch, dir) =>
  originalInstall(
    db,
    env,
    async (url, options) => {
      networkCalls++;
      assert.equal(url, provider);
      assert.match(JSON.parse(options.body).messages[1].content, /Connection test/);
      return Response.json({
        choices: [
          {
            finish_reason: 'stop',
            message: {
              role: 'assistant',
              content: '{"classification":"unknown","risk_score":100,"reason":"uncertain"}'
            }
          }
        ]
      });
    },
    dir
  );
const log = console.log;
let bootstrap;
console.log = (...values) => {
  const line = values.join(' ');
  if (line.startsWith('Password: ')) bootstrap = line.slice(10);
};
const { server, db } = require('../server');
console.log = log;
settingsModule.install = originalInstall;

test('reviewer read, save and test require a human admin session; mutations also require CSRF', async () => {
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  const base = 'http://127.0.0.1:' + server.address().port,
    path = '/api/settings/reviewer';
  const get = (route, headers) => fetchHttp(base + route, { headers });
  const post = (route, body, headers) =>
    fetchHttp(base + route, {
      method: 'POST',
      headers: { 'content-type': 'application/json', ...headers },
      body: JSON.stringify(body)
    });
  try {
    assert.equal((await get(path)).status, 401);
    const login = await post('/api/auth/login', { username: 'admin', password: bootstrap });
    const cookie = login.headers.get('set-cookie').split(';')[0],
      { csrf } = await login.json();
    const headers = { cookie, 'x-csrf-token': csrf };
    assert.equal((await get(path, { cookie })).status, 403, 'initial password change required');
    const change = await post(
      '/api/auth/password',
      { current_password: bootstrap, new_password: 'Synthetic-Password-Only-2' },
      headers
    );
    assert.equal(change.status, 200);
    const key = await post(
      '/api/keys/create',
      { name: 'review-test-fixture', scopes: ['agents:manage', 'hosts:manage'] },
      headers
    );
    const { token } = await key.json();
    assert.equal((await get(path, { Authorization: 'Bearer ' + token })).status, 403);
    assert.equal((await post(path + '/test', {}, { Authorization: 'Bearer ' + token })).status, 403);
    assert.equal((await post(path, { mode: 'disabled' }, { cookie })).status, 403);
    assert.equal((await post(path + '/test', {}, { cookie })).status, 403);
    const secret = 'synthetic-provider-credential';
    const save = await post(
      path,
      { mode: 'custom', endpoint: provider, model: 'test-model', secret, timeout_ms: 1400, revision: 0 },
      headers
    );
    assert.equal(save.status, 200);
    const state = await save.json();
    assert.equal(state.mode, 'custom');
    assert.equal(state.has_secret, true);
    assert.equal(Object.hasOwn(state, 'secret'), false);
    const read = await get(path, { cookie });
    assert.equal((await read.text()).includes(secret), false);
    assert.equal((await post(path, { mode: 'disabled', revision: 0 }, headers)).status, 409);
    assert.equal((await post(path + '/test', { revision: 0 }, headers)).status, 409);
    const check = await post(path + '/test', { revision: state.revision }, headers);
    assert.deepEqual(await check.json(), { ok: true });
    assert.equal(networkCalls, 1);
    assert.equal(db.prepare('SELECT count(*) AS n FROM jobs').get().n, 0);
    const audit = JSON.stringify(db.prepare("SELECT action,target FROM audit WHERE action LIKE 'reviewer.%'").all());
    assert.match(audit, /reviewer.settings.update/);
    assert.match(audit, /reviewer.connection.passed/);
    assert.equal(audit.includes(secret), false);
    // Unavailable audit storage must roll back the new settings.
    db.exec(
      "CREATE TRIGGER simulate_audit_failure BEFORE INSERT ON audit WHEN NEW.action='reviewer.settings.update' BEGIN SELECT RAISE(ABORT,'synthetic audit failure'); END;"
    );
    const unsaved = await post(path, { mode: 'disabled', revision: state.revision }, headers);
    assert.equal(unsaved.status, 500);
    const persisted = await (await get(path, headers)).json();
    assert.equal(persisted.mode, 'custom');
    assert.equal(persisted.revision, state.revision);
    assert.equal(persisted.has_secret, true);
  } finally {
    await server.shutdown();
    if (server.listening) await new Promise(resolve => server.close(resolve));
    db.close();
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
