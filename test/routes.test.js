'use strict';
const test = require('node:test'),
  assert = require('node:assert/strict');
const fs = require('node:fs'),
  os = require('node:os'),
  path = require('node:path'),
  crypto = require('node:crypto');
const { routes, findRoute } = require('../src/http/routes');

const SCOPES = ['web:read', 'hosts:manage', 'agents:manage', 'users:manage', 'ssh:connect', 'sftp:read', 'sftp:write'];

test('every API route declares an explicit gate scope and valid control metadata', () => {
  for (const [name, route] of routes) {
    assert.ok(route.scope === null || SCOPES.includes(route.scope), name + ' scope');
    assert.ok(route.control === undefined || route.control === 'any' || SCOPES.includes(route.control), name);
    assert.ok(route.owner === undefined || route.owner.every(m => ['GET', 'POST'].includes(m)), name);
    assert.ok(route.audit === undefined || route.audit === true || typeof route.audit === 'string', name);
  }
  assert.equal(findRoute('/api/console/jobs/' + crypto.randomUUID()).scope, 'ssh:connect');
  assert.equal(findRoute('/api/console/jobs/'), undefined);
  assert.equal(findRoute('/api/unregistered-fixture'), undefined);
  assert.equal(findRoute('/api/sftp/'), undefined);
});

test('every API path referenced by server source is registered', () => {
  const files = [];
  const walk = dir => {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true }))
      if (entry.isDirectory()) walk(path.join(dir, entry.name));
      else if (entry.name.endsWith('.js')) files.push(path.join(dir, entry.name));
  };
  walk(path.join(__dirname, '..', 'src'));
  const missing = new Set();
  for (const file of files)
    for (const [, literal] of fs.readFileSync(file, 'utf8').matchAll(/'(\/api\/[a-z0-9/_-]*[a-z0-9_-])'/g))
      if (!findRoute(literal) && ![...routes.keys()].some(name => name.startsWith(literal + '/')))
        missing.add(path.basename(file) + ': ' + literal);
  assert.deepEqual([...missing], []);
});

test('unregistered API paths and gate fall-through are denied for administrators', async () => {
  const { createApplication } = require('../src/application'),
    { loadConfig } = require('../src/config');
  const DIR = fs.mkdtempSync(path.join(os.tmpdir(), 'routes-fixture-'));
  let app;
  try {
    app = createApplication(loadConfig({ DATA_DIR: DIR }));
    const { db, server } = app;
    db.exec('UPDATE web_users SET must_change=0 WHERE id=1');
    const digest = v => crypto.createHash('sha256').update(v).digest('hex');
    const token = crypto.randomBytes(32).toString('base64url'),
      csrf = digest('ssh-gateway/csrf/v2:' + token);
    db.prepare('INSERT INTO web_sessions VALUES(?,?,?,?)').run(digest(token), 1, digest(csrf), Date.now() + 60000);
    const admin = { cookie: 'sg_session=' + token, 'x-csrf-token': csrf, 'content-type': 'application/json' };
    await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
    const base = 'http://127.0.0.1:' + server.address().port;
    const call = (method, route, headers = admin) =>
      fetch(base + route, { method, headers, body: method === 'POST' ? '{}' : undefined }).then(r => r.status);

    assert.equal(await call('GET', '/api/auth/me'), 200);
    for (const route of ['/api/unregistered-fixture', '/api/agents', '/api/hosts/', '/api/sftp/unknown'])
      for (const method of ['GET', 'POST']) {
        assert.equal(await call(method, route), 404, method + ' ' + route);
        assert.equal(await call(method, route, {}), 404, 'anonymous ' + method + ' ' + route);
      }
    // Handler-authorized routes must not fall through to the generic admin API.
    assert.equal(await call('POST', '/api/auth/session'), 403);
    assert.equal(await call('GET', '/api/hosts/update'), 403);
    assert.equal(await call('GET', '/api/hosts/organize'), 403);
  } finally {
    if (app) await app.close();
    fs.rmSync(DIR, { recursive: true, force: true });
  }
});
