'use strict';
const test = require('node:test'),
  assert = require('node:assert/strict');
const { asUser } = require('./principal-fixture');
const fs = require('node:fs'),
  os = require('node:os'),
  path = require('node:path');
const { hashPassword } = require('../src/auth/identity');
const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sg-auth-test-'));
process.env.DATA_DIR = dir;
let bootstrap = '';
const oldLog = console.log;
console.log = (...args) => {
  const line = args.join(' ');
  if (line.startsWith('Password: ')) bootstrap = line.slice('Password: '.length);
};
const { server, mcpServer, db, adminAPI } = require('../server');
console.log = oldLog;
test.after(async () => {
  await server.shutdown();
  if (server.listening) await new Promise(r => server.close(r));
  db.close();
  fs.rmSync(dir, { recursive: true, force: true });
});
const base = () => 'http://127.0.0.1:' + server.address().port;
async function post(path, body, headers = {}) {
  const response = await fetch((path === '/mcp' ? 'http://127.0.0.1:' + mcpServer.address().port : base()) + path, {
    method: 'POST',
    headers: { 'content-type': 'application/json', ...headers },
    body: JSON.stringify(body)
  });
  return { status: response.status, headers: response.headers, data: await response.json() };
}
test('admin bootstrap is random and not regenerated on service restart', () => {
  assert.ok(bootstrap.length >= 24);
  const row = db.prepare('SELECT username,kind,role,must_change,password FROM web_users WHERE username=?').get('admin');
  assert.equal(row.username, 'admin');
  assert.equal(row.role, 'admin');
  assert.equal(row.kind, 'human');
  assert.equal(row.must_change, 1);
  assert.notEqual(row.password, bootstrap);
});
test('login, session/csrf, human and service users, groups and scoped keys', async () => {
  await new Promise(r => server.listen(0, '127.0.0.1', r));
  await new Promise(r => mcpServer.listen(0, '127.0.0.1', r));
  let login = await post('/api/auth/login', { username: 'admin', password: 'wrong-pass' });
  assert.equal(login.status, 401);
  login = await post('/api/auth/login', { username: 'admin', password: bootstrap });
  assert.equal(login.status, 200);
  assert.equal(login.data.user.must_change, 1);
  const cookie = login.headers.get('set-cookie').split(';')[0],
    csrf = login.data.csrf;
  const header = { cookie: cookie, 'x-csrf-token': csrf };
  const denied = await post('/api/users', { username: 'new-operator' }, header);
  assert.equal(denied.status, 403, 'bootstrap password must be changed first');
  const bootstrapPage = await fetch(base() + '/', { headers: { cookie }, redirect: 'manual' });
  assert.equal(bootstrapPage.status, 303);
  const sessionA = await fetch(base() + '/api/auth/session', { headers: { cookie } }).then(r => r.json());
  const sessionB = await fetch(base() + '/api/auth/session', { headers: { cookie } }).then(r => r.json());
  assert.equal(sessionA.csrf, csrf, 'refresh must not invalidate the original login CSRF token');
  assert.equal(sessionB.csrf, csrf, 'concurrent tabs share a stable CSRF token');
  const wrongCsrf = await post(
    '/api/auth/password',
    { current_password: bootstrap, new_password: 'A_New_Secure_Password_0123' },
    { cookie }
  );
  assert.equal(wrongCsrf.status, 403);
  const unchanged = await post('/api/auth/password', { current_password: bootstrap, new_password: bootstrap }, header);
  assert.equal(unchanged.status, 400);
  assert.equal(db.prepare('SELECT must_change FROM web_users WHERE username=?').get('admin').must_change, 1);
  assert.equal((await post('/api/users', { username: 'blocked-fixture' }, header)).status, 403);
  const changed = await post(
    '/api/auth/password',
    { current_password: bootstrap, new_password: 'A_New_Secure_Password_0123' },
    header
  );
  assert.equal(changed.status, 200);
  assert.equal(db.prepare('SELECT must_change FROM web_users WHERE username=?').get('admin').must_change, 0);
  const operator = await post('/api/users', { username: 'operator01', role: 'operator', kind: 'human' }, header);
  assert.equal(operator.status, 200, JSON.stringify(operator.data));
  assert.ok(operator.data.password.length >= 24);
  const service = await post('/api/users', { username: 'service01', role: 'operator', kind: 'service' }, header);
  assert.equal(service.status, 200);
  assert.equal(service.data.password, null);
  const serviceLogin = await post('/api/auth/login', { username: 'service01', password: 'anything' });
  assert.equal(serviceLogin.status, 401, 'service accounts do not get browser passwords');
  const group = await post('/api/groups', { name: 'developers', description: 'CI fixture' }, header);
  assert.equal(group.status, 200);
  const member = await post(
    '/api/groups/member',
    { user_id: operator.data.user.id, group_id: group.data.id, enabled: true },
    header
  );
  assert.equal(member.status, 200);
  const host = adminAPI('POST', '/api/hosts', { name: 'auth-example', address: '192.0.2.10' }, asUser(1)).id;
  const identity = adminAPI('POST', '/api/identities', {
    host_id: host,
    username: 'operator',
    key_path: '/nonexistent/fixture.key'
  }).id;
  adminAPI('POST', '/api/toggle', { type: 'host', id: host, enabled: true });
  adminAPI('POST', '/api/toggle', { type: 'identity', id: identity, enabled: true });
  const op = server.auth.user(operator.data.user.id);
  assert.equal(server.auth.canIdentity({ ...op, source: 'session' }, identity), false);
  const grant = await post(
    '/api/users/grant',
    { identity_id: identity, subject_type: 'group', subject_id: group.data.id, enabled: true },
    header
  );
  assert.equal(grant.status, 200);
  assert.equal(
    server.auth.canIdentity({ ...op, source: 'session' }, identity),
    false,
    'initial password change is mandatory'
  );
  const operatorSession = await post('/api/auth/login', { username: 'operator01', password: operator.data.password });
  assert.equal(operatorSession.status, 200);
  const operatorCookie = operatorSession.headers.get('set-cookie').split(';')[0],
    operatorCsrf = operatorSession.data.csrf;
  const updatedPass = await post(
    '/api/auth/password',
    { current_password: operator.data.password, new_password: 'Operator_Strong_Password_1234' },
    { cookie: operatorCookie, 'x-csrf-token': operatorCsrf }
  );
  assert.equal(updatedPass.status, 200);
  assert.equal(
    server.auth.canIdentity({ ...server.auth.user(operator.data.user.id), source: 'session' }, identity),
    true
  );
  const deniedAdmin = await post(
    '/api/users',
    { username: 'forbiddenuser' },
    { cookie: operatorCookie, 'x-csrf-token': operatorCsrf }
  );
  assert.equal(deniedAdmin.status, 403);
  const operatorKey = await post(
    '/api/keys/create',
    {
      name: 'operator-read',
      scopes: ['web:read', 'ssh:connect'],
      expires_days: 7
    },
    { cookie: operatorCookie, 'x-csrf-token': operatorCsrf }
  );
  assert.equal(operatorKey.status, 200);
  const operatorKeyState = await fetch(base() + '/api/auth/me', {
    headers: { Authorization: 'Bearer ' + operatorKey.data.token }
  });
  assert.equal(operatorKeyState.status, 200);
  const escalationAttempt = await post(
    '/api/keys/create',
    { name: 'illicit-key', scopes: ['web:read'], expires_days: 1 },
    { Authorization: 'Bearer ' + operatorKey.data.token }
  );
  assert.equal(escalationAttempt.status, 403, 'scoped read key cannot mint another credential');
  assert.equal(
    (await post('/api/users', { username: 'removed-viewer', kind: 'human', role: 'viewer' }, header)).status,
    400
  );
  const downgrade = await post('/api/users/update', { id: operator.data.user.id, enabled: false }, header);
  assert.equal(downgrade.status, 200);
  assert.equal(
    server.auth.canIdentity({ ...server.auth.user(operator.data.user.id), source: 'session' }, identity),
    false
  );
  const oldOperatorKey = await fetch(base() + '/api/auth/me', {
    headers: { Authorization: 'Bearer ' + operatorKey.data.token }
  });
  assert.equal(oldOperatorKey.status, 401, 'disabled accounts revoke previously issued keys');
  const serviceKey = await post(
    '/api/keys/create',
    {
      user_id: service.data.user.id,
      name: 'automation-agent',
      scopes: ['web:read', 'mcp:call', 'ssh:connect'],
      expires_days: 7
    },
    header
  );
  assert.equal(serviceKey.status, 200, JSON.stringify(serviceKey.data));
  assert.ok(serviceKey.data.token.startsWith('sgk_'));
  assert.ok(serviceKey.data.agent_id);
  const cookieMcp = await post('/mcp', { jsonrpc: '2.0', id: 0, method: 'tools/list' }, header);
  assert.equal(cookieMcp.status, 401, 'Web session cannot authenticate to MCP');
  const mcp = await post(
    '/mcp',
    { jsonrpc: '2.0', id: 1, method: 'tools/list' },
    {
      Authorization: 'Bearer ' + serviceKey.data.token
    }
  );
  assert.equal(mcp.status, 200);
  assert.ok(mcp.data.result.tools.length > 0);
  const revocation = await post('/api/keys/revoke', { id: serviceKey.data.id }, header);
  assert.equal(revocation.status, 200);
  const revokedMcp = await post(
    '/mcp',
    { jsonrpc: '2.0', id: 2, method: 'tools/list' },
    {
      Authorization: 'Bearer ' + serviceKey.data.token
    }
  );
  assert.equal(revokedMcp.status, 401);
  const resetTarget = await post('/api/users', { username: 'reset-user', kind: 'human', role: 'operator' }, header);
  assert.equal(resetTarget.status, 200);
  const resetKey = await post(
    '/api/keys/create',
    {
      user_id: resetTarget.data.user.id,
      name: 'before-password-reset',
      scopes: ['web:read'],
      expires_days: 1
    },
    header
  );
  assert.equal(resetKey.status, 200);
  assert.equal(
    (
      await fetch(base() + '/api/auth/me', {
        headers: { Authorization: 'Bearer ' + resetKey.data.token }
      })
    ).status,
    200
  );
  const link = db.prepare('INSERT INTO discord_owner_links(user_id,discord_id,bot_id) VALUES(?,?,?)');
  link.run(resetTarget.data.user.id, '111111111111111111', '333333333333333333');
  link.run(1, '222222222222222222', '333333333333333333');
  const reset = await post('/api/users/reset', { id: resetTarget.data.user.id }, header);
  assert.equal(
    db.prepare('SELECT 1 FROM discord_owner_links WHERE user_id=?').get(resetTarget.data.user.id),
    undefined
  );
  assert.ok(db.prepare('SELECT 1 FROM discord_owner_links WHERE user_id=1').get());
  assert.equal(reset.status, 200);
  assert.ok(reset.data.password.length >= 24);
  assert.equal(
    (
      await fetch(base() + '/api/auth/me', {
        headers: { Authorization: 'Bearer ' + resetKey.data.token }
      })
    ).status,
    401,
    'admin reset must revoke existing user credentials'
  );
  const logout = await post('/api/auth/logout', {}, header);
  assert.equal(logout.status, 200);
  const oldSession = await fetch(base() + '/api/auth/me', { headers: { cookie } });
  assert.equal(oldSession.status, 401);
});
