'use strict';

const test = require('node:test'),
  assert = require('node:assert/strict');
const fs = require('node:fs'),
  os = require('node:os'),
  path = require('node:path');
const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ssh-access-request-'));
process.env.DATA_DIR = dir;
const { server, mcpServer, db, adminAPI, allowed, requestBinding } = require('../server');
const { hashPassword } = require('../src/auth/identity');
function fixtureGrant(data, actor) {
  if (data.enabled === true) {
    const key = db.prepare('SELECT user_id FROM web_keys WHERE agent_id=?').get(data.agent_id);
    server.auth.api(
      { id: 1, role: 'admin', kind: 'human', enabled: 1, must_change: 0, source: 'session' },
      '/api/users/grant',
      { subject_type: 'user', subject_id: key.user_id, identity_id: data.identity_id, enabled: true }
    );
  }
  return adminAPI('POST', '/api/grants', data, actor);
}
function fixtureKey(name) {
  const actor = { id: 1, role: 'admin', kind: 'human', enabled: 1, must_change: 0, source: 'session' };
  actor.sessionHash = 'fixture-session';
  db.prepare("INSERT OR IGNORE INTO web_sessions VALUES(?,1,'fixture',?)").run(actor.sessionHash, Date.now() + 60000);
  const owner = server.auth.api(actor, '/api/users', { username: name, kind: 'service', role: 'operator' }).user;
  const key = server.auth.api(actor, '/api/keys/create', {
    user_id: owner.id,
    name: 'mcp',
    scopes: ['mcp:call'],
    expires_days: 1
  });
  return { ...key, keyId: key.id, id: key.agent_id, ownerId: owner.id };
}

test.after(async () => {
  if (server.listening) await new Promise(resolve => server.close(resolve));
  await server.shutdown();
  db.close();
  fs.rmSync(dir, { recursive: true, force: true });
});
test('access requests are bounded and isolated; only the host owner can grant a bounded lease atomically', async () => {
  db.prepare("UPDATE web_users SET password=?,must_change=0 WHERE username='admin'").run(
    hashPassword('synthetic-inbox-passphrase')
  );
  const human = { id: 1, role: 'admin', kind: 'human', enabled: 1, must_change: 0, source: 'session' };
  const adminKey = server.auth.api(human, '/api/keys/create', {
    name: 'synthetic-inbox-admin',
    scopes: ['agents:manage', 'web:read'],
    expires_days: 1
  }).token;
  const agent = fixtureKey('example-caller');
  const other = fixtureKey('example-other');
  const host = adminAPI('POST', '/api/hosts', { name: 'example-host', address: '192.0.2.10' }).id;
  const identity = adminAPI('POST', '/api/identities', {
    host_id: host,
    username: 'operator',
    key_path: '/nonexistent/example-key'
  }).id;
  adminAPI('POST', '/api/toggle', { type: 'host', id: host, enabled: true });
  adminAPI('POST', '/api/toggle', { type: 'identity', id: identity, enabled: true });
  const setGrant = enabled => fixtureGrant({ agent_id: agent.id, identity_id: identity, enabled });
  setGrant(true);
  const ownerId = Number(
    db
      .prepare("INSERT INTO web_users(username,password,kind,role) VALUES('fixture-owner',?,'human','operator')")
      .run(hashPassword('synthetic-inbox-passphrase')).lastInsertRowid
  );
  db.prepare('INSERT OR REPLACE INTO host_ownership VALUES(?,?,?)').run(host, ownerId, Date.now());
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  await new Promise(resolve => mcpServer.listen(0, '127.0.0.1', resolve));
  const webURL = 'http://127.0.0.1:' + server.address().port,
    mcpURL = 'http://127.0.0.1:' + mcpServer.address().port;
  const send = (base, route, body, headers = {}) =>
    fetch(base + route, {
      method: body === undefined ? 'GET' : 'POST',
      headers: { 'Content-Type': 'application/json', ...headers },
      body: body === undefined ? undefined : JSON.stringify(body)
    });
  const authHeader = token => (token ? { Authorization: 'Bearer ' + token } : {});
  const call = async (name, args, token = agent.token) => {
    const res = await send(
      mcpURL,
      '/mcp',
      { jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name, arguments: args } },
      authHeader(token)
    );
    return { status: res.status, body: await res.json() };
  };
  const data = result => {
    assert.equal(result.status, 200);
    assert.notEqual(result.body.result.isError, true);
    return JSON.parse(result.body.result.content[0].text);
  };
  const denied = result => {
    assert.equal(result.status, 200);
    assert.equal(result.body.result.isError, true);
    return JSON.parse(result.body.result.content[0].text).error;
  };
  const input = { identity_id: identity, minutes: 15, purpose: 'diagnostics' };
  assert.equal((await call('request_access', input, null)).status, 401);
  assert.match(denied(await call('request_access', input, other.token)), /not granted/);
  assert.match(denied(await call('request_access', { ...input, minutes: 241 })), /1–240/);
  assert.match(denied(await call('request_access', { ...input, extra: 'no' })), /fields/);
  // No request should be accepted when no live human owner can receive it.
  db.prepare('DELETE FROM host_ownership WHERE host_id=?').run(host);
  assert.match(denied(await call('request_access', input)), /No eligible host owner/);
  db.prepare('INSERT INTO host_ownership VALUES(?,?,?)').run(host, ownerId, Date.now());
  db.prepare('UPDATE web_users SET enabled=0 WHERE id=?').run(ownerId);
  assert.match(denied(await call('request_access', input)), /No eligible host owner/);
  db.prepare('UPDATE web_users SET enabled=1,must_change=1 WHERE id=?').run(ownerId);
  assert.match(denied(await call('request_access', input)), /No eligible host owner/);
  db.prepare('UPDATE web_users SET must_change=0 WHERE id=?').run(ownerId);
  assert.equal(db.prepare('SELECT COUNT(*) n FROM access_requests').get().n, 0);
  // Synthetic provenance fixture: the host owner issued the requesting key.
  db.prepare('UPDATE review_key_issuers SET issuer_id=? WHERE key_id=?').run(ownerId, agent.keyId);
  const [ticket, repeated] = await Promise.all([call('request_access', input), call('request_access', input)]).then(r =>
    r.map(data)
  );
  assert.equal(ticket.status, 'pending');
  assert.equal(repeated.request_id, ticket.request_id);
  assert.match(denied(await call('request_access', { ...input, retry_of: ticket.request_id })), /not denied/);
  assert.match(denied(await call('request_access', { ...input, retry_of: 'invalid' })), /identifier/);
  assert.match(denied(await call('request_access', { ...input, minutes: 30 })), /already pending/);
  assert.match(denied(await call('get_access_request', { request_id: ticket.request_id }, other.token)), /not found/);
  const resolution = { request_id: ticket.request_id, decision: 'approved', minutes: 5 };
  assert.equal((await send(webURL, '/api/access-requests', undefined, authHeader(adminKey))).status, 403);
  assert.equal((await send(webURL, '/api/access-requests', resolution, authHeader(adminKey))).status, 403);
  const login = await send(webURL, '/api/auth/login', { username: 'admin', password: 'synthetic-inbox-passphrase' });
  assert.equal(login.status, 200);
  const adminHeaders = {
    Cookie: login.headers.get('set-cookie').split(';')[0],
    'X-CSRF-Token': (await login.json()).csrf,
    Origin: webURL
  };
  assert.deepEqual(await (await send(webURL, '/api/access-requests', undefined, adminHeaders)).json(), []);
  assert.equal((await send(webURL, '/api/access-requests', resolution, adminHeaders)).status, 409);
  const ownerLogin = await send(webURL, '/api/auth/login', {
    username: 'fixture-owner',
    password: 'synthetic-inbox-passphrase'
  });
  const cookie = ownerLogin.headers.get('set-cookie').split(';')[0],
    { csrf } = await ownerLogin.json(),
    headers = { Cookie: cookie, 'X-CSRF-Token': csrf, Origin: webURL };
  assert.equal((await send(webURL, '/api/access-requests', resolution, { Cookie: cookie })).status, 403);
  const list = await send(webURL, '/api/access-requests', undefined, headers);
  assert.equal(list.status, 200);
  assert.equal((await list.json())[0].id, ticket.request_id);
  const inbox = await send(webURL, '/api/owner/inbox', undefined, headers);
  assert.equal(inbox.status, 200);
  assert.deepEqual(
    (await inbox.json()).access_requests.map(r => r.id),
    [ticket.request_id]
  );
  assert.equal((await send(webURL, '/api/access-requests', { ...resolution, minutes: 16 }, headers)).status, 400);
  assert.equal((await send(webURL, '/api/access-requests', { ...resolution, minutes: 0 }, headers)).status, 400);
  assert.equal(
    (await send(webURL, '/api/access-requests', { ...resolution, agent_id: other.id }, headers)).status,
    400
  );
  assert.equal((await send(webURL, '/api/access-requests', resolution, authHeader(agent.token))).status, 403);
  assert.equal(db.prepare('SELECT COUNT(*) n FROM leases').get().n, 0);
  // Storage failure must roll back lease creation, request status and audit.
  db.exec(
    "CREATE TRIGGER fixture_fail_approval BEFORE UPDATE ON access_requests WHEN NEW.status='approved' BEGIN SELECT RAISE(ABORT,'fixture rollback'); END;"
  );
  assert.notEqual((await send(webURL, '/api/access-requests', resolution, headers)).status, 200);
  assert.equal(db.prepare('SELECT COUNT(*) n FROM leases').get().n, 0);
  assert.equal(db.prepare('SELECT status FROM access_requests WHERE id=?').get(ticket.request_id).status, 'pending');
  db.exec('DROP TRIGGER fixture_fail_approval');
  const decisions = await Promise.all([
    send(webURL, '/api/access-requests', resolution, headers),
    send(webURL, '/api/access-requests', resolution, headers)
  ]);
  assert.deepEqual(decisions.map(x => x.status).sort(), [200, 409]);
  const approvedRequest = await decisions.find(x => x.status === 200).json();
  assert.equal(approvedRequest.status, 'approved');
  assert.equal(approvedRequest.lease_active, true);
  assert.ok(
    approvedRequest.lease_expires > Date.now() + 4 * 60000 && approvedRequest.lease_expires <= Date.now() + 5 * 60000
  );
  assert.deepEqual(data(await call('get_access_request', { request_id: ticket.request_id })), approvedRequest);
  assert.equal(data(await call('get_access_status', { identity_id: identity })).active_lease, true);
  assert.equal(db.prepare('SELECT COUNT(*) n FROM leases').get().n, 1);
  assert.equal(db.prepare('SELECT COUNT(*) n FROM jobs').get().n, 0);
  const lease = db.prepare('SELECT * FROM leases').get();
  assert.equal(lease.agent_id, agent.id);
  assert.equal(lease.identity_id, identity);
  assert.equal(
    db.prepare("SELECT actor FROM audit WHERE action='access.request.approved' AND target=?").get(ticket.request_id)
      .actor,
    'user:' + ownerId
  );
  assert.equal(
    db.prepare("SELECT actor FROM audit WHERE action='lease.create' AND target=?").get(lease.id).actor,
    'user:' + ownerId
  );
  adminAPI('POST', '/api/leases/revoke', { id: lease.id });
  assert.equal(data(await call('get_access_request', { request_id: ticket.request_id })).lease_active, false);
  assert.equal(data(await call('get_access_status', { identity_id: identity })).active_lease, false);
  const expiring = data(await call('request_access', input));
  db.prepare('UPDATE access_requests SET expires=? WHERE id=?').run(Date.now() - 1000, expiring.request_id);
  assert.equal(data(await call('get_access_request', { request_id: expiring.request_id })).status, 'expired');
  const revoked = data(await call('request_access', input));
  setGrant(false);
  assert.equal(
    (
      await send(
        webURL,
        '/api/access-requests',
        { request_id: revoked.request_id, decision: 'approved', minutes: 5 },
        headers
      )
    ).status,
    409
  );
  assert.match(denied(await call('get_access_request', { request_id: revoked.request_id })), /not found/);
  setGrant(true);
  assert.equal(data(await call('get_access_request', { request_id: revoked.request_id })).status, 'revoked');
  let previous = revoked.request_id;
  for (let n = 3; n < 10; n++) {
    // First prove an ordinary identical submission after denial gets a new ID;
    // then exercise explicit retries for clients that cache identical calls.
    const args = n <= 4 ? input : { ...input, retry_of: previous };
    const pending = data(await call('request_access', args));
    assert.equal(pending.status, 'pending');
    assert.notEqual(pending.request_id, previous);
    assert.equal(data(await call('request_access', args)).request_id, pending.request_id);
    if (n === 5) {
      const inbox = await send(webURL, '/api/owner/inbox', undefined, headers);
      assert.deepEqual(
        (await inbox.json()).access_requests.map(r => r.id),
        [pending.request_id]
      );
      const replay = { request_id: previous, decision: 'approved', minutes: 5 };
      assert.equal((await send(webURL, '/api/access-requests', replay, headers)).status, 409);
      assert.equal(data(await call('get_access_request', { request_id: previous })).status, 'denied');
    }
    const response = await send(
      webURL,
      '/api/access-requests',
      { request_id: pending.request_id, decision: 'denied' },
      headers
    );
    assert.equal(response.status, 200);
    assert.equal((await response.json()).status, 'denied');
    assert.equal(data(await call('get_access_request', { request_id: pending.request_id })).status, 'denied');
    previous = pending.request_id;
  }
  assert.equal(db.prepare('SELECT COUNT(*) n FROM leases').get().n, 1);
  assert.match(denied(await call('request_access', input)), /limit reached/);
  assert.match(denied(await call('request_access', { ...input, retry_of: previous })), /limit reached/);
  // A service key's human issuer can review it as the host owner, but
  // the service key itself cannot approve and lease review alone never executes.
  adminAPI('POST', '/api/leases', { agent_id: agent.id, identity_id: identity, minutes: 5 });
  const command = data(await call('execute', { identity_id: identity, command: 'systemctl restart example.service' }));
  assert.equal(command.status, 'pending_approval');
  const commandInbox = await send(webURL, '/api/owner/inbox', undefined, headers);
  assert.deepEqual(
    (await commandInbox.json()).commands.map(r => r.id),
    [command.job_id]
  );
  const decision = { job_id: command.job_id, approve: true };
  assert.equal((await send(webURL, '/api/approvals', decision, authHeader(agent.token))).status, 403);
  assert.equal((await send(webURL, '/api/approvals', decision, adminHeaders)).status, 403);
  assert.equal(db.prepare('SELECT status FROM jobs WHERE id=?').get(command.job_id).status, 'pending');
  assert.equal((await send(webURL, '/api/approvals', decision, headers)).status, 200);
  const approved = db.prepare('SELECT status,approval_user,approval_source FROM jobs WHERE id=?').get(command.job_id);
  assert.equal(approved.approval_user, ownerId);
  assert.equal(approved.approval_source, 'human_webui');
  assert.ok(['queued', 'running', 'failed'].includes(approved.status));
  assert.equal((await send(webURL, '/api/approvals', decision, headers)).status, 404);
  for (const hidden of ['\u00a0', '\u034f', '\ufe0f', '\u3164', '\u2800', '\u{e0100}'])
    assert.match(
      denied(
        await call('execute', { identity_id: identity, command: 'systemctl restart example' + hidden + '.service' })
      ),
      /denied by policy/,
      JSON.stringify(hidden)
    );
  // Rows admitted before the hidden-character rule must still be refused at approval time.
  const legacy = data(await call('execute', { identity_id: identity, command: 'systemctl restart legacy.service' }));
  const legacyRow = { ...db.prepare('SELECT * FROM jobs WHERE id=?').get(legacy.job_id) };
  legacyRow.command = 'systemctl restart legacy\u200b.service';
  db.prepare('UPDATE jobs SET command=?,request_binding=? WHERE id=?').run(
    legacyRow.command,
    requestBinding(legacyRow, allowed(agent.id, identity)),
    legacy.job_id
  );
  const legacyDecision = await send(webURL, '/api/approvals', { job_id: legacy.job_id, approve: true }, headers);
  assert.equal(legacyDecision.status, 403);
  assert.match((await legacyDecision.json()).error, /denied by policy/);
  assert.equal(db.prepare('SELECT status FROM jobs WHERE id=?').get(legacy.job_id).status, 'pending');
});
