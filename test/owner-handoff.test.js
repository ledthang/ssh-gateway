'use strict';
const test = require('node:test'),
  assert = require('node:assert/strict');
const { asUser } = require('./principal-fixture');
const fs = require('node:fs'),
  os = require('node:os'),
  path = require('node:path'),
  crypto = require('node:crypto');
const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'owner-handoff-'));
process.env.DATA_DIR = dir;
// Hold dispatch at the queue boundary. Decisions, transactions and resumed
// dispatch all run through production code, without sleeps or a real SSH host.
const service = require('../src/services/execution'),
  create = service.createExecution;
let queue;
function pause() {
  for (let n = 0; n < 4; n++) queue.running.set('fixture-slot-' + n, { a: -1, i: -1 });
}
function release() {
  for (let n = 0; n < 4; n++) queue.running.delete('fixture-slot-' + n);
}
async function dispatch(id) {
  release();
  try {
    await queue.execute(id);
  } finally {
    pause();
  }
}
service.createExecution = deps => {
  queue = create(deps);
  return { ...queue, start: pause };
};
const { server, db, adminAPI, request, allowed, leased } = require('../server');
service.createExecution = create;
const one = (sql, ...args) => db.prepare(sql).get(...args);
const run = (sql, ...args) => db.prepare(sql).run(...args);
const hash = value => crypto.createHash('sha256').update(value).digest('hex');
function session(id) {
  const cookie = crypto.randomBytes(32).toString('base64url'),
    csrf = hash('ssh-gateway/csrf/v2:' + cookie);
  run('INSERT INTO web_sessions VALUES(?,?,?,?)', hash(cookie), id, hash(csrf), Date.now() + 120000);
  return {
    actor: { ...one('SELECT * FROM web_users WHERE id=?', id), source: 'session', sessionHash: hash(cookie) },
    headers: { cookie: 'sg_session=' + cookie, 'X-Csrf-Token': csrf, 'Content-Type': 'application/json' }
  };
}
test('owner handoff serializes decisions and invalidates queued work without affecting another host', async t => {
  t.after(async () => {
    release();
    await server.shutdown();
    if (server.listening) await new Promise(resolve => server.close(resolve));
    db.close();
    fs.rmSync(dir, { recursive: true, force: true });
  });
  run('UPDATE web_users SET must_change=0 WHERE id=1');
  db.exec(`INSERT INTO web_users(id,username,kind,role) VALUES
 (2,'owner','human','operator'),(3,'successor','human','operator'),(4,'fixture-service','service','operator')`);
  const admin = session(1),
    owner = session(2),
    next = session(3);
  const issue = (actor, name) => server.auth.api(actor, '/api/keys/create', { user_id: 4, name, scopes: ['mcp:call'] });
  const key = issue(admin.actor, 'independent'),
    agent = key.agent_id;
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  const base = 'http://127.0.0.1:' + server.address().port;
  async function post(who, route, data) {
    const response = await fetch(base + route, { method: 'POST', headers: who.headers, body: JSON.stringify(data) });
    await response.text();
    return response.status;
  }
  const approve = (job, who = owner) => post(who, '/api/approvals', { job_id: job, approve: true, minutes: 5 });
  const transfer = host =>
    post(admin, '/api/hosts/transfer', {
      host_id: host,
      expected_owner_id: 2,
      expected_ownership_revision: one('SELECT ownership_revision FROM hosts WHERE id=?', host).ownership_revision,
      owner_id: 3,
      confirm: true
    });
  function grant(i) {
    run("INSERT INTO web_permissions VALUES(?,'user',4,8)", i);
    adminAPI('POST', '/api/leases', { agent_id: agent, identity_id: i, minutes: 5 });
  }
  function fixture(name) {
    const h = adminAPI('POST', '/api/hosts', { name, address: name + '.example.com' }, asUser(2)).id;
    const i = adminAPI('POST', '/api/identities', {
      host_id: h,
      username: 'operator',
      key_path: '/nonexistent/fixture'
    }).id;
    adminAPI('POST', '/api/toggle', { type: 'host', id: h, enabled: true });
    adminAPI('POST', '/api/toggle', { type: 'identity', id: i, enabled: true });
    grant(i);
    const j = request(agent, i, 'fixture-command').job_id;
    return { h, i, j };
  }
  const state = id => one('SELECT * FROM jobs WHERE id=?', id);
  const cached = i => one('SELECT count(*) n FROM command_grants WHERE identity_id=?', i).n;
  const untouched = fixture('untouched'),
    first = fixture('first');
  assert.equal(await approve(first.j, admin), 403);
  assert.equal(await approve(first.j, next), 403);
  assert.equal(await approve(first.j), 200);
  assert.equal(state(first.j).status, 'queued');
  assert.equal(cached(first.i), 1);
  const reused = request(agent, first.i, 'fixture-command');
  assert.equal(reused.status, 'queued');
  assert.equal(state(reused.job_id).status, 'queued');
  assert.equal(await transfer(first.h), 200);
  assert.equal(cached(first.i), 0);
  assert.equal(leased(agent, first.i), false);
  assert.equal(allowed(agent, first.i), null);
  grant(first.i);
  for (const id of [first.j, reused.job_id]) {
    await dispatch(id);
    assert.equal(state(id).status, 'denied');
    assert.equal(state(id).result_revoked, 1);
  }
  const fresh = request(agent, first.i, 'fixture-command');
  assert.equal(fresh.status, 'pending_approval');
  assert.equal(await approve(fresh.job_id), 403);
  assert.equal(await approve(fresh.job_id, next), 200);
  const second = fixture('second');
  assert.equal(await transfer(second.h), 200);
  assert.equal(await approve(second.j), 404);
  assert.equal(await approve(second.j, next), 404);
  assert.equal(state(second.j).approval_user, null);
  const race = fixture('race');
  const [decision, moved] = await Promise.all([approve(race.j), transfer(race.h)]);
  assert.equal(moved, 200);
  assert.ok([200, 404].includes(decision));
  assert.equal(state(race.j).approval_user, decision === 200 ? 2 : null);
  await dispatch(race.j);
  assert.equal(state(race.j).status, 'denied');
  assert.equal(state(race.j).result_revoked, 1);
  assert.equal(cached(race.i), 0);
  assert.equal(leased(agent, untouched.i), true);
  assert.equal(state(untouched.j).status, 'pending');
  assert.equal(await approve(untouched.j), 200);
  const copy = key.token;
  const authenticate = token => server.auth.authenticate({ headers: { authorization: 'Bearer ' + token } });
  assert.equal(authenticate(copy).id, 4);
  server.auth.api(admin.actor, '/api/keys/revoke', { id: key.id });
  assert.ok(!authenticate(copy));
  for (const { i, j } of [untouched, { i: first.i, j: fresh.job_id }]) {
    await dispatch(j);
    assert.equal(state(j).status, 'denied');
    assert.equal(state(j).result_revoked, 1);
    assert.equal(cached(i), 0);
    assert.equal(leased(agent, i), false);
  }
  const replacement = issue(admin.actor, 'replacement');
  assert.notEqual(replacement.agent_id, agent);
  assert.equal(leased(replacement.agent_id, untouched.i), false);
  assert.throws(() => request(replacement.agent_id, untouched.i, 'fixture-command'), /lease/);
});
