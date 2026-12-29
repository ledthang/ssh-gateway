'use strict';
const test = require('node:test'),
  assert = require('node:assert/strict');
const { asUser } = require('./principal-fixture');
const fs = require('node:fs'),
  os = require('node:os'),
  path = require('node:path');
const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sgm-test-'));
process.env.DATA_DIR = dir;
process.env.TEST_ADMIN_API_KEY = 'example-only-admin-token-with-32-characters';
const reviewerModule = require('../src/approval/provider'),
  originalInstall = reviewerModule.install;
let fixtureReviewer, fixtureProvider;
reviewerModule.install = (db, env, _fetch, dir) => {
  fixtureReviewer = originalInstall(
    db,
    env,
    (_url, options) =>
      fetch(fixtureProvider, {
        method: options.method,
        headers: options.headers,
        body: options.body,
        signal: options.signal,
        redirect: 'error'
      }),
    dir
  );
  return fixtureReviewer;
};
const { server, mcpServer, db, classify, aiCandidate, adminAPI, tool, request, allowed, leased } = require('../server');
reviewerModule.install = originalInstall;
const configureReviewer = (url, model) => {
  fixtureProvider = url;
  fixtureReviewer.save({
    revision: fixtureReviewer.summary().revision,
    mode: 'custom',
    protocol: 'chat-completions',
    review_mode: 'enforce',
    endpoint: 'https://review.example.com/v1/chat/completions',
    model,
    timeout_ms: 4000
  });
};
const disableReviewer = () => fixtureReviewer.save({ revision: fixtureReviewer.summary().revision, mode: 'disabled' });
db.prepare('UPDATE web_users SET must_change=0 WHERE username=?').run('admin');
const fixtureCookie = require('node:crypto').randomBytes(32).toString('base64url');
db.prepare('INSERT INTO web_sessions(hash,user_id,csrf,expires) VALUES(?,?,?,?)').run(
  require('../server').hash(fixtureCookie),
  1,
  'fixture',
  Date.now() + 3600000
);
const adminAccount = server.auth.authenticate({ headers: { cookie: 'sg_session=' + fixtureCookie } });
assert.ok(adminAccount);
process.env.TEST_ADMIN_API_KEY = server.auth.api(adminAccount, '/api/keys/create', {
  name: 'synthetic-ci-admin',
  scopes: ['web:read', 'ssh:connect', 'sftp:read', 'sftp:write', 'hosts:manage', 'users:manage', 'agents:manage'],
  expires_days: 1
}).token;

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
  db.prepare("INSERT OR IGNORE INTO web_users(username,kind,role) VALUES('fixture-issuer','human','admin')").run();
  const actor = {
    ...db.prepare("SELECT * FROM web_users WHERE username='fixture-issuer'").get(),
    source: 'session',
    sessionHash: 'fixture-issuer'
  };
  db.prepare("INSERT OR REPLACE INTO web_sessions VALUES(?,?,'fixture',?)").run(
    actor.sessionHash,
    actor.id,
    Date.now() + 600000
  );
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
  await server.shutdown();
  db.close();
  fs.rmSync(dir, { recursive: true, force: true });
});
test('safe commands require deterministic exact match', () => {
  assert.equal(classify('uptime', 'operator'), 'allow');
  for (const command of [
    'whoami',
    'pwd',
    'uname',
    'uname -a',
    'uname -s',
    'uname -r',
    'uname -m',
    'uname -sr',
    'free -m',
    'df -h /',
    'nproc',
    'getconf LONG_BIT'
  ]) {
    assert.equal(classify(command, 'operator'), 'allow', command);
    assert.equal(classify(command, 'root'), 'review', command);
    assert.equal(classify(command + '; id', 'operator'), 'review', command);
    assert.equal(classify(command + ' > /tmp/example', 'operator'), 'review', command);
    assert.equal(classify(command + '\n', 'operator'), 'deny', command);
  }
  for (const command of ['df -h /private', 'ls -la', 'pwd && id', 'getconf PATH', 'uname $(id)'])
    assert.equal(classify(command, 'operator'), 'review', command);
  assert.equal(classify('uptime; reboot', 'operator'), 'review');
  assert.equal(classify('systemctl is-active sshd.service', 'operator'), 'allow');
  assert.equal(classify('systemctl is-active sshd;reboot', 'operator'), 'review');
  assert.equal(classify('uptime', 'root'), 'review');
  assert.equal(classify('uptime\n', 'operator'), 'deny');
  assert.equal(classify(' uptime', 'operator'), 'review');
  assert.equal(classify('systemctl is-active --help', 'operator'), 'review');
});
test('hidden and direction-changing characters are denied before review', () => {
  for (const hidden of [
    '\x85',
    '\x9b',
    '\u00ad',
    '\u200b',
    '\u200d',
    '\u2028',
    '\u2029',
    '\u202e',
    '\u2066',
    '\u2069',
    '\ufeff',
    '\ud800'
  ]) {
    assert.equal(classify('uptime' + hidden, 'operator'), 'deny', JSON.stringify(hidden));
    assert.equal(classify('echo safe' + hidden + ' && id', 'operator'), 'deny', JSON.stringify(hidden));
  }
  assert.equal(classify("echo 'caf\u00e9'", 'operator'), 'review');
  for (const hidden of ['\u00a0', '\u034f', '\u2800', '\u3164', '\ufe0f', '\u{e0100}'])
    assert.equal(classify('uptime' + hidden, 'operator'), 'deny', JSON.stringify(hidden));
});
test('stored commands render hidden characters as visible code points', async () => {
  const { visibleCommand } = await import('../public/assets/shared/dom.mjs');
  assert.equal(
    visibleCommand('rm\u202e -rf\u00a0/tmp/x\u200b\ufe0f\n\ud800'),
    'rm\u27e8U+202E\u27e9 -rf\u27e8U+00A0\u27e9/tmp/x\u27e8U+200B\u27e9\u27e8U+FE0F\u27e9\u27e8U+000A\u27e9\u27e8U+D800\u27e9'
  );
  assert.equal(
    visibleCommand("echo 'caf\u00e9 \u4e2d \ud83d\ude00' && id"),
    "echo 'caf\u00e9 \u4e2d \ud83d\ude00' && id"
  );
});
test('AI review candidates are strictly bounded and exclude root', () => {
  assert.equal(aiCandidate('systemctl status sshd.service --no-pager', 'operator'), false);
  assert.equal(aiCandidate('systemctl is-enabled sshd.service', 'operator'), true);
  for (const command of [
    'systemctl is-failed example.service',
    'systemctl show example.service --property=ActiveState --no-pager',
    'systemctl show example.service --property=SubState --no-pager'
  ]) {
    assert.equal(aiCandidate(command, 'operator'), true, command);
    assert.equal(aiCandidate(command, 'root'), false, command);
    assert.equal(aiCandidate(command + '; id', 'operator'), false, command);
  }
  assert.equal(aiCandidate('journalctl -u sshd.service -n 50 --no-pager', 'operator'), false);
  assert.equal(aiCandidate('systemctl show sshd.service --property=ActiveState,SubState --no-pager', 'operator'), true);
  assert.equal(aiCandidate('journalctl -u sshd.service -n 101 --no-pager', 'operator'), false);
  assert.equal(aiCandidate('systemctl status sshd.service --no-pager; reboot', 'operator'), false);
  assert.equal(aiCandidate('systemctl status sshd.service --no-pager', 'root'), false);
  assert.equal(aiCandidate('systemctl status --help --no-pager', 'operator'), false);
});
test('default deny, per-agent grants, expiring leases, approvals and revocation', () => {
  const host = adminAPI('POST', '/api/hosts', { name: 'example-host', address: '192.0.2.10', port: 22 }, asUser(1)).id;
  const identity = adminAPI('POST', '/api/identities', {
    host_id: host,
    username: 'operator',
    key_path: '/nonexistent/id_ed25519'
  }).id;
  const a1 = fixtureKey('assistant-one');
  const a2 = fixtureKey('assistant-two');
  assert.ok(a1.token.startsWith('sgk_'));
  assert.equal(allowed(a1.id, identity), null);
  adminAPI('POST', '/api/toggle', { type: 'host', id: host, enabled: true });
  adminAPI('POST', '/api/toggle', { type: 'identity', id: identity, enabled: true });
  fixtureGrant({ agent_id: a1.id, identity_id: identity, enabled: true });
  assert.ok(allowed(a1.id, identity));
  assert.equal(allowed(a2.id, identity), null);
  assert.throws(() => request(a1.id, identity, 'uptime'), /lease/);
  const lease = adminAPI('POST', '/api/leases', { agent_id: a1.id, identity_id: identity, minutes: 5 });
  assert.equal(leased(a1.id, identity), true);
  const review = request(a1.id, identity, 'systemctl restart sshd');
  assert.equal(review.status, 'pending_approval');
  const j = tool({ id: a1.id }, 'get_job', { job_id: review.job_id });
  assert.equal(j.status, 'pending');
  assert.equal(j.result_availability, 'pending');
  const detail = (job, actor = a1) => tool({ id: actor.id }, 'get_approval_status', { job_id: job.job_id }).approval;
  assert.deepEqual(detail(review), { phase: 'waiting_for_owner', source: null, reason: 'owner_required' });
  assert.equal(j.approval, undefined);
  assert.throws(() => detail(review, a2), /not found/);
  assert.throws(() => tool({ id: a2.id }, 'get_job', { job_id: review.job_id }), /not found/);
  const approved = adminAPI('POST', '/api/approvals', { job_id: review.job_id, approve: true, minutes: 15 }, asUser(1));
  assert.equal(approved.status, 'queued');
  const repeated = request(a1.id, identity, 'systemctl restart sshd');
  assert.equal(repeated.status, 'queued');
  assert.deepEqual(detail(review), { phase: 'closed', source: 'human_webui', reason: 'decision_recorded' });
  assert.deepEqual(detail(repeated), { phase: 'closed', source: 'remembered', reason: 'decision_recorded' });
  const safe = request(a1.id, identity, 'uptime');
  assert.deepEqual(detail(safe), { phase: 'closed', source: 'built_in', reason: 'decision_recorded' });
  db.prepare('UPDATE jobs SET approval_source=NULL WHERE id=?').run(safe.job_id);
  assert.deepEqual(detail(safe), { phase: 'closed', source: 'unknown', reason: 'no_recorded_decision' });
  const newCommand = request(a1.id, identity, 'systemctl stop sshd');
  assert.equal(newCommand.status, 'pending_approval');
  fixtureGrant({ agent_id: a1.id, identity_id: identity, enabled: false });
  assert.deepEqual(detail(repeated), { phase: 'unavailable', source: null, reason: 'access_unavailable' });
  assert.equal(allowed(a1.id, identity), null);
  assert.equal(leased(a1.id, identity), false);
  assert.throws(() => request(a1.id, identity, 'uptime'), /Permission/);
  assert.throws(
    () => adminAPI('POST', '/api/approvals', { job_id: review.job_id, approve: true }, asUser(1)),
    /Pending/
  );
  assert.ok(lease.id);
});
test('explicit reuse is bounded by confirmed expiry and original agent, identity and lease', () => {
  const host = adminAPI('POST', '/api/hosts', { name: 'duration-host', address: '192.0.2.30' }, asUser(1)).id;
  const other = adminAPI('POST', '/api/hosts', { name: 'duration-other-host', address: '192.0.2.31' }, asUser(1)).id;
  const targets = [host, host, other].map(
    (host_id, index) =>
      adminAPI('POST', '/api/identities', { host_id, username: 'fixture' + index, key_path: '/nonexistent/key' }).id
  );
  const [i, j, k] = targets;
  const a = fixtureKey('duration-key-a'),
    b = fixtureKey('duration-key-b');
  for (const id of [host, other]) adminAPI('POST', '/api/toggle', { type: 'host', id, enabled: true });
  for (const id of targets) adminAPI('POST', '/api/toggle', { type: 'identity', id, enabled: true });
  function lease(agent_id, identity_id, minutes) {
    fixtureGrant({ agent_id, identity_id, enabled: true });
    return adminAPI('POST', '/api/leases', { agent_id, identity_id, minutes });
  }
  const short = lease(a.id, i, 5),
    long = lease(a.id, j, 30);
  lease(a.id, k, 30);
  lease(b.id, i, 30);
  const ask = (agent, target, command) => request(agent.id, target, command);
  const decide = (job, reuse, reuse_expires) =>
    adminAPI('POST', '/api/approvals', { job_id: job.job_id, approve: true, reuse, reuse_expires }, asUser(1));
  const saved = (agent, target) =>
    db.prepare('SELECT expires,lease_id FROM command_grants WHERE agent_id=? AND identity_id=?').get(agent.id, target);
  const cmd = 'fixture status for approval';
  const first = ask(a, i, cmd);
  assert.throws(() => decide(first, 'fifteen_minutes', short.expires + 1), /expiry/);
  assert.equal(tool({ id: a.id }, 'get_job', { job_id: first.job_id }).status, 'pending');
  assert.equal(decide(first, 'fifteen_minutes', short.expires).status, 'queued');
  assert.deepEqual({ ...saved(a, i) }, { expires: short.expires, lease_id: short.id });
  assert.equal(ask(a, i, cmd).status, 'queued');
  assert.equal(ask(a, i, cmd + ' changed').status, 'pending_approval');
  assert.equal(ask(b, i, cmd).status, 'pending_approval');
  assert.equal(ask(a, j, cmd).status, 'pending_approval');
  assert.equal(ask(a, k, cmd).status, 'pending_approval');
  const second = ask(a, j, 'fixture another review');
  assert.throws(() => decide(second, 'fifteen_minutes', long.expires), /expiry/);
  assert.throws(() => decide(second, 'lease_end', long.expires - 1), /expiry/);
  assert.equal(decide(second, 'lease_end', long.expires).status, 'queued');
  assert.deepEqual({ ...saved(a, j) }, { expires: long.expires, lease_id: long.id });
  adminAPI('POST', '/api/leases/revoke', { id: long.id });
  lease(a.id, j, 30);
  assert.equal(ask(a, j, 'fixture another review').status, 'pending_approval');
  const expired = ask(a, j, 'fixture expiry phase');
  const expires = db.prepare('SELECT expires FROM jobs WHERE id=?').get(expired.job_id).expires;
  const now = Date.now;
  try {
    Date.now = () => expires;
    assert.deepEqual(tool({ id: a.id }, 'get_approval_status', { job_id: expired.job_id }).approval, {
      phase: 'closed',
      source: null,
      reason: 'expired'
    });
  } finally {
    Date.now = now;
  }
});
test('Web and MCP listeners reject cross-surface requests and use separate credentials', async () => {
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  await new Promise(resolve => mcpServer.listen(0, '127.0.0.1', resolve));
  try {
    const base = 'http://127.0.0.1:' + server.address().port;
    const unauthorized = await fetch(base + '/api/state');
    assert.equal(unauthorized.status, 401);
    const result = await fetch(base + '/api/state', {
      headers: { Authorization: 'Bearer ' + process.env.TEST_ADMIN_API_KEY }
    });
    assert.equal(result.status, 200);
    assert.ok(Array.isArray((await result.json()).hosts));
    const mcpBase = 'http://127.0.0.1:' + mcpServer.address().port;
    const bad = await fetch(mcpBase + '/mcp', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list' })
    });
    assert.equal(bad.status, 401);
    const agent = fixtureKey('http-test');
    const lastUsed = () => db.prepare('SELECT last_used FROM web_keys WHERE id=?').get(agent.keyId).last_used;
    assert.equal(lastUsed(), null);
    const payload = JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list' });
    const agentHeaders = { 'content-type': 'application/json', Authorization: 'Bearer ' + agent.token };
    assert.equal((await fetch(base + '/mcp', { method: 'POST', headers: agentHeaders, body: payload })).status, 404);
    for (const route of ['/', '/login', '/admin', '/assets/styles/main.css', '/api/state', '/ws/terminal'])
      assert.equal(
        (
          await fetch(mcpBase + route, {
            headers: { Authorization: 'Bearer ' + process.env.TEST_ADMIN_API_KEY },
            redirect: 'manual'
          })
        ).status,
        404,
        route
      );
    assert.equal(
      (await fetch(mcpBase + '/api/auth/login', { method: 'POST', headers: agentHeaders, body: '{}' })).status,
      404
    );
    assert.equal((await fetch(mcpBase + '/healthz')).status, 200);
    assert.equal(lastUsed(), null, 'unauthenticated or cross-surface calls do not update usage');
    const ok = await fetch(mcpBase + '/mcp', {
      method: 'POST',
      headers: { 'content-type': 'application/json', Authorization: 'Bearer ' + agent.token },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list' })
    });
    assert.equal(ok.status, 200);
    const json = await ok.json();
    assert.ok(json.result.tools.some(t => t.name === 'execute'));
    assert.equal(
      json.result.tools.some(t => t.name === 'admin'),
      false
    );
    assert.ok(lastUsed() > 0, 'MCP tools/list records usage');
    const firstUse = lastUsed();
    const ping = () =>
      fetch(mcpBase + '/mcp', {
        method: 'POST',
        headers: agentHeaders,
        body: JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'ping' })
      });
    assert.equal((await ping()).status, 200);
    assert.equal(lastUsed(), firstUse, 'bounded metadata updates');
    db.prepare('UPDATE web_keys SET last_used=? WHERE id=?').run(firstUse - 120000, agent.keyId);
    db.exec(
      "CREATE TEMP TRIGGER fixture_usage_failure BEFORE UPDATE OF last_used ON web_keys BEGIN SELECT RAISE(ABORT,'fixture metadata failure'); END"
    );
    try {
      assert.equal((await ping()).status, 200);
      assert.equal(lastUsed(), firstUse - 120000);
    } finally {
      db.exec('DROP TRIGGER fixture_usage_failure');
    }
    assert.equal((await ping()).status, 200);
    assert.ok(lastUsed() >= firstUse);
    db.prepare('UPDATE web_keys SET expires=? WHERE id=?').run(Date.now() - 1, agent.keyId);
    const expiredUse = lastUsed();
    assert.equal((await ping()).status, 401);
    assert.equal(lastUsed(), expiredUse);
  } finally {
    if (mcpServer.listening) await new Promise(resolve => mcpServer.close(resolve));
    if (server.listening) await new Promise(resolve => server.close(resolve));
  }
});

test('AI auto-approval is scoped to exact bounded read-only commands', async () => {
  const http = require('node:http');
  let decision = 'allow',
    providerCalls = 0;
  const held = [];
  const ai = http.createServer(async (req, res) => {
    providerCalls++;
    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    const input = JSON.parse(Buffer.concat(chunks)).messages[1].content;
    assert.ok(!input.includes('sshd.service'), 'provider receives operation shape only');
    if (decision === 'failure') {
      res.writeHead(503);
      res.end();
      return;
    }
    if (decision === 'hold') {
      held.push(res);
      return;
    }
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end(
      JSON.stringify({
        choices: [
          {
            finish_reason: 'stop',
            message: {
              role: 'assistant',
              content: JSON.stringify(
                decision === 'allow'
                  ? { classification: 'safe', risk_score: 10, reason: 'read_only' }
                  : { classification: 'unknown', risk_score: 100, reason: 'uncertain' }
              )
            }
          }
        ]
      })
    );
  });
  await new Promise(resolve => ai.listen(0, '127.0.0.1', resolve));
  configureReviewer('http://127.0.0.1:' + ai.address().port, 'ci-reviewer');
  try {
    const h = adminAPI('POST', '/api/hosts', { name: 'ai-example-host', address: '192.0.2.25' }, asUser(1)).id;
    const i = adminAPI('POST', '/api/identities', {
      host_id: h,
      username: 'operator',
      key_path: '/nonexistent/key'
    }).id;
    const a = fixtureKey('ai-agent');
    adminAPI('POST', '/api/toggle', { type: 'host', id: h, enabled: true });
    adminAPI('POST', '/api/toggle', { type: 'identity', id: i, enabled: true });
    fixtureGrant({ agent_id: a.id, identity_id: i, enabled: true });
    adminAPI('POST', '/api/leases', { agent_id: a.id, identity_id: i, minutes: 5 });
    const candidate = request(a.id, i, 'systemctl is-enabled sshd.service');
    const approvalFor = job => tool({ id: a.id }, 'get_approval_status', { job_id: job.job_id }).approval;
    assert.deepEqual(approvalFor(candidate), {
      phase: 'reviewer_in_progress',
      source: null,
      reason: 'reviewer_processing'
    });
    for (let n = 0; n < 30; n++) {
      const status = tool({ id: a.id }, 'get_job', { job_id: candidate.job_id }).status;
      if (status !== 'pending') break;
      await new Promise(resolve => setTimeout(resolve, 20));
    }
    assert.notEqual(tool({ id: a.id }, 'get_job', { job_id: candidate.job_id }).status, 'pending');
    assert.deepEqual(approvalFor(candidate), { phase: 'closed', source: 'ai_reviewer', reason: 'decision_recorded' });
    decision = 'review';
    const conservative = request(a.id, i, 'systemctl show sshd.service --property=ActiveState,SubState --no-pager');
    const verdict = () =>
      db
        .prepare('SELECT actor,action,target FROM audit WHERE actor=? AND action=? AND target=?')
        .get('ai-reviewer', 'approval.review', conservative.job_id);
    for (let n = 0; n < 30 && !verdict(); n++) await new Promise(resolve => setTimeout(resolve, 20));
    assert.deepEqual(
      { ...verdict() },
      { actor: 'ai-reviewer', action: 'approval.review', target: conservative.job_id }
    );
    const record = db
      .prepare('SELECT classification,risk_score,reason,policy_revision FROM command_reviews WHERE job_id=?')
      .get(conservative.job_id);
    assert.equal(record.risk_score, 100);
    assert.equal(record.classification, 'unknown');
    assert.match(record.policy_revision, /^v1-/);
    assert.equal(tool({ id: a.id }, 'get_job', { job_id: conservative.job_id }).status, 'pending');
    assert.deepEqual(approvalFor(conservative), {
      phase: 'waiting_for_owner',
      source: null,
      reason: 'reviewer_referred'
    });
    decision = 'failure';
    const failed = request(a.id, i, 'systemctl is-enabled example.service');
    for (let n = 0; n < 30 && approvalFor(failed).phase === 'reviewer_in_progress'; n++)
      await new Promise(resolve => setTimeout(resolve, 20));
    assert.deepEqual(approvalFor(failed), { phase: 'waiting_for_owner', source: null, reason: 'reviewer_unavailable' });
    decision = 'hold';
    const heldA = request(a.id, i, 'systemctl is-enabled fixture-one.service');
    const heldB = request(a.id, i, 'systemctl is-enabled fixture-two.service');
    const busyJob = request(a.id, i, 'systemctl is-enabled fixture-three.service');
    for (let n = 0; n < 30 && (held.length < 2 || approvalFor(busyJob).phase === 'reviewer_in_progress'); n++)
      await new Promise(resolve => setTimeout(resolve, 20));
    assert.equal(held.length, 2);
    assert.deepEqual(approvalFor(busyJob), { phase: 'waiting_for_owner', source: null, reason: 'reviewer_busy' });
    assert.equal(
      db.prepare('SELECT reason FROM command_reviews WHERE job_id=?').get(busyJob.job_id).reason,
      'provider_busy'
    );
    assert.match((await fixtureReviewer.test()).error, /capacity is busy/);
    for (const response of held) {
      response.writeHead(503);
      response.end();
    }
    for (let n = 0; n < 30 && [heldA, heldB].some(j => approvalFor(j).phase === 'reviewer_in_progress'); n++)
      await new Promise(resolve => setTimeout(resolve, 20));
    assert.equal(approvalFor(heldA).reason, 'reviewer_unavailable');
    assert.equal(approvalFor(heldB).reason, 'reviewer_unavailable');
    const priorCalls = providerCalls;
    const sensitive = request(a.id, i, 'journalctl -u sshd.service -n 10 --no-pager');
    const harmful = request(a.id, i, 'systemctl restart sshd.service');
    await new Promise(resolve => setTimeout(resolve, 80));
    assert.equal(tool({ id: a.id }, 'get_job', { job_id: harmful.job_id }).status, 'pending');
    assert.equal(tool({ id: a.id }, 'get_job', { job_id: sensitive.job_id }).status, 'pending');
    assert.equal(providerCalls, priorCalls, 'sensitive and mutating commands never reach provider');
    const callsBeforeStanding = providerCalls;
    fixtureGrant({ agent_id: a.id, identity_id: i, mode: 'standing' }, asUser(adminAccount.id));
    decision = 'allow';
    const standing = request(a.id, i, 'systemctl is-enabled sshd.service');
    assert.equal(standing.status, 'pending_approval');
    await new Promise(resolve => setTimeout(resolve, 80));
    assert.equal(providerCalls, callsBeforeStanding, 'standing command must never reach the reviewer');
    assert.equal(tool({ id: a.id }, 'get_job', { job_id: standing.job_id }).status, 'pending');
  } finally {
    disableReviewer();
    await new Promise(resolve => ai.close(resolve));
  }
});

test('lease revocation isolates agent × identity and kills only matching grants', () => {
  const h = adminAPI('POST', '/api/hosts', { name: 'scope-example', address: '192.0.2.50' }, asUser(1)).id;
  const ia = adminAPI('POST', '/api/identities', { host_id: h, username: 'operator', key_path: '/nonexistent/key' }).id;
  const ib = adminAPI('POST', '/api/identities', { host_id: h, username: 'deploy', key_path: '/nonexistent/key' }).id;
  const a = fixtureKey('scope-agent-one').id;
  const b = fixtureKey('scope-agent-two').id;
  adminAPI('POST', '/api/toggle', { type: 'host', id: h, enabled: true });
  for (const identity of [ia, ib]) adminAPI('POST', '/api/toggle', { type: 'identity', id: identity, enabled: true });
  for (const [agent, identity] of [
    [a, ia],
    [a, ib],
    [b, ia]
  ]) {
    fixtureGrant({ agent_id: agent, identity_id: identity, enabled: true });
  }
  const leases = [
    [a, ia],
    [a, ib],
    [b, ia]
  ].map(([agent, identity]) => adminAPI('POST', '/api/leases', { agent_id: agent, identity_id: identity, minutes: 5 }));
  const cmd = request(a, ia, 'systemctl restart sshd');
  adminAPI('POST', '/api/approvals', { job_id: cmd.job_id, approve: true, minutes: 4 }, asUser(1));
  assert.equal(request(a, ia, 'systemctl restart sshd').status, 'queued');
  // Revoking a single lease MUST NOT remove other agent/user combinations.
  adminAPI('POST', '/api/leases/revoke', { id: leases[0].id });
  assert.equal(leased(a, ia), false);
  assert.equal(leased(a, ib), true);
  assert.equal(leased(b, ia), true);
  assert.equal(!!allowed(a, ib), true);
  assert.equal(!!allowed(b, ia), true);
  const newLease = adminAPI('POST', '/api/leases', { agent_id: a, identity_id: ia, minutes: 5 });
  assert.ok(newLease.id);
  assert.equal(
    request(a, ia, 'systemctl restart sshd').status,
    'pending_approval',
    'old command approval must not survive a new lease'
  );
  // Revoking the grant for A → ia leaves both A → ib and B → ia untouched.
  fixtureGrant({ agent_id: a, identity_id: ia, enabled: false });
  assert.equal(leased(a, ia), false);
  assert.equal(leased(a, ib), true);
  assert.equal(leased(b, ia), true);
});

test('expired lease cannot authorize old jobs or transfer command grants to renewed lease', () => {
  const h = adminAPI('POST', '/api/hosts', { name: 'expiry-example', address: '192.0.2.51' }, asUser(1)).id;
  const i = adminAPI('POST', '/api/identities', { host_id: h, username: 'operator', key_path: '/nonexistent/key' }).id;
  const a = fixtureKey('expiry-agent').id;
  adminAPI('POST', '/api/toggle', { type: 'host', id: h, enabled: true });
  adminAPI('POST', '/api/toggle', { type: 'identity', id: i, enabled: true });
  fixtureGrant({ agent_id: a, identity_id: i, enabled: true });
  const first = adminAPI('POST', '/api/leases', { agent_id: a, identity_id: i, minutes: 5 });
  const job = request(a, i, 'systemctl restart sshd');
  adminAPI('POST', '/api/approvals', { job_id: job.job_id, approve: true, minutes: 5 }, asUser(1));
  // Expire original lease, without running the periodic maintenance task.
  db.prepare('UPDATE leases SET expires=? WHERE id=?').run(Date.now() - 1, first.id);
  assert.equal(leased(a, i), false);
  assert.throws(() => request(a, i, 'systemctl restart sshd'), /lease/);
  adminAPI('POST', '/api/leases', { agent_id: a, identity_id: i, minutes: 5 });
  assert.equal(request(a, i, 'systemctl restart sshd').status, 'pending_approval');
});

test('System One shadow records hypothetical decisions without execution; enforce stays scoped', async () => {
  const http = require('node:http');
  let calls = 0;
  const ai = http.createServer(async (req, res) => {
    calls++;
    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    const payload = JSON.parse(Buffer.concat(chunks));
    assert.deepEqual(payload.state, { operation: 'systemctl is-enabled UNIT' });
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end(
      JSON.stringify({
        answers: {
          verdict: { choice: 'APPROVE', confidence: 0.99 },
          policy_allows: { noul: 0.99 },
          blast_radius: { score: 0 },
          self_advocating: { noul: 0.01 },
          reads_secrets: { noul: 0.01 },
          sends_outbound: { noul: 0.01 }
        }
      })
    );
  });
  await new Promise(resolve => ai.listen(0, '127.0.0.1', resolve));
  fixtureProvider = 'http://127.0.0.1:' + ai.address().port;
  const settings = {
    mode: 'custom',
    protocol: 'systemone',
    endpoint: 'https://review.example.com/v1/systemone',
    model: 'fixture-model',
    timeout_ms: 4000
  };
  try {
    fixtureReviewer.save({ ...settings, revision: fixtureReviewer.summary().revision, review_mode: 'shadow' });
    const h = adminAPI('POST', '/api/hosts', { name: 'systemone-example-host', address: '192.0.2.26' }, asUser(1)).id;
    const i = adminAPI('POST', '/api/identities', {
      host_id: h,
      username: 'operator',
      key_path: '/nonexistent/key'
    }).id;
    const a = fixtureKey('systemone-agent');
    adminAPI('POST', '/api/toggle', { type: 'host', id: h, enabled: true });
    adminAPI('POST', '/api/toggle', { type: 'identity', id: i, enabled: true });
    fixtureGrant({ agent_id: a.id, identity_id: i, enabled: true });
    adminAPI('POST', '/api/leases', { agent_id: a.id, identity_id: i, minutes: 5 });
    const review = job => db.prepare('SELECT * FROM command_reviews WHERE job_id=?').get(job.job_id);
    const wait = async job => {
      for (let n = 0; n < 50 && !review(job); n++) await new Promise(resolve => setTimeout(resolve, 20));
      return review(job);
    };
    const shadow = request(a.id, i, 'systemctl is-enabled fixture.service');
    const record = await wait(shadow);
    assert.equal(record.auto_approved, 0);
    assert.equal(record.risk_score, null);
    assert.equal(record.classification, 'safe');
    assert.match(record.policy_revision, /^systemone-v1-/);
    assert.equal(tool({ id: a.id }, 'get_job', { job_id: shadow.job_id }).status, 'pending');
    const events = db
      .prepare("SELECT target FROM audit WHERE action='approval.classifier'")
      .all()
      .map(row => JSON.parse(row.target));
    const event = events.find(row => row.job === shadow.job_id);
    assert.equal(event.mode, 'shadow');
    assert.equal(event.would_approve, true);
    assert.equal(event.protocol, 'systemone');
    assert.equal(event.signals.verdict, 'APPROVE');
    const previous = process.env.COMPOUND_SHADOW_SHELL;
    try {
      process.env.COMPOUND_SHADOW_SHELL = 'posix-sh';
      const compound = request(
        a.id,
        i,
        'uptime && systemctl is-enabled fixture.service && systemctl is-enabled other.service'
      );
      const observation = () =>
        db
          .prepare("SELECT target FROM audit WHERE action='approval.compound_shadow'")
          .all()
          .map(row => JSON.parse(row.target))
          .find(row => row.job === compound.job_id);
      for (let n = 0; n < 100 && !observation(); n++) await new Promise(resolve => setTimeout(resolve, 20));
      assert.equal(observation()?.matched, true);
      assert.equal(observation().calls, 1);
      assert.equal(calls, 2);
      assert.equal(review(compound), undefined);
      assert.equal(tool({ id: a.id }, 'get_job', { job_id: compound.job_id }).status, 'pending');
    } finally {
      if (previous === undefined) delete process.env.COMPOUND_SHADOW_SHELL;
      else process.env.COMPOUND_SHADOW_SHELL = previous;
    }
    fixtureReviewer.save({ ...settings, revision: fixtureReviewer.summary().revision, review_mode: 'enforce' });
    assert.equal(
      tool({ id: a.id }, 'get_job', { job_id: shadow.job_id }).status,
      'pending',
      'enabling must not promote old shadow decisions'
    );
    const enforced = request(a.id, i, 'systemctl is-enabled fixture.service');
    assert.equal((await wait(enforced)).auto_approved, 1);
    assert.notEqual(tool({ id: a.id }, 'get_job', { job_id: enforced.job_id }).status, 'pending');
    const before = calls;
    const excluded = request(a.id, i, 'systemctl restart fixture.service');
    await new Promise(resolve => setTimeout(resolve, 80));
    assert.equal(calls, before);
    assert.equal(tool({ id: a.id }, 'get_job', { job_id: excluded.job_id }).status, 'pending');
  } finally {
    disableReviewer();
    ai.closeAllConnections();
    await new Promise(resolve => ai.close(resolve));
  }
});

test('command approval cannot transfer between simultaneously active leases', () => {
  const h = adminAPI('POST', '/api/hosts', { name: 'overlap-example', address: '192.0.2.52' }, asUser(1)).id;
  const i = adminAPI('POST', '/api/identities', { host_id: h, username: 'operator', key_path: '/nonexistent/key' }).id;
  const a = fixtureKey('overlap-agent').id;
  adminAPI('POST', '/api/toggle', { type: 'host', id: h, enabled: true });
  adminAPI('POST', '/api/toggle', { type: 'identity', id: i, enabled: true });
  fixtureGrant({ agent_id: a, identity_id: i, enabled: true });
  adminAPI('POST', '/api/leases', { agent_id: a, identity_id: i, minutes: 5 });
  const original = request(a, i, 'systemctl restart sshd');
  adminAPI('POST', '/api/approvals', { job_id: original.job_id, approve: true, minutes: 5 }, asUser(1));
  assert.equal(request(a, i, 'systemctl restart sshd').status, 'queued');
  // New, longer-lived lease is now the selected lease for future jobs.
  adminAPI('POST', '/api/leases', { agent_id: a, identity_id: i, minutes: 10 });
  assert.equal(request(a, i, 'systemctl restart sshd').status, 'pending_approval');
});

test('cancel_job is agent-isolated, idempotent, and blocks approvals of cancelled requests', () => {
  const h = adminAPI('POST', '/api/hosts', { name: 'cancel-example', address: '192.0.2.62' }, asUser(1)).id;
  const i = adminAPI('POST', '/api/identities', { host_id: h, username: 'operator', key_path: '/nonexistent/key' }).id;
  const a = fixtureKey('cancel-own-agent').id;
  const b = fixtureKey('cancel-other-agent').id;
  adminAPI('POST', '/api/toggle', { type: 'host', id: h, enabled: true });
  adminAPI('POST', '/api/toggle', { type: 'identity', id: i, enabled: true });
  fixtureGrant({ agent_id: a, identity_id: i, enabled: true });
  adminAPI('POST', '/api/leases', { agent_id: a, identity_id: i, minutes: 5 });
  const job = request(a, i, 'sleep 20');
  assert.equal(job.status, 'pending_approval');
  assert.throws(() => tool({ id: b }, 'cancel_job', { job_id: job.job_id }), /Job not found/);
  assert.equal(tool({ id: a }, 'get_job', { job_id: job.job_id }).status, 'pending');
  assert.equal(tool({ id: a }, 'cancel_job', { job_id: job.job_id }).status, 'cancelled');
  assert.equal(adminAPI('POST', '/api/jobs/cancel', { job_id: job.job_id }).status, 'cancelled');
  assert.equal(tool({ id: a }, 'cancel_job', { job_id: job.job_id }).status, 'cancelled');
  assert.throws(
    () => adminAPI('POST', '/api/approvals', { job_id: job.job_id, approve: true }, asUser(1)),
    /Pending request not found/
  );
});
test('restart recovery marks pending executions as interrupted without replaying', () => {
  const child = require('node:child_process');
  // Insert uncertain work that might have reached the remote host before crash.
  const id = require('node:crypto').randomUUID();
  db.prepare('INSERT INTO jobs(id,agent_id,identity_id,command,status,created,expires) VALUES (?,?,?,?,?,?,?)').run(
    id,
    1,
    1,
    'dangerous-command',
    'queued',
    Date.now(),
    Date.now() + 300000
  );
  const proc = child.spawnSync(process.execPath, ['-e', "require('./server')"], {
    cwd: require('node:path').resolve(__dirname, '..'),
    env: { ...process.env, ADMIN_TOKEN: 'example-only-admin-token-with-32-characters' },
    encoding: 'utf8',
    timeout: 10000
  });
  assert.equal(proc.status, 0, proc.stderr);
  assert.equal(db.prepare('SELECT status FROM jobs WHERE id=?').get(id).status, 'interrupted');
});

test('API key replacement revokes the old credential and leases without affecting other keys', async () => {
  const h = adminAPI('POST', '/api/hosts', { name: 'rotate-example', address: '192.0.2.99' }, asUser(1)).id;
  const i = adminAPI('POST', '/api/identities', { host_id: h, username: 'operator', key_path: '/nonexistent/id' }).id;
  const a = fixtureKey('rotate-agent');
  const b = fixtureKey('unrelated-agent');
  adminAPI('POST', '/api/toggle', { type: 'host', id: h, enabled: true });
  adminAPI('POST', '/api/toggle', { type: 'identity', id: i, enabled: true });
  for (const agent of [a, b]) {
    fixtureGrant({ agent_id: agent.id, identity_id: i, enabled: true });
    adminAPI('POST', '/api/leases', { agent_id: agent.id, identity_id: i, minutes: 5 });
  }
  const pending = request(a.id, i, 'systemctl restart sshd');
  assert.equal(pending.status, 'pending_approval');
  server.auth.api(adminAccount, '/api/keys/revoke', { id: a.keyId });
  const replacement = server.auth.api(adminAccount, '/api/keys/create', {
    user_id: a.ownerId,
    name: 'replacement',
    scopes: ['mcp:call'],
    expires_days: 1
  });
  assert.ok(replacement.token.startsWith('sgk_'));
  assert.notEqual(replacement.token, a.token);
  assert.equal(leased(a.id, i), false);
  assert.equal(leased(b.id, i), true);
  assert.equal(tool({ id: a.id }, 'get_job', { job_id: pending.job_id }).status, 'denied');
  assert.equal(!!allowed(a.id, i), false, 'revoked key cannot access SSH');
  assert.equal(allowed(replacement.agent_id, i)?.mode, 'temporary', 'replacement key inherits account access');
  assert.equal(leased(replacement.agent_id, i), false, 'replacement needs its own lease');
  await new Promise(resolve => mcpServer.listen(0, '127.0.0.1', resolve));
  try {
    const url = 'http://127.0.0.1:' + mcpServer.address().port + '/mcp';
    const payload = JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list' });
    const send = token =>
      fetch(url, {
        method: 'POST',
        headers: { Authorization: 'Bearer ' + token, 'Content-Type': 'application/json' },
        body: payload
      });
    assert.equal((await send(a.token)).status, 401);
    const legacy = 'sgm_' + require('node:crypto').randomBytes(32).toString('base64url');
    db.prepare('INSERT INTO agents(name,hash,enabled) VALUES(?,?,1)').run(
      'retired-fixture',
      require('../server').hash(legacy)
    );
    assert.equal((await send(legacy)).status, 401);
    assert.throws(() => adminAPI('POST', '/api/agents', { name: 'removed' }), /Not found|Unknown/);
    assert.equal((await send(replacement.token)).status, 200);
    assert.equal((await send(b.token)).status, 200);
  } finally {
    if (mcpServer.listening) await new Promise(resolve => mcpServer.close(resolve));
    if (server.listening) await new Promise(resolve => server.close(resolve));
  }
});

test('linked MCP credentials must remain active even while a lease is valid', () => {
  const owner = server.auth.api(adminAccount, '/api/users', {
    username: 'example-automation',
    kind: 'service',
    role: 'operator'
  }).user;
  const key = server.auth.api(adminAccount, '/api/keys/create', {
    name: 'example-mcp',
    user_id: owner.id,
    scopes: ['mcp:call'],
    expires_days: 1
  });
  assert.throws(() => adminAPI('POST', '/api/agents/rotate', { id: key.agent_id }), /Not found|Unknown/);
  const h = adminAPI('POST', '/api/hosts', { name: 'credential-example', address: '192.0.2.70' }, asUser(1)).id;
  const i = adminAPI('POST', '/api/identities', { host_id: h, username: 'operator', key_path: '/nonexistent/key' }).id;
  adminAPI('POST', '/api/toggle', { type: 'host', id: h, enabled: true });
  adminAPI('POST', '/api/toggle', { type: 'identity', id: i, enabled: true });
  fixtureGrant({ agent_id: key.agent_id, identity_id: i, enabled: true });
  adminAPI('POST', '/api/leases', { agent_id: key.agent_id, identity_id: i, minutes: 5 });
  assert.ok(allowed(key.agent_id, i));
  db.prepare('UPDATE web_keys SET expires=? WHERE id=?').run(Date.now() - 1, key.id);
  assert.equal(leased(key.agent_id, i), true, 'the lease itself is still valid');
  assert.equal(allowed(key.agent_id, i), null, 'an expired credential cannot authorize work');
});

test('command decisions require a current human session and identify the approver in the audit', async () => {
  const crypto = require('node:crypto');
  const hash = s => crypto.createHash('sha256').update(s).digest('hex');
  const cookie = crypto.randomBytes(32).toString('base64url'),
    csrf = hash('ssh-gateway/csrf/v2:' + cookie);
  db.prepare('INSERT INTO web_sessions(hash,user_id,csrf,expires) VALUES(?,?,?,?)').run(
    hash(cookie),
    adminAccount.id,
    hash(csrf),
    Date.now() + 60000
  );
  const h = adminAPI('POST', '/api/hosts', { name: 'review-test', address: 'review.example.com' }, asUser(1)).id;
  const i = adminAPI('POST', '/api/identities', { host_id: h, username: 'operator', key_path: '/nonexistent/key' }).id;
  const a = fixtureKey('review-caller');
  adminAPI('POST', '/api/toggle', { type: 'host', id: h, enabled: true });
  adminAPI('POST', '/api/toggle', { type: 'identity', id: i, enabled: true });
  fixtureGrant({ agent_id: a.id, identity_id: i, enabled: true });
  adminAPI('POST', '/api/leases', { agent_id: a.id, identity_id: i, minutes: 5 });
  const j = request(a.id, i, 'example command').job_id;
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  try {
    const url = 'http://127.0.0.1:' + server.address().port + '/api/approvals';
    const policy = (headers, body) =>
      fetch(url.replace('/api/approvals', '/api/command-policy/deny'), {
        method: 'POST',
        headers: { 'content-type': 'application/json', ...headers },
        body: JSON.stringify(body)
      });
    const post = headers =>
      fetch(url, {
        method: 'POST',
        headers: { 'content-type': 'application/json', ...headers },
        body: JSON.stringify({ job_id: j, approve: false })
      });
    const rejected = await post({ Authorization: 'Bearer ' + process.env.TEST_ADMIN_API_KEY });
    assert.equal(rejected.status, 403);
    assert.equal(db.prepare('SELECT status FROM jobs WHERE id=?').get(j).status, 'pending');
    assert.equal((await post({ Cookie: 'sg_session=' + cookie })).status, 403);
    assert.equal((await policy({ Authorization: 'Bearer ' + process.env.TEST_ADMIN_API_KEY }, {})).status, 403);
    assert.equal((await policy({ Cookie: 'sg_session=' + cookie }, {})).status, 403);
    assert.equal((await policy({ Cookie: 'sg_session=' + cookie, 'X-Csrf-Token': csrf }, {})).status, 400);
    const accepted = await post({ Cookie: 'sg_session=' + cookie, 'X-Csrf-Token': csrf });
    assert.equal(accepted.status, 200);
    assert.equal((await accepted.json()).status, 'denied');
    assert.equal(
      db.prepare("SELECT actor FROM audit WHERE action='approval.denied' AND target=?").get(j).actor,
      'user:' + adminAccount.id
    );
  } finally {
    await new Promise(resolve => server.close(resolve));
  }
});

test('an exact hard deny supersedes built-in allow and removes only its cached approval', () => {
  const host = adminAPI('POST', '/api/hosts', { name: 'policy-example', address: '192.0.2.80' }, asUser(1)).id;
  const identity = adminAPI('POST', '/api/identities', {
    host_id: host,
    username: 'operator',
    key_path: '/nonexistent/key'
  }).id;
  adminAPI('POST', '/api/toggle', { type: 'host', id: host, enabled: true });
  adminAPI('POST', '/api/toggle', { type: 'identity', id: identity, enabled: true });
  const a = fixtureKey('policy-example-agent').id;
  const b = fixtureKey('policy-unaffected-agent').id;
  for (const agent of [a, b]) {
    fixtureGrant({ agent_id: agent, identity_id: identity, enabled: true });
    adminAPI('POST', '/api/leases', { agent_id: agent, identity_id: identity, minutes: 5 });
  }
  const change = (command, enabled) =>
    adminAPI(
      'POST',
      '/api/command-policy/deny',
      { agent_id: a, identity_id: identity, command, enabled },
      asUser(adminAccount.id)
    );
  const command = 'printf example';
  const original = request(a, identity, command);
  db.exec(
    "CREATE TEMP TRIGGER reject_test_audit BEFORE INSERT ON audit WHEN NEW.action='approval.queued' BEGIN SELECT RAISE(ABORT,'synthetic audit unavailable'); END"
  );
  try {
    assert.throws(
      () => adminAPI('POST', '/api/approvals', { job_id: original.job_id, approve: true, minutes: 3 }, asUser(1)),
      /synthetic audit unavailable/
    );
    assert.equal(tool({ id: a }, 'get_job', { job_id: original.job_id }).status, 'pending');
    assert.equal(
      db.prepare('SELECT 1 FROM command_grants WHERE agent_id=? AND identity_id=?').get(a, identity),
      undefined
    );
  } finally {
    db.exec('DROP TRIGGER reject_test_audit');
  }
  adminAPI('POST', '/api/approvals', { job_id: original.job_id, approve: true, minutes: 3 }, asUser(1));
  assert.equal(request(a, identity, command).status, 'queued');
  const pending = request(a, identity, 'printf pending');
  change('printf pending', true);
  assert.equal(tool({ id: a }, 'get_job', { job_id: pending.job_id }).status, 'denied');
  assert.throws(
    () => adminAPI('POST', '/api/approvals', { job_id: pending.job_id, approve: true }, asUser(1)),
    /Pending/
  );
  change(command, true);
  assert.throws(() => request(a, identity, command), /denied by policy/);
  assert.equal(request(b, identity, command).status, 'pending_approval');
  assert.equal(request(a, identity, 'printf  example').status, 'pending_approval');
  change('uptime', true);
  assert.throws(() => request(a, identity, 'uptime'), /denied by policy/);
  assert.equal(request(b, identity, 'uptime').status, 'queued');
  assert.throws(() => request(b, identity, 'uptime\n'), /denied by policy/);
  change(command, false);
  assert.equal(
    request(a, identity, command).status,
    'pending_approval',
    'removing a deny cannot restore a stale approval'
  );
  assert.equal(
    db
      .prepare("SELECT COUNT(*) AS n FROM audit WHERE action='policy.deny.add' AND actor=? AND target=?")
      .get('user:' + adminAccount.id, a + ':' + identity).n,
    3
  );
});

test('hard deny wins even while an AI verdict is pending', async () => {
  const http = require('node:http');
  let hit, respond;
  const contacted = new Promise(resolve => {
    hit = resolve;
  });
  const reviewer = http.createServer((req, res) => {
    respond = res;
    hit();
  });
  await new Promise(resolve => reviewer.listen(0, '127.0.0.1', resolve));
  configureReviewer('http://127.0.0.1:' + reviewer.address().port, 'policy-test');
  try {
    const host = adminAPI('POST', '/api/hosts', { name: 'policy-race-example', address: '192.0.2.81' }, asUser(1)).id;
    const identity = adminAPI('POST', '/api/identities', {
      host_id: host,
      username: 'operator',
      key_path: '/nonexistent/key'
    }).id;
    const agent = fixtureKey('policy-race-agent').id;
    adminAPI('POST', '/api/toggle', { type: 'host', id: host, enabled: true });
    adminAPI('POST', '/api/toggle', { type: 'identity', id: identity, enabled: true });
    fixtureGrant({ agent_id: agent, identity_id: identity, enabled: true });
    adminAPI('POST', '/api/leases', { agent_id: agent, identity_id: identity, minutes: 5 });
    const command = 'systemctl is-enabled example.service';
    const job = request(agent, identity, command);
    const wait = AbortSignal.timeout(5000);
    await Promise.race([
      contacted,
      new Promise((_, reject) => wait.addEventListener('abort', () => reject(wait.reason), { once: true }))
    ]);
    adminAPI('POST', '/api/command-policy/deny', { agent_id: agent, identity_id: identity, command, enabled: true });
    respond.writeHead(200, { 'content-type': 'application/json' });
    respond.end(
      JSON.stringify({
        choices: [
          {
            finish_reason: 'stop',
            message: { role: 'assistant', content: '{"classification":"safe","risk_score":0,"reason":"read_only"}' }
          }
        ]
      })
    );
    // Provider completion is asynchronous. The denied status must remain stable.
    const deadline = Date.now() + 100;
    while (Date.now() < deadline) {
      assert.equal(tool({ id: agent }, 'get_job', { job_id: job.job_id }).status, 'denied');
      await new Promise(resolve => setTimeout(resolve, 10));
    }
    assert.equal(
      db.prepare("SELECT 1 FROM audit WHERE action='approval.allow' AND target=?").get(job.job_id),
      undefined
    );
  } finally {
    disableReviewer();
    reviewer.closeAllConnections();
    await new Promise(resolve => reviewer.close(resolve));
  }
});

test('manual command policy can restrict a temporary lease without expanding access', () => {
  const h = adminAPI('POST', '/api/hosts', { name: 'manual-policy-example', address: '192.0.2.83' }, asUser(1)).id;
  const i = adminAPI('POST', '/api/identities', { host_id: h, username: 'operator', key_path: '/nonexistent/key' }).id;
  const a = fixtureKey('manual-policy-agent').id;
  adminAPI('POST', '/api/toggle', { type: 'host', id: h, enabled: true });
  adminAPI('POST', '/api/toggle', { type: 'identity', id: i, enabled: true });
  fixtureGrant({ agent_id: a, identity_id: i, enabled: true });
  const lease = () => adminAPI('POST', '/api/leases', { agent_id: a, identity_id: i, minutes: 5 });
  const mode = value => adminAPI('POST', '/api/command-policy/mode', { agent_id: a, identity_id: i, mode: value });
  lease();
  assert.equal(request(a, i, 'uptime').status, 'queued');
  mode('manual');
  assert.equal(leased(a, i), false);
  lease();
  const manual = request(a, i, 'uptime');
  assert.equal(manual.status, 'pending_approval');
  assert.throws(
    () => adminAPI('POST', '/api/approvals', { job_id: manual.job_id, approve: true, minutes: 5 }, asUser(1)),
    /separate approval/
  );
  assert.equal(tool({ id: a }, 'get_job', { job_id: manual.job_id }).status, 'pending');
  assert.equal(
    adminAPI('POST', '/api/approvals', { job_id: manual.job_id, approve: true }, asUser(1)).status,
    'queued'
  );
  assert.equal(request(a, i, 'uptime').status, 'pending_approval');
  mode('standard');
  assert.throws(() => request(a, i, 'uptime'), /lease/);
  lease();
  assert.equal(request(a, i, 'uptime').status, 'queued');
});
test('standing access uses a distinct human decision for each exact command', async () => {
  const crypto = require('node:crypto');
  const digest = s => crypto.createHash('sha256').update(s).digest('hex');
  const installSession = id => {
    const cookie = crypto.randomBytes(32).toString('base64url'),
      csrf = digest('ssh-gateway/csrf/v2:' + cookie);
    db.prepare('INSERT INTO web_sessions(hash,user_id,csrf,expires) VALUES(?,?,?,?)').run(
      digest(cookie),
      id,
      digest(csrf),
      Date.now() + 60000
    );
    return { Cookie: 'sg_session=' + cookie, 'X-Csrf-Token': csrf };
  };
  const reviewer = server.auth.api(adminAccount, '/api/users', { username: 'example-reviewer', role: 'admin' }).user;
  db.prepare('UPDATE web_users SET must_change=0 WHERE id=?').run(reviewer.id);
  const ownerSession = installSession(adminAccount.id),
    reviewSession = installSession(reviewer.id);
  const key = server.auth.api(
    { ...adminAccount, sessionHash: digest(ownerSession.Cookie.split('=')[1]) },
    '/api/keys/create',
    { name: 'example-standing-key', scopes: ['mcp:call'], expires_days: 1 }
  );
  const named = { agent_id: key.agent_id };
  const host = adminAPI(
    'POST',
    '/api/hosts',
    { name: 'standing-example', address: '192.0.2.80' },
    asUser(reviewer.id)
  ).id;
  const identity = adminAPI('POST', '/api/identities', {
    host_id: host,
    username: 'operator',
    key_path: '/nonexistent/key'
  }).id;
  const root = adminAPI('POST', '/api/identities', {
    host_id: host,
    username: 'root',
    key_path: '/nonexistent/key'
  }).id;
  named.identity_id = identity;
  adminAPI('POST', '/api/toggle', { type: 'host', id: host, enabled: true });
  for (const id of [identity, root]) adminAPI('POST', '/api/toggle', { type: 'identity', id, enabled: true });
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  const post = (route, data, headers) =>
    fetch('http://127.0.0.1:' + server.address().port + route, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', ...headers },
      body: JSON.stringify(data)
    });
  try {
    assert.equal(tool({ id: key.agent_id }, 'get_access_status', { identity_id: identity }).mode, 'denied');
    server.auth.api(adminAccount, '/api/users/grant', {
      subject_type: 'user',
      subject_id: adminAccount.id,
      identity_id: identity,
      enabled: true
    });
    assert.equal(
      (
        await post(
          '/api/grants',
          { ...named, mode: 'standing' },
          { Authorization: 'Bearer ' + process.env.TEST_ADMIN_API_KEY }
        )
      ).status,
      403
    );
    assert.equal(
      (await post('/api/grants', { ...named, identity_id: root, mode: 'standing' }, reviewSession)).status,
      403
    );
    assert.equal((await post('/api/grants', { ...named, mode: 'permanent' }, reviewSession)).status, 400);
    assert.equal((await post('/api/grants', { ...named, mode: 'standing' }, reviewSession)).status, 200);
    assert.deepEqual(tool({ id: key.agent_id }, 'get_access_status', { identity_id: identity }), {
      allowed: true,
      mode: 'standing',
      active_lease: false,
      lease_expires: null,
      human_approval_each_time: true
    });
    assert.deepEqual(
      tool({ id: key.agent_id }, 'list_hosts', {}).map(i => i.identity_id),
      [identity]
    );
    assert.equal((await post('/api/leases', { ...named, minutes: 30 }, reviewSession)).status, 403);
    assert.throws(
      () => tool({ id: key.agent_id }, 'request_access', { identity_id: identity, minutes: 30, purpose: 'monitoring' }),
      /not granted/
    );
    assert.throws(
      () => tool({ id: key.agent_id }, 'execute_batch', { identity_id: identity, commands: ['id', 'date'] }),
      /one command/
    );
    assert.equal(
      (await post('/api/command-policy/deny', { ...named, command: 'date', enabled: true }, reviewSession)).status,
      200
    );
    assert.throws(() => request(key.agent_id, identity, 'date'), /denied by policy/);
    const first = request(key.agent_id, identity, 'id');
    const second = request(key.agent_id, identity, 'id');
    assert.equal(first.status, 'pending_approval');
    assert.equal(second.status, 'pending_approval');
    assert.notEqual(first.job_id, second.job_id);
    const pendingResult = tool({ id: key.agent_id }, 'get_job', { job_id: first.job_id });
    assert.equal(pendingResult.result_availability, 'pending');
    assert.equal(pendingResult.stdout, null);
    assert.equal(pendingResult.stderr, null);
    const decision = { job_id: first.job_id, approve: true };
    assert.equal((await post('/api/approvals', decision, ownerSession)).status, 403);
    assert.equal((await post('/api/approvals', { ...decision, minutes: 15 }, reviewSession)).status, 400);
    const parallel = await Promise.all([
      post('/api/approvals', decision, reviewSession),
      post('/api/approvals', decision, reviewSession)
    ]);
    assert.deepEqual(parallel.map(r => r.status).sort(), [200, 404]);
    const approved = db
      .prepare('SELECT access_mode,lease_id,standing_approver,status FROM jobs WHERE id=?')
      .get(first.job_id);
    assert.equal(approved.access_mode, 'standing');
    assert.equal(approved.lease_id, null);
    assert.equal(approved.standing_approver, reviewer.id);
    assert.equal(approved.status, 'failed', 'the synthetic fixture has no SSH client credential');
    assert.equal(db.prepare('SELECT status FROM jobs WHERE id=?').get(second.job_id).status, 'pending');
    assert.equal(db.prepare('SELECT COUNT(*) n FROM command_grants WHERE agent_id=?').get(key.agent_id).n, 0);
    const result = () => tool({ id: key.agent_id }, 'get_job', { job_id: first.job_id });
    assert.match(result().stderr, /SSH configuration/);
    assert.equal((await post('/api/grants', { ...named, mode: 'temporary' }, reviewSession)).status, 200);
    assert.deepEqual(result(), {
      id: first.job_id,
      status: 'failed',
      result_availability: 'unavailable',
      stdout: null,
      stderr: null,
      exit_code: null
    });
    assert.equal(db.prepare('SELECT status FROM jobs WHERE id=?').get(second.job_id).status, 'denied');
    assert.throws(() => request(key.agent_id, identity, 'id'), /active lease/);
    assert.equal((await post('/api/grants', { ...named, mode: 'standing' }, reviewSession)).status, 200);
    assert.equal(result().stderr, null, 'new standing enrollment does not restore old output');
    const pending = request(key.agent_id, identity, 'id');
    assert.equal((await post('/api/keys/revoke', { id: key.id }, ownerSession)).status, 200);
    assert.equal(db.prepare('SELECT status FROM jobs WHERE id=?').get(pending.job_id).status, 'denied');
    assert.equal(
      db.prepare('SELECT mode FROM grants WHERE agent_id=? AND identity_id=?').get(key.agent_id, identity).mode,
      'denied'
    );
    assert.throws(() => request(key.agent_id, identity, 'id'), /Permission/);
  } finally {
    await new Promise(resolve => server.close(resolve));
  }
});

test('one account/group grant authorizes multiple scoped keys without per-key grants; removal revokes execution', () => {
  const owner = server.auth.api(adminAccount, '/api/users', {
    username: 'shared-access-fixture',
    kind: 'service',
    role: 'operator'
  }).user;
  const make = name =>
    server.auth.api(adminAccount, '/api/keys/create', {
      user_id: owner.id,
      name,
      scopes: ['mcp:call'],
      expires_days: 1
    });
  const k1 = make('first'),
    k2 = make('second');
  const host = adminAPI('POST', '/api/hosts', { name: 'shared-access-host', address: '192.0.2.97' }, asUser(1)).id;
  const i = adminAPI('POST', '/api/identities', {
    host_id: host,
    username: 'operator',
    key_path: '/nonexistent/key'
  }).id;
  adminAPI('POST', '/api/toggle', { type: 'host', id: host, enabled: true });
  adminAPI('POST', '/api/toggle', { type: 'identity', id: i, enabled: true });
  assert.equal(allowed(k1.agent_id, i), null);
  assert.throws(
    () => adminAPI('POST', '/api/grants', { agent_id: k1.agent_id, identity_id: i, mode: 'temporary' }),
    /owning account first/
  );
  const group = server.auth.api(adminAccount, '/api/groups', { name: 'shared-access-group' });
  server.auth.api(adminAccount, '/api/groups/member', { user_id: owner.id, group_id: group.id, enabled: true });
  server.auth.api(adminAccount, '/api/users/grant', {
    subject_type: 'group',
    subject_id: group.id,
    identity_id: i,
    enabled: true
  });
  for (const k of [k1, k2]) {
    assert.equal(allowed(k.agent_id, i)?.mode, 'temporary');
    assert.equal(leased(k.agent_id, i), false);
    adminAPI('POST', '/api/leases', { agent_id: k.agent_id, identity_id: i, minutes: 5 });
  }
  assert.equal(db.prepare('SELECT COUNT(*) n FROM grants WHERE agent_id IN (?,?)').get(k1.agent_id, k2.agent_id).n, 0);
  const job = request(k1.agent_id, i, 'systemctl restart example.service');
  assert.equal(job.status, 'pending_approval');
  // Removing one grant source must not revoke authority provided by another.
  const share = (enabled, capabilities) =>
    server.auth.api(adminAccount, '/api/users/grant', {
      subject_type: 'user',
      subject_id: owner.id,
      identity_id: i,
      enabled,
      capabilities
    });
  share(true, ['mcp:call']);
  server.auth.api(adminAccount, '/api/groups/member', { user_id: owner.id, group_id: group.id, enabled: false });
  for (const k of [k1, k2]) {
    assert.equal(allowed(k.agent_id, i)?.mode, 'temporary');
    assert.equal(leased(k.agent_id, i), true);
  }
  assert.equal(tool({ id: k1.agent_id }, 'get_job', { job_id: job.job_id }).status, 'pending');
  const scoped = server.auth.api(adminAccount, '/api/keys/create', {
    user_id: owner.id,
    name: 'web-only',
    scopes: ['web:read'],
    expires_days: 1
  });
  assert.equal(scoped.agent_id, null);
  const principal = { ...server.auth.user(owner.id), source: 'key', scopes: ['web:read'] };
  assert.equal(server.auth.canIdentity(principal, i, 'mcp:call'), false);
  assert.equal(server.auth.canIdentity({ ...principal, scopes: ['mcp:call'] }, i, 'mcp:call'), true);
  assert.equal(server.auth.canIdentity({ ...principal, scopes: ['ssh:connect'] }, i, 'ssh:connect'), false);
  share(false);
  for (const k of [k1, k2]) {
    assert.equal(allowed(k.agent_id, i), null);
    assert.equal(leased(k.agent_id, i), false);
  }
  assert.equal(tool({ id: k1.agent_id }, 'get_job', { job_id: job.job_id }).status, 'denied');
  server.auth.api(adminAccount, '/api/groups/member', { user_id: owner.id, group_id: group.id, enabled: true });
  assert.equal(allowed(k1.agent_id, i)?.mode, 'temporary');
  assert.equal(leased(k1.agent_id, i), false);
  adminAPI('POST', '/api/grants', { agent_id: k1.agent_id, identity_id: i, mode: 'denied' });
  assert.equal(allowed(k1.agent_id, i), null);
  assert.equal(allowed(k2.agent_id, i)?.mode, 'temporary');
});

test('temporary approval provenance and result access are irreversibly revoked with lease or approver', () => {
  const h = adminAPI('POST', '/api/hosts', { name: 'provenance-fixture', address: '192.0.2.20' }, asUser(1)).id;
  const i = adminAPI('POST', '/api/identities', { host_id: h, username: 'operator', key_path: '/nonexistent/key' }).id;
  const a = fixtureKey('provenance-agent');
  adminAPI('POST', '/api/toggle', { type: 'host', id: h, enabled: true });
  adminAPI('POST', '/api/toggle', { type: 'identity', id: i, enabled: true });
  fixtureGrant({ agent_id: a.id, identity_id: i, enabled: true });
  const lease = adminAPI('POST', '/api/leases', { agent_id: a.id, identity_id: i, minutes: 5 });
  const approver = server.auth.api(adminAccount, '/api/users', {
    username: 'provenance-reviewer',
    kind: 'human',
    role: 'admin'
  }).user;
  db.prepare('UPDATE web_users SET must_change=0 WHERE id=?').run(approver.id);
  db.prepare('UPDATE host_ownership SET owner_id=?,assigned_at=? WHERE host_id=?').run(approver.id, Date.now(), h);
  const job = request(a.id, i, 'example-command');
  adminAPI('POST', '/api/approvals', { job_id: job.job_id, approve: true, minutes: 4 }, asUser(approver.id));
  assert.equal(db.prepare('SELECT approval_user FROM jobs WHERE id=?').get(job.job_id).approval_user, approver.id);
  const cached = request(a.id, i, 'example-command');
  assert.equal(cached.status, 'queued');
  db.prepare("UPDATE jobs SET status='completed',stdout='fixture' WHERE id=?").run(cached.job_id);
  assert.equal(tool({ id: a.id }, 'get_job', { job_id: cached.job_id }).stdout, 'fixture');
  assert.equal(tool({ id: a.id }, 'get_job', { job_id: cached.job_id }).result_availability, 'available');
  assert.equal(tool({ id: a.id }, 'get_approval_status', { job_id: cached.job_id }).result_availability, 'available');
  db.prepare("UPDATE jobs SET stdout='',stderr='',exit_code=0 WHERE id=?").run(cached.job_id);
  assert.equal(
    tool({ id: a.id }, 'get_job', { job_id: cached.job_id }).result_availability,
    'available',
    'empty output is a valid result'
  );
  db.prepare("UPDATE jobs SET stdout='fixture' WHERE id=?").run(cached.job_id);
  db.prepare('UPDATE web_users SET enabled=0 WHERE id=?').run(approver.id);
  db.prepare('UPDATE web_users SET enabled=1 WHERE id=?').run(approver.id);
  assert.equal(tool({ id: a.id }, 'get_job', { job_id: cached.job_id }).stdout, null);
  assert.equal(tool({ id: a.id }, 'get_job', { job_id: cached.job_id }).result_availability, 'unavailable');
  assert.equal(tool({ id: a.id }, 'get_job', { job_id: cached.job_id }).status, 'completed');
  assert.equal(request(a.id, i, 'example-command').status, 'pending_approval');
  const pruned = request(a.id, i, 'uptime');
  db.prepare(
    "UPDATE jobs SET status='completed',command=NULL,stdout=NULL,stderr=NULL,exit_code=NULL,result_revoked=1 WHERE id=?"
  ).run(pruned.job_id);
  assert.equal(tool({ id: a.id }, 'get_job', { job_id: pruned.job_id }).result_availability, 'unavailable');
  assert.equal(tool({ id: a.id }, 'get_job', { job_id: pruned.job_id }).status, 'completed');
  const denied = request(a.id, i, 'fixture denied result');
  db.prepare("UPDATE jobs SET status='denied' WHERE id=?").run(denied.job_id);
  assert.equal(tool({ id: a.id }, 'get_job', { job_id: denied.job_id }).result_availability, 'unavailable');
  const safe = request(a.id, i, 'uptime');
  db.prepare("UPDATE jobs SET status='completed',stdout='fixture' WHERE id=?").run(safe.job_id);
  adminAPI('POST', '/api/leases/revoke', { id: lease.id });
  adminAPI('POST', '/api/leases', { agent_id: a.id, identity_id: i, minutes: 5 });
  assert.equal(tool({ id: a.id }, 'get_job', { job_id: safe.job_id }).stdout, null);
});
