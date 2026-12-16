'use strict';
const assert = require('node:assert/strict'),
  test = require('node:test'),
  fs = require('node:fs'),
  os = require('node:os'),
  path = require('node:path');
const { asUser } = require('./principal-fixture');
const { EventEmitter } = require('node:events');
const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'discord-api-test-'));
process.env.DATA_DIR = dir;
const guild = '100000000000000001',
  channel = '100000000000000002',
  bot = '100000000000000003',
  person = '100000000000000004';
const secret = ['synthetic', 'discord', 'integration', 'fixture', 'token'].join('.');
let discordService, socket;
const retired = [],
  dmMessages = [];
const dm = '100000000000000010',
  ownerDiscord = '100000000000000011';
let nextMessage = 20;
let bridge;
const integration = require('../src/approval/discord'),
  install = integration.install;
integration.install = options => {
  bridge = options;
  discordService = install({
    ...options,
    autoStart: false,
    connect: () => {
      socket = new EventEmitter();
      socket.readyState = 1;
      socket.send = () => {};
      socket.terminate = () => {};
      return socket;
    },
    transport: async (_token, method, route, body) => {
      if (method === 'POST' && route === '/users/@me/channels') {
        assert.equal(body.recipient_id, ownerDiscord);
        return { id: dm, type: 1, recipients: [{ id: ownerDiscord }] };
      }
      if (method === 'GET' && route === '/channels/' + dm)
        return { id: dm, type: 1, recipients: [{ id: ownerDiscord }] };
      if (method === 'POST' && route === '/channels/' + dm + '/messages') {
        const id = '1000000000000000' + nextMessage++;
        dmMessages.push({ id, body });
        return { id, channel_id: dm };
      }
      if (method === 'POST' && route.endsWith('/callback')) return null;
      if (method === 'PATCH') {
        retired.push(route);
        return {};
      }
      assert.equal(method, 'GET');
      if (route === '/users/@me') return { id: bot, bot: true };
      if (route === '/channels/' + channel)
        return {
          id: channel,
          guild_id: guild,
          type: 0,
          permission_overwrites: [{ id: guild, type: 0, deny: '1024', allow: '0' }]
        };
      throw Error('Unexpected Discord route');
    }
  });
  return discordService;
};
const log = console.log;
let bootstrap;
console.log = (...args) => {
  const line = args.join(' ');
  if (line.startsWith('Password: ')) bootstrap = line.slice(10);
};
const { server, db, adminAPI, request } = require('../server');
console.log = log;
integration.install = install;
test('Discord decision settings isolate legacy notices and bind one-shot DMs to the eligible service key issuer and owner', async () => {
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  const base = 'http://127.0.0.1:' + server.address().port,
    route = '/api/settings/discord';
  const get = (path, headers) => fetch(base + path, { headers });
  const post = (path, data, headers) =>
    fetch(base + path, {
      method: 'POST',
      headers: { 'content-type': 'application/json', ...headers },
      body: JSON.stringify(data)
    });
  try {
    assert.equal((await get(route)).status, 401);
    const login = await post('/api/auth/login', { username: 'admin', password: bootstrap });
    const cookie = login.headers.get('set-cookie').split(';')[0],
      { csrf } = await login.json(),
      headers = { cookie, 'x-csrf-token': csrf };
    assert.equal((await get(route, { cookie })).status, 403);
    assert.equal(
      (
        await post(
          '/api/auth/password',
          { current_password: bootstrap, new_password: 'Synthetic-Discord-Password-3' },
          headers
        )
      ).status,
      200
    );
    const { token } = await (
      await post('/api/keys/create', { name: 'fixture-admin', scopes: ['agents:manage'] }, headers)
    ).json();
    assert.equal((await get(route, { Authorization: 'Bearer ' + token })).status, 403);
    assert.equal((await post(route, { enabled: false, revision: 0 }, { cookie })).status, 403);
    const command = 'systemctl restart example.service';
    const save = await post(
      route,
      {
        enabled: true,
        revision: 0,
        guild_id: guild,
        channel_id: channel,
        approvers: [{ discord_id: person, username: 'admin' }],
        disclose: [command],
        disclose_destination: true,
        token: secret
      },
      headers
    );
    assert.equal(save.status, 200);
    const state = await save.json();
    assert.equal(state.has_token, true);
    assert.equal(Object.hasOwn(state, 'token'), false);
    assert.ok(!(await (await get(route, headers)).text()).includes(secret));
    assert.equal((await post(route, { enabled: false, revision: 0 }, headers)).status, 409);
    assert.deepEqual(await (await post(route + '/test', { revision: 1 }, headers)).json(), { ok: true });
    const admin = server.auth.authenticate({ headers });
    assert.ok(admin, 'fixture uses the existing authenticated admin session');
    const user = server.auth.api(admin, '/api/users', {
      username: 'discord-fixture-service',
      kind: 'service',
      role: 'operator'
    }).user;
    const agent = server.auth.api(admin, '/api/keys/create', {
      user_id: user.id,
      name: 'fixture-mcp',
      scopes: ['mcp:call']
    });
    const host = adminAPI('POST', '/api/hosts', { name: 'discord-fixture-host', address: '192.0.2.10' }).id;
    const identity = adminAPI('POST', '/api/identities', {
      host_id: host,
      username: 'operator',
      key_path: '/nonexistent/fixture-key'
    }).id;
    adminAPI('POST', '/api/toggle', { type: 'host', id: host, enabled: true });
    adminAPI('POST', '/api/toggle', { type: 'identity', id: identity, enabled: true });
    server.auth.api(admin, '/api/users/grant', {
      subject_type: 'user',
      subject_id: user.id,
      identity_id: identity,
      enabled: true
    });
    adminAPI('POST', '/api/leases', { agent_id: agent.agent_id, identity_id: identity, minutes: 5 });
    const job = request(agent.agent_id, identity, command).job_id;
    const decision = {
      job_id: job,
      binding: 'fixture-binding',
      user_id: 1,
      approve: true,
      discord_id: person,
      channel_id: channel,
      revision: 1
    };
    assert.equal(bridge.inspect(job), null);
    assert.throws(() => bridge.decide(decision), /host owner inbox/);
    assert.throws(() => adminAPI('POST', '/api/approvals', decision, asUser(1), decision), /Owner decision required/);
    assert.equal(db.prepare('SELECT status FROM jobs WHERE id=?').get(job).status, 'pending');
    assert.equal(db.prepare("SELECT COUNT(*) n FROM audit WHERE action='approval.discord'").get().n, 0);
    db.prepare("UPDATE jobs SET status='denied' WHERE id=?").run(job);
    assert.equal(db.prepare('SELECT count(*) n FROM command_grants').get().n, 0, 'no reusable approvals');
    const pending = request(agent.agent_id, identity, command).job_id;
    const binding = decision.binding;
    assert.equal((await post(route, { enabled: false, revision: 1 }, headers)).status, 200);
    assert.throws(() => bridge.decide({ ...decision, job_id: pending, binding }), /host owner inbox/);
    // Simulate an already queued approval awaiting an execution slot when settings changed.
    db.prepare('INSERT INTO discord_decisions VALUES(?,?,?,?,?,?)').run(pending, 1, 1, person, channel, binding);
    db.prepare("UPDATE jobs SET status='queued' WHERE id=?").run(pending);
    const deadline = Date.now() + 2500;
    while (Date.now() < deadline && db.prepare('SELECT status FROM jobs WHERE id=?').get(pending).status !== 'pending')
      await new Promise(resolve => setTimeout(resolve, 50));
    assert.equal(db.prepare('SELECT status FROM jobs WHERE id=?').get(pending).status, 'pending');
    assert.equal(db.prepare('SELECT count(*) n FROM discord_decisions WHERE job_id=?').get(pending).n, 0);
    assert.equal(
      (await post('/api/approvals', { job_id: pending, approve: false }, headers)).status,
      403,
      'No administrator fallback on an unowned host'
    );
    assert.equal(db.prepare('SELECT status FROM jobs WHERE id=?').get(pending).status, 'pending');
    const { createRetention, LIMITS } = require('../src/core/retention'),
      { err } = require('../src/core/validation');
    const one = (sql, ...v) => db.prepare(sql).get(...v),
      many = (sql, ...v) => db.prepare(sql).all(...v),
      exec = (sql, ...v) => db.prepare(sql).run(...v);
    const auditWrite = (actor, action, target) =>
      exec('INSERT INTO audit(ts,actor,action,target) VALUES(?,?,?,?)', Date.now(), actor, action, target);
    const transaction = fn => {
      db.exec('BEGIN IMMEDIATE');
      try {
        const x = fn();
        db.exec('COMMIT');
        return x;
      } catch (e) {
        db.exec('ROLLBACK');
        throw e;
      }
    };
    exec('UPDATE jobs SET created=? WHERE id=?', Date.now() - 8 * 86400000, job);
    exec(
      'INSERT INTO discord_deliveries(job_id,revision,binding,exact,channel_id,message_id) VALUES(?,?,?,?,?,?)',
      job,
      1,
      decision.binding,
      1,
      channel,
      '100000000000000005'
    );
    // Historical standing jobs must retire through the same path as temporary jobs.
    const standing = '22222222-3333-4444-8555-666666666666';
    exec(
      'INSERT INTO jobs(id,agent_id,identity_id,command,status,created,access_mode) VALUES(?,?,?,?,?,?,?)',
      standing,
      agent.agent_id,
      identity,
      command,
      'completed',
      Date.now() - 8 * 86400000,
      'standing'
    );
    exec(
      'INSERT INTO discord_deliveries(job_id,revision,binding,exact,channel_id,message_id) VALUES(?,?,?,?,?,?)',
      standing,
      1,
      'fixture-standing-binding',
      1,
      channel,
      '100000000000000006'
    );
    const ret = createRetention({
      DIR: dir,
      one,
      many,
      exec,
      transaction,
      audit: auditWrite,
      err,
      space: () => LIMITS.reserveBytes + 1024
    });
    ret.sweep();
    for (const id of [job, standing]) {
      const history = one('SELECT command,result_revoked FROM jobs WHERE id=?', id);
      assert.equal(history.command, null);
      assert.equal(history.result_revoked, 1);
      assert.equal(bridge.inspect(id), null);
      assert.throws(() => bridge.decide({ ...decision, job_id: id }), /host owner inbox/);
    }
    assert.equal((await (await get(route, headers)).json()).cleanup_pending, 2);
    await discordService.tick();
    assert.deepEqual(
      new Set(retired),
      new Set([
        '/channels/' + channel + '/messages/100000000000000005',
        '/channels/' + channel + '/messages/100000000000000006'
      ])
    );
    assert.equal((await (await get(route, headers)).json()).cleanup_pending, 0);
    // Assign the synthetic host to a human owner who also issued the service key.
    const ownerPassword = 'Synthetic-pairing-owner-27';
    const { hashPassword } = require('../src/auth/identity'),
      { hotp } = require('../src/auth/mfa');
    const owner = Number(
      exec(
        "INSERT INTO web_users(username,password,kind,role,enabled,must_change) VALUES('fixture-owner',?,'human','operator',1,0)",
        hashPassword(ownerPassword)
      ).lastInsertRowid
    );
    const linkRoute = route + '/link';
    async function ownerSession(otp) {
      const response = await post('/api/auth/login', { username: 'fixture-owner', password: ownerPassword, otp });
      assert.equal(response.status, 200);
      return { cookie: response.headers.get('set-cookie').split(';')[0], 'x-csrf-token': (await response.json()).csrf };
    }
    const noMfa = await ownerSession();
    assert.equal(
      (await post(linkRoute, { action: 'start' }, noMfa)).status,
      403,
      'mapping alone grants no pairing authority'
    );
    const secret32 = (await (await post('/api/auth/mfa/start', { password: ownerPassword }, noMfa)).json()).secret;
    let bits = 0,
      value = 0;
    const bytes = [];
    for (const char of secret32) {
      value = (value << 5) | 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'.indexOf(char);
      bits += 5;
      if (bits >= 8) {
        bytes.push((value >>> (bits - 8)) & 255);
        bits -= 8;
      }
    }
    const otp = hotp(Buffer.from(bytes), Math.floor(Date.now() / 30000));
    const recovery = (await (await post('/api/auth/mfa/confirm', { otp }, noMfa)).json()).recovery_codes;
    const ownerHeaders = await ownerSession(recovery[0]);
    exec('INSERT INTO host_ownership(host_id,owner_id,assigned_at) VALUES(?,?,?)', host, owner, Date.now() - 5000);
    // The authenticated setup already recorded the issuer. Preserve the
    // existing synthetic ownership scenario without inserting a duplicate.
    const provenance = one('SELECT issuer_id,recipient_id FROM review_key_issuers WHERE agent_id=?', agent.agent_id);
    assert.equal(provenance.issuer_id, admin.id);
    assert.equal(provenance.recipient_id, user.id);
    assert.equal(exec('UPDATE review_key_issuers SET issuer_id=? WHERE agent_id=?', owner, agent.agent_id).changes, 1);
    assert.equal(
      (
        await post(
          route,
          {
            enabled: true,
            revision: 2,
            guild_id: guild,
            channel_id: channel,
            approvers: [
              { discord_id: person, username: 'admin' },
              { discord_id: ownerDiscord, username: 'fixture-owner' }
            ],
            disclose: [command],
            disclose_destination: true,
            dm_approvals: true,
            command_mode: 'all',
            lease_approvals: true
          },
          headers
        )
      ).status,
      200
    );
    const approved = request(agent.agent_id, identity, command).job_id;
    const denied = request(agent.agent_id, identity, command).job_id;
    const broad = request(agent.agent_id, identity, 'systemctl status example.service --no-pager').job_id;
    const leaseId = '33333333-4444-4555-8666-777777777777',
      leaseCreated = Date.now();
    exec(
      "INSERT INTO access_requests(id,agent_id,identity_id,minutes,purpose,created,expires,status) VALUES(?,?,?,?,?,?,?,'pending')",
      leaseId,
      agent.agent_id,
      identity,
      15,
      'diagnostics',
      leaseCreated,
      leaseCreated + 60000
    );
    // Advance only the notification fixture; do not mutate the bound request.
    await discordService.tick();
    socket.emit('message', JSON.stringify({ op: 0, t: 'READY', d: { user: { id: bot, bot: true } } }));
    assert.equal(
      bridge.inspect(approved, discordService.decisionSettings()),
      null,
      'no disclosure until owner verifies the DM'
    );
    assert.equal((await post(linkRoute, { action: 'start' }, ownerHeaders)).status, 200);
    const pairMessage = dmMessages.shift();
    const code = pairMessage.body.content.match(/`([0-9a-f]{16})`/)[1];
    assert.equal((await post(linkRoute, { action: 'confirm', code }, headers)).status, 403);
    const otherSession = await ownerSession(recovery[1]);
    assert.equal(
      (await post(linkRoute, { action: 'confirm', code }, otherSession)).status,
      409,
      'code is bound to the session that requested it'
    );
    assert.equal((await post(linkRoute, { action: 'confirm', code }, ownerHeaders)).status, 200);
    assert.equal((await post(linkRoute, { action: 'confirm', code }, ownerHeaders)).status, 409);
    await new Promise(resolve => setTimeout(resolve, 3100));
    await discordService.tick();
    assert.equal(dmMessages.length, 4);
    assert.ok(
      dmMessages.some(v => v.body.embeds?.[0]?.description.includes('systemctl status example.service --no-pager'))
    );
    assert.ok(
      dmMessages.some(
        v =>
          v.body.embeds?.[0]?.footer?.text.includes(leaseId) &&
          v.body.embeds[0].description.includes('**Duration:** 15 minutes')
      )
    );
    const click = (id, action, actor = ownerDiscord) => {
      const notice = dmMessages.find(v => v.body.embeds?.[0]?.footer?.text.includes(id.replace(/^lease:/, '')));
      assert.ok(notice.body.embeds[0].description.includes('operator@192.0.2.10:22'));
      socket.emit(
        'message',
        JSON.stringify({
          op: 0,
          t: 'INTERACTION_CREATE',
          d: {
            type: 3,
            id: '100000000000000099',
            token: 'synthetic.discord.fixture.interaction',
            application_id: bot,
            user: { id: actor },
            channel_id: dm,
            message: { id: notice.id, author: { id: bot } },
            data: { custom_id: 'sg:' + action + ':' + id }
          }
        })
      );
    };
    click('lease:' + leaseId, 'a', person);
    await new Promise(resolve => setImmediate(resolve));
    assert.equal(one('SELECT status FROM access_requests WHERE id=?', leaseId).status, 'pending');
    const beforeLeases = one('SELECT count(*) n FROM leases').n;
    click(approved, 'a');
    click(approved, 'a');
    click(denied, 'd');
    click(broad, 'd');
    click('lease:' + leaseId, 'a');
    click('lease:' + leaseId, 'a');
    await new Promise(resolve => setImmediate(resolve));
    assert.deepEqual(
      { ...one('SELECT status,approval_user,approval_source FROM jobs WHERE id=?', approved) },
      { status: 'failed', approval_user: owner, approval_source: 'human_discord' },
      'valid decision dispatches once; fixture SSH key is absent'
    );
    assert.deepEqual(
      { ...one('SELECT status,approval_user,approval_source FROM jobs WHERE id=?', denied) },
      { status: 'denied', approval_user: owner, approval_source: 'human_discord' }
    );
    assert.equal(
      one(
        "SELECT count(*) n FROM audit WHERE action='approval.discord.queued' AND actor=? AND target=?",
        'user:' + owner,
        approved
      ).n,
      1
    );
    assert.equal(one('SELECT count(*) n FROM command_grants').n, 0);
    assert.equal(one('SELECT status FROM jobs WHERE id=?', broad).status, 'denied');
    const granted = one('SELECT status,lease_id FROM access_requests WHERE id=?', leaseId);
    assert.equal(granted.status, 'approved');
    assert.equal(one('SELECT count(*) n FROM leases').n, beforeLeases + 1);
    const grantedLease = one('SELECT * FROM leases WHERE id=?', granted.lease_id);
    assert.equal(grantedLease.agent_id, agent.agent_id);
    assert.equal(grantedLease.identity_id, identity);
    assert.ok(grantedLease.expires > Date.now() + 14 * 60000 && grantedLease.expires <= Date.now() + 15 * 60000);
    assert.equal(
      one(
        "SELECT count(*) n FROM audit WHERE action='access.request.discord.approved' AND actor=? AND target=?",
        'user:' + owner,
        leaseId
      ).n,
      1
    );
  } finally {
    await server.shutdown();
    if (server.listening) await new Promise(resolve => server.close(resolve));
    db.close();
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
