'use strict';
const { migrate } = require('../src/core/schema');
const { DatabaseSync } = require('node:sqlite'),
  { EventEmitter } = require('node:events');
const test = require('node:test'),
  assert = require('node:assert/strict'),
  fs = require('node:fs'),
  os = require('node:os'),
  path = require('node:path');
const {
  install,
  notification,
  allowedCommand,
  privateChannel,
  canDiscloseCommand
} = require('../src/approval/discord');
const guild = '100000000000000001',
  channel = '100000000000000002',
  bot = '100000000000000003',
  person = '100000000000000004',
  message = '100000000000000005',
  interactionId = '100000000000000006';
const jobId = '11111111-2222-4333-8444-555555555555';
const credential = ['synthetic', 'discord', 'fixture', 'only', 'token'].join('.');
const channelInfo = {
  id: channel,
  guild_id: guild,
  type: 0,
  permission_overwrites: [{ id: guild, type: 0, deny: '1024', allow: '0' }]
};
class FakeSocket extends EventEmitter {
  constructor() {
    super();
    this.readyState = 1;
    this.sent = [];
  }
  send(data) {
    this.sent.push(JSON.parse(data));
  }
  terminate() {
    this.readyState = 3;
    this.emit('close');
  }
  event(t, d) {
    this.emit('message', JSON.stringify({ op: 0, t, d, s: 1 }));
  }
}
function fixture(t, ownerScoped = false, pendingJobs) {
  const dm = '100000000000000099';
  const db = new DatabaseSync(':memory:'),
    dir = fs.mkdtempSync(path.join(os.tmpdir(), 'discord-approval-test-'));
  migrate(db);
  const job = {
    id: jobId,
    status: 'pending',
    binding: 'immutable-request',
    owner_id: 2,
    command: 'systemctl restart example.service',
    target: 'operator@example',
    requester: 'fixture-key',
    expires: Date.now() + 60000,
    reason: 'human review',
    ...(ownerScoped ? { dm_recipient: person, approver_id: 1, web_only: false } : {})
  };
  db.prepare('INSERT INTO jobs(id,status,created,expires) VALUES(?,?,?,?)').run(
    job.id,
    job.status,
    Date.now() - 5000,
    job.expires
  );
  let socket,
    active = true,
    privacy = true,
    dmAudited = true,
    callbacksFail = false,
    decisions = 0;
  let now = Date.now(),
    messageFailure = null,
    dmFailure = null;
  const extraJobs = new Map(),
    failedPatches = new Set(),
    calls = [];
  const cfg = {
    revision: 0,
    enabled: true,
    guild_id: guild,
    channel_id: channel,
    web_url: 'https://gateway.example.com',
    approvers: [{ discord_id: person, username: 'admin' }],
    disclose: [job.command],
    disclose_destination: true,
    dm_approvals: ownerScoped,
    token: credential
  };
  const transport = async (token, method, route, body) => {
    calls.push({ method, route, body });
    if (route === '/users/@me') return { id: bot, bot: true };
    if (route === '/channels/' + channel) return privacy ? channelInfo : { ...channelInfo, permission_overwrites: [] };
    if (route === '/users/@me/channels') {
      assert.equal(body.recipient_id, person);
      if (dmFailure) throw dmFailure;
      return { id: dm, type: 1, recipients: [{ id: person }] };
    }
    if (route === '/channels/' + dm) return { id: dm, type: dmAudited ? 1 : 3, recipients: [{ id: person }] };
    if (route.endsWith('/callback')) {
      if (callbacksFail) throw Error('callback failed');
      return null;
    }
    if (method === 'POST' && route.endsWith('/messages')) {
      if (messageFailure) throw messageFailure;
      return { id: message, channel_id: ownerScoped ? dm : channel };
    }
    if (method === 'PATCH') {
      if (failedPatches.has(route)) throw Error('fixture retirement failure');
      return {};
    }
    throw Error('Unexpected route');
  };
  const service = install({
    db,
    dir,
    env: {},
    autoStart: false,
    ownerScoped,
    pendingJobs,
    adminId: name => (active && name === 'admin' ? 1 : null),
    inspect: id => (id === job.id ? { ...job } : extraJobs.get(id)),
    clock: () => now,
    decide: data => {
      if (job.status !== 'pending') throw Error('already resolved');
      decisions++;
      job.status = data.approve ? 'queued' : 'denied';
      db.prepare('UPDATE jobs SET status=? WHERE id=?').run(job.status, job.id);
    },
    transport,
    connect: url => {
      assert.equal(url, 'wss://gateway.discord.gg/?v=10&encoding=json');
      socket = new FakeSocket();
      return socket;
    }
  });
  t.after(async () => {
    await service.shutdown();
    db.close();
    fs.rmSync(dir, { recursive: true, force: true });
  });
  const start = async () => {
    service.save(cfg);
    if (ownerScoped) db.prepare('INSERT INTO discord_owner_links VALUES(1,?,?)').run(person, bot);
    await service.tick();
    socket.emit('message', JSON.stringify({ op: 10, d: { heartbeat_interval: 40000 } }));
    socket.emit('message', '{"op":11}');
    socket.event('READY', { user: { id: bot, bot: true } });
    await service.tick();
  };
  const click = (overrides = {}) =>
    socket.event('INTERACTION_CREATE', {
      id: interactionId,
      token: 'synthetic.interaction.fixture.token',
      application_id: bot,
      type: 3,
      ...(ownerScoped
        ? { channel_id: dm, user: { id: person } }
        : { guild_id: guild, channel_id: channel, member: { user: { id: person } } }),
      message: { id: message, author: { id: bot } },
      data: { custom_id: 'sg:a:' + jobId },
      ...overrides
    });
  function addJob(id) {
    const next = { ...job, id, binding: 'fixture-' + id, status: 'pending', expires: Date.now() + 60000 };
    extraJobs.set(id, next);
    db.prepare('INSERT INTO jobs(id,status,created,expires) VALUES(?,?,?,?)').run(
      id,
      next.status,
      Date.now() - 4000,
      next.expires
    );
  }
  return {
    db,
    service,
    cfg,
    job,
    calls,
    start,
    click,
    dm,
    dmPrivacy: v => (dmAudited = v),
    decisions: () => decisions,
    socket: () => socket,
    active: v => (active = v),
    privacy: v => (privacy = v),
    failCallback: v => (callbacksFail = v),
    failedPatches,
    failMessage: v => (messageFailure = v),
    failDM: v => (dmFailure = v),
    advance: ms => (now += ms),
    addJob,
    invalidateJob: id => {
      extraJobs.get(id).status = 'denied';
    }
  };
}
const settle = () => new Promise(resolve => setImmediate(resolve));
test('explicit disclosure only; arbitrary and compound commands are never sent or actionable', () => {
  const config = {
    disclose: ['systemctl restart example.service'],
    disclose_destination: true,
    web_url: 'https://gateway.example.com'
  };
  const base = { id: jobId, expires: Date.now() + 60000, target: 'secret-target', requester: 'secret-requester' };
  for (const command of [
    'cat /etc/shadow',
    'echo token=secret',
    'systemctl restart example.service; id',
    'systemctl restart other.service'
  ]) {
    const n = notification({ ...base, command }, config);
    assert.equal(n.exact, false);
    assert.ok(!JSON.stringify(n.payload).includes(command));
    assert.ok(!JSON.stringify(n.payload).includes(base.target));
    assert.ok(!JSON.stringify(n.payload.components).includes('Approve once'));
  }
  assert.equal(allowedCommand('systemctl restart example.service\n'), false);
  const n = notification({ ...base, command: config.disclose[0] }, config);
  assert.equal(n.exact, true);
  assert.ok(JSON.stringify(n.payload).includes(config.disclose[0]));
  assert.deepEqual(n.payload.allowed_mentions, { parse: [] });
  const opaque = notification({ ...base, command: config.disclose[0] }, { ...config, disclose_destination: false });
  assert.equal(opaque.exact, false);
  assert.ok(!JSON.stringify(opaque.payload).includes(base.target));
  assert.ok(!JSON.stringify(n.payload).includes(base.requester));
  assert.equal(privateChannel(channelInfo, { channel_id: channel, guild_id: guild }), true);
  assert.equal(
    privateChannel({ ...channelInfo, permission_overwrites: [] }, { channel_id: channel, guild_id: guild }),
    false
  );
});
test('broad disclosure is opt-in, exact and bounded; lease notices carry no shared details', () => {
  const base = {
    id: jobId,
    expires: Date.now() + 60000,
    target: 'operator@example',
    requester: 'fixture-user',
    key: 'fixture-key'
  };
  const cmd = 'systemctl status example.service --no-pager',
    config = { disclose: [], disclose_destination: true, command_mode: 'all', lease_approvals: true };
  assert.equal(canDiscloseCommand(cmd, { ...config, command_mode: 'selected' }), false);
  assert.equal(canDiscloseCommand(cmd, { ...config, command_mode: 'none' }), false);
  const n = notification({ ...base, command: cmd }, config);
  assert.equal(n.exact, true);
  assert.ok(JSON.stringify(n.payload).includes(cmd));
  for (const command of [
    'echo password=example',
    'echo ' + String.fromCharCode(96) + 'id' + String.fromCharCode(96),
    'id\nwhoami',
    'x'.repeat(1001)
  ]) {
    const blocked = notification({ ...base, command }, config);
    assert.equal(blocked.exact, false);
    assert.ok(!JSON.stringify(blocked.payload).includes(command));
    assert.ok(!JSON.stringify(blocked.payload).includes(base.requester));
  }
  const lease = { ...base, id: 'lease:' + jobId, kind: 'lease', minutes: 15, purpose: 'diagnostics' };
  const dm = notification(lease, config);
  assert.equal(dm.exact, true);
  assert.equal(dm.payload.components[0].components[0].custom_id, 'sg:a:' + lease.id);
  assert.ok(JSON.stringify(dm.payload).includes('**Duration:** 15 minutes'));
  const opaque = notification({ ...lease, web_only: true }, config);
  assert.equal(opaque.exact, false);
  assert.ok(!JSON.stringify(opaque.payload).includes(lease.target));
  assert.ok(!JSON.stringify(opaque.payload).includes(jobId));
});
test('settings encrypt token, reject stale revisions and revoke old buttons on disable', async t => {
  const f = fixture(t);
  await f.start();
  assert.equal(f.service.summary().connected, true);
  assert.equal(Object.hasOwn(f.service.summary(), 'token'), false);
  const decision = { revision: 1, channel_id: channel, discord_id: person, user_id: 1 };
  assert.equal(f.service.authorizedDecision(decision), true);
  f.active(false);
  assert.equal(f.service.authorizedDecision(decision), false);
  f.active(true);
  assert.ok(!JSON.stringify(f.db.prepare('SELECT * FROM discord_settings').get()).includes(credential));
  assert.throws(() => f.service.save(f.cfg), /changed/);
  f.service.save({ revision: 1, enabled: false });
  f.service.changed();
  assert.equal(f.service.summary().cleanup_pending, 1);
  await f.service.tick();
  assert.equal(f.service.summary().cleanup_pending, 0);
  assert.equal(f.service.summary().enabled, false);
  assert.equal(f.service.summary().has_token, true);
  assert.equal(f.service.authorizedDecision(decision), false);
  f.service.save({ revision: 2, enabled: false, token: null });
  assert.equal(f.service.summary().has_token, false);
});
test('authenticated Gateway click is message-bound and consumed once, with resolved message update', async t => {
  const f = fixture(t);
  await f.start();
  assert.equal(f.socket().sent.find(x => x.op === 2).d.intents, 0);
  f.click({ channel_id: guild });
  f.click({ member: { user: { id: bot } } });
  f.click({ message: { id: guild, author: { id: bot } } });
  await settle();
  assert.equal(f.decisions(), 0);
  f.click();
  f.click();
  await settle();
  assert.equal(f.decisions(), 1);
  await f.service.tick();
  assert.ok(f.calls.some(x => x.method === 'PATCH' && x.body.components.length === 0 && x.body.embeds.length === 0));
});
test('live revocation, self approval, expiration, binding change, private channel change and callback failure fail closed', async t => {
  const f = fixture(t);
  await f.start();
  f.active(false);
  f.click();
  await settle();
  f.active(true);
  f.job.owner_id = 1;
  f.click();
  await settle();
  f.job.owner_id = 2;
  const expires = f.job.expires;
  f.job.expires = Date.now() - 1;
  f.click();
  await settle();
  f.job.expires = expires;
  f.job.binding = 'changed';
  f.click();
  await settle();
  f.job.binding = 'immutable-request';
  f.privacy(false);
  f.click();
  await settle();
  f.privacy(true);
  f.failCallback(true);
  f.click();
  await settle();
  f.failCallback(false);
  assert.equal(f.decisions(), 0);
  f.click();
  await settle();
  assert.equal(f.decisions(), 1);
});
test('disconnect leaves requests pending and old socket events cannot approve', async t => {
  const f = fixture(t);
  await f.start();
  const old = f.socket();
  old.emit('message', '{"op":7}');
  assert.equal(f.service.summary().connected, false);
  f.click();
  await settle();
  assert.equal(f.decisions(), 0);
  assert.equal(f.job.status, 'pending');
});

for (const op of [7, 9])
  test('owner DM reconnect restores pending review without duplicate delivery: ' + op, async t => {
    t.mock.timers.enable({ apis: ['Date'], now: Date.now() });
    const f = fixture(t, true);
    await f.start();
    const old = f.socket(),
      posts = () => f.calls.filter(c => c.method === 'POST' && c.route.endsWith('/messages')).length;
    const event = {
      id: interactionId,
      token: 'synthetic.interaction.fixture.token',
      application_id: bot,
      type: 3,
      channel_id: f.dm,
      user: { id: person },
      message: { id: message, author: { id: bot } },
      data: { custom_id: 'sg:a:' + jobId }
    };
    assert.equal(posts(), 1);
    old.emit('message', JSON.stringify({ op }));
    assert.equal(f.service.summary().connected, false);
    old.event('INTERACTION_CREATE', event);
    await settle();
    assert.equal(f.decisions(), 0);
    assert.equal(f.job.status, 'pending');
    t.mock.timers.tick(14999);
    await f.service.tick();
    assert.equal(f.socket(), old);
    t.mock.timers.tick(1);
    await f.service.tick();
    const fresh = f.socket();
    assert.notEqual(fresh, old);
    assert.equal(f.service.summary().connected, false);
    fresh.event('INTERACTION_CREATE', event);
    await settle();
    assert.equal(f.decisions(), 0);
    fresh.emit('message', JSON.stringify({ op: 10, d: { heartbeat_interval: 40000 } }));
    fresh.emit('message', '{"op":11}');
    fresh.event('READY', { user: { id: bot, bot: true } });
    await f.service.tick();
    assert.equal(f.service.summary().connected, true);
    assert.equal(posts(), 1);
    old.event('INTERACTION_CREATE', event);
    await settle();
    assert.equal(f.decisions(), 0);
    f.click();
    f.click();
    await settle();
    assert.equal(f.decisions(), 1);
    assert.equal(f.job.status, 'queued');
    const consent = {
      job_id: jobId,
      binding: f.job.binding,
      user_id: 1,
      discord_id: person,
      channel_id: f.dm,
      revision: 1
    };
    assert.equal(f.service.authorizedDecision(consent), true);
    fresh.emit('message', '{"op":7}');
    assert.equal(f.service.authorizedDecision(consent), false);
    await f.service.tick();
    assert.ok(f.calls.some(c => c.method === 'PATCH' && c.body.components.length === 0 && c.body.embeds.length === 0));
    assert.equal(posts(), 1);
  });

test('channel audience policy change invalidates buttons and retires prior message', async t => {
  const f = fixture(t);
  await f.start();
  f.privacy(false);
  await f.service.tick();
  assert.equal(f.service.summary().enabled, false);
  assert.equal(f.service.summary().cleanup_pending, 1);
  await f.service.tick();
  assert.equal(f.service.summary().cleanup_pending, 0);
  assert.equal(
    f.service.authorizedDecision({ revision: 1, channel_id: channel, discord_id: person, user_id: 1 }),
    false
  );
  assert.ok(
    f.calls.some(x => x.method === 'PATCH' && x.body.components.length === 0 && !x.body.content.includes(f.job.command))
  );
});
test('expired notification is retired even when configuration stays unchanged', async t => {
  const f = fixture(t);
  await f.start();
  f.job.expires = Date.now() - 1;
  assert.equal(f.service.summary().cleanup_pending, 1);
  await f.service.tick();
  assert.equal(f.service.summary().cleanup_pending, 0);
});

test('retirement does not need retained command payload', async t => {
  const f = fixture(t);
  await f.start();
  f.job.status = 'completed';
  f.job.command = null;
  f.job.binding = null;
  assert.equal(f.service.summary().cleanup_pending, 1);
  await f.service.tick();
  assert.equal(f.service.summary().cleanup_pending, 0);
});

test('missing history can retire; a failed message cleanup does not starve other rows', async t => {
  const f = fixture(t);
  await f.start();
  const absent = '22222222-3333-4444-8555-666666666666',
    otherMessage = '100000000000000007';
  f.db
    .prepare('INSERT INTO discord_deliveries(job_id,revision,binding,exact,channel_id,message_id) VALUES(?,?,?,?,?,?)')
    .run(absent, 1, 'fixture-absent', 1, channel, otherMessage);
  f.job.status = 'completed';
  f.job.command = null;
  const failedRoute = '/channels/' + channel + '/messages/' + message;
  f.failedPatches.add(failedRoute);
  assert.equal(f.service.summary().cleanup_pending, 2);
  await f.service.tick();
  assert.equal(f.service.summary().cleanup_pending, 1);
  assert.equal(f.db.prepare('SELECT finished FROM discord_deliveries WHERE job_id=?').get(absent).finished, 1);
  f.failedPatches.delete(failedRoute);
  await f.service.tick();
  assert.equal(f.service.summary().cleanup_pending, 0);
});

test('mapped owner sees exact one-shot buttons only in a verified DM', async t => {
  const f = fixture(t, true);
  await f.start();
  const delivery = f.calls.filter(c => c.method === 'POST' && c.route.endsWith('/messages'));
  assert.equal(delivery.length, 1);
  assert.equal(delivery[0].route, '/channels/' + f.dm + '/messages');
  assert.ok(delivery[0].body.embeds[0].description.includes(f.job.command));
  assert.ok(delivery[0].body.embeds[0].description.includes(f.job.target));
  assert.deepEqual(
    delivery[0].body.components[0].components.map(x => x.label),
    ['Approve once', 'Deny', 'Open WebUI']
  );
  f.click({ user: { id: bot } });
  f.click({ guild_id: guild });
  await settle();
  f.dmPrivacy(false);
  f.click();
  await settle();
  assert.equal(f.decisions(), 0);
  f.dmPrivacy(true);
  f.click({ data: { custom_id: 'sg:d:' + jobId } });
  f.click();
  await settle();
  assert.equal(f.decisions(), 1);
  assert.equal(f.job.status, 'denied');
  await f.service.tick();
  assert.ok(
    f.calls.some(
      x => x.method === 'PATCH' && x.route.startsWith('/channels/' + f.dm + '/') && x.body.components.length === 0
    )
  );
});

test('unlink revokes the owner’s pending Discord consent before dispatch', async t => {
  const f = fixture(t, true);
  await f.start();
  f.click();
  await settle();
  assert.equal(f.job.status, 'queued');
  const result = f.service.unlink(1);
  assert.equal(result.linked, false);
  assert.equal(result.revoked_pending, 1);
  assert.equal(f.service.unlink(1).revoked_pending, 0);
});

test('definite notification failure releases capacity without retrying that job', async t => {
  const f = fixture(t);
  f.failMessage(Object.assign(Error('fixture rejection'), { discordHttpStatus: 403 }));
  await f.start();
  const row = f.db.prepare('SELECT * FROM discord_deliveries WHERE job_id=?').get(f.job.id);
  assert.equal(row.finished, 1);
  assert.equal(row.outcome, 'rejected');
  assert.equal(f.service.summary().delivery_uncertain, 0);
  f.failMessage(null);
  f.addJob('next-fixture');
  await f.service.tick();
  assert.ok(f.db.prepare('SELECT message_id FROM discord_deliveries WHERE job_id=?').get('next-fixture').message_id);
  assert.equal(f.calls.filter(c => c.method === 'POST' && c.route.endsWith('/messages')).length, 2);
});
test('lost receipt ages out of capacity without erasing warning or resending', async t => {
  const f = fixture(t);
  f.failMessage(Error('fixture lost receipt'));
  await f.start();
  const insert = f.db.prepare(
    'INSERT INTO discord_deliveries(job_id,revision,binding,exact,channel_id,reserved_at) VALUES(?,1,?,0,?,?)'
  );
  const reserved = f.db.prepare('SELECT reserved_at FROM discord_deliveries WHERE job_id=?').get(f.job.id).reserved_at;
  for (let i = 0; i < 499; i++) insert.run('old-' + i, 'fixture', channel, reserved);
  f.addJob('next-fixture');
  f.failMessage(null);
  await f.service.tick();
  assert.equal(f.service.summary().delivery_uncertain, 500);
  assert.equal(f.db.prepare('SELECT * FROM discord_deliveries WHERE job_id=?').get('next-fixture'), undefined);
  f.advance(60 * 60 * 1000 + 1);
  await f.service.tick();
  assert.equal(f.service.summary().delivery_uncertain, 500);
  const row = f.db.prepare('SELECT * FROM discord_deliveries WHERE job_id=?').get(f.job.id);
  assert.equal(row.finished, 1);
  assert.equal(row.outcome, 'uncertain_aged');
  assert.ok(f.db.prepare('SELECT message_id FROM discord_deliveries WHERE job_id=?').get('next-fixture').message_id);
  assert.equal(f.calls.filter(c => c.method === 'POST' && c.route.endsWith('/messages')).length, 2);
});
test('rate limit defers later notifications without replaying the rejected job', async t => {
  const f = fixture(t);
  f.failMessage(Object.assign(Error('fixture rate limit'), { discordHttpStatus: 429, retryAfter: '12' }));
  await f.start();
  f.addJob('next-fixture');
  f.failMessage(null);
  await f.service.tick();
  f.advance(11999);
  await f.service.tick();
  assert.equal(f.calls.filter(c => c.method === 'POST' && c.route.endsWith('/messages')).length, 1);
  f.advance(1);
  await f.service.tick();
  assert.equal(f.calls.filter(c => c.method === 'POST' && c.route.endsWith('/messages')).length, 2);
  assert.ok(f.db.prepare('SELECT message_id FROM discord_deliveries WHERE job_id=?').get('next-fixture').message_id);
});

for (const dmRateLimit of [false, true])
  test('rate limit preserves unattempted selected IDs: ' + (dmRateLimit ? 'DM creation' : 'message POST'), async t => {
    const next = 'next-fixture',
      expired = 'expired-fixture';
    let scans = 0;
    // Simulate a cursor that has already moved past every selected entry.
    const f = fixture(t, dmRateLimit, () => (++scans === 1 ? [{ id: jobId }, { id: expired }, { id: next }] : []));
    f.addJob(expired);
    f.addJob(next);
    const rate = Object.assign(Error('fixture rate limit'), { discordHttpStatus: 429, retryAfter: '12' });
    const fail = dmRateLimit ? f.failDM : f.failMessage;
    fail(rate);
    await f.start();
    assert.equal(scans, 1);
    const row = id => f.db.prepare('SELECT * FROM discord_deliveries WHERE job_id=?').get(id);
    assert.equal(row(jobId).outcome, 'rejected');
    assert.equal(row(next), undefined);
    assert.equal(row(expired), undefined);
    fail(null);
    // Make the earlier retained entry ineligible before the retry window ends.
    f.db.prepare("UPDATE jobs SET status='denied' WHERE id=?").run(expired);
    f.invalidateJob(expired);
    f.advance(11999);
    await f.service.tick();
    assert.equal(scans, 1);
    assert.equal(row(next), undefined);
    f.advance(1);
    await f.service.tick();
    assert.equal(scans, 1);
    assert.ok(row(next).message_id);
    assert.equal(row(expired), undefined);
    assert.equal(row(jobId).message_id, null);
    await f.service.tick();
    assert.equal(scans, 2);
    const attempts = f.calls.filter(c => c.method === 'POST' && c.route.endsWith('/messages'));
    assert.equal(attempts.length, dmRateLimit ? 1 : 2);
    assert.ok(attempts.at(-1).body.embeds[0].footer.text.includes(next));
  });

test('approval notices show the complete command once, compact metadata and message-bound buttons', () => {
  const command = 'x'.repeat(1000),
    base = {
      id: jobId,
      expires: Date.now() + 60000,
      target: 'operator@example.com:22',
      requester: 'fixture-user',
      key: 'fixture-key'
    };
  const config = {
    disclose: [],
    disclose_destination: true,
    command_mode: 'all',
    web_url: 'https://gateway.example.com',
    lease_approvals: true
  };
  const n = notification({ ...base, command }, config);
  assert.equal(n.exact, true);
  assert.equal(n.payload.content, '');
  assert.equal(n.payload.embeds.length, 1);
  assert.equal(n.payload.embeds[0].description.split(command).length, 2);
  assert.ok(JSON.stringify(n.payload).includes(' `operator@example.com:22`'));
  assert.ok(n.payload.embeds[0].description.includes('**Expires:** <t:'));
  assert.ok(n.payload.embeds[0].description.length <= 4096);
  assert.equal(n.payload.embeds[0].title, 'Command approval required');
  assert.equal(n.payload.embeds[0].footer.text, 'Request: ' + jobId);
  assert.equal(n.payload.embeds[0].color, 0xe0a526);
  assert.deepEqual(
    n.payload.components[0].components.map(b => b.custom_id),
    ['sg:a:' + jobId, 'sg:d:' + jobId, undefined]
  );
  assert.deepEqual(n.payload.allowed_mentions, { parse: [] });
  const reminder = notification({ ...base, command, web_only: true }, config);
  assert.equal(reminder.exact, false);
  const serialized = JSON.stringify(reminder.payload);
  for (const value of [command, base.target, base.requester, base.key, jobId]) assert.ok(!serialized.includes(value));
  assert.deepEqual(
    reminder.payload.components[0].components.map(b => b.style),
    [5]
  );
  const lease = notification(
    { ...base, id: 'lease:' + jobId, kind: 'lease', minutes: 15, purpose: 'diagnostics' },
    config
  );
  assert.equal(lease.payload.content, '');
  assert.equal(lease.payload.embeds.length, 1);
  assert.equal(lease.payload.embeds[0].title, 'Temporary access requested');
  assert.ok(JSON.stringify(lease.payload).includes('**Duration:** 15 minutes'));
  assert.equal(lease.payload.components[0].components[0].custom_id, 'sg:a:lease:' + jobId);
});
