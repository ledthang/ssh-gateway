'use strict';
const { migrate } = require('../src/core/schema');
const test = require('node:test'),
  assert = require('node:assert/strict');
const { createDiscordBridge } = require('../src/services/discord-bridge');
const discord = require('../src/approval/discord');
test('shared channel receives only generic notices for a single independent owner', () => {
  const install = discord.install;
  let options;
  discord.install = value => {
    options = value;
    return {};
  };
  try {
    const job = {
      id: '11111111-2222-4333-8444-555555555555',
      status: 'pending',
      expires: Date.now() + 60000,
      created: Date.now() - 5000,
      agent_id: 7,
      identity_id: 8,
      request_binding: 'fixture-binding',
      command: 'systemctl restart example.service'
    };
    let permitted = true,
      owner = 2,
      live = true;
    createDiscordBridge({
      one: () => job,
      many: () => [{ id: job.id }],
      webAuth: { user: () => ({ kind: 'human', enabled: live ? 1 : 0, must_change: 0 }), mfaRequired: () => false },
      allowed: () => ({ mode: 'temporary' }),
      validJob: () => permitted,
      reviewOwner: (_a, _i, id) => id === owner,
      err: (message, status) => {
        throw Object.assign(Error(message), { status });
      }
    });
    const config = {
      enabled: true,
      approvers: [{ user_id: 2 }],
      disclose: [job.command],
      disclose_destination: true,
      web_url: 'https://example.com'
    };
    const notice = options.inspect(job.id, config);
    assert.ok(notice);
    assert.deepEqual(options.pendingJobs(config), [{ id: job.id }]);
    const n = discord.notification(notice, config);
    assert.equal(n.exact, false);
    assert.equal(n.payload.components[0].components[0].style, 5);
    assert.ok(!JSON.stringify(n).includes(job.command));
    assert.ok(!JSON.stringify(n).includes(job.id));
    assert.equal(options.inspect(job.id, { ...config, approvers: [{ user_id: 2 }, { user_id: 3 }] }), null);
    assert.deepEqual(options.pendingJobs({ ...config, approvers: [{ user_id: 2 }, { user_id: 3 }] }), []);
    owner = 3;
    assert.equal(options.inspect(job.id, config), null);
    owner = 2;
    permitted = false;
    assert.equal(options.inspect(job.id, config), null);
    permitted = true;
    live = false;
    assert.equal(options.inspect(job.id, config), null);
    assert.throws(() => options.decide({}), { status: 403 });
  } finally {
    discord.install = install;
  }
});
test('owner-notice mode disables old settings and refuses external decisions after fresh opt-in', async () => {
  const { DatabaseSync } = require('node:sqlite'),
    { randomBytes } = require('node:crypto');
  const db = new DatabaseSync(':memory:'),
    env = { AI_REVIEW_SETTINGS_KEY: randomBytes(32).toString('base64') };
  const guild = '100000000000000001',
    channel = '100000000000000002',
    person = '100000000000000003';
  const base = {
    db,
    env,
    adminId: () => 2,
    inspect: () => null,
    decide: () => assert.fail('external decision'),
    autoStart: false
  };
  let service;
  try {
    migrate(db);
    service = discord.install(base);
    const config = {
      enabled: true,
      revision: 0,
      guild_id: guild,
      channel_id: channel,
      approvers: [{ discord_id: person, username: 'fixture-admin' }],
      disclose: ['uptime'],
      disclose_destination: true,
      token: ['synthetic', 'discord', 'fixture', 'token', 'only'].join('.')
    };
    service.save(config);
    await service.shutdown();
    service = discord.install({ ...base, ownerScoped: true });
    assert.equal(service.summary().enabled, false);
    assert.equal(service.summary().revision, 2);
    const { token, ...fresh } = config;
    assert.equal(typeof token, 'string');
    assert.equal(service.save({ ...fresh, revision: 2 }).enabled, true);
    assert.equal(
      service.authorizedDecision({ revision: 3, channel_id: channel, user_id: 2, discord_id: person }),
      false
    );
  } finally {
    if (service) await service.shutdown();
    db.close();
  }
});

test('owner notice scan advances past a full ineligible page with tied timestamps', () => {
  const { DatabaseSync } = require('node:sqlite');
  const db = new DatabaseSync(':memory:'),
    install = discord.install;
  let options;
  discord.install = value => {
    options = value;
    return {};
  };
  try {
    db.exec(
      'CREATE TABLE jobs(id TEXT PRIMARY KEY,created INTEGER,expires INTEGER,status TEXT,agent_id INTEGER,identity_id INTEGER,request_binding TEXT); CREATE TABLE identities(id INTEGER PRIMARY KEY,host_id INTEGER); CREATE TABLE host_ownership(host_id INTEGER PRIMARY KEY,owner_id INTEGER); CREATE TABLE discord_deliveries(job_id TEXT PRIMARY KEY); INSERT INTO identities VALUES(1,1),(2,2); INSERT INTO host_ownership VALUES(1,2),(2,3)'
    );
    const created = Date.now() - 5000,
      expires = Date.now() + 60000;
    const add = db.prepare("INSERT INTO jobs VALUES(?,?,?,'pending',?,?,'fixture-binding')");
    for (let i = 0; i < 100; i++) add.run('a-' + String(i).padStart(3, '0'), created, expires, 1, 1);
    add.run('b-delivered', created, expires, 2, 1);
    add.run('b-foreign', created, expires, 2, 2);
    add.run('b-eligible', created, expires, 2, 1);
    db.exec("INSERT INTO discord_deliveries VALUES('b-delivered')");
    let checked = 0;
    createDiscordBridge({
      one: (sql, ...args) => db.prepare(sql).get(...args),
      many: (sql, ...args) => db.prepare(sql).all(...args),
      webAuth: { user: () => ({ kind: 'human', enabled: 1, must_change: 0 }), mfaRequired: () => false },
      allowed: () => ({ mode: 'temporary' }),
      validJob: () => true,
      reviewOwner: agent => {
        checked++;
        return agent === 2;
      },
      err: () => {
        throw Error('denied');
      }
    });
    const config = { enabled: true, revision: 1, approvers: [{ user_id: 2 }] };
    assert.deepEqual(options.pendingJobs(config), []);
    assert.equal(checked, 100);
    assert.deepEqual(options.pendingJobs(config), [{ id: 'b-eligible' }]);
    assert.equal(checked, 101);
    // The scan wraps rather than permanently skipping a job that later becomes eligible.
    db.exec("UPDATE jobs SET agent_id=2 WHERE id='a-000'");
    assert.deepEqual(options.pendingJobs(config), [{ id: 'a-000' }]);
    // A settings change restarts the cursor from the new audience's beginning.
    assert.deepEqual(options.pendingJobs({ ...config, revision: 2, approvers: [{ user_id: 3 }] }), [
      { id: 'b-foreign' }
    ]);
  } finally {
    discord.install = install;
    db.close();
  }
});

test('operator owner mappings use live account eligibility, not administrator role', () => {
  const { DatabaseSync } = require('node:sqlite');
  const db = new DatabaseSync(':memory:'),
    install = discord.install;
  let options;
  discord.install = value => {
    options = value;
    return {};
  };
  try {
    db.exec(
      "CREATE TABLE web_users(id INTEGER PRIMARY KEY,username TEXT,kind TEXT,role TEXT,enabled INTEGER,must_change INTEGER); INSERT INTO web_users VALUES(1,'fixture-admin','human','admin',1,0),(2,'fixture-owner','human','operator',1,0),(3,'fixture-service','service','operator',1,0)"
    );
    let mfa = false,
      owned = true;
    const job = {
      id: 'fixture-job',
      status: 'pending',
      expires: Date.now() + 60000,
      created: Date.now() - 5000,
      agent_id: 7,
      identity_id: 8,
      request_binding: 'fixture-binding'
    };
    createDiscordBridge({
      one: (sql, ...args) => (sql.includes('FROM jobs') ? job : db.prepare(sql).get(...args)),
      many: () => [],
      webAuth: {
        user: id => db.prepare('SELECT * FROM web_users WHERE id=?').get(id),
        mfaRequired: id => id === 2 && mfa
      },
      allowed: () => ({ mode: 'temporary' }),
      validJob: () => true,
      reviewOwner: (_a, _i, id) => owned && id === 2,
      err: () => {
        throw Error('denied');
      }
    });
    const config = { enabled: true, approvers: [{ username: 'fixture-owner', user_id: 2 }] };
    assert.equal(options.adminId('fixture-owner'), 2);
    assert.equal(options.adminId('fixture-admin'), 1);
    assert.equal(options.adminId('fixture-service'), null);
    assert.equal(options.adminId('missing'), null);
    assert.ok(options.inspect(job.id, config));
    owned = false;
    assert.equal(options.inspect(job.id, config), null);
    owned = true;
    mfa = true;
    assert.equal(options.adminId('fixture-owner'), null);
    assert.equal(options.inspect(job.id, config), null);
    mfa = false;
    for (const update of ['enabled=0', 'enabled=1,must_change=1', "must_change=0,kind='service'"]) {
      db.exec('UPDATE web_users SET ' + update + ' WHERE id=2');
      assert.equal(options.adminId('fixture-owner'), null);
      assert.equal(options.inspect(job.id, config), null);
    }
  } finally {
    discord.install = install;
    db.close();
  }
});

test('notification capacity preserves both command and lease fairness', () => {
  const install = discord.install;
  let options;
  discord.install = value => {
    options = value;
    return {};
  };
  try {
    const created = Date.now() - 5000,
      expires = Date.now() + 60000;
    const commands = Array.from({ length: 3 }, (_, i) => ({ id: 'command-' + i, created }));
    const leases = Array.from({ length: 3 }, (_, i) => ({ id: 'request-' + i, created }));
    const job = {
      status: 'pending',
      created,
      expires,
      agent_id: 7,
      identity_id: 8,
      request_binding: 'fixture-binding',
      minutes: 10,
      purpose: 'fixture'
    };
    createDiscordBridge({
      one: (sql, id) =>
        sql.includes('SELECT o.owner_id')
          ? { owner_id: 2 }
          : sql.includes('FROM web_keys')
            ? { requester: 'fixture', key: 'fixture' }
            : { ...job, id },
      many: sql => (sql.includes('FROM access_requests') ? leases : commands),
      webAuth: { user: () => ({ kind: 'human', enabled: 1, must_change: 0 }), mfaRequired: () => false },
      allowed: () => ({ mode: 'temporary', username: 'operator', address: 'example.com', port: 22 }),
      validJob: () => true,
      reviewOwner: () => true,
      accessRequests: {},
      destinationBinding: () => 'fixture-destination'
    });
    const c = { enabled: true, revision: 1, approvers: [{ user_id: 2 }] };
    assert.deepEqual(
      options.pendingJobs(c, 6).map(x => x.id),
      ['command-0', 'command-1', 'command-2', 'lease:request-0', 'lease:request-1', 'lease:request-2']
    );
    assert.equal(options.pendingJobs(c, 0).length, 0);
    assert.deepEqual(
      options.pendingJobs(c, 1).map(x => x.id),
      ['command-0']
    );
    assert.deepEqual(
      options.pendingJobs(c, 1).map(x => x.id),
      ['lease:request-0']
    );
    assert.deepEqual(
      options.pendingJobs(c, 2).map(x => x.id),
      ['command-0', 'lease:request-0']
    );
  } finally {
    discord.install = install;
  }
});
