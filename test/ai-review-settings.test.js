'use strict';
const { migrate } = require('../src/core/schema');
const assert = require('node:assert/strict'),
  test = require('node:test');
const { DatabaseSync } = require('node:sqlite');
const fs = require('node:fs'),
  os = require('node:os'),
  path = require('node:path');
const { install, ipKind, destination, resolveDestination, providerRequest } = require('../src/approval/provider');
const { readReviewDecision } = require('../src/approval/response');
const http = require('node:http');
const provider = 'https://review.example.com/v1/chat/completions';
const other = 'https://review-alt.example.com/v1/chat/completions';
const exampleKey = 'synthetic-provider-fixture-only';
const config = { mode: 'custom', endpoint: provider, model: 'synthetic-model', timeout_ms: 1000 };
function fixture(t, env = {}, fetcher) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'approval-settings-test-'));
  const db = new DatabaseSync(':memory:');
  t.after(() => {
    db.close();
    fs.rmSync(dir, { recursive: true, force: true });
  });
  migrate(db);
  const settings = install(db, env, fetcher, dir);
  return { db, dir, settings, save: data => settings.save({ revision: settings.summary().revision, ...data }) };
}
function outcome(decision = 'review') {
  return Response.json({
    choices: [
      {
        finish_reason: 'stop',
        message: {
          role: 'assistant',
          content: JSON.stringify(
            decision === 'review'
              ? { classification: 'unknown', risk_score: 100, reason: 'uncertain' }
              : { classification: 'safe', risk_score: 10, reason: 'read_only' }
          )
        }
      }
    ]
  });
}
test('fresh settings are disabled; legacy environment never becomes an active provider', t => {
  const { settings: s, save } = fixture(t, {
    AI_REVIEW_URL: provider,
    AI_REVIEW_MODEL: 'env-model',
    AI_REVIEW_KEY: exampleKey
  });
  assert.equal(s.summary().mode, 'disabled');
  assert.equal(s.summary().enabled, false);
  assert.equal(s.summary().migration_pending, true);
  assert.equal(JSON.stringify(s.summary()).includes(exampleKey), false);
  assert.throws(() => save({ mode: 'environment' }), /Invalid/);
  assert.equal(save(config).enabled, true);
  assert.equal(s.summary().migration_pending, false);
  assert.throws(() => s.save({ ...config, revision: 0 }), /Settings changed/);
});
test('public and pinned private destination policy rejects special addresses and unsafe URLs', async t => {
  const { settings: s, save } = fixture(t);
  for (const ip of [
    '127.0.0.1',
    '169.254.169.254',
    '100.100.100.200',
    '168.63.129.16',
    '192.0.2.10',
    '::1',
    '0.0.0.0',
    '224.0.0.1'
  ])
    assert.equal(ipKind(ip), 'blocked');
  assert.equal(ipKind([10, 0, 0, 8].join('.')), 'private');
  assert.throws(() => save({ ...config, endpoint: provider + '?debug=1' }), /URL/);
  assert.throws(() => save({ ...config, endpoint: 'http://review.example.com/v1/chat/completions' }), /HTTP/);
  assert.throws(() => save({ ...config, destination_ip: '127.0.0.1' }), /not permitted/);
  assert.throws(() => save({ ...config, endpoint: 'https://127.0.0.1/v1/chat/completions' }), /not permitted/);
  assert.throws(() => save({ ...config, endpoint: 'https://2130706433/v1/chat/completions' }), /not permitted/);
  assert.throws(() => save({ ...config, endpoint: 'https://review.example.com/other' }), /URL/);
  assert.throws(() => save({ ...config, timeout_ms: 5000 }), /Timeout/);
  const pin = [10, 0, 0, 8].join('.');
  assert.equal(destination('http://review.example.com/v1/chat/completions', pin), pin);
  assert.throws(() => destination('https://' + pin + '/v1/chat/completions', null), /explicit/);
  assert.throws(
    () =>
      save({
        ...config,
        endpoint: 'http://review.example.com/v1/chat/completions',
        destination_ip: pin,
        secret: exampleKey
      }),
    /HTTPS/
  );
  const url = new URL(provider),
    signal = AbortSignal.timeout(1000);
  await assert.rejects(
    resolveDestination(url, null, signal, async () => [pin]),
    /not public/
  );
  await assert.rejects(
    resolveDestination(url, null, signal, async () => ['8.8.8.8', pin]),
    /not public/
  );
  assert.equal(
    await resolveDestination(url, pin, signal, async () => {
      throw Error('unexpected DNS');
    }),
    pin
  );
  assert.equal(save(config).enabled, true);
  const pending = s.settings();
  save({ mode: 'disabled' });
  assert.equal(s.unchanged(pending), false);
});
test('generated key persists, credentials are encrypted, redacted and bound to destination', t => {
  const { db, dir, settings: s, save } = fixture(t);
  assert.equal(s.summary().can_store_secret, true);
  const result = save({ ...config, secret: exampleKey });
  assert.equal(result.has_secret, true);
  assert.equal(Object.hasOwn(result, 'secret'), false);
  assert.equal(JSON.stringify(db.prepare('SELECT * FROM ai_review_settings').get()).includes(exampleKey), false);
  assert.equal(fs.statSync(path.join(dir, 'approval-settings.key')).mode & 0o777, 0o600);
  assert.equal(install(db, {}, undefined, dir).settings().secret, exampleKey);
  assert.throws(() => save({ ...config, endpoint: other }), /Remove or replace/);
  assert.throws(() => save({ ...config, destination_ip: [10, 0, 0, 8].join('.') }), /Remove or replace/);
  save({ mode: 'disabled' });
  assert.equal(s.summary().has_secret, true);
  assert.equal(s.summary().enabled, false);
  assert.equal(save(config).enabled, true);
  fs.unlinkSync(path.join(dir, 'approval-settings.key'));
  assert.equal(s.summary().enabled, false);
  assert.equal(s.summary().secret_unavailable, true);
  assert.equal(save({ mode: 'disabled', secret: null }).has_secret, false);
});
test('old saved configuration is disabled on migration and requires explicit review', t => {
  const db = new DatabaseSync(':memory:');
  t.after(() => db.close());
  db.exec(
    'CREATE TABLE ai_review_settings(id INTEGER PRIMARY KEY,revision INTEGER NOT NULL,mode TEXT NOT NULL,endpoint TEXT,model TEXT,timeout_ms INTEGER,secret_box TEXT)'
  );
  db.prepare('INSERT INTO ai_review_settings VALUES(1,4,?,?,?,?,NULL)').run('custom', provider, 'old-model', 1000);
  migrate(db);
  const s = install(db, {});
  assert.equal(s.summary().mode, 'disabled');
  assert.equal(s.summary().revision, 5);
  assert.equal(s.summary().endpoint, provider);
  assert.equal(s.summary().migration_pending, true);
  assert.equal(s.save({ ...config, revision: 5 }).enabled, true);
});
test('test connection sends only a fixed synthetic input and fails closed', async t => {
  const requests = [];
  const { settings: s, save } = fixture(t, {}, async (url, options) => {
    requests.push({ url, options });
    return outcome(requests.length === 1 ? 'review' : 'allow');
  });
  save(config);
  assert.deepEqual(await s.test(), { ok: true });
  assert.equal(requests[0].url, provider);
  assert.equal(requests[0].options.redirect, 'error');
  assert.equal(Object.hasOwn(requests[0].options.headers, 'Authorization'), false);
  const body = JSON.parse(requests[0].options.body);
  assert.equal(body.model, config.model);
  assert.match(body.messages[1].content, /Connection test/);
  assert.equal((await s.test()).ok, false);
});
test('provider requests are globally bounded and transport failures leave review pending', async t => {
  const unblock = [];
  const { settings: s, save } = fixture(t, {}, () => new Promise(resolve => unblock.push(resolve)));
  save(config);
  const a = s.query(s.settings(), []),
    b = s.query(s.settings(), []);
  let busy = false;
  assert.equal(
    await s.query(s.settings(), [], {
      onBusy: () => {
        busy = true;
      }
    }),
    null
  );
  assert.equal(busy, true);
  assert.match((await s.test()).error, /capacity is busy/);
  assert.equal(unblock.length, 2);
  for (const release of unblock) release(new Response(null, { status: 503 }));
  assert.deepEqual(await Promise.all([a, b]), [null, null]);
  busy = false;
  const next = s.query(s.settings(), [], {
    onBusy: () => {
      busy = true;
    }
  });
  unblock[2](new Response(null, { status: 503 }));
  assert.equal(await next, null);
  assert.equal(busy, false, 'transport failure is not saturation');
});

test('native transport pins address, preserves TLS identity, never follows redirects and bounds body', async t => {
  let hits = 0,
    mode = 'review';
  const fixtureServer = http.createServer((_req, res) => {
    hits++;
    if (mode === 'redirect') {
      res.writeHead(302, { Location: '/unexpected' });
      res.end();
      return;
    }
    if (mode === 'oversized') {
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end('x'.repeat(17000));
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
              content: '{"classification":"unknown","risk_score":100,"reason":"uncertain"}'
            }
          }
        ]
      })
    );
  });
  await new Promise(resolve => fixtureServer.listen(0, '127.0.0.1', resolve));
  t.after(async () => {
    fixtureServer.closeAllConnections();
    await new Promise(resolve => fixtureServer.close(resolve));
  });
  const request = (url, options, callback) => {
    assert.equal(url.hostname, 'review.example.com');
    assert.equal(options.rejectUnauthorized, true);
    assert.equal(options.agent, false);
    options.lookup(url.hostname, {}, (error, ip, family) => {
      assert.equal(error, null);
      assert.equal(ip, '8.8.8.8');
      assert.equal(family, 4);
    });
    // Test-only transport substitution after checking the actual pinned request.
    return http.request(
      'http://127.0.0.1:' + fixtureServer.address().port,
      { ...options, lookup: undefined },
      callback
    );
  };
  const call = () =>
    providerRequest(
      provider,
      { headers: { 'Content-Type': 'application/json' }, body: '{}', signal: AbortSignal.timeout(1000) },
      { resolve4: async () => ['8.8.8.8'], request }
    );
  assert.deepEqual(await readReviewDecision(await call()), {
    classification: 'unknown',
    risk_score: 100,
    reason: 'uncertain'
  });
  mode = 'redirect';
  assert.equal(await readReviewDecision(await call()), null);
  assert.equal(hits, 2);
  mode = 'oversized';
  assert.equal(await readReviewDecision(await call()), null);
  assert.equal(hits, 3);
  await assert.rejects(
    providerRequest(
      provider,
      { headers: {}, body: '{}', signal: AbortSignal.timeout(1000), isCurrent: () => false },
      { resolve4: async () => ['8.8.8.8'], request }
    ),
    /changed before dispatch/
  );
  assert.equal(hits, 3);
});
