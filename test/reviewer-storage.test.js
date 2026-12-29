'use strict';
const test = require('node:test'),
  assert = require('node:assert/strict');
const fs = require('node:fs'),
  os = require('node:os'),
  path = require('node:path');
const { openStorage } = require('../src/core/storage');
const { createExecution } = require('../src/services/execution');
const { createRetention, LIMITS } = require('../src/core/retention');
const { err } = require('../src/core/validation');

test('review persistence reports actual storage exhaustion, but not a stale decision', async () => {
  const DIR = fs.mkdtempSync(path.join(os.tmpdir(), 'review-storage-fixture-')),
    storage = openStorage(DIR);
  const { db, one, exec } = storage;
  try {
    const now = Date.now();
    exec(
      'INSERT INTO jobs(id,agent_id,identity_id,command,status,created,expires,access_mode,lease_id) VALUES(?,?,?,?,?,?,?,?,?)',
      'fixture-review',
      1,
      1,
      'systemctl is-enabled fixture.service',
      'pending',
      now,
      now + 60000,
      'temporary',
      1
    );
    const retention = createRetention({ ...storage, DIR, err, space: () => LIMITS.reserveBytes + 1024 });
    const config = {
      enabled: true,
      revision: 1,
      protocol: 'chat-completions',
      review_mode: 'enforce',
      model: 'fixture'
    };
    let response;
    const execution = createExecution({
      ...storage,
      DIR,
      retention,
      allowed: () => ({ username: 'operator', address: 'example.com', port: 22, key_path: '/fixture/key' }),
      activeAgent: () => ({ user_id: 1 }),
      validJob: () => true,
      reviewer: {
        settings: () => config,
        unchanged: c => c === config,
        query: () =>
          new Promise(resolve => {
            response = resolve;
          })
      }
    });
    const verdict = { classification: 'safe', risk_score: 10, reason: 'read_only' };
    const stale = execution.aiReview('fixture-review');
    exec("UPDATE jobs SET status='denied' WHERE id=?", 'fixture-review');
    response(verdict);
    await stale;
    assert.equal(retention.failed(), false);
    assert.equal(one('SELECT count(*) n FROM command_reviews').n, 0);
    exec("UPDATE jobs SET status='pending' WHERE id=?", 'fixture-review');
    db.exec(
      "CREATE TABLE fixture_pressure(data BLOB); CREATE TEMP TRIGGER fixture_full AFTER INSERT ON audit WHEN NEW.action='approval.allow' BEGIN INSERT INTO fixture_pressure VALUES(zeroblob(1048576)); END"
    );
    const pages = one('PRAGMA page_count').page_count;
    assert.equal(one('PRAGMA max_page_count=' + pages).max_page_count, pages);
    const pending = execution.aiReview('fixture-review');
    response(verdict);
    await pending;
    assert.equal(retention.failed(), true);
    assert.ok(retention.status().reasons.includes('storage_fault'));
    assert.equal(one('SELECT status FROM jobs WHERE id=?', 'fixture-review').status, 'pending');
    assert.equal(one('SELECT count(*) n FROM command_reviews').n, 0);
    assert.equal(execution.running.size, 0);
    assert.throws(() => retention.admitWrite(), { status: 503 });
  } finally {
    db.close();
    fs.rmSync(DIR, { recursive: true, force: true });
  }
});
