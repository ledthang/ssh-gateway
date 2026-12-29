'use strict';
const test = require('node:test'),
  assert = require('node:assert/strict');
const fs = require('node:fs'),
  os = require('node:os'),
  path = require('node:path');
const { openStorage } = require('../src/core/storage');
const { createExecution } = require('../src/services/execution');
const { createMcp } = require('../src/http/mcp');
const { err, str, num } = require('../src/core/validation');

test('single-command request identifiers recover durable receipts without repeated admission', t => {
  const DIR = fs.mkdtempSync(path.join(os.tmpdir(), 'request-id-fixture-'));
  let storage = openStorage(DIR);
  t.after(() => {
    storage.db.close();
    fs.rmSync(DIR, { recursive: true, force: true });
  });
  let admitted = 0,
    reviewed = 0,
    dispatchChecks = 0,
    live = true,
    allowed = true,
    keyOverride = null,
    blockAdmission = false;
  function build() {
    const execution = createExecution({
      ...storage,
      DIR,
      err,
      str,
      num,
      activeAgent: (_by, a) => (live ? { id: a, key_id: keyOverride ?? a + 100 } : null),
      allowed: () => {
        dispatchChecks++;
        return allowed ? { mode: 'temporary', username: 'operator' } : null;
      },
      activeLease: () => ({ id: 'fixture-lease' }),
      requestBinding: () => 'fixture-binding',
      destinationBinding: () => 'fixture-destination',
      reviewer: {
        settings() {
          reviewed++;
          return { enabled: false };
        }
      },
      retention: {
        admit() {
          admitted++;
          if (blockAdmission) err('fixture admission unavailable', 503);
        },
        failed: () => false,
        fault() {
          assert.fail('unexpected storage fault');
        }
      }
    });
    // Occupy the worker slots without launching any actual SSH process.
    for (let n = 0; n < 4; n++) execution.running.set('fixture-slot-' + n, {});
    return createMcp({ err, str, num, request: execution.request }).tool;
  }
  let tool = build();
  const call = (a, id, command = 'systemctl is-enabled example.service', identity = 1) =>
    tool({ id: a }, 'execute', { identity_id: identity, command, request_id: id });
  const first = call(1, 'fixture-request');
  assert.equal(first.status, 'pending_approval');
  assert.equal(reviewed, 1);
  assert.equal(admitted, 1);
  assert.deepEqual(call(1, 'fixture-request'), first);
  assert.equal(reviewed, 1);
  assert.equal(admitted, 1);
  assert.equal(dispatchChecks, 1);
  assert.throws(() => call(1, 'fixture-request', 'systemctl is-enabled  example.service'), { status: 409 });
  assert.throws(() => call(1, 'fixture-request', undefined, 2), { status: 409 });
  const independent = call(2, 'fixture-request');
  assert.notEqual(independent.job_id, first.job_id);
  keyOverride = 999;
  assert.notEqual(call(1, 'fixture-request').job_id, first.job_id);
  keyOverride = null;
  const queued = call(1, 'queued-request', 'uptime');
  assert.equal(queued.status, 'queued');
  const dispatchCount = dispatchChecks;
  assert.deepEqual(call(1, 'queued-request', 'uptime'), queued);
  assert.equal(dispatchChecks, dispatchCount);
  for (const bad of ['', null, 'with space', 'x'.repeat(81)]) assert.throws(() => call(1, bad), { status: 400 });
  assert.throws(
    () => tool({ id: 1 }, 'execute_batch', { identity_id: 1, commands: ['uptime'], request_id: 'fixture' }),
    { status: 400 }
  );
  assert.equal(storage.one('SELECT COUNT(*) n FROM jobs').n, 4);
  assert.equal(storage.one("SELECT COUNT(*) n FROM audit WHERE action='command.request'").n, 4);
  const row = storage.one('SELECT * FROM jobs WHERE id=?', first.job_id);
  assert.equal(row.client_request_id, storage.hash('fixture-request'));
  assert.notEqual(row.client_request_intent, row.command);
  storage.exec("UPDATE jobs SET status='completed',command=NULL,result_revoked=1 WHERE id=?", first.job_id);
  storage.db.close();
  storage = openStorage(DIR);
  tool = build();
  allowed = false;
  blockAdmission = true;
  assert.deepEqual(call(1, 'fixture-request'), { job_id: first.job_id, status: 'completed' });
  assert.deepEqual(call(1, 'queued-request', 'uptime'), { job_id: queued.job_id, status: 'interrupted' });
  live = false;
  assert.throws(() => call(1, 'fixture-request'), { status: 403 });
  live = true;
  assert.throws(() => call(1, 'fixture-request', 'different'), { status: 409 });
  assert.throws(() => call(1, 'new-request'), { status: 503 });
  storage.exec('DELETE FROM jobs WHERE id=?', first.job_id);
  allowed = true;
  blockAdmission = false;
  assert.notEqual(call(1, 'fixture-request').job_id, first.job_id);
  const legacy = call(1, undefined),
    legacyAgain = call(1, undefined);
  assert.notEqual(legacy.job_id, legacyAgain.job_id);
});
test('failed admission rolls back the identifier together with the job', t => {
  const DIR = fs.mkdtempSync(path.join(os.tmpdir(), 'request-id-rollback-')),
    s = openStorage(DIR);
  t.after(() => {
    s.db.close();
    fs.rmSync(DIR, { recursive: true, force: true });
  });
  const execution = createExecution({
    ...s,
    DIR,
    err,
    str,
    num,
    activeAgent: () => ({ key_id: 101 }),
    allowed: () => ({ mode: 'standing', username: 'operator' }),
    requestBinding: () => 'fixture-binding',
    retention: { admit() {} }
  });
  s.db.exec(
    "CREATE TRIGGER fail_request_audit BEFORE INSERT ON audit BEGIN SELECT RAISE(ABORT,'fixture audit failure'); END"
  );
  assert.throws(() => execution.request(1, 1, 'uptime', 'fixture-id'), /fixture audit failure/);
  assert.equal(s.one('SELECT COUNT(*) n FROM jobs').n, 0);
  s.db.exec('DROP TRIGGER fail_request_audit');
  const receipt = execution.request(1, 1, 'uptime', 'fixture-id');
  assert.equal(receipt.status, 'pending_approval');
  assert.deepEqual(execution.request(1, 1, 'uptime', 'fixture-id'), receipt);
  assert.equal(s.one('SELECT COUNT(*) n FROM jobs').n, 1);
});
