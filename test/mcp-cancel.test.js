'use strict';
const test = require('node:test'),
  assert = require('node:assert/strict');
const { DatabaseSync } = require('node:sqlite');
const { createExecution } = require('../src/services/execution');
const { err } = require('../src/core/validation');

function fixture(t, status = 'running') {
  const db = new DatabaseSync(':memory:');
  t.after(() => db.close());
  db.exec(
    'CREATE TABLE jobs(id TEXT PRIMARY KEY,agent_id INTEGER,status TEXT); CREATE TABLE audit(actor TEXT,action TEXT,target TEXT);'
  );
  const one = (sql, ...args) => db.prepare(sql).get(...args),
    exec = (sql, ...args) => db.prepare(sql).run(...args);
  exec('INSERT INTO jobs VALUES(?,?,?)', 'fixture-job', 1, status);
  exec('INSERT INTO jobs VALUES(?,?,?)', 'other-job', 2, 'running');
  let faults = 0;
  const execution = createExecution({
    one,
    exec,
    err,
    audit: (...args) => exec('INSERT INTO audit VALUES(?,?,?)', ...args),
    retention: {
      fault() {
        faults++;
      }
    }
  });
  const signals = [],
    otherSignals = [];
  // Synthetic child objects cannot address any real process group.
  const child = log => ({
    get pid() {
      throw Error('synthetic process group unavailable');
    },
    kill(signal) {
      log.push(signal);
    }
  });
  if (status === 'running' || status === 'cancelling') execution.running.set('fixture-job', { child: child(signals) });
  execution.running.set('other-job', { child: child(otherSignals) });
  return {
    db,
    execution,
    signals,
    otherSignals,
    faults: () => faults,
    status: () => one("SELECT status FROM jobs WHERE id='fixture-job'").status,
    cancel: (agent = 1) => execution.cancelJob('fixture-job', 'agent:' + agent, agent)
  };
}

test('authorized cancellation stops only the owned local process even if audit insertion fails', t => {
  const f = fixture(t);
  f.db.exec("CREATE TRIGGER fail_audit BEFORE INSERT ON audit BEGIN SELECT RAISE(ABORT,'fixture audit failure'); END");
  assert.throws(() => f.cancel(2), { status: 404 });
  assert.deepEqual(f.signals, []);
  assert.equal(f.faults(), 0);
  assert.throws(() => f.cancel(), { status: 503 });
  assert.deepEqual(f.signals, ['SIGKILL']);
  assert.deepEqual(f.otherSignals, []);
  assert.equal(f.execution.running.get('fixture-job').reason, 'cancelled');
  assert.equal(f.status(), 'cancelling');
  assert.equal(f.faults(), 1);
  assert.equal(f.db.prepare('SELECT count(*) n FROM audit').get().n, 0);
  f.db.exec('DROP TRIGGER fail_audit');
  assert.deepEqual(f.cancel(), { job_id: 'fixture-job', status: 'cancelling' });
  assert.equal(f.db.prepare('SELECT count(*) n FROM audit').get().n, 1);
});

test('cancellation state write failure still requests local stop without a confirmed receipt', t => {
  const f = fixture(t);
  f.db.exec("CREATE TRIGGER fail_status BEFORE UPDATE ON jobs BEGIN SELECT RAISE(ABORT,'fixture state failure'); END");
  assert.throws(() => f.cancel(), { status: 503 });
  assert.deepEqual(f.signals, ['SIGKILL']);
  assert.deepEqual(f.otherSignals, []);
  assert.equal(f.status(), 'running');
  assert.equal(f.faults(), 1);
  assert.equal(f.db.prepare('SELECT count(*) n FROM audit').get().n, 0);
});

test('queued cancellation retains a successfully written stop state even when auditing fails', t => {
  const f = fixture(t, 'queued');
  f.db.exec("CREATE TRIGGER fail_audit BEFORE INSERT ON audit BEGIN SELECT RAISE(ABORT,'fixture audit failure'); END");
  assert.throws(() => f.cancel(), { status: 503 });
  assert.equal(f.status(), 'cancelled');
  assert.equal(f.faults(), 1);
  assert.deepEqual(f.signals, []);
  assert.deepEqual(f.otherSignals, []);
});

test('normal cancellation returns a persisted receipt and leaves unrelated jobs unchanged', t => {
  const f = fixture(t);
  assert.deepEqual(f.cancel(), { job_id: 'fixture-job', status: 'cancelling' });
  assert.equal(f.status(), 'cancelling');
  assert.deepEqual(f.signals, ['SIGKILL']);
  assert.deepEqual(f.otherSignals, []);
  assert.equal(f.faults(), 0);
  assert.equal(
    f.db.prepare("SELECT count(*) n FROM audit WHERE action='command.cancel' AND target='fixture-job'").get().n,
    1
  );
  assert.equal(f.db.prepare("SELECT status FROM jobs WHERE id='other-job'").get().status, 'running');
});
