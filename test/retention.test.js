'use strict';
const test = require('node:test'),
  assert = require('node:assert/strict'),
  fs = require('node:fs'),
  os = require('node:os'),
  path = require('node:path'),
  { EventEmitter } = require('node:events');
const { openStorage } = require('../src/core/storage'),
  { createRetention, LIMITS } = require('../src/core/retention'),
  { err } = require('../src/core/validation'),
  { gate } = require('../src/http/response');
test('retention preserves active jobs and audit, removes terminal dependencies and pauses admission on low disk', () => {
  const DIR = fs.mkdtempSync(path.join(os.tmpdir(), 'retention-fixture-')),
    s = openStorage(DIR);
  try {
    const { db } = s,
      now = Date.now(),
      old = now - 40 * 86400000;
    db.exec('CREATE TABLE discord_deliveries(job_id TEXT PRIMARY KEY,finished INTEGER)');
    const job = db.prepare('INSERT INTO jobs(id,command,stdout,status,created) VALUES(?,?,?,?,?)');
    job.run('old', 'fixture', 'old', 'completed', old);
    job.run('live', 'fixture', 'keep', 'running', old);
    job.run('recent', 'fixture', 'keep', 'completed', now);
    db.exec(
      "INSERT INTO command_reviews VALUES('old','v1',1,'binding','safe',0,'read_only',1); INSERT INTO discord_decisions VALUES('old',1,1,'fixture','fixture','binding'); INSERT INTO discord_deliveries VALUES('old',0)"
    );
    s.audit('fixture', 'security.event', 'old');
    let free = 0;
    const ret = createRetention({
      ...s,
      DIR,
      err,
      space: () => free,
      clock: () => now,
      limits: { ...LIMITS, reserveBytes: 100 }
    });
    assert.throws(() => ret.admit(), { status: 503 });
    assert.throws(() => ret.admitWrite(), { status: 503 });
    free = 1000;
    assert.equal(ret.sweep().admission_blocked, false);
    assert.equal(s.one("SELECT id FROM jobs WHERE id='old'"), undefined);
    assert.equal(s.one("SELECT stdout FROM jobs WHERE id='live'").stdout, 'keep');
    assert.equal(s.one("SELECT stdout FROM jobs WHERE id='recent'").stdout, 'keep');
    assert.equal(s.one("SELECT job_id FROM command_reviews WHERE job_id='old'"), undefined);
    assert.equal(s.one("SELECT job_id FROM discord_decisions WHERE job_id='old'"), undefined);
    assert.ok(s.one("SELECT job_id FROM discord_deliveries WHERE job_id='old'"));
    assert.ok(s.one("SELECT id FROM audit WHERE action='security.event'"));
    ret.fault();
    assert.equal(ret.failed(), true);
    assert.throws(() => ret.admitWrite(), { status: 503 });
    assert.ok(ret.status().reasons.includes('storage_fault'));
  } finally {
    s.db.close();
    fs.rmSync(DIR, { recursive: true, force: true });
  }
});
test('reserved request capacity remains available for control', () => {
  const admit = gate(4, 2, 1),
    make = () =>
      Object.assign(new EventEmitter(), {
        setHeader() {},
        writeHead(code) {
          this.code = code;
        },
        end() {}
      });
  for (let i = 0; i < 3; i++) assert.equal(admit({}, make()), true);
  const denied = make();
  assert.equal(admit({}, denied), false);
  assert.equal(denied.code, 429);
  const control = make();
  assert.equal(admit({}, control, false, true), true);
  assert.equal(admit({}, make(), false, true), false);
  control.emit('finish');
  assert.equal(admit({}, make(), false, true), true);
});

test('failed admission sweep rolls back history, pauses work and requires audited recovery', () => {
  const DIR = fs.mkdtempSync(path.join(os.tmpdir(), 'retention-fault-fixture-')),
    s = openStorage(DIR);
  let ret;
  try {
    const { db } = s,
      now = Date.now();
    db.exec('CREATE TABLE discord_deliveries(job_id TEXT PRIMARY KEY,finished INTEGER)');
    db.prepare("INSERT INTO jobs(id,command,stdout,status,created) VALUES(?,?,?,'completed',?)").run(
      'fixture-job',
      'uptime',
      'fixture-output',
      now
    );
    s.audit('fixture', 'security.event', 'fixture-job');
    ret = createRetention({
      ...s,
      DIR,
      err,
      space: () => 1024,
      clock: () => now,
      limits: { ...LIMITS, reserveBytes: 100, payloadRows: 1 }
    });
    // Fail after the history update but before the enclosing transaction commits.
    db.exec(
      "CREATE TEMP TRIGGER fixture_sweep_failure BEFORE INSERT ON audit WHEN NEW.action='history.retention' BEGIN SELECT RAISE(ABORT,'fixture retention failure'); END"
    );
    assert.throws(() => ret.admit(), { status: 503 });
    assert.equal(ret.failed(), true);
    assert.ok(ret.status().reasons.includes('storage_fault'));
    assert.equal(s.one('SELECT stdout FROM jobs WHERE id=?', 'fixture-job').stdout, 'fixture-output');
    assert.equal(s.one("SELECT COUNT(*) n FROM audit WHERE action='security.event'").n, 1);
    assert.throws(() => ret.admitWrite(), { status: 503 });
    db.exec('DROP TRIGGER fixture_sweep_failure');
    // Clearing the underlying fault alone must not silently resume admission.
    assert.throws(() => ret.admit(), { status: 503 });
    ret.start(); // Runs maintenance synchronously before starting its timer.
    assert.equal(ret.failed(), false);
    assert.equal(s.one('SELECT stdout FROM jobs WHERE id=?', 'fixture-job').stdout, null);
    assert.equal(s.one("SELECT COUNT(*) n FROM audit WHERE action='storage.recovered'").n, 1);
    assert.equal(s.one("SELECT COUNT(*) n FROM audit WHERE action='security.event'").n, 1);
    assert.doesNotThrow(() => ret.admit());
  } finally {
    ret?.stop();
    s.db.close();
    fs.rmSync(DIR, { recursive: true, force: true });
  }
});
