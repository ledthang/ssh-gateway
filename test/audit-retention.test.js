'use strict';
const test = require('node:test'),
  assert = require('node:assert/strict'),
  fs = require('node:fs'),
  os = require('node:os'),
  path = require('node:path');
const { spawnSync } = require('node:child_process'),
  { DatabaseSync } = require('node:sqlite');
test('audit retention dry run, exclusive export and transactional prune', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'gateway-audit-retention-')),
    file = path.join(dir, 'gateway.sqlite'),
    dest = path.join(dir, 'export.jsonl');
  const db = new DatabaseSync(file);
  try {
    db.exec('CREATE TABLE audit(id INTEGER PRIMARY KEY,ts INTEGER,actor TEXT,action TEXT,target TEXT)');
    const add = db.prepare('INSERT INTO audit(ts,actor,action,target) VALUES(?,?,?,?)');
    add.run(Date.now() - 120 * 86400000, 'fixture', 'old', 'example');
    add.run(Date.now(), 'fixture', 'new', 'example');
    const run = (...args) =>
      spawnSync(process.execPath, [path.resolve(__dirname, '../bin/audit-retention.js'), ...args], {
        env: { ...process.env, DATA_DIR: dir },
        encoding: 'utf8'
      });
    const dry = run('--days', '90');
    assert.equal(dry.status, 0, dry.stderr);
    assert.equal(JSON.parse(dry.stdout).eligible, 1);
    assert.equal(db.prepare('SELECT COUNT(*) n FROM audit').get().n, 2);
    assert.notEqual(run('--days', '1', '--apply', '--export', dest).status, 0);
    fs.writeFileSync(dest, 'existing');
    assert.notEqual(run('--days', '90', '--apply', '--export', dest).status, 0);
    assert.equal(fs.readFileSync(dest, 'utf8'), 'existing');
    fs.unlinkSync(dest);
    db.exec("CREATE TRIGGER reject_prune BEFORE DELETE ON audit BEGIN SELECT RAISE(ABORT,'fixture rollback'); END");
    assert.notEqual(run('--days', '90', '--apply', '--export', dest).status, 0);
    assert.equal(db.prepare('SELECT COUNT(*) n FROM audit').get().n, 2);
    assert.ok(fs.existsSync(dest));
    fs.unlinkSync(dest);
    db.exec('DROP TRIGGER reject_prune');
    db.exec(
      "CREATE TRIGGER rollback_prune BEFORE DELETE ON audit BEGIN SELECT RAISE(ROLLBACK,'fixture original failure'); END"
    );
    const rolledBack = run('--days', '90', '--apply', '--export', dest);
    assert.notEqual(rolledBack.status, 0);
    assert.match(rolledBack.stderr, /fixture original failure/);
    assert.doesNotMatch(rolledBack.stderr, /cannot rollback|no transaction is active/i);
    assert.equal(db.prepare('SELECT COUNT(*) n FROM audit').get().n, 2);
    assert.equal(
      JSON.parse(fs.readFileSync(dest, 'utf8')).action,
      'old',
      'durable archive survives automatic rollback'
    );
    fs.unlinkSync(dest);
    db.exec('DROP TRIGGER rollback_prune');
    const applied = run('--days', '90', '--apply', '--export', dest);
    assert.equal(applied.status, 0, applied.stderr);
    assert.equal(JSON.parse(applied.stdout).exported, 1);
    assert.equal(JSON.parse(fs.readFileSync(dest, 'utf8')).action, 'old');
    assert.equal(fs.statSync(dest).mode & 0o777, 0o600);
    assert.deepEqual(
      db
        .prepare('SELECT action FROM audit ORDER BY id')
        .all()
        .map(r => r.action),
      ['new', 'audit.retention']
    );
    add.run(Date.now() - 2 * 3600000, 'fixture', 'older-recent', 'example');
    assert.notEqual(run('--emergency-hours', '0').status, 0);
    assert.notEqual(run('--days', '90', '--emergency-hours', '1').status, 0);
    const emergency = path.join(dir, 'emergency.jsonl');
    assert.equal(JSON.parse(run('--emergency-hours', '1').stdout).eligible, 1);
    const result = run('--emergency-hours', '1', '--apply', '--export', emergency);
    assert.equal(result.status, 0, result.stderr);
    assert.equal(JSON.parse(fs.readFileSync(emergency, 'utf8')).action, 'older-recent');
    assert.deepEqual(
      db
        .prepare('SELECT action FROM audit ORDER BY id')
        .all()
        .map(r => r.action),
      ['new', 'audit.retention', 'audit.retention.emergency']
    );
  } finally {
    db.close();
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('offline export and compaction preserve recent evidence and authorization fixture', () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'gateway-space-rehearsal-'));
  const dir = path.join(root, 'data'),
    archive = path.join(root, 'archive');
  fs.mkdirSync(dir);
  fs.mkdirSync(archive);
  const file = path.join(dir, 'gateway.sqlite'),
    dest = path.join(archive, 'audit.jsonl');
  let db;
  try {
    db = new DatabaseSync(file);
    db.exec(
      'PRAGMA auto_vacuum=NONE; PRAGMA foreign_keys=ON; CREATE TABLE audit(id INTEGER PRIMARY KEY,ts INTEGER,actor TEXT,action TEXT,target TEXT); CREATE TABLE accounts(id INTEGER PRIMARY KEY,enabled INTEGER); CREATE TABLE grants(id INTEGER PRIMARY KEY,account_id INTEGER REFERENCES accounts(id),enabled INTEGER); INSERT INTO accounts VALUES(1,1),(2,0); INSERT INTO grants VALUES(1,1,1),(2,2,0)'
    );
    const now = Date.now(),
      old = now - 120 * 86400000,
      add = db.prepare('INSERT INTO audit(ts,actor,action,target) VALUES(?,?,?,?)');
    db.exec('BEGIN');
    for (let n = 0; n < 128; n++) add.run(old, 'fixture', 'old', String(n) + ':' + 'x'.repeat(8192));
    add.run(now, 'fixture', 'recent', 'keep');
    db.exec('COMMIT');
    const expected = db
      .prepare('SELECT * FROM audit WHERE ts<? ORDER BY ts,id')
      .all(now - 90 * 86400000)
      .map(row => ({ ...row }));
    const accounts = db.prepare('SELECT * FROM accounts ORDER BY id').all(),
      grants = db.prepare('SELECT * FROM grants ORDER BY id').all();
    db.close();
    db = null;
    const initialSize = fs.statSync(file).size;
    const run = spawnSync(
      process.execPath,
      [path.resolve(__dirname, '../bin/audit-retention.js'), '--days', '90', '--apply', '--export', dest],
      { env: { ...process.env, DATA_DIR: dir }, encoding: 'utf8' }
    );
    assert.equal(run.status, 0, run.stderr);
    assert.equal(JSON.parse(run.stdout).exported, expected.length);
    assert.deepEqual(fs.readFileSync(dest, 'utf8').trim().split('\n').map(JSON.parse), expected);
    db = new DatabaseSync(file);
    assert.equal(db.prepare('PRAGMA integrity_check').get().integrity_check, 'ok');
    assert.ok(db.prepare('PRAGMA freelist_count').get().freelist_count > 0);
    assert.equal(fs.statSync(file).size, initialSize, 'logical prune does not shrink the database');
    db.exec('VACUUM');
    assert.equal(db.prepare('PRAGMA integrity_check').get().integrity_check, 'ok');
    assert.deepEqual(db.prepare('PRAGMA foreign_key_check').all(), []);
    assert.deepEqual(db.prepare('SELECT * FROM accounts ORDER BY id').all(), accounts);
    assert.deepEqual(db.prepare('SELECT * FROM grants ORDER BY id').all(), grants);
    assert.deepEqual(
      db
        .prepare('SELECT action FROM audit ORDER BY id')
        .all()
        .map(r => r.action),
      ['recent', 'audit.retention']
    );
    db.close();
    db = null;
    assert.ok(fs.statSync(file).size < initialSize);
    // Actual free space is a separate measurement, not inferred from file size.
    const stat = fs.statfsSync(dir);
    assert.ok(stat.bavail * stat.bsize > 0);
  } finally {
    db?.close();
    fs.rmSync(root, { recursive: true, force: true });
  }
});
