'use strict';
const test = require('node:test'),
  assert = require('node:assert/strict'),
  { DatabaseSync } = require('node:sqlite');
const { createConsoleMonitor, BATCH } = require('../src/services/console-monitor');
test('monitor prioritizes running jobs and scans only bounded history metadata with cursor wrap', () => {
  const db = new DatabaseSync(':memory:');
  try {
    db.exec(
      'CREATE TABLE console_jobs(id TEXT PRIMARY KEY,identity_id INTEGER,status TEXT,owner_id INTEGER,credential_source TEXT,credential_ref TEXT,result_revoked INTEGER,stdout TEXT,stderr TEXT,command TEXT)'
    );
    const add = db.prepare("INSERT INTO console_jobs VALUES(?,1,?,1,'key','1',0,?,?,?)");
    for (let i = 0; i < BATCH * 3; i++)
      add.run('history-' + String(i).padStart(4, '0'), 'completed', 'fixture'.repeat(100), 'fixture', 'fixture');
    add.run('running-fixture', 'running', 'fixture', 'fixture', 'fixture');
    add.run('orphan-fixture', 'running', 'fixture', 'fixture', 'fixture');
    const seen = [],
      revoked = [],
      queries = [],
      running = new Map([['running-fixture', {}]]);
    const monitor = createConsoleMonitor({
      one: (sql, ...params) => {
        queries.push(sql);
        return db.prepare(sql).get(...params);
      },
      many: (sql, ...params) => {
        queries.push(sql);
        return db.prepare(sql).all(...params);
      },
      running,
      live: job => {
        assert.ok(!Object.hasOwn(job, 'stdout'));
        assert.ok(!Object.hasOwn(job, 'stderr'));
        assert.ok(!Object.hasOwn(job, 'command'));
        seen.push(job.id);
        return job.id !== 'running-fixture' && job.id !== 'history-0128';
      },
      revoke: id => {
        revoked.push(id);
        db.prepare('UPDATE console_jobs SET result_revoked=1 WHERE id=?').run(id);
        running.delete(id);
      }
    });
    monitor();
    assert.equal(seen[0], 'running-fixture');
    assert.deepEqual(revoked, ['running-fixture', 'orphan-fixture']);
    assert.equal(seen.filter(id => id.startsWith('history-')).length, BATCH);
    monitor();
    monitor();
    assert.ok(revoked.includes('history-0128'));
    assert.equal(new Set(seen.filter(id => id.startsWith('history-'))).size, BATCH * 3);
    monitor(); // The exact-size last page is followed by an empty page, which resets the cursor.
    monitor();
    assert.equal(seen.filter(id => id === 'history-0000').length, 2);
    assert.ok(queries.every(sql => !sql.includes('SELECT *') && !/stdout|stderr|command/.test(sql)));
  } finally {
    db.close();
  }
});
