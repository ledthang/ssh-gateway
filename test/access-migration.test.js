'use strict';
const test = require('node:test'),
  assert = require('node:assert/strict');
const fs = require('node:fs'),
  os = require('node:os'),
  path = require('node:path');
const { spawnSync } = require('node:child_process');
const { DatabaseSync } = require('node:sqlite');
test('existing enabled grants migrate to temporary and disabled grants remain denied', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ssh-access-migration-'));
  try {
    const db = new DatabaseSync(path.join(dir, 'gateway.sqlite'));
    db.exec(
      'CREATE TABLE grants(agent_id INTEGER, identity_id INTEGER,enabled INTEGER,PRIMARY KEY(agent_id,identity_id)); INSERT INTO grants VALUES(1,2,1),(2,2,0);'
    );
    // An old standalone credential must not become an account-owned key on startup.
    db.exec(
      "CREATE TABLE agents(id INTEGER PRIMARY KEY,name TEXT UNIQUE NOT NULL,hash TEXT UNIQUE NOT NULL,enabled INTEGER NOT NULL DEFAULT 1); INSERT INTO agents VALUES(1,'legacy-fixture','fixture-hash',1);"
    );
    db.exec(
      'CREATE TABLE leases(id TEXT PRIMARY KEY,agent_id INTEGER,identity_id INTEGER,expires INTEGER,revoked INTEGER DEFAULT 0);'
    );
    db.prepare('INSERT INTO leases VALUES(?,?,?,?,0)').run('legacy-lease', 1, 2, Date.now() + 3600000);
    db.exec(
      'CREATE TABLE jobs(id TEXT PRIMARY KEY,agent_id INTEGER,identity_id INTEGER,command TEXT,status TEXT,created INTEGER,expires INTEGER,stdout TEXT,stderr TEXT,exit_code INTEGER);'
    );
    db.prepare('INSERT INTO jobs(id,agent_id,identity_id,command,status,created,expires) VALUES(?,?,?,?,?,?,?)').run(
      'legacy-job',
      1,
      2,
      'uptime',
      'pending',
      Date.now(),
      Date.now() + 3600000
    );
    db.exec(
      'CREATE TABLE command_grants(agent_id INTEGER,identity_id INTEGER,command_hash TEXT,expires INTEGER,PRIMARY KEY(agent_id,identity_id,command_hash));'
    );
    db.prepare('INSERT INTO command_grants VALUES(?,?,?,?)').run(1, 2, 'fixture-command-hash', Date.now() + 3600000);
    db.close();
    const migrate = () => {
      const result = spawnSync(
        process.execPath,
        ['-e', `const {server,db}=require('./server');server.shutdown().then(()=>db.close());`],
        { cwd: path.resolve(__dirname, '..'), env: { ...process.env, DATA_DIR: dir }, timeout: 12000 }
      );
      assert.equal(result.status, 0, 'startup should finish the migration');
    };
    migrate();
    migrate();
    const upgraded = new DatabaseSync(path.join(dir, 'gateway.sqlite'));
    assert.deepEqual(
      upgraded
        .prepare('SELECT mode FROM grants ORDER BY agent_id')
        .all()
        .map(r => r.mode),
      ['temporary', 'denied']
    );
    assert.throws(() => upgraded.exec("UPDATE grants SET mode='unknown'"), /CHECK constraint failed/);
    assert.equal(upgraded.prepare('SELECT enabled FROM agents WHERE id=1').get().enabled, 0);
    assert.equal(upgraded.prepare('SELECT revoked FROM leases WHERE id=?').get('legacy-lease').revoked, 1);
    assert.equal(upgraded.prepare('SELECT status FROM jobs WHERE id=?').get('legacy-job').status, 'denied');
    assert.equal(upgraded.prepare('SELECT COUNT(*) n FROM command_grants').get().n, 0);
    assert.equal(upgraded.prepare('SELECT COUNT(*) n FROM web_keys WHERE agent_id=1').get().n, 0);
    assert.equal(upgraded.prepare('SELECT COUNT(*) n FROM web_permissions').get().n, 0);
    upgraded.close();
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
