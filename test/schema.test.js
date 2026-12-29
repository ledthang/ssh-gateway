'use strict';
const test = require('node:test'),
  assert = require('node:assert/strict');
const { DatabaseSync } = require('node:sqlite');
const { migrate, assertSupported, schemaVersion, SCHEMA_VERSION } = require('../src/core/schema');

function shape(db) {
  const objects = db
    .prepare("SELECT type,name FROM sqlite_master WHERE name NOT LIKE 'sqlite_%' ORDER BY type,name")
    .all()
    .map(({ type, name }) => ({ type, name }));
  const tables = {};
  for (const { name } of objects.filter(o => o.type === 'table'))
    tables[name] = db
      .prepare('PRAGMA table_info(' + name + ')')
      .all()
      .map(c => c.name)
      .sort();
  return { objects, tables };
}

// Oldest development layout each pre-versioning probe could still meet.
function legacyDatabase() {
  const db = new DatabaseSync(':memory:');
  db.exec(`CREATE TABLE hosts(id INTEGER PRIMARY KEY,name TEXT UNIQUE NOT NULL,address TEXT NOT NULL,port INTEGER NOT NULL,enabled INTEGER NOT NULL DEFAULT 0);
 CREATE TABLE identities(id INTEGER PRIMARY KEY,host_id INTEGER NOT NULL REFERENCES hosts(id),username TEXT NOT NULL,key_path TEXT NOT NULL,enabled INTEGER NOT NULL DEFAULT 0,UNIQUE(host_id,username));
 CREATE TABLE agents(id INTEGER PRIMARY KEY,name TEXT UNIQUE NOT NULL,hash TEXT UNIQUE NOT NULL,enabled INTEGER NOT NULL DEFAULT 1);
 CREATE TABLE grants(agent_id INTEGER,identity_id INTEGER,enabled INTEGER NOT NULL DEFAULT 0,PRIMARY KEY(agent_id,identity_id));
 CREATE TABLE leases(id TEXT PRIMARY KEY,agent_id INTEGER,identity_id INTEGER,expires INTEGER,revoked INTEGER DEFAULT 0);
 CREATE TABLE jobs(id TEXT PRIMARY KEY,agent_id INTEGER,identity_id INTEGER,command TEXT,status TEXT,created INTEGER,expires INTEGER,stdout TEXT,stderr TEXT,exit_code INTEGER);
 CREATE TABLE command_grants(agent_id INTEGER,identity_id INTEGER,command_hash TEXT,expires INTEGER,PRIMARY KEY(agent_id,identity_id,command_hash));
 CREATE TABLE console_jobs(id TEXT PRIMARY KEY,identity_id INTEGER,command TEXT,status TEXT,created INTEGER,stdout TEXT,stderr TEXT,exit_code INTEGER,completed INTEGER);
 CREATE TABLE web_permissions(identity_id INTEGER NOT NULL,subject_type TEXT NOT NULL,subject_id INTEGER NOT NULL,PRIMARY KEY(identity_id,subject_type,subject_id));
 CREATE TABLE web_keys(id INTEGER PRIMARY KEY,user_id INTEGER NOT NULL,name TEXT NOT NULL,hash TEXT NOT NULL UNIQUE,scopes TEXT NOT NULL,expires INTEGER NOT NULL,revoked INTEGER DEFAULT 0,last_used INTEGER);
 CREATE TABLE ai_review_settings(id INTEGER PRIMARY KEY CHECK(id=1),revision INTEGER NOT NULL,mode TEXT NOT NULL,endpoint TEXT,model TEXT,timeout_ms INTEGER,secret_box TEXT);
 CREATE TABLE access_requests(id TEXT PRIMARY KEY,agent_id INTEGER NOT NULL,identity_id INTEGER NOT NULL,minutes INTEGER NOT NULL,purpose TEXT NOT NULL,created INTEGER NOT NULL,expires INTEGER NOT NULL,status TEXT NOT NULL);
 CREATE TABLE discord_deliveries(job_id TEXT PRIMARY KEY,revision INTEGER NOT NULL,binding TEXT NOT NULL,exact INTEGER NOT NULL,channel_id TEXT NOT NULL,message_id TEXT,finished INTEGER NOT NULL DEFAULT 0);
 INSERT INTO agents VALUES(1,'legacy-fixture','fixture-hash',1);
 INSERT INTO grants VALUES(1,1,1);
 INSERT INTO access_requests VALUES('legacy-request',1,1,15,'maintenance',1,2,'pending');`);
  return db;
}

test('a fresh database and an upgraded legacy database share one schema', () => {
  const fresh = new DatabaseSync(':memory:'),
    legacy = legacyDatabase();
  migrate(fresh);
  migrate(legacy);
  assert.equal(schemaVersion(fresh), SCHEMA_VERSION);
  assert.equal(schemaVersion(legacy), SCHEMA_VERSION);
  assert.deepEqual(shape(legacy), shape(fresh));
  assert.equal(legacy.prepare('SELECT mode FROM grants').get().mode, 'temporary');
  assert.equal(legacy.prepare('SELECT enabled FROM agents WHERE id=1').get().enabled, 0);
  assert.equal(legacy.prepare("SELECT status FROM access_requests WHERE id='legacy-request'").get().status, 'revoked');
});

test('a migrated database is not probed or rewritten again', () => {
  const db = new DatabaseSync(':memory:');
  migrate(db);
  db.exec("INSERT INTO agents(name,hash,enabled) VALUES('orphan-fixture','orphan-hash',1)");
  const before = shape(db);
  migrate(db);
  assert.deepEqual(shape(db), before);
  assert.equal(db.prepare("SELECT enabled FROM agents WHERE name='orphan-fixture'").get().enabled, 1);
});

test('a database written by a newer gateway is refused before any change', () => {
  const db = new DatabaseSync(':memory:');
  db.exec('PRAGMA user_version=' + (SCHEMA_VERSION + 1));
  assert.throws(() => migrate(db), /newer than this gateway/);
  assert.throws(() => assertSupported(db), /newer than this gateway/);
  assert.equal(db.prepare("SELECT COUNT(*) n FROM sqlite_master WHERE name NOT LIKE 'sqlite_%'").get().n, 0);
});

test('a failed migration leaves the version and schema unchanged', () => {
  const db = new DatabaseSync(':memory:');
  // A legacy table without its expected columns makes the baseline fail midway.
  db.exec('CREATE TABLE audit(id INTEGER PRIMARY KEY)');
  assert.throws(() => migrate(db), /no such column/);
  assert.equal(schemaVersion(db), 0);
  assert.deepEqual(
    db
      .prepare("SELECT name FROM sqlite_master WHERE name NOT LIKE 'sqlite_%'")
      .all()
      .map(r => r.name),
    ['audit']
  );
});
