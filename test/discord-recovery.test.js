'use strict';
const test = require('node:test'),
  assert = require('node:assert/strict');
const { DatabaseSync } = require('node:sqlite');
const { invalidateDiscordRecovery } = require('../src/approval/recovery');
test('account recovery revokes only affected Discord authorization in the surrounding transaction', () => {
  const db = new DatabaseSync(':memory:');
  try {
    db.exec(
      'CREATE TABLE discord_owner_links(user_id INTEGER PRIMARY KEY); CREATE TABLE identities(id INTEGER,host_id INTEGER); CREATE TABLE host_ownership(host_id INTEGER,owner_id INTEGER); CREATE TABLE jobs(id TEXT,identity_id INTEGER,status TEXT,standing_approver INTEGER,approval_user INTEGER,approval_source TEXT); CREATE TABLE discord_decisions(job_id TEXT,user_id INTEGER); CREATE TABLE access_requests(id TEXT,identity_id INTEGER); CREATE TABLE discord_deliveries(job_id TEXT,exact INTEGER,outcome TEXT)'
    );
    db.exec(
      "INSERT INTO discord_owner_links VALUES(1),(2); INSERT INTO identities VALUES(1,1),(2,2); INSERT INTO host_ownership VALUES(1,1),(2,2); INSERT INTO jobs VALUES('affected',1,'queued',NULL,1,'human_discord'),('unrelated',2,'queued',NULL,2,'human_discord'); INSERT INTO discord_decisions VALUES('affected',1),('unrelated',2); INSERT INTO access_requests VALUES('affected',1),('unrelated',2); INSERT INTO discord_deliveries VALUES('affected',1,NULL),('unrelated',1,NULL),('lease:affected',1,NULL),('lease:unrelated',1,NULL)"
    );
    const count = table => db.prepare('SELECT COUNT(*) n FROM ' + table).get().n;
    db.exec('BEGIN IMMEDIATE');
    invalidateDiscordRecovery(db, 1);
    db.exec('ROLLBACK');
    assert.equal(count('discord_owner_links'), 2);
    assert.equal(count('discord_decisions'), 2);
    db.exec('BEGIN IMMEDIATE');
    invalidateDiscordRecovery(db, 1);
    db.exec('COMMIT');
    assert.equal(db.prepare('SELECT user_id FROM discord_owner_links').get().user_id, 2);
    assert.equal(db.prepare('SELECT user_id FROM discord_decisions').get().user_id, 2);
    const job = id => db.prepare('SELECT * FROM jobs WHERE id=?').get(id);
    assert.equal(job('affected').status, 'pending');
    assert.equal(job('affected').approval_source, null);
    assert.equal(job('unrelated').status, 'queued');
    const delivery = id => db.prepare('SELECT * FROM discord_deliveries WHERE job_id=?').get(id);
    for (const id of ['affected', 'lease:affected']) {
      assert.equal(delivery(id).exact, 0);
      assert.equal(delivery(id).outcome, 'revoked');
    }
    for (const id of ['unrelated', 'lease:unrelated']) assert.equal(delivery(id).exact, 1);
  } finally {
    db.close();
  }
});
