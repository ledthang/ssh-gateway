'use strict';
const fs = require('node:fs'),
  path = require('node:path'),
  crypto = require('node:crypto');
const { DatabaseSync } = require('node:sqlite');
// SQLite can automatically roll back on SQLITE_FULL or other serious errors.
// Do not replace the original storage failure with "no transaction is active".
function rollbackAndThrow(db, error) {
  if (db.isTransaction !== false) {
    try {
      db.exec('ROLLBACK');
    } catch (rollbackError) {
      if (!/no transaction is active/i.test(rollbackError.message)) throw rollbackError;
    }
  }
  throw error;
}
const statements = new WeakMap();
const MAX_CACHED_STATEMENTS = 256;
function statement(db, sql) {
  let cache = statements.get(db);
  if (!cache) statements.set(db, (cache = new Map()));
  let prepared = cache.get(sql);
  if (!prepared) {
    if (cache.size >= MAX_CACHED_STATEMENTS) cache.delete(cache.keys().next().value);
    cache.set(sql, (prepared = db.prepare(sql)));
  }
  return prepared;
}
const depths = new WeakMap();
// Nested calls join the outer transaction through a savepoint, so a caught
// inner failure undoes only its own writes. Work must stay synchronous.
function transaction(db, work) {
  const depth = depths.get(db) ?? 0,
    savepoint = 'nested_' + depth;
  db.exec(depth ? 'SAVEPOINT ' + savepoint : 'BEGIN IMMEDIATE');
  depths.set(db, depth + 1);
  try {
    const value = work();
    if (typeof value?.then === 'function') throw Error('Transaction work must be synchronous');
    db.exec(depth ? 'RELEASE ' + savepoint : 'COMMIT');
    return value;
  } catch (error) {
    if (!depth) rollbackAndThrow(db, error);
    try {
      db.exec('ROLLBACK TO ' + savepoint + '; RELEASE ' + savepoint);
    } catch (rollbackError) {
      if (!/no such savepoint|no transaction is active/i.test(rollbackError.message)) throw rollbackError;
    }
    throw error;
  } finally {
    depths.set(db, depth);
  }
}
function openStorage(DIR) {
  process.umask(0o077);
  fs.mkdirSync(DIR, { recursive: true, mode: 0o700 });
  if (fs.lstatSync(DIR).isSymbolicLink()) throw Error('DATA_DIR must not be a symbolic link');
  fs.chmodSync(DIR, 0o700);
  const db = new DatabaseSync(path.join(DIR, 'gateway.sqlite'));
  fs.chmodSync(path.join(DIR, 'gateway.sqlite'), 0o600);
  db.exec('PRAGMA journal_mode=WAL; PRAGMA foreign_keys=ON;');
  db.exec(
    'CREATE TABLE IF NOT EXISTS hosts(id INTEGER PRIMARY KEY,name TEXT UNIQUE NOT NULL,address TEXT NOT NULL,port INTEGER NOT NULL,enabled INTEGER NOT NULL DEFAULT 0);'
  );
  db.exec(
    'CREATE TABLE IF NOT EXISTS host_recovery(host_id INTEGER PRIMARY KEY REFERENCES hosts(id),notes TEXT NOT NULL CHECK(length(notes)<=500),kvm INTEGER NOT NULL CHECK(kvm IN (0,1)),hypervisor INTEGER NOT NULL CHECK(hypervisor IN (0,1)),shared INTEGER NOT NULL CHECK(shared IN (0,1)))'
  );
  db.exec(
    'CREATE TABLE IF NOT EXISTS identities(id INTEGER PRIMARY KEY,host_id INTEGER NOT NULL REFERENCES hosts(id),username TEXT NOT NULL,key_path TEXT NOT NULL,enabled INTEGER NOT NULL DEFAULT 0,UNIQUE(host_id,username));'
  );
  db.exec(
    'CREATE TABLE IF NOT EXISTS agents(id INTEGER PRIMARY KEY,name TEXT UNIQUE NOT NULL,hash TEXT UNIQUE NOT NULL,enabled INTEGER NOT NULL DEFAULT 1);'
  );
  db.exec(
    'CREATE TABLE IF NOT EXISTS grants(agent_id INTEGER REFERENCES agents(id),identity_id INTEGER REFERENCES identities(id),enabled INTEGER NOT NULL DEFAULT 0,PRIMARY KEY(agent_id,identity_id));'
  );
  db.exec(
    'CREATE TABLE IF NOT EXISTS leases(id TEXT PRIMARY KEY,agent_id INTEGER,identity_id INTEGER,expires INTEGER,revoked INTEGER DEFAULT 0);'
  );
  db.exec(
    'CREATE TABLE IF NOT EXISTS jobs(id TEXT PRIMARY KEY,agent_id INTEGER,identity_id INTEGER,command TEXT,status TEXT,created INTEGER,expires INTEGER,stdout TEXT,stderr TEXT,exit_code INTEGER);'
  );
  db.exec('CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY,ts INTEGER,actor TEXT,action TEXT,target TEXT);');
  db.exec(
    'CREATE TABLE IF NOT EXISTS command_grants(agent_id INTEGER,identity_id INTEGER,command_hash TEXT,expires INTEGER,PRIMARY KEY(agent_id,identity_id,command_hash));'
  );
  db.exec(
    'CREATE TABLE IF NOT EXISTS command_denials(agent_id INTEGER REFERENCES agents(id),identity_id INTEGER REFERENCES identities(id),command_hash TEXT NOT NULL,PRIMARY KEY(agent_id,identity_id,command_hash));'
  );
  db.exec(
    'CREATE TABLE IF NOT EXISTS manual_command_approval(agent_id INTEGER REFERENCES agents(id),identity_id INTEGER REFERENCES identities(id),PRIMARY KEY(agent_id,identity_id));'
  );
  db.exec('CREATE INDEX IF NOT EXISTS audit_actor_action_ts ON audit(actor,action,ts);');
  // Preserve historical destination IDs. Archived resources are irreversible tombstones.
  for (const table of ['hosts', 'identities']) {
    if (
      !db
        .prepare('PRAGMA table_info(' + table + ')')
        .all()
        .some(c => c.name === 'archived')
    )
      db.exec('ALTER TABLE ' + table + ' ADD COLUMN archived INTEGER NOT NULL DEFAULT 0');
    db.exec(
      'CREATE TRIGGER IF NOT EXISTS ' +
        table +
        '_archive_guard BEFORE UPDATE ON ' +
        table +
        " WHEN OLD.archived=1 AND (NEW.archived<>1 OR NEW.enabled<>0) BEGIN SELECT RAISE(ABORT,'Archived resource'); END"
    );
  }
  // Legacy records intentionally retain NULL lease_id and cannot obtain or reuse approvals.
  for (const [table, column] of [
    ['jobs', 'lease_id'],
    ['command_grants', 'lease_id']
  ]) {
    const cols = db.prepare('PRAGMA table_info(' + table + ')').all();
    if (!cols.some(c => c.name === column)) db.exec('ALTER TABLE ' + table + ' ADD COLUMN lease_id TEXT');
  }
  for (const [table, column, type] of [
    ['jobs', 'request_binding', 'TEXT'],
    ['command_grants', 'destination_binding', 'TEXT'],
    ['jobs', 'approval_user', 'INTEGER'],
    ['jobs', 'approval_until', 'INTEGER'],
    ['jobs', 'approval_source', 'TEXT'],
    ['command_grants', 'approval_user', 'INTEGER']
  ]) {
    if (
      !db
        .prepare('PRAGMA table_info(' + table + ')')
        .all()
        .some(x => x.name === column)
    )
      db.exec('ALTER TABLE ' + table + ' ADD COLUMN ' + column + ' ' + type);
  }
  // Keep optional client request identifiers with the bounded job tombstone.
  for (const [column, type] of [
    ['client_request_key', 'INTEGER'],
    ['client_request_id', 'TEXT'],
    ['client_request_intent', 'TEXT']
  ]) {
    if (
      !db
        .prepare('PRAGMA table_info(jobs)')
        .all()
        .some(x => x.name === column)
    )
      db.exec('ALTER TABLE jobs ADD COLUMN ' + column + ' ' + type);
  }
  db.exec(
    'CREATE UNIQUE INDEX IF NOT EXISTS jobs_client_request ON jobs(agent_id,client_request_key,client_request_id) WHERE client_request_id IS NOT NULL'
  );
  // One transaction prevents a partial migration from turning legacy grants off.
  transaction(db, () => {
    if (
      !db
        .prepare('PRAGMA table_info(grants)')
        .all()
        .some(c => c.name === 'mode')
    ) {
      db.exec(
        "ALTER TABLE grants ADD COLUMN mode TEXT NOT NULL DEFAULT 'denied' CHECK(mode IN ('denied','temporary','standing'))"
      );
      db.exec("UPDATE grants SET mode='temporary' WHERE enabled=1");
    }
    if (
      !db
        .prepare('PRAGMA table_info(jobs)')
        .all()
        .some(c => c.name === 'access_mode')
    ) {
      db.exec(
        "ALTER TABLE jobs ADD COLUMN access_mode TEXT NOT NULL DEFAULT 'temporary' CHECK(access_mode IN ('temporary','standing'))"
      );
      db.exec('ALTER TABLE jobs ADD COLUMN standing_approver INTEGER');
    }
    if (
      !db
        .prepare('PRAGMA table_info(jobs)')
        .all()
        .some(c => c.name === 'result_revoked')
    )
      db.exec('ALTER TABLE jobs ADD COLUMN result_revoked INTEGER NOT NULL DEFAULT 0');
  });
  db.exec(
    'CREATE INDEX IF NOT EXISTS jobs_lease_id ON jobs(lease_id); CREATE INDEX IF NOT EXISTS jobs_status_agent ON jobs(status,agent_id); CREATE INDEX IF NOT EXISTS audit_action_ts ON audit(action,ts); CREATE INDEX IF NOT EXISTS audit_ts ON audit(ts);'
  );
  db.exec(
    'CREATE TABLE IF NOT EXISTS command_reviews(job_id TEXT PRIMARY KEY REFERENCES jobs(id),policy_revision TEXT NOT NULL,settings_revision INTEGER NOT NULL,binding TEXT NOT NULL,classification TEXT NOT NULL,risk_score INTEGER,reason TEXT NOT NULL,auto_approved INTEGER NOT NULL DEFAULT 0)'
  );
  db.exec(
    'CREATE TABLE IF NOT EXISTS discord_decisions(job_id TEXT PRIMARY KEY REFERENCES jobs(id),revision INTEGER NOT NULL,user_id INTEGER NOT NULL,discord_id TEXT NOT NULL,channel_id TEXT NOT NULL,binding TEXT NOT NULL)'
  );
  db.exec(
    'CREATE TABLE IF NOT EXISTS console_jobs(id TEXT PRIMARY KEY,identity_id INTEGER,command TEXT,status TEXT,created INTEGER,stdout TEXT,stderr TEXT,exit_code INTEGER,completed INTEGER)'
  );
  // Console results are credential-bound and never survive a process restart.
  for (const [column, type] of [
    ['owner_id', 'INTEGER'],
    ['credential_source', 'TEXT'],
    ['credential_ref', 'TEXT'],
    ['result_revoked', 'INTEGER NOT NULL DEFAULT 0']
  ]) {
    if (
      !db
        .prepare('PRAGMA table_info(console_jobs)')
        .all()
        .some(x => x.name === column)
    )
      db.exec('ALTER TABLE console_jobs ADD COLUMN ' + column + ' ' + type);
  }
  db.exec(
    "CREATE INDEX IF NOT EXISTS console_live_active ON console_jobs(id) WHERE result_revoked=0 AND credential_ref IS NOT NULL AND status IN ('queued','running','cancelling'); CREATE INDEX IF NOT EXISTS console_live_history ON console_jobs(id) WHERE result_revoked=0 AND credential_ref IS NOT NULL AND status NOT IN ('queued','running','cancelling');"
  );
  db.exec('UPDATE console_jobs SET result_revoked=1,stdout=NULL,stderr=NULL,credential_ref=NULL');
  // Replaying an uncertain execution on restart is unsafe: require explicit resubmission.
  db.exec("UPDATE jobs SET status='interrupted' WHERE status IN ('queued','running','cancelling');");
  db.exec("UPDATE console_jobs SET status='interrupted' WHERE status IN ('queued','running','cancelling');");
  const one = (s, ...a) => statement(db, s).get(...a),
    many = (s, ...a) => statement(db, s).all(...a),
    exec = (s, ...a) => statement(db, s).run(...a);
  const uuid = () => crypto.randomUUID(),
    hash = s => crypto.createHash('sha256').update(s).digest('hex');
  const audit = (actor, action, target) =>
    exec('INSERT INTO audit(ts,actor,action,target) VALUES(?,?,?,?)', Date.now(), actor, action, String(target));

  return { db, one, many, exec, uuid, hash, audit, transaction: work => transaction(db, work) };
}
function migrateAccountAccess({ db, one, transaction }) {
  db.exec('CREATE INDEX IF NOT EXISTS web_keys_agent_id ON web_keys(agent_id)');
  if (
    !db
      .prepare('PRAGMA table_info(hosts)')
      .all()
      .some(c => c.name === 'suspended')
  )
    db.exec('ALTER TABLE hosts ADD COLUMN suspended INTEGER NOT NULL DEFAULT 0 CHECK(suspended IN (0,1))');
  // A confirmation revision is independent of assigned_at and wall-clock time.
  if (
    !db
      .prepare('PRAGMA table_info(hosts)')
      .all()
      .some(c => c.name === 'ownership_revision')
  )
    db.exec('ALTER TABLE hosts ADD COLUMN ownership_revision INTEGER NOT NULL DEFAULT 0');
  // Ownership is a relationship, never an account role. Existing hosts are not
  // assigned an owner implicitly; this foundation grants no new authority.
  db.exec(`CREATE TABLE IF NOT EXISTS host_ownership(
  host_id INTEGER PRIMARY KEY REFERENCES hosts(id),
  owner_id INTEGER NOT NULL REFERENCES web_users(id),
  assigned_at INTEGER NOT NULL
 );
 CREATE INDEX IF NOT EXISTS host_ownership_owner ON host_ownership(owner_id);
 CREATE TRIGGER IF NOT EXISTS host_owner_insert_guard BEFORE INSERT ON host_ownership
 WHEN NOT EXISTS(SELECT 1 FROM web_users WHERE id=NEW.owner_id AND kind='human' AND enabled=1)
 BEGIN SELECT RAISE(ABORT,'Host owner must be an enabled human account'); END;
 CREATE TRIGGER IF NOT EXISTS host_owner_update_guard BEFORE UPDATE ON host_ownership
 WHEN NEW.host_id<>OLD.host_id OR NOT EXISTS(SELECT 1 FROM web_users WHERE id=NEW.owner_id AND kind='human' AND enabled=1)
 BEGIN SELECT RAISE(ABORT,'Invalid host ownership change'); END;
 CREATE TRIGGER IF NOT EXISTS host_owner_kind_guard BEFORE UPDATE OF kind ON web_users
 WHEN NEW.kind<>'human' AND EXISTS(SELECT 1 FROM host_ownership WHERE owner_id=OLD.id)
 BEGIN SELECT RAISE(ABORT,'Host owner must remain a human account'); END;
 CREATE TRIGGER IF NOT EXISTS host_owner_revision_insert AFTER INSERT ON host_ownership
 BEGIN UPDATE hosts SET ownership_revision=ownership_revision+1 WHERE id=NEW.host_id; END;
 CREATE TRIGGER IF NOT EXISTS host_owner_revision_update AFTER UPDATE OF owner_id,assigned_at ON host_ownership
 BEGIN UPDATE hosts SET ownership_revision=ownership_revision+1 WHERE id=NEW.host_id; END;
 CREATE TRIGGER IF NOT EXISTS host_owner_revision_delete AFTER DELETE ON host_ownership
 BEGIN UPDATE hosts SET ownership_revision=ownership_revision+1 WHERE id=OLD.host_id; END;`);
  // Development breaking change: retire all standalone MCP credentials. Keep
  // history, but disable orphan principals and invalidate their execution state.
  transaction(() => {
    db.exec('UPDATE agents SET enabled=0 WHERE NOT EXISTS (SELECT 1 FROM web_keys k WHERE k.agent_id=agents.id);');
    db.exec('UPDATE leases SET revoked=1 WHERE agent_id IN (SELECT id FROM agents WHERE enabled=0);');
    db.exec('DELETE FROM command_grants WHERE agent_id IN (SELECT id FROM agents WHERE enabled=0);');
    db.exec(
      "UPDATE jobs SET status='denied' WHERE status='pending' AND agent_id IN (SELECT id FROM agents WHERE enabled=0);"
    );
    db.exec('CREATE TABLE IF NOT EXISTS gateway_meta(name TEXT PRIMARY KEY,value TEXT NOT NULL)');
    if (!one("SELECT 1 FROM gateway_meta WHERE name='approval-provenance-v1'")) {
      db.exec(
        "DELETE FROM command_grants; UPDATE jobs SET result_revoked=1 WHERE status NOT IN ('pending','queued','running','cancelling'); INSERT INTO gateway_meta VALUES('approval-provenance-v1','1');"
      );
    }
    db.exec(`CREATE TRIGGER IF NOT EXISTS revoke_human_approval AFTER UPDATE OF role,enabled,must_change,password ON web_users
   WHEN OLD.role<>NEW.role OR OLD.enabled<>NEW.enabled OR OLD.must_change<>NEW.must_change OR OLD.password IS NOT NEW.password BEGIN
   DELETE FROM command_grants WHERE approval_user=OLD.id;
   UPDATE jobs SET result_revoked=1,status=CASE WHEN status='queued' THEN 'denied' ELSE status END WHERE approval_user=OLD.id OR standing_approver=OLD.id;
   END;`);
    if (!one("SELECT 1 FROM gateway_meta WHERE name='account-access-v1'")) {
      db.exec(
        "UPDATE leases SET revoked=1; DELETE FROM command_grants; UPDATE jobs SET status='denied' WHERE status='pending'; UPDATE grants SET enabled=0,mode='denied' WHERE mode='standing'; INSERT INTO gateway_meta VALUES('account-access-v1','1');"
      );
    }
  });
}
module.exports = { openStorage, migrateAccountAccess, transaction, statement };
