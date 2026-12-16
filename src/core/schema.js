'use strict';
const { transaction } = require('./sql');

const columns = (db, table) =>
  new Set(
    db
      .prepare('PRAGMA table_info(' + table + ')')
      .all()
      .map(c => c.name)
  );
const hasTable = (db, name) => !!db.prepare("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?").get(name);
function addColumns(db, table, definitions) {
  const existing = columns(db, table);
  for (const [column, type] of definitions)
    if (!existing.has(column)) db.exec('ALTER TABLE ' + table + ' ADD COLUMN ' + column + ' ' + type);
}

function coreTables(db) {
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
    addColumns(db, table, [['archived', 'INTEGER NOT NULL DEFAULT 0']]);
    db.exec(
      'CREATE TRIGGER IF NOT EXISTS ' +
        table +
        '_archive_guard BEFORE UPDATE ON ' +
        table +
        " WHEN OLD.archived=1 AND (NEW.archived<>1 OR NEW.enabled<>0) BEGIN SELECT RAISE(ABORT,'Archived resource'); END"
    );
  }
  // Legacy records intentionally retain NULL lease_id and cannot obtain or reuse approvals.
  addColumns(db, 'jobs', [['lease_id', 'TEXT']]);
  addColumns(db, 'command_grants', [['lease_id', 'TEXT']]);
  addColumns(db, 'jobs', [
    ['request_binding', 'TEXT'],
    ['approval_user', 'INTEGER'],
    ['approval_until', 'INTEGER'],
    ['approval_source', 'TEXT']
  ]);
  addColumns(db, 'command_grants', [
    ['destination_binding', 'TEXT'],
    ['approval_user', 'INTEGER']
  ]);
  // Keep optional client request identifiers with the bounded job tombstone.
  addColumns(db, 'jobs', [
    ['client_request_key', 'INTEGER'],
    ['client_request_id', 'TEXT'],
    ['client_request_intent', 'TEXT']
  ]);
  db.exec(
    'CREATE UNIQUE INDEX IF NOT EXISTS jobs_client_request ON jobs(agent_id,client_request_key,client_request_id) WHERE client_request_id IS NOT NULL'
  );
  if (!columns(db, 'grants').has('mode')) {
    db.exec(
      "ALTER TABLE grants ADD COLUMN mode TEXT NOT NULL DEFAULT 'denied' CHECK(mode IN ('denied','temporary','standing'))"
    );
    db.exec("UPDATE grants SET mode='temporary' WHERE enabled=1");
  }
  if (!columns(db, 'jobs').has('access_mode')) {
    db.exec(
      "ALTER TABLE jobs ADD COLUMN access_mode TEXT NOT NULL DEFAULT 'temporary' CHECK(access_mode IN ('temporary','standing'))"
    );
    db.exec('ALTER TABLE jobs ADD COLUMN standing_approver INTEGER');
  }
  addColumns(db, 'jobs', [['result_revoked', 'INTEGER NOT NULL DEFAULT 0']]);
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
  addColumns(db, 'console_jobs', [
    ['owner_id', 'INTEGER'],
    ['credential_source', 'TEXT'],
    ['credential_ref', 'TEXT'],
    ['result_revoked', 'INTEGER NOT NULL DEFAULT 0']
  ]);
  db.exec(
    "CREATE INDEX IF NOT EXISTS console_live_active ON console_jobs(id) WHERE result_revoked=0 AND credential_ref IS NOT NULL AND status IN ('queued','running','cancelling'); CREATE INDEX IF NOT EXISTS console_live_history ON console_jobs(id) WHERE result_revoked=0 AND credential_ref IS NOT NULL AND status NOT IN ('queued','running','cancelling');"
  );
}

function accountTables(db) {
  db.exec(
    [
      "CREATE TABLE IF NOT EXISTS web_users(id INTEGER PRIMARY KEY,username TEXT NOT NULL UNIQUE,password TEXT,kind TEXT NOT NULL CHECK(kind IN ('human','service')),role TEXT NOT NULL CHECK(role IN ('admin','operator')),enabled INTEGER NOT NULL DEFAULT 1,must_change INTEGER NOT NULL DEFAULT 0)",
      "CREATE TABLE IF NOT EXISTS web_groups(id INTEGER PRIMARY KEY,name TEXT NOT NULL UNIQUE,description TEXT DEFAULT '')",
      'CREATE TABLE IF NOT EXISTS web_members(user_id INTEGER NOT NULL REFERENCES web_users(id) ON DELETE CASCADE,group_id INTEGER NOT NULL REFERENCES web_groups(id) ON DELETE CASCADE,PRIMARY KEY(user_id,group_id))',
      'CREATE TABLE IF NOT EXISTS web_permissions(identity_id INTEGER NOT NULL REFERENCES identities(id) ON DELETE CASCADE,subject_type TEXT NOT NULL,subject_id INTEGER NOT NULL,capabilities INTEGER NOT NULL DEFAULT 15 CHECK(capabilities BETWEEN 0 AND 15),PRIMARY KEY(identity_id,subject_type,subject_id))',
      'CREATE TABLE IF NOT EXISTS web_sessions(hash TEXT PRIMARY KEY,user_id INTEGER NOT NULL REFERENCES web_users(id) ON DELETE CASCADE,csrf TEXT NOT NULL,expires INTEGER NOT NULL)',
      'CREATE TABLE IF NOT EXISTS web_mfa_sessions(session_hash TEXT PRIMARY KEY REFERENCES web_sessions(hash) ON DELETE CASCADE)',
      'CREATE TABLE IF NOT EXISTS web_keys(id INTEGER PRIMARY KEY,user_id INTEGER NOT NULL REFERENCES web_users(id) ON DELETE CASCADE,name TEXT NOT NULL,hash TEXT NOT NULL UNIQUE,scopes TEXT NOT NULL,expires INTEGER NOT NULL,revoked INTEGER DEFAULT 0,last_used INTEGER)',
      'CREATE TABLE IF NOT EXISTS web_attempts(username TEXT PRIMARY KEY,count INTEGER NOT NULL,since INTEGER NOT NULL)',
      'CREATE TABLE IF NOT EXISTS web_devices(hash TEXT PRIMARY KEY,username TEXT NOT NULL,count INTEGER NOT NULL DEFAULT 0,since INTEGER NOT NULL DEFAULT 0,expires INTEGER NOT NULL)',
      'CREATE INDEX IF NOT EXISTS web_devices_username ON web_devices(username,expires)'
    ].join(';') + ';'
  );
  // Older development data receives no new capability automatically. All old
  // assignments lose authority; invalidate execution evidence in the same
  // transaction so later regrant cannot resurrect a lease or approval.
  if (!columns(db, 'web_permissions').has('capabilities')) {
    db.exec(
      "ALTER TABLE web_permissions ADD COLUMN capabilities INTEGER NOT NULL DEFAULT 0 CHECK(capabilities BETWEEN 0 AND 15); UPDATE leases SET revoked=1; DELETE FROM command_grants; UPDATE grants SET enabled=0,mode='denied' WHERE mode='standing'; UPDATE jobs SET result_revoked=1,status=CASE WHEN status IN ('pending','queued') THEN 'denied' ELSE status END;"
    );
    if (hasTable(db, 'access_requests')) db.exec("UPDATE access_requests SET status='revoked' WHERE status='pending'");
  }
  addColumns(db, 'web_keys', [['agent_id', 'INTEGER']]);
  // Unknown issuers deliberately have no row. Never infer them from the recipient.
  db.exec(`CREATE TABLE IF NOT EXISTS review_key_issuers(
  key_id INTEGER PRIMARY KEY REFERENCES web_keys(id) ON DELETE CASCADE,
  agent_id INTEGER NOT NULL UNIQUE REFERENCES agents(id) ON DELETE CASCADE,
  recipient_id INTEGER NOT NULL REFERENCES web_users(id) ON DELETE CASCADE,
  issuer_id INTEGER NOT NULL REFERENCES web_users(id) ON DELETE CASCADE
 )`);
  db.exec(
    'CREATE TABLE IF NOT EXISTS web_mfa(user_id INTEGER PRIMARY KEY REFERENCES web_users(id) ON DELETE CASCADE, secret BLOB NOT NULL,last_step INTEGER NOT NULL); CREATE TABLE IF NOT EXISTS web_mfa_recovery(user_id INTEGER NOT NULL REFERENCES web_users(id) ON DELETE CASCADE, digest TEXT NOT NULL,PRIMARY KEY(user_id,digest));'
  );
  db.exec(
    'CREATE TABLE IF NOT EXISTS web_mfa_reenroll(user_id INTEGER PRIMARY KEY REFERENCES web_users(id) ON DELETE CASCADE)'
  );
}

function reviewerTables(db) {
  db.exec(
    'CREATE TABLE IF NOT EXISTS ai_review_settings(id INTEGER PRIMARY KEY CHECK(id=1),revision INTEGER NOT NULL,mode TEXT NOT NULL,endpoint TEXT,model TEXT,timeout_ms INTEGER,secret_box TEXT)'
  );
  if (!columns(db, 'ai_review_settings').has('destination_ip')) {
    db.exec(
      'ALTER TABLE ai_review_settings ADD COLUMN destination_ip TEXT; ALTER TABLE ai_review_settings ADD COLUMN migration_pending INTEGER NOT NULL DEFAULT 0;'
    );
    db.exec("UPDATE ai_review_settings SET mode='disabled',revision=revision+1,migration_pending=1");
  }
  addColumns(db, 'ai_review_settings', [
    ['protocol', "TEXT NOT NULL DEFAULT 'chat-completions'"],
    ['review_mode', "TEXT NOT NULL DEFAULT 'enforce'"]
  ]);
}

function accessTables(db) {
  db.exec('CREATE INDEX IF NOT EXISTS web_keys_agent_id ON web_keys(agent_id)');
  addColumns(db, 'hosts', [
    ['suspended', 'INTEGER NOT NULL DEFAULT 0 CHECK(suspended IN (0,1))'],
    // A confirmation revision is independent of assigned_at and wall-clock time.
    ['ownership_revision', 'INTEGER NOT NULL DEFAULT 0']
  ]);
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
  // Standalone MCP credentials were retired before versioning. Keep history,
  // but disable orphan principals and invalidate their execution state.
  db.exec(
    "UPDATE agents SET enabled=0 WHERE NOT EXISTS (SELECT 1 FROM web_keys k WHERE k.agent_id=agents.id); UPDATE leases SET revoked=1 WHERE agent_id IN (SELECT id FROM agents WHERE enabled=0); DELETE FROM command_grants WHERE agent_id IN (SELECT id FROM agents WHERE enabled=0); UPDATE jobs SET status='denied' WHERE status='pending' AND agent_id IN (SELECT id FROM agents WHERE enabled=0);"
  );
  // Pre-versioning one-shot migrations recorded their completion here.
  db.exec('CREATE TABLE IF NOT EXISTS gateway_meta(name TEXT PRIMARY KEY,value TEXT NOT NULL)');
  const done = name => !!db.prepare('SELECT 1 FROM gateway_meta WHERE name=?').get(name);
  if (!done('approval-provenance-v1'))
    db.exec(
      "DELETE FROM command_grants; UPDATE jobs SET result_revoked=1 WHERE status NOT IN ('pending','queued','running','cancelling'); INSERT INTO gateway_meta VALUES('approval-provenance-v1','1');"
    );
  db.exec(`CREATE TRIGGER IF NOT EXISTS revoke_human_approval AFTER UPDATE OF role,enabled,must_change,password ON web_users
   WHEN OLD.role<>NEW.role OR OLD.enabled<>NEW.enabled OR OLD.must_change<>NEW.must_change OR OLD.password IS NOT NEW.password BEGIN
   DELETE FROM command_grants WHERE approval_user=OLD.id;
   UPDATE jobs SET result_revoked=1,status=CASE WHEN status='queued' THEN 'denied' ELSE status END WHERE approval_user=OLD.id OR standing_approver=OLD.id;
   END;`);
  if (!done('account-access-v1'))
    db.exec(
      "UPDATE leases SET revoked=1; DELETE FROM command_grants; UPDATE jobs SET status='denied' WHERE status='pending'; UPDATE grants SET enabled=0,mode='denied' WHERE mode='standing'; INSERT INTO gateway_meta VALUES('account-access-v1','1');"
    );
  const schema = `CREATE TABLE IF NOT EXISTS access_requests(
  id TEXT PRIMARY KEY,agent_id INTEGER NOT NULL,identity_id INTEGER NOT NULL,
  minutes INTEGER NOT NULL,purpose TEXT NOT NULL,created INTEGER NOT NULL,expires INTEGER NOT NULL,
  status TEXT NOT NULL CHECK(status IN ('pending','approved','denied','reviewed','dismissed','expired','revoked')),
  lease_id TEXT, CHECK(status<>'approved' OR lease_id IS NOT NULL)
 );`;
  // Preserve historical acknowledgments without inventing a lease or approval.
  db.exec(schema);
  if (!columns(db, 'access_requests').has('lease_id')) {
    db.exec('ALTER TABLE access_requests RENAME TO access_requests_legacy');
    db.exec(schema);
    db.exec(
      'INSERT INTO access_requests(id,agent_id,identity_id,minutes,purpose,created,expires,status) SELECT id,agent_id,identity_id,minutes,purpose,created,expires,status FROM access_requests_legacy'
    );
    db.exec('DROP TABLE access_requests_legacy');
  }
  db.exec(
    "CREATE INDEX IF NOT EXISTS access_requests_agent_created ON access_requests(agent_id,created); CREATE UNIQUE INDEX IF NOT EXISTS access_requests_pending_pair ON access_requests(agent_id,identity_id) WHERE status='pending';"
  );
}

function featureTables(db) {
  db.exec(
    "CREATE TABLE IF NOT EXISTS managed_ssh(identity_id INTEGER PRIMARY KEY REFERENCES identities(id),active_key TEXT NOT NULL,pending_key TEXT,status TEXT NOT NULL DEFAULT 'draft',verified INTEGER NOT NULL DEFAULT 0)"
  );
  db.exec(`CREATE TABLE IF NOT EXISTS enrollment_policy(
  id TEXT PRIMARY KEY,recipient INTEGER NOT NULL REFERENCES web_users(id),
  address TEXT NOT NULL,port INTEGER NOT NULL,username TEXT NOT NULL,
  fingerprint TEXT NOT NULL UNIQUE,host_id INTEGER UNIQUE REFERENCES hosts(id),
  UNIQUE(address,port)
 );
 CREATE UNIQUE INDEX IF NOT EXISTS pending_enrollment ON enrollment_policy(recipient) WHERE host_id IS NULL;`);
  db.exec(`CREATE TABLE IF NOT EXISTS managed_key_retirements(
  key_id TEXT PRIMARY KEY, host_id INTEGER NOT NULL REFERENCES hosts(id),
  identity_id INTEGER NOT NULL REFERENCES identities(id), username TEXT NOT NULL,
  address TEXT NOT NULL, port INTEGER NOT NULL, public_key TEXT NOT NULL,
  fingerprint TEXT NOT NULL, reason TEXT NOT NULL CHECK(reason IN ('rotated','revoked','cancelled')),
  retired_at INTEGER NOT NULL, retired_by INTEGER NOT NULL,
  local_removed_at INTEGER, remote_confirmed_at INTEGER
 );
 CREATE INDEX IF NOT EXISTS managed_key_retirements_host ON managed_key_retirements(host_id,retired_at);`);
  db.exec(
    'CREATE TABLE IF NOT EXISTS sftp_limit(id INTEGER PRIMARY KEY CHECK(id=1),gib INTEGER NOT NULL CHECK(gib BETWEEN 1 AND 1024))'
  );
  db.exec(
    'CREATE TABLE IF NOT EXISTS discord_settings(id INTEGER PRIMARY KEY CHECK(id=1),revision INTEGER NOT NULL,enabled INTEGER NOT NULL,config TEXT NOT NULL,secret_box TEXT); CREATE TABLE IF NOT EXISTS discord_deliveries(job_id TEXT PRIMARY KEY,revision INTEGER NOT NULL,binding TEXT NOT NULL,exact INTEGER NOT NULL,channel_id TEXT NOT NULL,message_id TEXT,finished INTEGER NOT NULL DEFAULT 0)'
  );
  // Existing reservations have no timestamp; Discord startup ages them from boot.
  addColumns(db, 'discord_deliveries', [
    ['reserved_at', 'INTEGER NOT NULL DEFAULT 0'],
    ['outcome', 'TEXT']
  ]);
  db.exec(
    'CREATE TABLE IF NOT EXISTS discord_owner_links(user_id INTEGER PRIMARY KEY,discord_id TEXT NOT NULL,bot_id TEXT NOT NULL)'
  );
  db.exec(`CREATE TABLE IF NOT EXISTS serial_grants(
  port_id TEXT NOT NULL,
  user_id INTEGER NOT NULL REFERENCES web_users(id) ON DELETE CASCADE,
  enrollment TEXT NOT NULL,
  revision TEXT NOT NULL,
  PRIMARY KEY(port_id,user_id)
 )`);
  addColumns(db, 'hosts', [
    ['folder', "TEXT NOT NULL DEFAULT ''"],
    ['favorite', 'INTEGER NOT NULL DEFAULT 0'],
    ['last_connected', 'INTEGER']
  ]);
}

// Version 1 is the pre-versioning baseline: it upgrades any earlier
// development database by probing, then later versions never probe.
// Append new steps; never edit or reorder a released step.
const MIGRATIONS = [
  db => {
    coreTables(db);
    accountTables(db);
    reviewerTables(db);
    accessTables(db);
    featureTables(db);
  }
];
const SCHEMA_VERSION = MIGRATIONS.length;

const schemaVersion = db => db.prepare('PRAGMA user_version').get().user_version;
function assertSupported(db) {
  const version = schemaVersion(db);
  if (version > SCHEMA_VERSION)
    throw Error(
      'Database schema version ' +
        version +
        ' is newer than this gateway supports (' +
        SCHEMA_VERSION +
        '); run a matching or newer release'
    );
  return version;
}
function migrate(db) {
  for (let version = assertSupported(db); version < SCHEMA_VERSION; version++)
    transaction(db, () => {
      MIGRATIONS[version](db);
      db.exec('PRAGMA user_version=' + (version + 1));
    });
}
module.exports = { migrate, assertSupported, schemaVersion, SCHEMA_VERSION };
