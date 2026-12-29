'use strict';
const fs = require('node:fs'),
  path = require('node:path'),
  crypto = require('node:crypto');
const { DatabaseSync } = require('node:sqlite');
const { guard, transaction, statement } = require('./sql');
const { migrate } = require('./schema');
function openStorage(DIR) {
  process.umask(0o077);
  fs.mkdirSync(DIR, { recursive: true, mode: 0o700 });
  if (fs.lstatSync(DIR).isSymbolicLink()) throw Error('DATA_DIR must not be a symbolic link');
  fs.chmodSync(DIR, 0o700);
  const db = guard(new DatabaseSync(path.join(DIR, 'gateway.sqlite')));
  fs.chmodSync(path.join(DIR, 'gateway.sqlite'), 0o600);
  db.exec('PRAGMA journal_mode=WAL; PRAGMA foreign_keys=ON;');
  migrate(db);
  // Console results are credential-bound and never survive a process restart.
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
module.exports = { openStorage, transaction, statement };
