'use strict';
const fs = require('node:fs'),
  path = require('node:path'),
  crypto = require('node:crypto');
const fail = (message, status = 400) => {
  throw Object.assign(Error(message), { status });
};
// Unlink and sync the retired file's directory, not backups or remote copies.
function removePrivate(file) {
  fs.rmSync(file, { force: true });
  const dir = path.dirname(file);
  if (!fs.existsSync(dir)) return;
  const fd = fs.openSync(dir, 'r');
  try {
    fs.fsyncSync(fd);
  } finally {
    fs.closeSync(fd);
  }
}
function installRetirements({
  db,
  one,
  many,
  exec,
  audit,
  webAuth,
  privatePath,
  transaction,
  removeRetiredPrivate = removePrivate
}) {
  db.exec(`CREATE TABLE IF NOT EXISTS managed_key_retirements(
  key_id TEXT PRIMARY KEY, host_id INTEGER NOT NULL REFERENCES hosts(id),
  identity_id INTEGER NOT NULL REFERENCES identities(id), username TEXT NOT NULL,
  address TEXT NOT NULL, port INTEGER NOT NULL, public_key TEXT NOT NULL,
  fingerprint TEXT NOT NULL, reason TEXT NOT NULL CHECK(reason IN ('rotated','revoked','cancelled')),
  retired_at INTEGER NOT NULL, retired_by INTEGER NOT NULL,
  local_removed_at INTEGER, remote_confirmed_at INTEGER
 );
 CREATE INDEX IF NOT EXISTS managed_key_retirements_host ON managed_key_retirements(host_id,retired_at);`);
  function record(target, key, pub, reason, actor) {
    const [type, blob] = pub.split(/\s+/);
    if (type !== 'ssh-ed25519' || !/^[A-Za-z0-9+/]+={0,2}$/.test(blob || '') || pub.length > 512 || /[\r\n]/.test(pub))
      fail('Cannot retain the retired public key', 409);
    const fingerprint =
      'SHA256:' + crypto.createHash('sha256').update(Buffer.from(blob, 'base64')).digest('base64').replace(/=+$/, '');
    exec(
      'INSERT INTO managed_key_retirements(key_id,host_id,identity_id,username,address,port,public_key,fingerprint,reason,retired_at,retired_by) VALUES(?,?,?,?,?,?,?,?,?,?,?)',
      key,
      target.host_id,
      target.id,
      target.username,
      target.address,
      target.port,
      pub,
      fingerprint,
      reason,
      Date.now(),
      actor.id
    );
    return key;
  }
  const get = key => one('SELECT * FROM managed_key_retirements WHERE key_id=?', key);
  function finish(key) {
    exec(
      'DELETE FROM managed_key_retirements WHERE key_id=? AND local_removed_at IS NOT NULL AND remote_confirmed_at IS NOT NULL',
      key
    );
  }
  function cleanup(key) {
    const row = get(key);
    if (!row || row.local_removed_at !== null) return true;
    // Never remove an active or pending key, even if a stale receipt exists.
    if (one("SELECT 1 FROM managed_ssh WHERE pending_key=? OR (active_key=? AND status<>'revoked')", key, key))
      return false;
    try {
      removeRetiredPrivate(privatePath(key));
    } catch {
      return false;
    }
    transaction(() => {
      exec('UPDATE managed_key_retirements SET local_removed_at=? WHERE key_id=?', Date.now(), key);
      audit('system', 'ssh.key.retirement.local', key);
      finish(key);
    });
    return true;
  }
  function list(actor, host) {
    if (!webAuth.ownsHost(actor, host)) fail('Active host owner browser session required', 403);
    return many(
      'SELECT key_id AS id,identity_id,username,address,port,public_key,fingerprint,reason,retired_at,local_removed_at,remote_confirmed_at FROM managed_key_retirements WHERE host_id=? ORDER BY retired_at,key_id',
      host
    );
  }
  function handle(action, data, actor) {
    if (
      !Number.isSafeInteger(data.host_id) ||
      data.host_id < 1 ||
      typeof data.id !== 'string' ||
      !webAuth.ownsHost(actor, data.host_id)
    )
      fail('Active host owner browser session required', 403);
    const row = get(data.id);
    if (!row || row.host_id !== data.host_id) fail('Retirement receipt not found; refresh Host Settings', 404);
    if (action === 'retry-retirement') return { ok: cleanup(row.key_id) };
    if (action !== 'ack-retirement' || data.confirm !== true) fail('Explicit remote removal confirmation required');
    transaction(() => {
      if (row.remote_confirmed_at === null) {
        exec('UPDATE managed_key_retirements SET remote_confirmed_at=? WHERE key_id=?', Date.now(), row.key_id);
        audit('user:' + actor.id, 'ssh.key.retirement.remote', row.key_id);
      }
      finish(row.key_id);
    });
    return { ok: true };
  }
  return { record, cleanup, list, handle };
}
module.exports = { installRetirements };
