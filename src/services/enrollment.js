'use strict';
const { isIPv4 } = require('node:net');
const { randomUUID } = require('node:crypto');
function ensureEnrollmentSchema(db) {
  db.exec(`CREATE TABLE IF NOT EXISTS enrollment_policy(
  id TEXT PRIMARY KEY,recipient INTEGER NOT NULL REFERENCES web_users(id),
  address TEXT NOT NULL,port INTEGER NOT NULL,username TEXT NOT NULL,
  fingerprint TEXT NOT NULL UNIQUE,host_id INTEGER UNIQUE REFERENCES hosts(id),
  UNIQUE(address,port)
 );
 CREATE UNIQUE INDEX IF NOT EXISTS pending_enrollment ON enrollment_policy(recipient) WHERE host_id IS NULL;`);
}
function createEnrollment({ one, exec, audit, transaction, webAuth, err, str, managed }) {
  function pending(actor) {
    if (!webAuth.liveHuman(actor) || actor.role !== 'operator') return null;
    return (
      one(
        'SELECT id,address,port,username,fingerprint FROM enrollment_policy WHERE recipient=? AND host_id IS NULL',
        actor.id
      ) ?? null
    );
  }
  function configure(actor, d) {
    return transaction(() => {
      if (!webAuth.liveHuman(actor) || actor.role !== 'admin') err('Human administrator required', 403);
      const uid = d.user_id;
      if (
        !Number.isSafeInteger(uid) ||
        !one("SELECT id FROM web_users WHERE id=? AND kind='human' AND role='operator'", uid)
      )
        err('Select a human user');
      if (d.enabled === false) {
        if (
          typeof d.id !== 'string' ||
          !exec('DELETE FROM enrollment_policy WHERE id=? AND recipient=? AND host_id IS NULL', d.id, uid).changes
        )
          err('Grant changed. Refresh and retry.', 409);
        audit('user:' + actor.id, 'enrollment.revoke', uid);
        return { ok: true };
      }
      const { address, port, username, fingerprint } = d;
      if (
        d.enabled !== true ||
        typeof address !== 'string' ||
        !isIPv4(address) ||
        !Number.isInteger(port) ||
        port < 1 ||
        port > 65535
      )
        err('Enter a canonical IPv4 address and port');
      if (typeof username !== 'string' || username === 'root' || !/^[a-z_][a-z0-9_-]{0,31}$/.test(username))
        err('Choose a non-root SSH username');
      if (typeof fingerprint !== 'string' || !/^SHA256:[A-Za-z0-9+/]{43}$/.test(fingerprint))
        err('Enter the verified Ed25519 SHA256 fingerprint');
      if (
        one('SELECT 1 FROM hosts WHERE address=? AND port=? AND archived=0', address, port) ||
        one(
          'SELECT 1 FROM enrollment_policy WHERE (address=? AND port=?) OR fingerprint=? OR (recipient=? AND host_id IS NULL)',
          address,
          port,
          fingerprint,
          uid
        ) ||
        managed.hasPinnedKey(fingerprint)
      )
        err('Destination or pending grant already registered', 409);
      const id = randomUUID();
      exec(
        'INSERT INTO enrollment_policy(id,recipient,address,port,username,fingerprint) VALUES(?,?,?,?,?,?)',
        id,
        uid,
        address,
        port,
        username,
        fingerprint
      );
      audit(
        'user:' + actor.id,
        'enrollment.grant',
        JSON.stringify({ user_id: uid, id, address, port, username, fingerprint })
      );
      return { id };
    });
  }
  function claim(actor, d) {
    return transaction(() => {
      const policy = pending(actor);
      if (!policy || policy.id !== d.id) err('Add server permission required', 403);
      if (Object.keys(d).some(k => !['id', 'name'].includes(k))) err('Only the server name can be supplied');
      const name = str(d.name, 64);
      if (
        one(
          'SELECT 1 FROM hosts WHERE name=? OR (address=? AND port=? AND archived=0)',
          name,
          policy.address,
          policy.port
        ) ||
        managed.hasPinnedKey(policy.fingerprint)
      )
        err('Server name or destination unavailable', 409);
      const id = Number(
        exec('INSERT INTO hosts(name,address,port,enabled) VALUES(?,?,?,0)', name, policy.address, policy.port)
          .lastInsertRowid
      );
      exec('INSERT INTO host_ownership(host_id,owner_id,assigned_at) VALUES(?,?,?)', id, actor.id, Date.now());
      exec('UPDATE enrollment_policy SET host_id=? WHERE id=?', id, policy.id);
      audit('user:' + actor.id, 'host.owner.assign', id + ':' + actor.id);
      audit('user:' + actor.id, 'enrollment.claim', JSON.stringify({ host_id: id, grant: policy.id }));
      return { id };
    });
  }
  return { pending, configure, claim };
}
module.exports = { createEnrollment, ensureEnrollmentSchema };
