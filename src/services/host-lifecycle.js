'use strict';

const path = require('node:path');

function createHostLifecycle({
  one, many, exec, audit, transaction, str, num, err, managed,
  clearStanding, revoke, revokeConsole, getWebFeatures
}) {
  function host(id) {
    const record = one('SELECT * FROM hosts WHERE id=? AND archived=0', num(id));
    if (!record) err('Host not found', 404);
    return record;
  }

  function identity(id) {
    const record = one('SELECT * FROM identities WHERE id=? AND archived=0', num(id));
    if (!record) err('SSH account not found', 404);
    return record;
  }

  function folder(value) {
    if (typeof value !== 'string' || value.length > 80 || /[\0\r\n]/.test(value))
      err('Invalid group name');
    return value.trim();
  }

  // Revocations run before metadata changes. On SQL rollback any already-closed
  // local connections stay closed, which is conservative.
  function invalidate(id,actor) {
    clearStanding(null, id);
    revoke(null, id);
    revokeConsole(id,actor);
    getWebFeatures().revokeSessions(id,actor);
    exec('UPDATE jobs SET result_revoked=1 WHERE identity_id=?', id);
    exec('DELETE FROM web_permissions WHERE identity_id=?', id);
  }

  function assertArchivable(account) {
    if (account.enabled) err('Disable the SSH account before archiving', 409);
    const credential = one('SELECT status FROM managed_ssh WHERE identity_id=?', account.id);
    if (credential && credential.status !== 'revoked')
      err('Revoke the managed key before archiving; remove its remote authorization', 409);
  }

  function updateHost(data, actor) {
    const record = host(data.id);
    const name = str(data.name, 64);
    const address = str(data.address, 253);
    const port = num(data.port, 1, 65535);
    const group = folder(data.folder);
    if (!/^[A-Za-z0-9][A-Za-z0-9.-]*$/.test(address)) err('Invalid host address');
    const changedDestination = address !== record.address || port !== record.port;
    if (changedDestination && (record.enabled ||
      one('SELECT id FROM identities WHERE host_id=? LIMIT 1', record.id)))
      err('Destination is immutable once accounts exist; enroll a new host', 409);
    if (one('SELECT id FROM hosts WHERE name=? AND id<>?', name, record.id))
      err('Host name already exists', 409);
    transaction(() => {
      exec('UPDATE hosts SET name=?,address=?,port=?,folder=? WHERE id=?',
        name, address, port, group, record.id);
      audit(actor, 'host.update', record.id);
    });
    return { ok: true };
  }

  function renameGroup(data, actor) {
    const from = folder(data.from);
    const to = folder(data.to);
    if (!from || from === to) err('Choose a different group name');
    const changed = transaction(() => {
      // HTTP verifies a live owner session before dispatch; recheck the exact
      // affected set inside the mutation transaction. Trusted internal fixtures
      // use the system actor, not a user principal.
      const match=typeof actor==='string'&&/^user:([1-9][0-9]*)$/.exec(actor);
      if(match){
        const uid=Number(match[1]);
        if(!one('SELECT id FROM hosts WHERE folder=? AND archived=0 LIMIT 1',from)||one('SELECT h.id FROM hosts h LEFT JOIN host_ownership o ON o.host_id=h.id WHERE h.folder=? AND h.archived=0 AND (o.owner_id IS NULL OR o.owner_id<>?) LIMIT 1',from,uid))err('Every affected host must be owned by the caller',403);
      }
      const result = exec('UPDATE hosts SET folder=? WHERE folder=? AND archived=0', to, from);
      audit(actor, 'host.group.rename', result.changes);
      return result.changes;
    });
    return { ok: true, changed };
  }

  function replaceMountedKey(data, actor) {
    const account = identity(data.id);
    if (account.enabled) err('Disable the SSH account first', 409);
    if (one('SELECT identity_id FROM managed_ssh WHERE identity_id=?', account.id))
      err('Use managed key rotation or replacement', 409);
    const key = str(data.key_path, 2048);
    if (!path.isAbsolute(key)) err('Use an absolute mounted private key path');
    managed.ensureLegacyPath(key);
    transaction(() => {
      invalidate(account.id,actor);
      exec('UPDATE identities SET key_path=? WHERE id=?', key, account.id);
      audit(actor, 'identity.credential.replace', account.id);
    });
    return { ok: true };
  }

  function archive(data, actor, wholeHost) {
    if (data.confirm !== true) err('Explicit archive confirmation required');
    const record = wholeHost ? host(data.id) : null;
    if (record?.enabled) err('Disable the host before archiving', 409);
    const accounts = record
      ? many('SELECT * FROM identities WHERE host_id=? AND archived=0', record.id)
      : [identity(data.id)];
    // Preflight every account before changing any state.
    for (const account of accounts) assertArchivable(account);
    transaction(() => {
      for (const account of accounts) {
        invalidate(account.id,actor);
        exec('UPDATE identities SET enabled=0,archived=1 WHERE id=?', account.id);
        audit(actor, 'identity.archive', account.id);
      }
      if (record) {
        exec('DELETE FROM host_recovery WHERE host_id=?',record.id);
        exec('UPDATE hosts SET enabled=0,archived=1 WHERE id=?', record.id);
        audit(actor, 'host.archive', record.id);
      }
    });
    return { ok: true };
  }

  const handlers = new Map([
    ['/api/hosts/update', updateHost],
    ['/api/hosts/group-rename', renameGroup],
    ['/api/identities/update', replaceMountedKey],
    ['/api/identities/archive', (data, actor) => archive(data, actor, false)],
    ['/api/hosts/archive', (data, actor) => archive(data, actor, true)]
  ]);
  return (route, data, actor) => handlers.get(route)?.(data, actor) ?? null;
}

module.exports = { createHostLifecycle };
