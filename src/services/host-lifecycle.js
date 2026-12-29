'use strict';

const path = require('node:path');

function createHostLifecycle({
  one,
  many,
  exec,
  audit,
  transaction,
  str,
  num,
  err,
  webAuth,
  managed,
  humanAdmin,
  revokeIdentity,
  clearStanding,
  revoke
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
    if (typeof value !== 'string' || value.length > 80 || /[\0\r\n]/.test(value)) err('Invalid group name');
    return value.trim();
  }

  // Revocations run before metadata changes. On SQL rollback any already-closed
  // local connections stay closed, which is conservative.
  function invalidate(id, actor) {
    revokeIdentity(id, actor);
    exec('DELETE FROM web_permissions WHERE identity_id=?', id);
  }

  function assertArchivable(account) {
    if (account.enabled) err('Disable the SSH account before archiving', 409);
    const credential = one('SELECT status FROM managed_ssh WHERE identity_id=?', account.id);
    if (credential && credential.status !== 'revoked')
      err('Revoke the managed key before archiving; remove its remote authorization', 409);
  }

  function createHost(d, principal) {
    const address = str(d.address, 253);
    if (!/^[A-Za-z0-9][A-Za-z0-9.-]*$/.test(address)) err('Invalid host address');
    const group = String(d.folder || '').trim();
    if (group.length > 80 || /[\0\r\n]/.test(group)) err('Invalid folder name');
    const r = exec(
      'INSERT INTO hosts(name,address,port,folder) VALUES(?,?,?,?)',
      str(d.name, 64),
      address,
      num(d.port || 22, 1, 65535),
      group
    );
    const id = Number(r.lastInsertRowid);
    // The HTTP transport requires a live human administrator for enrollment.
    // Only the authenticated principal determines ownership, never request fields.
    if (principal.session) {
      const uid = num(principal.userId);
      if (!one("SELECT id FROM web_users WHERE id=? AND kind='human' AND enabled=1", uid))
        err('Active human host creator required', 403);
      exec('INSERT INTO host_ownership(host_id,owner_id,assigned_at) VALUES(?,?,?)', id, uid, Date.now());
      audit(principal.name, 'host.owner.assign', id + ':' + uid);
    }
    audit(principal.name, 'host.create', id);
    return { id };
  }

  function transferHost(d, principal) {
    if (!humanAdmin(principal)) err('Human administrator session required', 403);
    const id = num(d.host_id),
      next = num(d.owner_id);
    if (
      d.confirm !== true ||
      !(d.expected_owner_id === null || (Number.isSafeInteger(d.expected_owner_id) && d.expected_owner_id > 0)) ||
      !Number.isSafeInteger(d.expected_ownership_revision) ||
      d.expected_ownership_revision < 0
    )
      err('Explicit confirmation, expected owner and ownership revision required');
    const current = one(
      'SELECT h.ownership_revision,o.owner_id FROM hosts h LEFT JOIN host_ownership o ON o.host_id=h.id WHERE h.id=? AND h.archived=0',
      id
    );
    if (!current) err('Host not found', 404);
    const prior = current.owner_id ?? null;
    if (prior !== d.expected_owner_id || current.ownership_revision !== d.expected_ownership_revision)
      err('Host ownership changed; refresh and retry', 409);
    if (prior === next) err('Choose a different owner', 409);
    if (
      !one("SELECT id FROM web_users WHERE id=? AND kind='human' AND enabled=1 AND must_change=0", next) ||
      webAuth.mfaRequired(next)
    )
      err('New owner must be an active human with completed account setup', 403);
    // Transfer never conveys the former owner's shares or approval history.
    // The new owner may explicitly enroll fresh shares and leases.
    for (const account of many('SELECT id FROM identities WHERE host_id=?', id)) {
      managed.beforeToggle(account.id, false);
      exec('UPDATE managed_ssh SET verified=0 WHERE identity_id=?', account.id);
      exec('DELETE FROM web_permissions WHERE identity_id=?', account.id);
      revokeIdentity(account.id, principal.name);
    }
    exec('DELETE FROM host_recovery WHERE host_id=?', id);
    exec(
      'INSERT INTO host_ownership(host_id,owner_id,assigned_at) VALUES(?,?,?) ON CONFLICT(host_id) DO UPDATE SET owner_id=excluded.owner_id,assigned_at=excluded.assigned_at',
      id,
      next,
      Date.now()
    );
    audit(
      principal.name,
      'host.owner.transfer',
      JSON.stringify({ host_id: id, previous_owner_id: prior, owner_id: next, shares_reset: true })
    );
    return {
      host_id: id,
      owner_id: next,
      previous_owner_id: prior,
      ownership_revision: one('SELECT ownership_revision FROM hosts WHERE id=?', id).ownership_revision,
      shares_reset: true
    };
  }

  function createIdentity(d, principal) {
    const user = str(d.username, 32),
      key = str(d.key_path, 2048);
    managed.ensureLegacyPath(key);
    if (!/^[a-z_][a-z0-9_-]{0,31}$/.test(user) || !path.isAbsolute(key)) err('Invalid SSH identity');
    if (!one('SELECT id FROM hosts WHERE id=? AND archived=0', num(d.host_id))) err('Host not found', 404);
    const r = exec('INSERT INTO identities(host_id,username,key_path) VALUES(?,?,?)', num(d.host_id), user, key);
    audit(principal.name, 'identity.create', r.lastInsertRowid);
    return { id: Number(r.lastInsertRowid) };
  }

  function toggle(d, principal) {
    const table = { host: 'hosts', identity: 'identities', agent: 'agents' }[d.type];
    if (!table) err('Invalid type');
    const id = num(d.id),
      on = d.enabled === true ? 1 : 0;
    if (d.type === 'agent') err('Manage the owning API key instead', 404);
    if (d.type === 'identity') {
      managed.beforeToggle(id, !!on);
      if (on) managed.assertEnable(id);
    }
    if (
      d.type === 'host' &&
      on &&
      one('SELECT 1 FROM enrollment_policy WHERE host_id=?', id) &&
      !one(
        "SELECT 1 FROM managed_ssh m JOIN identities i ON i.id=m.identity_id WHERE i.host_id=? AND i.archived=0 AND m.status='active'",
        id
      )
    ) {
      if (one('SELECT 1 FROM hosts WHERE id=? AND suspended=1 AND archived=0', id)) {
        exec('UPDATE hosts SET suspended=0 WHERE id=?', id);
        audit(principal.name, 'host.resume.draft', id);
        return { ok: true };
      }
      err('Verify and activate a managed SSH account first', 409);
    }
    if (d.type === 'host')
      for (const item of many('SELECT id FROM identities WHERE host_id=?', id)) managed.beforeToggle(item.id, !!on);
    if (!one('SELECT id FROM ' + table + ' WHERE id=? AND archived=0', id)) err('Not found', 404);
    if (d.type === 'host') exec('UPDATE hosts SET enabled=?,suspended=? WHERE id=?', on, on ? 0 : 1, id);
    else {
      if (on && one('SELECT h.suspended FROM identities i JOIN hosts h ON h.id=i.host_id WHERE i.id=?', id)?.suspended)
        err('Host suspended by administrator', 403);
      exec('UPDATE ' + table + ' SET enabled=? WHERE id=?', on, id);
    }
    if (!on && d.type === 'host')
      for (const i of many('SELECT id FROM identities WHERE host_id=?', id)) revokeIdentity(i.id, principal.name);
    if (!on && d.type === 'identity') revokeIdentity(id, principal.name);
    if (!on && d.type === 'agent') {
      clearStanding(id, null);
      revoke(id, null);
    }
    audit(principal.name, 'toggle.' + d.type, id);
    return { ok: true };
  }

  function updateHost(data, principal) {
    const record = host(data.id);
    const name = str(data.name, 64);
    const address = str(data.address, 253);
    const port = num(data.port, 1, 65535);
    const group = folder(data.folder);
    if (!/^[A-Za-z0-9][A-Za-z0-9.-]*$/.test(address)) err('Invalid host address');
    const changedAddress = address !== record.address;
    const changedPort = port !== record.port;
    if (changedAddress && (record.enabled || one('SELECT id FROM identities WHERE host_id=? LIMIT 1', record.id)))
      err('Address changes require a new enrollment', 409);
    if (changedPort) {
      if (data.expected_port !== record.port) err('SSH port changed; refresh and confirm again', 409);
      if (one('SELECT 1 FROM enrollment_policy WHERE host_id=?', record.id))
        err('This host uses an administrator-approved enrollment; its destination port is fixed', 409);
      if (
        one('SELECT 1 FROM hosts WHERE address=? AND port=? AND id<>? AND archived=0', address, port, record.id) ||
        one('SELECT 1 FROM enrollment_policy WHERE address=? AND port=?', address, port)
      )
        err('Destination already registered or reserved', 409);
      if (
        one(
          'SELECT 1 FROM identities i LEFT JOIN managed_ssh m ON m.identity_id=i.id WHERE i.host_id=? AND i.archived=0 AND m.identity_id IS NULL',
          record.id
        )
      )
        err('Port changes for mounted SSH keys require trusted local configuration', 409);
    }
    if (one('SELECT id FROM hosts WHERE name=? AND id<>?', name, record.id)) err('Host name already exists', 409);
    transaction(() => {
      if (changedPort) {
        // Invalidate old destination evidence, but keep shares and key material.
        for (const account of many('SELECT id FROM identities WHERE host_id=?', record.id)) {
          managed.beforeToggle(account.id, false);
          exec('UPDATE managed_ssh SET verified=0 WHERE identity_id=?', account.id);
          revokeIdentity(account.id, principal.name);
        }
        audit(
          principal.name,
          'host.port.change',
          JSON.stringify({ host_id: record.id, previous_port: record.port, port })
        );
      }
      exec('UPDATE hosts SET name=?,address=?,port=?,folder=? WHERE id=?', name, address, port, group, record.id);
      audit(principal.name, 'host.update', record.id);
    });
    return { ok: true };
  }

  function renameGroup(data, principal) {
    const from = folder(data.from);
    const to = folder(data.to);
    if (!from || from === to) err('Choose a different group name');
    const changed = transaction(() => {
      // HTTP verifies a live owner session before dispatch; recheck the exact
      // affected set inside the mutation transaction. Trusted internal fixtures
      // use the system principal, not a user principal.
      if (principal.userId !== null) {
        if (
          !one('SELECT id FROM hosts WHERE folder=? AND archived=0 LIMIT 1', from) ||
          one(
            'SELECT h.id FROM hosts h LEFT JOIN host_ownership o ON o.host_id=h.id WHERE h.folder=? AND h.archived=0 AND (o.owner_id IS NULL OR o.owner_id<>?) LIMIT 1',
            from,
            principal.userId
          )
        )
          err('Every affected host must be owned by the caller', 403);
      }
      const result = exec('UPDATE hosts SET folder=? WHERE folder=? AND archived=0', to, from);
      audit(principal.name, 'host.group.rename', result.changes);
      return result.changes;
    });
    return { ok: true, changed };
  }

  function replaceMountedKey(data, principal) {
    const account = identity(data.id);
    if (account.enabled) err('Disable the SSH account first', 409);
    if (one('SELECT identity_id FROM managed_ssh WHERE identity_id=?', account.id))
      err('Use managed key rotation or replacement', 409);
    const key = str(data.key_path, 2048);
    if (!path.isAbsolute(key)) err('Use an absolute mounted private key path');
    managed.ensureLegacyPath(key);
    transaction(() => {
      invalidate(account.id, principal.name);
      exec('UPDATE identities SET key_path=? WHERE id=?', key, account.id);
      audit(principal.name, 'identity.credential.replace', account.id);
    });
    return { ok: true };
  }

  function archive(data, principal, wholeHost) {
    if (data.confirm !== true) err('Explicit archive confirmation required');
    const record = wholeHost ? host(data.id) : null;
    if (record?.enabled) err('Disable the host before archiving', 409);
    if (record && one('SELECT 1 FROM managed_key_retirements WHERE host_id=? LIMIT 1', record.id))
      err('Complete pending managed key cleanup in Host Settings before archiving the host', 409);
    const accounts = record
      ? many('SELECT * FROM identities WHERE host_id=? AND archived=0', record.id)
      : [identity(data.id)];
    // Preflight every account before changing any state.
    for (const account of accounts) assertArchivable(account);
    transaction(() => {
      for (const account of accounts) {
        invalidate(account.id, principal.name);
        exec('UPDATE identities SET enabled=0,archived=1 WHERE id=?', account.id);
        audit(principal.name, 'identity.archive', account.id);
      }
      if (record) {
        exec('DELETE FROM host_recovery WHERE host_id=?', record.id);
        exec('UPDATE hosts SET enabled=0,archived=1 WHERE id=?', record.id);
        audit(principal.name, 'host.archive', record.id);
      }
    });
    return { ok: true };
  }

  return new Map([
    ['/api/hosts', createHost],
    ['/api/hosts/transfer', transferHost],
    ['/api/identities', createIdentity],
    ['/api/toggle', toggle],
    ['/api/hosts/update', updateHost],
    ['/api/hosts/group-rename', renameGroup],
    ['/api/identities/update', replaceMountedKey],
    ['/api/identities/archive', (data, principal) => archive(data, principal, false)],
    ['/api/hosts/archive', (data, principal) => archive(data, principal, true)]
  ]);
}

module.exports = { createHostLifecycle };
