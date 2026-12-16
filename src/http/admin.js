'use strict';
const path = require('node:path');
const { createLease } = require('../access/leases');
const { createHostLifecycle } = require('../services/host-lifecycle');
function createAdminAPI({
  one,
  many,
  exec,
  audit,
  transaction,
  uuid,
  hash,
  err,
  str,
  num,
  webAuth,
  managed,
  target,
  activeAgent,
  allowed,
  humanAdmin,
  reviewOwner,
  destinationBinding,
  validJob,
  executionPolicies,
  clearStanding,
  revoke,
  revokeLease,
  invalidCommand,
  hardDenied,
  manualApproval,
  approvalReuseOptions,
  running,
  terminate,
  execute,
  cancelJob,
  revokeIdentity,
  retention
}) {
  const lifecycle = createHostLifecycle({
    one,
    many,
    exec,
    audit,
    transaction,
    str,
    num,
    err,
    managed,
    revokeIdentity
  });
  const atomicRoutes = new Set([
    '/api/hosts',
    '/api/hosts/transfer',
    '/api/identities',
    '/api/grants',
    '/api/toggle',
    '/api/leases',
    '/api/leases/revoke'
  ]);
  function adminAPI(method, route, d, actor = 'admin', source = null) {
    if (method === 'POST' && atomicRoutes.has(route))
      return transaction(() => dispatch(method, route, d, actor, source));
    return dispatch(method, route, d, actor, source);
  }
  // Resolve presentation labels only for the bounded recent audit window. Actor
  // IDs remain the authoritative recorded values; names reflect current inventory.
  function recentAudit() {
    const rows = many('SELECT * FROM audit ORDER BY id DESC LIMIT 100'),
      labels = new Map();
    return rows.map(row => {
      if (!labels.has(row.actor)) {
        const match = /^(user|agent):([1-9][0-9]*)$/.exec(row.actor);
        let label = null;
        if (match && Number.isSafeInteger(Number(match[2]))) {
          const id = Number(match[2]);
          if (match[1] === 'user') label = one('SELECT username FROM web_users WHERE id=?', id)?.username ?? null;
          else {
            const keys = many(
              'SELECT u.username,k.name FROM web_keys k JOIN web_users u ON u.id=k.user_id WHERE k.agent_id=? LIMIT 2',
              id
            );
            if (keys.length === 1) label = keys[0].username + ' / ' + keys[0].name;
          }
        }
        labels.set(row.actor, label);
      }
      return { ...row, actor_label: labels.get(row.actor) };
    });
  }
  function dispatch(method, route, d, actor, source) {
    if (method === 'GET' && route === '/api/state')
      return {
        hosts: many(
          'SELECT h.*,o.owner_id,u.username AS owner_name FROM hosts h LEFT JOIN host_ownership o ON o.host_id=h.id LEFT JOIN web_users u ON u.id=o.owner_id WHERE h.archived=0'
        ),
        identities: many('SELECT id,host_id,username,enabled FROM identities WHERE archived=0'),
        agents: many(
          'SELECT a.id,a.name,a.enabled,k.id key_id,k.user_id,k.name key_name,k.expires key_expires,k.revoked key_revoked,u.username owner_name FROM agents a JOIN web_keys k ON k.agent_id=a.id JOIN web_users u ON u.id=k.user_id'
        ),
        grants: executionPolicies(),
        leases: many('SELECT * FROM leases WHERE revoked=0 AND expires>?', Date.now()),
        jobs: many(
          "SELECT j.id,j.agent_id,j.identity_id,j.command,j.status,j.created,j.expires,j.exit_code,j.access_mode,j.approval_source,r.classification,r.risk_score,r.reason review_reason,r.policy_revision FROM jobs j LEFT JOIN command_reviews r ON r.job_id=j.id WHERE j.status<>'pending' ORDER BY j.created DESC LIMIT 100"
        ),
        storage: retention.status(),
        audit: recentAudit(),
        managed_ssh: managed.metadata()
      };
    if (method !== 'POST') err('Not found', 404);
    const lifecycleResult = lifecycle(route, d, actor);
    if (lifecycleResult) return lifecycleResult;
    if (route === '/api/jobs/cancel') return cancelJob(str(d.job_id, 80), actor);
    if (route === '/api/hosts') {
      const address = str(d.address, 253);
      if (!/^[A-Za-z0-9][A-Za-z0-9.-]*$/.test(address)) err('Invalid host address');
      const folder = String(d.folder || '').trim();
      if (folder.length > 80 || /[\0\r\n]/.test(folder)) err('Invalid folder name');
      const r = exec(
        'INSERT INTO hosts(name,address,port,folder) VALUES(?,?,?,?)',
        str(d.name, 64),
        address,
        num(d.port || 22, 1, 65535),
        folder
      );
      const id = Number(r.lastInsertRowid);
      // The HTTP transport requires a live human administrator for enrollment.
      // Only the authenticated actor determines ownership, never request fields.
      const creator = typeof actor === 'string' && /^user:([1-9][0-9]*)$/.exec(actor);
      if (creator) {
        const uid = num(Number(creator[1]));
        if (!one("SELECT id FROM web_users WHERE id=? AND kind='human' AND enabled=1", uid))
          err('Active human host creator required', 403);
        exec('INSERT INTO host_ownership(host_id,owner_id,assigned_at) VALUES(?,?,?)', id, uid, Date.now());
        audit(actor, 'host.owner.assign', id + ':' + uid);
      }
      audit(actor, 'host.create', id);
      return { id };
    }
    if (route === '/api/hosts/transfer') {
      if (!humanAdmin(actor)) err('Human administrator session required', 403);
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
      const accounts = many('SELECT id FROM identities WHERE host_id=?', id);
      for (const account of accounts) {
        managed.beforeToggle(account.id, false);
        exec('UPDATE managed_ssh SET verified=0 WHERE identity_id=?', account.id);
        exec('DELETE FROM web_permissions WHERE identity_id=?', account.id);
        revokeIdentity(account.id, actor);
      }
      exec('DELETE FROM host_recovery WHERE host_id=?', id);
      exec(
        'INSERT INTO host_ownership(host_id,owner_id,assigned_at) VALUES(?,?,?) ON CONFLICT(host_id) DO UPDATE SET owner_id=excluded.owner_id,assigned_at=excluded.assigned_at',
        id,
        next,
        Date.now()
      );
      audit(
        actor,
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
    if (route === '/api/identities') {
      const user = str(d.username, 32),
        key = str(d.key_path, 2048);
      managed.ensureLegacyPath(key);
      if (!/^[a-z_][a-z0-9_-]{0,31}$/.test(user) || !path.isAbsolute(key)) err('Invalid SSH identity');
      if (!one('SELECT id FROM hosts WHERE id=? AND archived=0', num(d.host_id))) err('Host not found', 404);
      const r = exec('INSERT INTO identities(host_id,username,key_path) VALUES(?,?,?)', num(d.host_id), user, key);
      audit(actor, 'identity.create', r.lastInsertRowid);
      return { id: Number(r.lastInsertRowid) };
    }
    if (route === '/api/grants') {
      const a = num(d.agent_id),
        i = num(d.identity_id);
      const mode = d.mode === undefined ? (d.enabled === true ? 'temporary' : 'denied') : d.mode;
      if (!['denied', 'temporary', 'standing'].includes(mode) || (d.mode !== undefined && d.enabled !== undefined))
        err('Invalid access mode');
      const prior = target(a, i);
      if (!prior || !one('SELECT id FROM agents WHERE id=?', a)) err('API key or SSH account not found', 404);
      const principal = activeAgent('id', a);
      if (mode !== 'denied' && (!principal || !webAuth.hasIdentityPermission(principal.user_id, i, 'mcp:call')))
        err('Grant SSH access to the owning account first', 403);
      if (mode === 'standing') {
        if (!humanAdmin(actor)) err('Human administrator session required', 403);
        if (prior.username === 'root') err('Root requires a temporary lease', 403);
        if (!activeAgent('id', a) || !prior.ie || !prior.he) err('Agent, host and SSH identity must be active', 403);
      }
      exec(
        'INSERT INTO grants(agent_id,identity_id,enabled,mode) VALUES(?,?,?,?) ON CONFLICT(agent_id,identity_id) DO UPDATE SET enabled=excluded.enabled,mode=excluded.mode',
        a,
        i,
        mode === 'temporary' ? 1 : 0,
        mode
      );
      if (prior.mode !== mode || mode === 'denied') revoke(a, i);
      audit(actor, 'grant.change', a + ':' + i + ':' + mode);
      return { ok: true, mode };
    }
    if (route === '/api/toggle') {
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
          audit(actor, 'host.resume.draft', id);
          return { ok: true };
        }
        err('Verify and activate a managed SSH account first', 409);
      }
      if (d.type === 'host')
        for (const item of many('SELECT id FROM identities WHERE host_id=?', id)) managed.beforeToggle(item.id, !!on);
      if (!one('SELECT id FROM ' + table + ' WHERE id=? AND archived=0', id)) err('Not found', 404);
      if (d.type === 'host') exec('UPDATE hosts SET enabled=?,suspended=? WHERE id=?', on, on ? 0 : 1, id);
      else {
        if (
          on &&
          one('SELECT h.suspended FROM identities i JOIN hosts h ON h.id=i.host_id WHERE i.id=?', id)?.suspended
        )
          err('Host suspended by administrator', 403);
        exec('UPDATE ' + table + ' SET enabled=? WHERE id=?', on, id);
      }
      if (!on && d.type === 'host')
        for (const i of many('SELECT id FROM identities WHERE host_id=?', id)) revokeIdentity(i.id, actor);
      if (!on && d.type === 'identity') revokeIdentity(id, actor);
      if (!on && d.type === 'agent') {
        clearStanding(id, null);
        revoke(id, null);
      }
      audit(actor, 'toggle.' + d.type, id);
      return { ok: true };
    }
    if (route === '/api/leases') {
      return createLease(
        { one, exec, audit, allowed: (a, i) => allowed(a, i)?.mode === 'temporary' },
        actor,
        d.agent_id,
        d.identity_id,
        d.minutes
      );
    }
    if (route === '/api/leases/revoke') {
      const id = str(d.id, 80),
        l = one('SELECT * FROM leases WHERE id=?', id);
      if (!l) err('Lease missing', 404);
      exec('UPDATE leases SET revoked=1 WHERE id=?', id);
      revokeLease(id);
      audit(actor, 'lease.revoke', id);
      return { ok: true };
    }
    if (route === '/api/command-policy/mode') {
      const a = num(d.agent_id),
        i = num(d.identity_id);
      if (!['manual', 'standard'].includes(d.mode)) err('Invalid approval mode');
      if (!allowed(a, i)) err('Account access required', 403);
      const manual = d.mode === 'manual';
      if (manualApproval(a, i) !== manual)
        transaction(() => {
          if (manual) exec('INSERT INTO manual_command_approval(agent_id,identity_id) VALUES(?,?)', a, i);
          else exec('DELETE FROM manual_command_approval WHERE agent_id=? AND identity_id=?', a, i);
          audit(actor, 'policy.mode.' + d.mode, a + ':' + i);
          revoke(a, i);
        });
      return { ok: true, approval_mode: d.mode };
    }
    if (route === '/api/command-policy/deny') {
      const a = num(d.agent_id),
        i = num(d.identity_id),
        command = d.command;
      str(command, 4096);
      if (invalidCommand(command) || typeof d.enabled !== 'boolean') err('Invalid command policy');
      if (!allowed(a, i)) err('Account access required', 403);
      const digest = hash(command);
      const outstanding = d.enabled
        ? many(
            "SELECT id FROM jobs WHERE agent_id=? AND identity_id=? AND command=? AND status IN ('pending','queued')",
            a,
            i,
            command
          )
        : [];
      transaction(() => {
        if (d.enabled) {
          exec('INSERT OR IGNORE INTO command_denials(agent_id,identity_id,command_hash) VALUES(?,?,?)', a, i, digest);
          exec('UPDATE jobs SET result_revoked=1 WHERE agent_id=? AND identity_id=? AND command=?', a, i, command);
        } else exec('DELETE FROM command_denials WHERE agent_id=? AND identity_id=? AND command_hash=?', a, i, digest);
        exec('DELETE FROM command_grants WHERE agent_id=? AND identity_id=? AND command_hash=?', a, i, digest);
        for (const j of outstanding)
          exec("UPDATE jobs SET status='denied' WHERE id=? AND status IN ('pending','queued')", j.id);
        audit(actor, d.enabled ? 'policy.deny.add' : 'policy.deny.remove', a + ':' + i);
      });
      if (d.enabled)
        for (const [id, p] of running) if (p.a === a && p.i === i && p.command === command) terminate(id, 'revoked');
      return { ok: true };
    }
    if (route === '/api/approvals') {
      if (source || typeof d.approve !== 'boolean') err('Owner decision required', 403);
      const id = str(d.job_id, 80),
        status = d.approve ? 'queued' : 'denied';
      transaction(() => {
        const j = one("SELECT * FROM jobs WHERE id=? AND status='pending'", id);
        if (!j) err('Pending request not found', 404);
        if (j.expires <= Date.now()) err('Approval expired', 409);
        const t = allowed(j.agent_id, j.identity_id);
        const uid = typeof actor === 'string' && /^user:([1-9][0-9]*)$/.exec(actor);
        const approver = uid && Number(uid[1]);
        if (
          !j.request_binding ||
          !validJob(j, t, false) ||
          !reviewOwner(j.agent_id, j.identity_id, approver, j.created)
        )
          err('Independent host owner required', 403);
        if (status === 'queued' && hardDenied(j.agent_id, j.identity_id, j.command))
          err('Command denied by policy', 403);
        const explicitReuse = d.reuse !== undefined || d.reuse_expires !== undefined;
        if (
          explicitReuse &&
          (status !== 'queued' ||
            d.minutes !== undefined ||
            !['fifteen_minutes', 'lease_end'].includes(d.reuse) ||
            !Number.isSafeInteger(d.reuse_expires))
        )
          err('Invalid approval duration');
        const now = Date.now();
        let reuseExpires = null;
        if (status === 'queued' && (explicitReuse || d.minutes !== undefined)) {
          if (j.access_mode === 'standing') err('Standing access approvals are one-shot');
          if (t.username === 'root') err('Root approvals are one-shot');
          if (manualApproval(j.agent_id, j.identity_id))
            err('Manual policy requires a separate approval for each job', 409);
          const options = approvalReuseOptions(j, t, now);
          if (!options) err('Approval cannot be reused', 409);
          if (explicitReuse) {
            if (
              d.reuse_expires <= now ||
              d.reuse_expires > options[d.reuse] ||
              (d.reuse === 'lease_end' && d.reuse_expires !== options.lease_end)
            )
              err('Approval expiry changed or passed; refresh and retry', 409);
            reuseExpires = d.reuse_expires;
          } else reuseExpires = Math.min(now + num(d.minutes, 1, 240) * 60000, options.lease_end);
        }
        const changed = exec(
          "UPDATE jobs SET status=?,standing_approver=?,approval_user=?,approval_source='human_webui' WHERE id=? AND status='pending' AND expires>?",
          status,
          j.access_mode === 'standing' ? approver : null,
          approver,
          id,
          Date.now()
        );
        if (changed.changes !== 1) err('Pending request not found or expired', 409);
        if (reuseExpires !== null) {
          exec(
            'INSERT INTO command_grants(agent_id,identity_id,command_hash,expires,lease_id,approval_user,destination_binding) VALUES(?,?,?,?,?,?,?) ON CONFLICT(agent_id,identity_id,command_hash) DO UPDATE SET expires=excluded.expires,lease_id=excluded.lease_id,approval_user=excluded.approval_user,destination_binding=excluded.destination_binding',
            j.agent_id,
            j.identity_id,
            hash(j.command),
            reuseExpires,
            j.lease_id,
            approver,
            destinationBinding(j.agent_id, t)
          );
        }
        audit(actor, 'approval.' + status, id);
      });
      if (status === 'queued') void execute(id);
      return { status };
    }
    err('Not found', 404);
  }

  return adminAPI;
}
module.exports = { createAdminAPI };
