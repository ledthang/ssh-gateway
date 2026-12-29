'use strict';
const { createLease } = require('./leases');
const { diagnosticLeaves } = require('../approval/analyzer');

// Administrative changes to agent access: grants, leases and per-account command
// policy. HTTP authenticates the principal and gates each route; standing grants
// recheck the live human administrator here.
function createAccessPolicy({
  one,
  many,
  exec,
  audit,
  transaction,
  hash,
  err,
  str,
  num,
  webAuth,
  target,
  activeAgent,
  allowed,
  humanAdmin,
  invalidCommand,
  manualApproval,
  revoke,
  revokeLease,
  running,
  terminate
}) {
  function setGrant(d, principal) {
    const a = num(d.agent_id),
      i = num(d.identity_id);
    const mode = d.mode === undefined ? (d.enabled === true ? 'temporary' : 'denied') : d.mode;
    if (!['denied', 'temporary', 'standing'].includes(mode) || (d.mode !== undefined && d.enabled !== undefined))
      err('Invalid access mode');
    const prior = target(a, i);
    if (!prior || !one('SELECT id FROM agents WHERE id=?', a)) err('API key or SSH account not found', 404);
    const agent = activeAgent('id', a);
    if (mode !== 'denied' && (!agent || !webAuth.hasIdentityPermission(agent.user_id, i, 'mcp:call')))
      err('Grant SSH access to the owning account first', 403);
    if (mode === 'standing') {
      if (!humanAdmin(principal)) err('Human administrator session required', 403);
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
    audit(principal.name, 'grant.change', a + ':' + i + ':' + mode);
    return { ok: true, mode };
  }

  function grantLease(d, principal) {
    return createLease(
      { one, exec, audit, allowed: (a, i) => allowed(a, i)?.mode === 'temporary' },
      principal.name,
      d.agent_id,
      d.identity_id,
      d.minutes
    );
  }

  function endLease(d, principal) {
    const id = str(d.id, 80);
    if (!one('SELECT * FROM leases WHERE id=?', id)) err('Lease missing', 404);
    exec('UPDATE leases SET revoked=1 WHERE id=?', id);
    revokeLease(id);
    audit(principal.name, 'lease.revoke', id);
    return { ok: true };
  }

  function setApprovalMode(d, principal) {
    const a = num(d.agent_id),
      i = num(d.identity_id);
    if (!['manual', 'standard'].includes(d.mode)) err('Invalid approval mode');
    if (!allowed(a, i)) err('Account access required', 403);
    const manual = d.mode === 'manual';
    if (manualApproval(a, i) !== manual)
      transaction(() => {
        if (manual) exec('INSERT INTO manual_command_approval(agent_id,identity_id) VALUES(?,?)', a, i);
        else exec('DELETE FROM manual_command_approval WHERE agent_id=? AND identity_id=?', a, i);
        audit(principal.name, 'policy.mode.' + d.mode, a + ':' + i);
        revoke(a, i);
      });
    return { ok: true, approval_mode: d.mode };
  }

  function setCommandDenial(d, principal) {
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
    // A leaf denial also invalidates built-in approvals of that exact leaf in
    // diagnostic chains. Historical human approvals of other full commands
    // retain their existing exact-command policy semantics.
    const compoundJobs = d.enabled
      ? many(
          "SELECT id,command FROM jobs WHERE agent_id=? AND identity_id=? AND approval_source='built_in' AND result_revoked=0 AND instr(command,'&&')>0",
          a,
          i
        ).filter(j => diagnosticLeaves(j.command)?.includes(command))
      : [];
    const compoundIds = new Set(compoundJobs.map(j => j.id));
    transaction(() => {
      if (d.enabled) {
        exec('INSERT OR IGNORE INTO command_denials(agent_id,identity_id,command_hash) VALUES(?,?,?)', a, i, digest);
        exec('UPDATE jobs SET result_revoked=1 WHERE agent_id=? AND identity_id=? AND command=?', a, i, command);
      } else exec('DELETE FROM command_denials WHERE agent_id=? AND identity_id=? AND command_hash=?', a, i, digest);
      exec('DELETE FROM command_grants WHERE agent_id=? AND identity_id=? AND command_hash=?', a, i, digest);
      for (const j of outstanding)
        exec("UPDATE jobs SET status='denied' WHERE id=? AND status IN ('pending','queued')", j.id);
      for (const j of compoundJobs)
        exec(
          "UPDATE jobs SET result_revoked=1,status=CASE WHEN status IN ('pending','queued') THEN 'denied' ELSE status END WHERE id=?",
          j.id
        );
      audit(principal.name, d.enabled ? 'policy.deny.add' : 'policy.deny.remove', a + ':' + i);
    });
    if (d.enabled)
      for (const [id, p] of running)
        if (p.a === a && p.i === i && (p.command === command || compoundIds.has(id))) terminate(id, 'revoked');
    return { ok: true };
  }

  return new Map([
    ['/api/grants', setGrant],
    ['/api/leases', grantLease],
    ['/api/leases/revoke', endLease],
    ['/api/command-policy/mode', setApprovalMode],
    ['/api/command-policy/deny', setCommandDenial]
  ]);
}
module.exports = { createAccessPolicy };
