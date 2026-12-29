'use strict';

// A host owner's decision on one pending MCP command. The approver is the
// authenticated principal, never a request field or a parsed audit name.
function createApprovalDecisions({
  one,
  exec,
  audit,
  transaction,
  hash,
  err,
  str,
  num,
  allowed,
  reviewOwner,
  destinationBinding,
  validJob,
  hardDenied,
  manualApproval,
  approvalReuseOptions,
  execute
}) {
  function decide(d, principal, source) {
    if (source || typeof d.approve !== 'boolean') err('Owner decision required', 403);
    const id = str(d.job_id, 80),
      status = d.approve ? 'queued' : 'denied';
    const approver = principal.session ? principal.userId : null;
    transaction(() => {
      const j = one("SELECT * FROM jobs WHERE id=? AND status='pending'", id);
      if (!j) err('Pending request not found', 404);
      if (j.expires <= Date.now()) err('Approval expired', 409);
      const t = allowed(j.agent_id, j.identity_id);
      if (!j.request_binding || !validJob(j, t, false) || !reviewOwner(j.agent_id, j.identity_id, approver, j.created))
        err('Independent host owner required', 403);
      if (status === 'queued' && hardDenied(j.agent_id, j.identity_id, j.command)) err('Command denied by policy', 403);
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
      audit(principal.name, 'approval.' + status, id);
    });
    if (status === 'queued') void execute(id);
    return { status };
  }
  return new Map([['/api/approvals', decide]]);
}
module.exports = { createApprovalDecisions };
