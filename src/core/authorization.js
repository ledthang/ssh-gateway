'use strict';
const { createHash } = require('node:crypto');
function digest(fields) {
  return createHash('sha256').update(JSON.stringify(fields)).digest('hex');
}
// SQL aliases are shared with the inbox projection. Service accounts cannot
// authenticate as humans; their recorded key issuer may be the host owner.
// Human recipients still require separation from both recipient and issuer.
const commandReviewerPrincipal =
  "k.user_id<>o.owner_id AND (u.kind='service' OR (u.kind='human' AND p.issuer_id<>o.owner_id))";
function createAuthorization({ one, webAuth, num, canConnect, retention }) {
  function sshTarget(identity) {
    if (retention?.failed() || (canConnect && !canConnect(identity))) return null;
    return one(
      'SELECT i.id,i.username,i.key_path,h.id host_id,h.name host_name,h.address,h.port FROM identities i ' +
        'JOIN hosts h ON h.id=i.host_id WHERE i.id=? AND i.enabled=1 AND h.enabled=1',
      identity
    );
  }
  // The only human authorization path to an SSH identity (terminal, files and console).
  function humanAccess(actor, identity, permission = 'ssh:connect') {
    try {
      return (
        (webAuth.stillActive(actor) && webAuth.canIdentity(actor, identity, permission) && sshTarget(identity)) || null
      );
    } catch {
      return null;
    }
  }
  function target(agent, identity) {
    return one(
      "SELECT i.id,i.host_id,i.username,i.key_path,i.enabled ie,h.address,h.port,h.enabled he,COALESCE(g.enabled,1) ge,COALESCE(g.mode,'temporary') mode FROM identities i JOIN hosts h ON h.id=i.host_id LEFT JOIN grants g ON g.identity_id=i.id AND g.agent_id=? WHERE i.id=?",
      agent,
      identity
    );
  }
  // Use the same live credential check for request admission and the job lifecycle.
  function activeAgent(by, value) {
    const column = by === 'hash' ? 'k.hash' : 'a.id';
    const principal = one(
      `SELECT a.id,a.name,k.user_id,k.id AS key_id FROM agents a
  JOIN web_keys k ON k.agent_id=a.id
  JOIN web_users u ON u.id=k.user_id
  WHERE ${column}=? AND a.enabled=1 AND
   (k.revoked=0 AND k.expires>? AND u.enabled=1 AND u.must_change=0
    AND u.role IN ('admin','operator')
    AND EXISTS (SELECT 1 FROM json_each(CASE WHEN json_valid(k.scopes) THEN k.scopes ELSE '[]' END)
     WHERE key IS NOT NULL AND typeof(key)='integer' AND value='mcp:call'))`,
      value,
      Date.now()
    );
    return principal && !webAuth.mfaRequired(principal.user_id) ? principal : null;
  }
  function allowed(a, i) {
    const principal = activeAgent('id', a);
    const t = principal && webAuth.hasIdentityPermission(principal.user_id, i, 'mcp:call') && target(a, i);
    // Legacy executors see standing as disabled (enabled=0), including after rollback.
    return t &&
      t.ie === 1 &&
      t.he === 1 &&
      (!canConnect || canConnect(i)) &&
      ((t.mode === 'temporary' && t.ge === 1) || (t.mode === 'standing' && t.ge === 0 && t.username !== 'root'))
      ? t
      : null;
  }
  function humanAdmin(actor) {
    const match = typeof actor === 'string' && /^user:([1-9][0-9]*)$/.exec(actor);
    return (
      match &&
      !webAuth.mfaRequired(Number(match[1])) &&
      one(
        "SELECT id FROM web_users WHERE id=? AND kind='human' AND role='admin' AND enabled=1 AND must_change=0",
        num(Number(match[1]))
      )?.id
    );
  }
  function reviewOwner(a, i, id, created) {
    if (!Number.isSafeInteger(id) || id <= 0 || webAuth.mfaRequired(id)) return false;
    return !!one(
      `SELECT 1 FROM identities i JOIN hosts h ON h.id=i.host_id
  JOIN host_ownership o ON o.host_id=h.id JOIN web_users owner ON owner.id=o.owner_id
  JOIN web_keys k ON k.agent_id=? JOIN web_users u ON u.id=k.user_id
  JOIN review_key_issuers p ON p.key_id=k.id AND p.agent_id=k.agent_id AND p.recipient_id=k.user_id
  JOIN web_users issuer ON issuer.id=p.issuer_id AND issuer.kind='human'
  WHERE i.id=? AND o.owner_id=? AND o.assigned_at<=? AND h.suspended=0
   AND i.archived=0 AND h.archived=0 AND i.enabled=1 AND h.enabled=1
   AND owner.kind='human' AND owner.enabled=1 AND owner.must_change=0
   AND ${commandReviewerPrincipal}
   AND NOT EXISTS(SELECT 1 FROM web_keys other WHERE other.agent_id=k.agent_id AND other.id<>k.id)`,
      a,
      i,
      id,
      created
    );
  }
  function destinationBinding(a, t) {
    const key = one('SELECT id,user_id FROM web_keys WHERE agent_id=?', a);
    const owner = one('SELECT owner_id,assigned_at FROM host_ownership WHERE host_id=?', t.host_id);
    return digest([
      a,
      key?.id,
      key?.user_id,
      t.host_id,
      owner?.owner_id,
      owner?.assigned_at,
      t.id,
      t.username,
      t.address,
      t.port,
      t.key_path,
      t.mode
    ]);
  }
  function requestBinding(j, t) {
    return digest([
      destinationBinding(j.agent_id, t),
      j.id,
      j.identity_id,
      j.command,
      j.lease_id,
      j.created,
      j.expires
    ]);
  }
  function validJob(j, t, requireApproval = true) {
    if (!t || t.mode !== j.access_mode || j.result_revoked) return false;
    if (j.request_binding != null && j.request_binding !== requestBinding(j, t)) return false;
    if (
      requireApproval &&
      j.approval_user != null &&
      (!j.request_binding || !reviewOwner(j.agent_id, j.identity_id, j.approval_user, j.created))
    )
      return false;
    if (requireApproval && j.approval_until != null && j.approval_until <= Date.now()) return false;
    if (t.mode === 'temporary') return leaseValid(j.lease_id, j.agent_id, j.identity_id);
    return (
      t.mode === 'standing' &&
      j.lease_id === null &&
      (!requireApproval || (j.approval_user != null && j.approval_user === j.standing_approver))
    );
  }
  function activeLease(a, i) {
    return one(
      'SELECT id,expires FROM leases WHERE agent_id=? AND identity_id=? AND revoked=0 AND expires>? ORDER BY expires DESC LIMIT 1',
      a,
      i,
      Date.now()
    );
  }
  function leased(a, i) {
    return !!activeLease(a, i);
  }
  function leaseValid(id, a, i) {
    return !!one(
      'SELECT id FROM leases WHERE id=? AND agent_id=? AND identity_id=? AND revoked=0 AND expires>?',
      id,
      a,
      i,
      Date.now()
    );
  }

  return {
    sshTarget,
    humanAccess,
    target,
    activeAgent,
    allowed,
    humanAdmin,
    reviewOwner,
    destinationBinding,
    requestBinding,
    validJob,
    activeLease,
    leased,
    leaseValid
  };
}
module.exports = { createAuthorization, commandReviewerPrincipal };
