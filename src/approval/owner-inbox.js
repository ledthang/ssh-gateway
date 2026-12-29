'use strict';
const { commandReviewerPrincipal } = require('../core/authorization');

const commandEligible = ` JOIN identities i ON i.id=r.identity_id AND i.enabled=1 AND i.archived=0
  JOIN hosts h ON h.id=i.host_id AND h.enabled=1 AND h.archived=0 AND h.suspended=0
  JOIN host_ownership o ON o.host_id=h.id AND o.owner_id=? AND o.assigned_at<=r.created
  JOIN web_keys k ON k.agent_id=r.agent_id
  JOIN review_key_issuers p ON p.key_id=k.id AND p.agent_id=k.agent_id
   AND p.recipient_id=k.user_id
  JOIN web_users issuer ON issuer.id=p.issuer_id AND issuer.kind='human'
  JOIN web_users u ON u.id=k.user_id
  WHERE r.status='pending' AND r.expires>?
   AND ${commandReviewerPrincipal}
   AND NOT EXISTS(SELECT 1 FROM web_keys other WHERE other.agent_id=k.agent_id AND other.id<>k.id) `;

// A human host owner may grant a bounded temporary lease to an already
// assigned identity, including a key they own or issued. Command approvals
// are a separate decision and use the stricter predicate above.
const accessRoute = ` JOIN identities i ON i.id=r.identity_id AND i.enabled=1 AND i.archived=0
  JOIN hosts h ON h.id=i.host_id AND h.enabled=1 AND h.archived=0 AND h.suspended=0
  JOIN host_ownership o ON o.host_id=h.id AND o.assigned_at<=r.created
  JOIN web_users owner ON owner.id=o.owner_id AND owner.kind='human' AND owner.enabled=1 AND owner.must_change=0
  JOIN web_keys k ON k.agent_id=r.agent_id
  JOIN web_users u ON u.id=k.user_id `;
const uniqueKey = ' NOT EXISTS(SELECT 1 FROM web_keys other WHERE other.agent_id=k.agent_id AND other.id<>k.id)';
const accessEligible = accessRoute + " WHERE o.owner_id=? AND r.status='pending' AND r.expires>? AND " + uniqueKey;
function accessReviewer({ one, webAuth }, agent, identity, created) {
  const owner = one(
    'SELECT o.owner_id FROM (SELECT ? AS agent_id,? AS identity_id,? AS created) r' +
      accessRoute +
      ' WHERE ' +
      uniqueKey,
    agent,
    identity,
    created
  )?.owner_id;
  return Number.isSafeInteger(owner) && owner > 0 && !webAuth.mfaRequired(owner) ? owner : null;
}
function canResolveAccess({ one, webAuth }, actor, id) {
  return (
    webAuth.liveHuman(actor) &&
    !!one('SELECT 1 FROM access_requests r' + accessEligible + ' AND r.id=?', actor.id, Date.now(), id)
  );
}

const SCAN_LIMIT = 200,
  PAGE_LIMIT = 50;
function invalidCursor() {
  throw Object.assign(Error('Invalid owner inbox cursor'), { status: 400 });
}
function decodeCursor(value, owner) {
  if (value === null || value === undefined) return [null, null];
  if (typeof value !== 'string' || value.length > 1024 || !/^[A-Za-z0-9_-]+$/.test(value)) invalidCursor();
  let parsed;
  try {
    parsed = JSON.parse(Buffer.from(value, 'base64url').toString('utf8'));
  } catch {
    invalidCursor();
  }
  if (!Array.isArray(parsed) || parsed.length !== 3 || parsed[0] !== owner) invalidCursor();
  const parts = parsed.slice(1);
  for (const part of parts) {
    if (part === null || part === false) continue;
    if (
      !Array.isArray(part) ||
      part.length !== 2 ||
      !Number.isSafeInteger(part[0]) ||
      part[0] < 0 ||
      typeof part[1] !== 'string' ||
      !part[1].length ||
      part[1].length > 80
    )
      invalidCursor();
  }
  return parts;
}
// Read-only projection. A listed request is never authority to decide or execute.
// Each stream advances by the last examined row, including ineligible rows.
// The fixed scan budget is independent of the number of actionable results.
function ownerInbox(
  { many, webAuth, allowed, validJob, describeApproval, approvalReuseOptions },
  actor,
  { cursor = null, legacy = false } = {}
) {
  if (!webAuth.liveHuman(actor)) throw Object.assign(Error('Live human session required'), { status: 403 });
  const now = Date.now(),
    positions = decodeCursor(cursor, actor.id);
  const fields =
    'r.id,r.agent_id,r.identity_id,r.created,r.expires,h.name AS host,i.username AS account,u.username AS requester';
  function summary(r) {
    return {
      id: r.id,
      host: r.host,
      account: r.account,
      requester: r.requester,
      created: r.created,
      expires: r.expires
    };
  }
  function page(sql, position, project) {
    if (position === false) return { rows: [], next: false };
    const after = position ? ' AND (r.created,r.id)>(?,?)' : '';
    const raw = many(
      sql + after + ' ORDER BY r.created,r.id LIMIT ' + (legacy ? SCAN_LIMIT : SCAN_LIMIT + 1),
      actor.id,
      now,
      ...(position || [])
    );
    const rows = [];
    let examined = 0,
      last = position;
    for (const r of raw.slice(0, SCAN_LIMIT)) {
      examined++;
      last = [r.created, r.id];
      const item = project(r);
      if (item) rows.push(item);
      if (rows.length === (legacy ? SCAN_LIMIT : PAGE_LIMIT)) break;
    }
    return { rows, next: !legacy && examined < raw.length ? last : false };
  }
  const commands = page(
    'SELECT ' +
      fields +
      ',r.status,r.access_mode,r.lease_id,r.result_revoked,r.command,r.request_binding,h.address,h.port,k.name AS key_name FROM jobs r' +
      commandEligible +
      ' AND r.result_revoked=0',
    positions[0],
    r => {
      const target = allowed(r.agent_id, r.identity_id);
      if (!r.request_binding || !validJob(r, target, false)) return null;
      return {
        ...summary(r),
        command: r.command,
        address: r.address,
        port: r.port,
        key: r.key_name,
        mode: r.access_mode,
        approval_phase: describeApproval(r).phase,
        reuse_options: approvalReuseOptions(r, target, now)
      };
    }
  );
  const access = page(
    'SELECT ' +
      fields +
      ',r.minutes,r.purpose,k.name AS key_name,h.address,h.port FROM access_requests r' +
      accessEligible,
    positions[1],
    r => {
      if (allowed(r.agent_id, r.identity_id)?.mode !== 'temporary') return null;
      return {
        ...summary(r),
        minutes: r.minutes,
        purpose: r.purpose,
        key: r.key_name,
        address: r.address,
        port: r.port
      };
    }
  );
  const result = { commands: commands.rows, access_requests: access.rows };
  if (commands.next !== false || access.next !== false)
    result.next_cursor = Buffer.from(JSON.stringify([actor.id, commands.next, access.next])).toString('base64url');
  return result;
}
module.exports = { ownerInbox, canResolveAccess, accessReviewer };
