'use strict';
const discordApproval = require('../approval/discord');
const { accessReviewer } = require('../approval/owner-inbox');
const { createHash } = require('node:crypto');
function createDiscordBridge({
  db,
  DIR,
  transaction,
  audit,
  one,
  many,
  exec,
  webAuth,
  allowed,
  validJob,
  reviewOwner,
  hardDenied,
  execute,
  err,
  accessRequests,
  destinationBinding
}) {
  function eligibleHuman(id) {
    if (!Number.isSafeInteger(id) || id <= 0) return false;
    const user = webAuth.user(id);
    return !!(
      user &&
      user.kind === 'human' &&
      user.enabled === 1 &&
      user.must_change === 0 &&
      !webAuth.mfaRequired(id)
    );
  }
  function adminId(name) {
    const id = one('SELECT id FROM web_users WHERE username=?', name)?.id;
    return eligibleHuman(id) ? id : null;
  }
  function details(agent) {
    return one(
      'SELECT u.username AS requester,k.name AS key FROM web_keys k JOIN web_users u ON u.id=k.user_id WHERE k.agent_id=?',
      agent
    );
  }
  function exactDetails(d) {
    return (
      !!d && /^[a-z0-9_.-]{1,64}$/.test(d.requester) && /^[A-Za-z0-9_. -]{1,64}$/.test(d.key) && d.key.trim() === d.key
    );
  }
  function inspectLease(id, c) {
    const row = one(
      "SELECT * FROM access_requests WHERE id=? AND status='pending' AND expires>?",
      id.slice(6),
      Date.now()
    );
    const target = row && allowed(row.agent_id, row.identity_id);
    if (!target || target.mode !== 'temporary') return null;
    const owner = c.approvers.find(
      a =>
        eligibleHuman(a.user_id) &&
        accessReviewer({ one, webAuth }, row.agent_id, row.identity_id, row.created) === a.user_id
    );
    if (!owner) return null;
    const d = details(row.agent_id),
      destination = target.username + '@' + target.address + ':' + target.port;
    const binding = createHash('sha256')
      .update(
        JSON.stringify([
          id,
          row.agent_id,
          row.identity_id,
          row.minutes,
          row.purpose,
          row.created,
          row.expires,
          destinationBinding(row.agent_id, target),
          d?.requester,
          d?.key
        ])
      )
      .digest('hex');
    const notice = { id, kind: 'lease', status: 'pending', expires: row.expires, binding, web_only: true };
    if (
      c.dm_approvals &&
      c.lease_approvals === true &&
      c.disclose_destination === true &&
      target.username !== 'root' &&
      adminId(owner.username) === owner.user_id &&
      discord.isLinked(owner.user_id, owner.discord_id) &&
      exactDetails(d) &&
      /^[A-Za-z0-9_.@:/-]{1,100}$/.test(destination)
    ) {
      return {
        ...notice,
        web_only: false,
        minutes: row.minutes,
        purpose: row.purpose,
        target: destination,
        ...d,
        dm_recipient: owner.discord_id,
        approver_id: owner.user_id
      };
    }
    return c.approvers.length === 1 ? notice : null;
  }
  function inspect(id, c) {
    const audience = c?.approvers,
      dm = c?.dm_approvals === true;
    if (!c?.enabled || !Array.isArray(audience) || !audience.length || (!dm && audience.length !== 1)) return null;
    if (id.startsWith('lease:')) return accessRequests ? inspectLease(id, c) : null;
    const job = one("SELECT * FROM jobs WHERE id=? AND status='pending' AND expires>?", id, Date.now());
    const target = job?.request_binding && allowed(job.agent_id, job.identity_id);
    if (!target || !validJob(job, target, false)) return null;
    const owner = audience.find(
      a => eligibleHuman(a.user_id) && reviewOwner(job.agent_id, job.identity_id, a.user_id, job.created)
    );
    if (!owner) return null;
    const notice = {
      id: job.id,
      status: job.status,
      expires: job.expires,
      binding: job.request_binding,
      web_only: true
    };
    // Never expose a truncated/redacted destination as if it were exact. Leave
    // root and standing jobs in the WebUI and keep the opt-in command allowlist.
    const destination = target.username + '@' + target.address + ':' + target.port,
      d = dm ? details(job.agent_id) : null;
    if (
      dm &&
      adminId(owner.username) === owner.user_id &&
      discord.isLinked(owner.user_id, owner.discord_id) &&
      target.mode === 'temporary' &&
      target.username !== 'root' &&
      c.disclose_destination === true &&
      discordApproval.canDiscloseCommand(job.command, c) &&
      exactDetails(d) &&
      /^[A-Za-z0-9_.@:/-]{1,100}$/.test(destination) &&
      !hardDenied(job.agent_id, job.identity_id, job.command)
    ) {
      return {
        ...notice,
        web_only: false,
        command: job.command,
        target: destination,
        ...d,
        dm_recipient: owner.discord_id,
        approver_id: owner.user_id
      };
    }
    return audience.length === 1 ? notice : null;
  }
  let scanKey = null,
    cursor = null,
    leaseCursor = null,
    leaseFirst = false;
  function pendingCommands(c, limit) {
    if (limit <= 0) return [];
    const owners = JSON.stringify(c.approvers.map(a => a.user_id));
    const now = Date.now(),
      selected = [];
    // Bound authorization checks per tick, but advance past rejected rows.
    const rows = many(
      "SELECT j.id,j.created FROM jobs j JOIN identities i ON i.id=j.identity_id JOIN host_ownership o ON o.host_id=i.host_id WHERE o.owner_id IN (SELECT value FROM json_each(?)) AND j.status='pending' AND j.created<=? AND j.expires>? AND NOT EXISTS(SELECT 1 FROM discord_deliveries d WHERE d.job_id=j.id)" +
        (cursor ? ' AND (j.created,j.id)>(?,?)' : '') +
        ' ORDER BY j.created,j.id LIMIT 100',
      owners,
      now - 3000,
      now,
      ...(cursor ? [cursor.created, cursor.id] : [])
    );
    for (let index = 0; index < rows.length; index++) {
      const row = rows[index];
      cursor = row;
      if (inspect(row.id, c)) selected.push({ id: row.id });
      if (selected.length === limit) {
        if (index === rows.length - 1 && rows.length < 100) cursor = null;
        return selected;
      }
    }
    if (rows.length < 100) cursor = null;
    return selected;
  }
  function pendingLeases(c, limit) {
    if (!accessRequests || limit <= 0) return [];
    const owners = JSON.stringify(c.approvers.map(a => a.user_id)),
      now = Date.now(),
      selected = [];
    const rows = many(
      "SELECT r.id,r.created FROM access_requests r JOIN identities i ON i.id=r.identity_id JOIN host_ownership o ON o.host_id=i.host_id WHERE o.owner_id IN (SELECT value FROM json_each(?)) AND r.status='pending' AND r.created<=? AND r.expires>? AND NOT EXISTS(SELECT 1 FROM discord_deliveries d WHERE d.job_id='lease:'||r.id)" +
        (leaseCursor ? ' AND (r.created,r.id)>(?,?)' : '') +
        ' ORDER BY r.created,r.id LIMIT 100',
      owners,
      now - 3000,
      now,
      ...(leaseCursor ? [leaseCursor.created, leaseCursor.id] : [])
    );
    for (let index = 0; index < rows.length; index++) {
      const row = rows[index];
      leaseCursor = row;
      const id = 'lease:' + row.id;
      if (inspect(id, c)) selected.push({ id });
      if (selected.length === limit) {
        if (index === rows.length - 1 && rows.length < 100) leaseCursor = null;
        return selected;
      }
    }
    if (rows.length < 100) leaseCursor = null;
    return selected;
  }
  function pendingJobs(c, capacity = 6) {
    if (!c.enabled || !c.approvers.length || (!c.dm_approvals && c.approvers.length !== 1)) {
      scanKey = null;
      cursor = null;
      leaseCursor = null;
      leaseFirst = false;
      return [];
    }
    const key = JSON.stringify([c.revision, c.approvers.map(a => a.user_id)]);
    if (scanKey !== key) {
      scanKey = key;
      cursor = null;
      leaseCursor = null;
      leaseFirst = false;
    }
    const budget = Math.min(6, Math.max(0, capacity));
    if (!budget) return [];
    if (!accessRequests) return pendingCommands(c, Math.min(3, budget));
    // Allocate capacity before scanning so neither cursor advances past a
    // selected job that was discarded. Alternate the odd slot under pressure.
    const firstLimit = Math.min(3, Math.ceil(budget / 2)),
      first = leaseFirst;
    if (budget % 2) leaseFirst = !leaseFirst;
    if (first) {
      const leases = pendingLeases(c, firstLimit);
      return [...leases, ...pendingCommands(c, Math.min(3, budget - leases.length))];
    }
    const commands = pendingCommands(c, firstLimit);
    return [...commands, ...pendingLeases(c, Math.min(3, budget - commands.length))];
  }
  function decide(record) {
    if (typeof record?.approve !== 'boolean' || !discord.authorizedDecision?.(record))
      err('Use the host owner inbox', 403);
    if (record.job_id.startsWith('lease:')) {
      const live = () => inspect(record.job_id, discord.decisionSettings());
      const matches = j =>
        !!j &&
        !j.web_only &&
        j.binding === record.binding &&
        j.approver_id === record.user_id &&
        j.dm_recipient === record.discord_id &&
        discord.authorizedDecision(record);
      const j = live();
      if (!matches(j)) err('Use the host owner inbox', 403);
      return accessRequests.resolveDiscord(record, j.minutes, () => matches(live()));
    }
    const status = record.approve ? 'queued' : 'denied';
    transaction(() => {
      const c = discord.decisionSettings(),
        job = inspect(record.job_id, c);
      if (
        !job ||
        job.web_only ||
        job.binding !== record.binding ||
        job.approver_id !== record.user_id ||
        job.dm_recipient !== record.discord_id ||
        !discord.authorizedDecision(record)
      )
        err('Use the host owner inbox', 403);
      const changed = exec(
        "UPDATE jobs SET status=?,approval_user=?,approval_source='human_discord' WHERE id=? AND status='pending' AND expires>? AND request_binding=?",
        status,
        record.user_id,
        record.job_id,
        Date.now(),
        record.binding
      );
      if (changed.changes !== 1) err('Pending request not found or expired', 409);
      if (record.approve)
        exec(
          'INSERT INTO discord_decisions(job_id,revision,user_id,discord_id,channel_id,binding) VALUES(?,?,?,?,?,?)',
          record.job_id,
          record.revision,
          record.user_id,
          record.discord_id,
          record.channel_id,
          record.binding
        );
      audit('user:' + record.user_id, 'approval.discord.' + status, record.job_id);
    });
    if (record.approve) void execute(record.job_id);
    return { status };
  }
  const discord = discordApproval.install({
    db,
    dir: DIR,
    audit,
    ownerScoped: true,
    pendingJobs,
    adminId,
    linkedActor: id => webAuth.user(id)?.mfa_enabled === true,
    inspect,
    decide
  });
  return discord;
}
module.exports = { createDiscordBridge };
