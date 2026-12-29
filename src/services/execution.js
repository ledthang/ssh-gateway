'use strict';
const { performance } = require('node:perf_hooks');
const approval = require('../approval/policy');
const { diagnosticLeaves } = require('../approval/analyzer');
const { runCommand } = require('../ssh/command');
const { createOutput, boundedAppend } = require('../ssh/output');
const { storageError } = require('../http/control');
function createExecution({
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
  DIR,
  webAuth,
  reviewer,
  accessRequests,
  retention,
  getDiscord,
  target,
  activeAgent,
  allowed,
  reviewOwner,
  destinationBinding,
  requestBinding,
  validJob,
  activeLease,
  leaseValid
}) {
  const running = new Map(),
    tasks = new Set();
  let stopping = false;
  function track(task) {
    tasks.add(task);
    task.then(
      () => tasks.delete(task),
      () => tasks.delete(task)
    );
    return task;
  }
  function terminate(jobId, reason) {
    const p = running.get(jobId);
    if (!p) return;
    p.reason = reason;
    // Kill the local POSIX process group. Does NOT guarantee remote descendants exit.
    try {
      process.kill(-p.child.pid, 'SIGKILL');
    } catch (e) {
      if (e.code !== 'ESRCH')
        try {
          p.child.kill('SIGKILL');
        } catch {}
    }
  }
  function clearStanding(a, i) {
    // Used for credential/scope changes. Explicit re-enrollment is required.
    if (a !== null) exec("UPDATE grants SET enabled=0,mode='denied' WHERE agent_id=? AND mode='standing'", a);
    if (i !== null) exec("UPDATE grants SET enabled=0,mode='denied' WHERE identity_id=? AND mode='standing'", i);
  }
  function revoke(a = null, i = null) {
    // The agent+identity intersection is critical: revoking one grant must
    // never revoke other grants owned by that agent or using that SSH identity.
    let where = '',
      args = [];
    if (a !== null && i !== null) {
      where = 'agent_id=? AND identity_id=?';
      args = [a, i];
    } else if (a !== null) {
      where = 'agent_id=?';
      args = [a];
    } else if (i !== null) {
      where = 'identity_id=?';
      args = [i];
    } else return;
    accessRequests.revoke(a, i);
    exec('UPDATE leases SET revoked=1 WHERE ' + where, ...args);
    exec('DELETE FROM command_grants WHERE ' + where, ...args);
    exec('UPDATE jobs SET result_revoked=1 WHERE ' + where, ...args);
    exec("UPDATE jobs SET status='denied' WHERE " + where + " AND status IN ('pending','queued')", ...args);
    for (const [jobId, p] of running) {
      if ((a === null || p.a === a) && (i === null || p.i === i)) terminate(jobId, 'revoked');
    }
  }
  // Losing the shared account grant immediately invalidates execution state
  // for that account's keys, without affecting unrelated accounts or identities.
  function revokeLostAccountAccess(uid, identity) {
    const keys = many('SELECT agent_id FROM web_keys WHERE user_id=? AND agent_id IS NOT NULL', uid);
    const ids = identity === null ? many('SELECT id FROM identities').map(i => i.id) : [identity];
    for (const key of keys)
      for (const id of ids)
        if (!webAuth.hasIdentityPermission(uid, id, 'mcp:call')) {
          exec(
            "UPDATE grants SET enabled=0,mode='denied' WHERE agent_id=? AND identity_id=? AND mode='standing'",
            key.agent_id,
            id
          );
          exec('UPDATE jobs SET result_revoked=1 WHERE agent_id=? AND identity_id=?', key.agent_id, id);
          revoke(key.agent_id, id);
        }
  }
  function executionPolicies() {
    const pairs = many(`SELECT DISTINCT k.agent_id,p.identity_id,k.user_id
 FROM web_keys k JOIN web_permissions p ON
 (p.subject_type='user' AND p.subject_id=k.user_id) OR
 (p.subject_type='group' AND EXISTS(SELECT 1 FROM web_members m WHERE m.group_id=p.subject_id AND m.user_id=k.user_id))
 WHERE k.agent_id IS NOT NULL AND k.revoked=0`);
    return pairs
      .filter(p => webAuth.hasIdentityPermission(p.user_id, p.identity_id, 'mcp:call'))
      .map(p => {
        const t = target(p.agent_id, p.identity_id);
        return {
          ...p,
          enabled: t?.ge ?? 0,
          mode: t?.mode ?? 'denied',
          approval_mode: manualApproval(p.agent_id, p.identity_id) ? 'manual' : 'standard',
          effective_mode: allowed(p.agent_id, p.identity_id)?.mode ?? 'denied'
        };
      });
  }
  function revokeLease(id) {
    const lease = one('SELECT * FROM leases WHERE id=?', id);
    if (!lease) return false;
    exec('UPDATE leases SET revoked=1 WHERE id=?', id);
    exec('DELETE FROM command_grants WHERE lease_id=?', id);
    exec('UPDATE jobs SET result_revoked=1 WHERE lease_id=?', id);
    exec("UPDATE jobs SET status='denied' WHERE lease_id=? AND status IN ('pending','queued')", id);
    for (const [jobId, p] of running) if (p.leaseId === id) terminate(jobId, 'revoked');
    return true;
  }
  // Expiring leases terminate ongoing local SSH sessions on a bounded schedule.
  // SSH hands this string to the user's shell. Only explicit, bounded read-only
  // forms are automatically approved; exact deny rules are not a shell sandbox.
  // Invisible, bidi and look-alike space characters can make an approver read a different command than the one
  // executed; shells do not split arguments on non-ASCII spaces.
  function invalidCommand(command) {
    return /[\p{Cc}\p{Cf}\p{Cs}\p{Zl}\p{Zp}\p{Default_Ignorable_Code_Point}\u2800]|(?! )\p{Zs}/u.test(command);
  }
  function hardDenied(agent, identity, command) {
    return (
      invalidCommand(command) ||
      !!one(
        'SELECT 1 FROM command_denials WHERE agent_id=? AND identity_id=? AND command_hash=?',
        agent,
        identity,
        hash(command)
      )
    );
  }
  function manualApproval(agent, identity) {
    return !!one('SELECT 1 FROM manual_command_approval WHERE agent_id=? AND identity_id=?', agent, identity);
  }
  // Independent of shadow observations: only an explicitly opted-in target.
  // Recheck exact leaf denials as well as the full command's existing denial.
  function compoundDiagnostic(command, agent, identity, t) {
    if (
      !command.includes('&&') ||
      !t ||
      t.mode !== 'temporary' ||
      !t.username ||
      t.username === 'root' ||
      process.env.COMPOUND_POSIX_DIAGNOSTICS !== JSON.stringify([identity, t.username, t.address, t.port]) ||
      process.env.COMPOUND_SHADOW_SHELL
    )
      return null;
    const leaves = diagnosticLeaves(command);
    if (!leaves || !leaves.every(leaf => classify(leaf, t.username) === 'allow')) return null;
    return leaves.some(leaf => hardDenied(agent, identity, leaf)) ? 'deny' : 'allow';
  }
  function classify(command, user) {
    if (invalidCommand(command)) return 'deny';
    if (user === 'root') return 'review';
    if (
      [
        'uptime',
        'free -h',
        'df -h',
        'hostname',
        'id',
        'date',
        'whoami',
        'pwd',
        'uname',
        'uname -a',
        'uname -s',
        'uname -r',
        'uname -m',
        'uname -sr',
        'free -m',
        'df -h /',
        'nproc',
        'getconf LONG_BIT'
      ].includes(command)
    )
      return 'allow';
    if (/^systemctl is-active [A-Za-z0-9][A-Za-z0-9_.@-]{0,63}$/.test(command)) return 'allow';
    return 'review';
  }

  // AI can only classify a deterministic subset of read-only commands for non-root users.
  // Anything else needs human review. A model response is never an authorization grant.
  function aiCandidate(command, user) {
    return !!approval.candidateShape(command, user);
  }
  function reviewBinding(j, t) {
    const principal = activeAgent('id', j.agent_id);
    if (!principal || !t) return null;
    return hash(
      JSON.stringify([
        j.id,
        j.agent_id,
        principal.user_id,
        j.identity_id,
        j.command,
        j.lease_id,
        j.access_mode,
        j.created,
        j.expires,
        t.username,
        t.address,
        t.port,
        t.key_path
      ])
    );
  }
  const activeReviews = new Map();
  const approvalSources = new Set(['built_in', 'remembered', 'ai_reviewer', 'human_webui', 'human_discord']);
  function approvalReuseOptions(job, target, now = Date.now()) {
    if (
      job.access_mode !== 'temporary' ||
      !target ||
      target.username === 'root' ||
      manualApproval(job.agent_id, job.identity_id) ||
      hardDenied(job.agent_id, job.identity_id, job.command)
    )
      return null;
    const lease = one(
      'SELECT expires FROM leases WHERE id=? AND agent_id=? AND identity_id=? AND revoked=0 AND expires>?',
      job.lease_id,
      job.agent_id,
      job.identity_id,
      now
    );
    return lease ? { fifteen_minutes: Math.min(now + 15 * 60000, lease.expires), lease_end: lease.expires } : null;
  }
  function describeApproval(job) {
    if (
      retention.failed() ||
      job.result_revoked ||
      job.status === 'revoked' ||
      !validJob(job, allowed(job.agent_id, job.identity_id), job.status !== 'pending')
    )
      return { phase: 'unavailable', source: null, reason: 'access_unavailable' };
    if (job.status === 'expired' || (job.status === 'pending' && job.expires <= Date.now()))
      return { phase: 'closed', source: null, reason: 'expired' };
    if (job.status === 'pending') {
      const config = activeReviews.get(job.id);
      if (config && reviewer.unchanged(config))
        return { phase: 'reviewer_in_progress', source: null, reason: 'reviewer_processing' };
      const review = one('SELECT reason FROM command_reviews WHERE job_id=?', job.id);
      const reason = !review
        ? 'owner_required'
        : review.reason === 'provider_unavailable'
          ? 'reviewer_unavailable'
          : review.reason === 'provider_busy'
            ? 'reviewer_busy'
            : review.reason === 'policy_changed'
              ? 'reviewer_decision_stale'
              : 'reviewer_referred';
      return { phase: 'waiting_for_owner', source: null, reason };
    }
    const known = approvalSources.has(job.approval_source);
    return {
      phase: 'closed',
      source: known ? job.approval_source : 'unknown',
      reason: known ? 'decision_recorded' : 'no_recorded_decision'
    };
  }
  // Separate from reviewJob so a shadow observation cannot queue a job.
  async function observeCompound(id) {
    try {
      const config = reviewer.settings();
      if (!config.enabled || config.protocol !== 'systemone' || config.review_mode !== 'shadow') return;
      const snapshot = () => {
        if (stopping || retention.failed() || !reviewer.unchanged(config)) return null;
        const j = one("SELECT * FROM jobs WHERE id=? AND status='pending' AND expires>?", id, Date.now());
        if (
          !j ||
          j.access_mode !== 'temporary' ||
          manualApproval(j.agent_id, j.identity_id) ||
          hardDenied(j.agent_id, j.identity_id, j.command)
        )
          return null;
        const t = allowed(j.agent_id, j.identity_id);
        if (!t || t.username === 'root' || t.mode !== 'temporary' || !validJob(j, t)) return null;
        const binding = reviewBinding(j, t);
        return binding ? { command: j.command, binding } : null;
      };
      const initial = snapshot();
      if (!initial) return;
      const current = () => snapshot()?.binding === initial.binding;
      const query = (shape, onBusy) =>
        reviewer.query(
          config,
          [
            { role: 'system', content: approval.prompt },
            { role: 'user', content: JSON.stringify({ operation: shape }) }
          ],
          { onBusy }
        );
      const metrics = await require('../approval/compound-shadow').measure(initial.command, 'posix-sh', query, current);
      if (current())
        audit(
          'ai-reviewer',
          'approval.compound_shadow',
          JSON.stringify({ job: id, settings: config.revision, ...metrics })
        );
    } catch (error) {
      if (storageError(error)) retention.fault();
    }
  }
  function aiReview(id) {
    return stopping ? Promise.resolve() : track(reviewJob(id));
  }
  async function reviewJob(id) {
    try {
      const config = reviewer.settings();
      if (!config.enabled) return;
      const j = one("SELECT * FROM jobs WHERE id=? AND status='pending' AND expires>?", id, Date.now());
      if (!j) return;
      const t = allowed(j.agent_id, j.identity_id);
      if (
        j.access_mode !== 'temporary' ||
        !validJob(j, t) ||
        hardDenied(j.agent_id, j.identity_id, j.command) ||
        manualApproval(j.agent_id, j.identity_id)
      )
        return;
      const shape = approval.candidateShape(j.command, t.username),
        binding = reviewBinding(j, t);
      if (!shape || !binding) return;
      activeReviews.set(id, config);
      const reviewStarted = performance.now();
      let busy = false;
      const verdict = await reviewer.query(
        config,
        [
          { role: 'system', content: approval.prompt },
          { role: 'user', content: JSON.stringify({ operation: shape }) }
        ],
        {
          onBusy: () => {
            busy = true;
          }
        }
      );
      const latency = Math.max(0, Math.round(performance.now() - reviewStarted));
      if (stopping) return;
      // Compare exact immutable job/principal/destination snapshot and live policy.
      const queued = transaction(() => {
        const live = one("SELECT * FROM jobs WHERE id=? AND status='pending' AND expires>?", id, Date.now());
        if (!live) return false;
        const current = allowed(live.agent_id, live.identity_id);
        if (
          !reviewer.unchanged(config) ||
          live.access_mode !== 'temporary' ||
          !validJob(live, current) ||
          hardDenied(live.agent_id, live.identity_id, live.command) ||
          manualApproval(live.agent_id, live.identity_id) ||
          !aiCandidate(live.command, current.username) ||
          reviewBinding(live, current) !== binding
        )
          return false;
        const wouldApprove = approval.autoAllow(verdict, config.protocol),
          auto = config.review_mode === 'enforce' && wouldApprove;
        const reason = busy ? 'provider_busy' : (verdict?.reason ?? 'provider_unavailable');
        const revision = approval.revisionFor(config.protocol);
        exec(
          'INSERT INTO command_reviews(job_id,policy_revision,settings_revision,binding,classification,risk_score,reason,auto_approved) VALUES(?,?,?,?,?,?,?,?)',
          id,
          revision,
          config.revision,
          binding,
          verdict?.classification ?? 'unknown',
          verdict?.risk_score ?? null,
          reason,
          auto ? 1 : 0
        );
        audit('ai-reviewer', auto ? 'approval.allow' : 'approval.review', id);
        audit(
          'ai-reviewer',
          'approval.classifier',
          JSON.stringify({
            job: id,
            policy: revision,
            settings: config.revision,
            protocol: config.protocol,
            mode: config.review_mode,
            model: config.model,
            classification: verdict?.classification ?? 'unknown',
            score: verdict?.risk_score ?? null,
            reason,
            would_approve: wouldApprove,
            latency_ms: latency,
            ...(config.protocol === 'systemone' && verdict?.signals ? { signals: verdict.signals } : {})
          })
        );
        if (!auto) return false;
        return (
          exec("UPDATE jobs SET status='queued',approval_source='ai_reviewer' WHERE id=? AND status='pending'", id)
            .changes === 1
        );
      });
      if (queued) void execute(id);
    } catch (error) {
      if (storageError(error)) retention.fault();
    } finally {
      activeReviews.delete(id);
    }
  }

  function request(a, i, cmd, clientRequestId) {
    if (stopping) err('Gateway is shutting down', 503);
    i = num(i);
    // Validate without normalizing: the stored command, rule and SSH invocation
    // must all use exactly the same bytes.
    str(cmd, 4096);
    let requestKey = null,
      requestId = null,
      intent = null;
    if (clientRequestId !== undefined) {
      if (typeof clientRequestId !== 'string' || !/^[A-Za-z0-9_-]{1,80}$/.test(clientRequestId))
        err('Invalid request_id');
      const principal = activeAgent('id', a);
      if (!principal || !Number.isSafeInteger(principal.key_id)) err('Active MCP credential required', 403);
      requestKey = principal.key_id;
      requestId = hash(clientRequestId);
      intent = hash(JSON.stringify([i, cmd]));
      // Recover an admission receipt only, never renewed authority or output.
      const prior = one(
        'SELECT id,status,client_request_intent FROM jobs WHERE agent_id=? AND client_request_key=? AND client_request_id=?',
        a,
        requestKey,
        requestId
      );
      if (prior) {
        if (prior.client_request_intent !== intent)
          err('request_id already used for a different command or identity', 409);
        return { job_id: prior.id, status: prior.status === 'pending' ? 'pending_approval' : prior.status };
      }
    }
    retention.admit();
    const t = allowed(a, i),
      lease = t?.mode === 'temporary' ? activeLease(a, i) : null;
    if (!t || (t.mode === 'temporary' && !lease)) err('Permission or active lease required', 403);
    if (hardDenied(a, i, cmd)) err('Command denied by policy', 403);
    const compound = compoundDiagnostic(cmd, a, i, t);
    if (compound === 'deny') err('Command denied by policy', 403);
    const manual = t.mode === 'standing' || manualApproval(a, i);
    const cached =
      !manual &&
      t.username !== 'root' &&
      one(
        'SELECT g.expires,g.approval_user,g.destination_binding FROM command_grants g JOIN leases l ON l.id=g.lease_id WHERE g.agent_id=? AND g.identity_id=? AND g.lease_id=? AND g.command_hash=? AND g.expires>? AND l.revoked=0 AND l.expires>? AND l.agent_id=? AND l.identity_id=? LIMIT 1',
        a,
        i,
        lease.id,
        hash(cmd),
        Date.now(),
        Date.now(),
        a,
        i
      );
    const recent = one(
      "SELECT COUNT(*) AS n FROM audit WHERE actor=? AND action='command.request' AND ts>?",
      'agent:' + a,
      Date.now() - 60000
    ).n;
    if (recent >= 60) err('Agent rate limit exceeded', 429);
    const outstanding = one(
      "SELECT COUNT(*) AS n FROM jobs WHERE agent_id=? AND status IN ('pending','queued','running','cancelling')",
      a
    ).n;
    if (outstanding >= 50) err('Too many outstanding requests for this agent', 429);
    if (one("SELECT COUNT(*) n FROM jobs WHERE status IN ('pending','queued','running','cancelling')").n >= 500)
      err('Gateway outstanding command limit reached', 429);
    if (one("SELECT COUNT(*) n FROM audit WHERE action='command.request' AND ts>?", Date.now() - 60000).n >= 300)
      err('Gateway command rate limit reached', 429);
    const reusable =
      cached &&
      cached.destination_binding === destinationBinding(a, t) &&
      reviewOwner(a, i, cached.approval_user, Date.now())
        ? cached
        : null;
    const source = manual
      ? null
      : reusable
        ? 'remembered'
        : classify(cmd, t.username) === 'allow' || compound === 'allow'
          ? 'built_in'
          : null;
    const id = uuid(),
      status = source ? 'queued' : 'pending';
    transaction(() => {
      exec(
        'INSERT INTO jobs(id,agent_id,identity_id,command,status,created,expires,lease_id,access_mode,approval_user,approval_until,approval_source,client_request_key,client_request_id,client_request_intent) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)',
        id,
        a,
        i,
        cmd,
        status,
        Date.now(),
        Date.now() + 900000,
        lease?.id ?? null,
        t.mode,
        reusable?.approval_user ?? null,
        reusable?.expires ?? null,
        source,
        requestKey,
        requestId,
        intent
      );
      const createdJob = one('SELECT * FROM jobs WHERE id=?', id);
      exec('UPDATE jobs SET request_binding=? WHERE id=?', requestBinding(createdJob, t), id);
      audit('agent:' + a, 'command.request', id);
    });
    if (status === 'queued') void execute(id);
    else if (!manual && aiCandidate(cmd, t.username)) void aiReview(id);
    else if (!manual && t.username !== 'root' && process.env.COMPOUND_SHADOW_SHELL === 'posix-sh' && cmd.includes('&&'))
      void track(observeCompound(id));
    return { job_id: id, status: status === 'pending' ? 'pending_approval' : status };
  }
  function execute(id) {
    return stopping || retention.failed()
      ? Promise.resolve()
      : track(
          executeJob(id).catch(() => {
            retention.fault();
            terminate(id, 'revoked');
          })
        );
  }
  async function executeJob(id) {
    if (running.size >= 4) return;
    const j = one('SELECT * FROM jobs WHERE id=?', id);
    if (!j || j.status !== 'queued') return;
    const t = allowed(j.agent_id, j.identity_id);
    if (!validJob(j, t)) {
      exec("UPDATE jobs SET status='denied',result_revoked=1 WHERE id=?", id);
      return;
    }
    if (hardDenied(j.agent_id, j.identity_id, j.command)) {
      exec("UPDATE jobs SET status='denied' WHERE id=?", id);
      return;
    }
    if (j.expires <= Date.now()) {
      exec("UPDATE jobs SET status='expired' WHERE id=?", id);
      return;
    }
    const compound = compoundDiagnostic(j.command, j.agent_id, j.identity_id, t);
    if (
      compound === 'deny' ||
      (j.approval_source === 'built_in' &&
        j.command.includes('&&') &&
        (j.access_mode !== 'temporary' ||
          manualApproval(j.agent_id, j.identity_id) ||
          compound !== 'allow' ||
          !j.request_binding ||
          j.request_binding !== requestBinding(j, t)))
    ) {
      exec("UPDATE jobs SET status='denied',result_revoked=1 WHERE id=?", id);
      return;
    }
    const external = one('SELECT * FROM discord_decisions WHERE job_id=?', id);
    if (
      (external || j.approval_source === 'human_discord') &&
      (!external ||
        j.approval_source !== 'human_discord' ||
        external.binding !== j.request_binding ||
        external.user_id !== j.approval_user ||
        !getDiscord?.()?.consumeDecision(external))
    ) {
      transaction(() => {
        exec(
          "UPDATE jobs SET status='pending',standing_approver=NULL,approval_user=NULL,approval_source=NULL WHERE id=?",
          id
        );
        exec('DELETE FROM discord_decisions WHERE job_id=?', id);
        audit('system', 'approval.discord.stale', id);
      });
      return;
    }
    const review = one('SELECT * FROM command_reviews WHERE job_id=? AND auto_approved=1', id);
    if (review) {
      const config = reviewer.settings();
      if (
        !config.enabled ||
        config.review_mode !== 'enforce' ||
        review.settings_revision !== config.revision ||
        review.policy_revision !== approval.revisionFor(config.protocol) ||
        review.binding !== reviewBinding(j, t) ||
        manualApproval(j.agent_id, j.identity_id) ||
        !aiCandidate(j.command, t.username)
      ) {
        transaction(() => {
          exec("UPDATE jobs SET status='pending',approval_source=NULL WHERE id=?", id);
          exec("UPDATE command_reviews SET auto_approved=0,reason='policy_changed' WHERE job_id=?", id);
          audit('ai-reviewer', 'approval.stale', id);
        });
        return;
      }
    }
    const out = createOutput(),
      errors = createOutput();
    const result = await runCommand({
      DIR,
      target: t,
      command: j.command,
      starting: () => exec("UPDATE jobs SET status='running' WHERE id=?", id),
      spawned: child =>
        running.set(id, {
          child,
          a: j.agent_id,
          i: j.identity_id,
          leaseId: j.lease_id,
          command: j.command,
          job: j,
          reason: null
        }),
      timedOut: () => terminate(id, 'timed_out'),
      stdout: b => out.write(b),
      stderr: b => errors.write(b)
    });
    if (result.failure) {
      exec(
        "UPDATE jobs SET status='failed',stderr=? WHERE id=?",
        result.failure === 'spawn' ? 'SSH process could not start' : 'SSH configuration invalid or missing',
        id
      );
      return;
    }
    const reason = running.get(id)?.reason;
    running.delete(id);
    const latest = one('SELECT * FROM jobs WHERE id=?', id),
      current = latest?.status;
    const status =
      reason === 'shutdown'
        ? 'interrupted'
        : current === 'cancelling' || current === 'cancelled' || reason === 'cancelled'
          ? 'cancelled'
          : reason === 'timed_out'
            ? 'timed_out'
            : reason === 'revoked' ||
                !validJob(latest || j, allowed(j.agent_id, j.identity_id)) ||
                hardDenied(j.agent_id, j.identity_id, j.command)
              ? 'revoked'
              : result.code === 0
                ? 'completed'
                : 'failed';
    const flush =
      status !== 'revoked' &&
      validJob(latest || j, allowed(j.agent_id, j.identity_id)) &&
      !hardDenied(j.agent_id, j.identity_id, j.command);
    const stdout = flush ? out.finish() : out.value(),
      stderr = flush ? errors.finish() : errors.value();
    // Publish terminal status only after audit is persisted.
    audit('system', 'command.finish', id);
    exec(
      "UPDATE jobs SET status=?,stdout=?,stderr=?,exit_code=?,result_revoked=CASE WHEN ?='revoked' THEN 1 ELSE result_revoked END WHERE id=? AND status IN ('running','cancelling')",
      status,
      status === 'revoked' ? null : stdout,
      status === 'revoked' ? null : boundedAppend(stderr, result.error || ''),
      status === 'revoked' ? null : result.code,
      status,
      id
    );
  }
  function cancelJob(id, actor, agentId = null) {
    const j =
      agentId === null
        ? one('SELECT id,status FROM jobs WHERE id=?', id)
        : one('SELECT id,status FROM jobs WHERE id=? AND agent_id=?', id, agentId);
    if (!j) err('Job not found', 404);
    if (!['queued', 'pending', 'running', 'cancelling'].includes(j.status)) return { job_id: id, status: j.status };
    const next = j.status === 'running' || j.status === 'cancelling' ? 'cancelling' : 'cancelled';
    // Ownership has been checked. Stopping a local process is a safety action,
    // not a receipt: it must not depend on a successful database or audit write.
    if (next === 'cancelling') terminate(id, 'cancelled');
    try {
      const changed = exec('UPDATE jobs SET status=? WHERE id=? AND status=?', next, id, j.status);
      if (changed.changes) audit(actor, 'command.cancel', id);
      return { job_id: id, status: changed.changes ? next : one('SELECT status FROM jobs WHERE id=?', id).status };
    } catch {
      // Keep a successfully persisted stop state even if the audit insert fails.
      // Fail the receipt and pause execution until storage maintenance recovers.
      retention.fault();
      err(
        next === 'cancelling'
          ? 'Cancellation could not be recorded reliably; local stop requested. Check job and remote state.'
          : 'Cancellation could not be recorded reliably. Check job state before retrying.',
        503
      );
    }
  }

  let stopMonitor = null;
  function start() {
    if (stopMonitor || stopping) return;
    const leaseMonitor = setInterval(() => {
      try {
        for (const [jobId, p] of running)
          if (retention.failed() || !validJob(one('SELECT * FROM jobs WHERE id=?', jobId) || p.job, allowed(p.a, p.i)))
            terminate(jobId, 'revoked');
      } catch {
        retention.fault();
        for (const id of running.keys()) terminate(id, 'revoked');
      }
    }, 1000);
    leaseMonitor.unref();
    // Resume queued jobs when a worker slot becomes available; expire unapproved requests.
    const queueMonitor = setInterval(() => {
      if (retention.failed()) return;
      try {
        for (const job of many("SELECT id FROM jobs WHERE status IN ('running','cancelling')"))
          if (!running.has(job.id))
            transaction(() => {
              exec("UPDATE jobs SET status='interrupted',result_revoked=1,stdout=NULL,stderr=NULL WHERE id=?", job.id);
              audit('system', 'command.interrupted', job.id);
            });
        exec("UPDATE jobs SET status='expired' WHERE status='pending' AND expires<=?", Date.now());
        for (const job of many("SELECT id FROM jobs WHERE status='queued' ORDER BY created LIMIT 4")) {
          if (running.size >= 4) break;
          void execute(job.id);
        }
      } catch {
        retention.fault();
        for (const id of running.keys()) terminate(id, 'revoked');
      }
    }, 500);
    queueMonitor.unref();
    stopMonitor = () => {
      clearInterval(leaseMonitor);
      clearInterval(queueMonitor);
      stopMonitor = null;
    };
  }
  function stop() {
    stopping = true;
    if (stopMonitor) stopMonitor();
  }
  async function shutdown() {
    stop();
    for (const id of running.keys()) terminate(id, 'shutdown');
    await Promise.allSettled([...tasks]);
    exec("UPDATE jobs SET status='interrupted' WHERE status IN ('queued','running','cancelling')");
  }

  return {
    running,
    terminate,
    clearStanding,
    revoke,
    revokeLostAccountAccess,
    executionPolicies,
    revokeLease,
    invalidCommand,
    hardDenied,
    manualApproval,
    classify,
    aiCandidate,
    reviewBinding,
    aiReview,
    describeApproval,
    approvalReuseOptions,
    request,
    execute,
    cancelJob,
    start,
    stop,
    shutdown
  };
}
module.exports = { createExecution };
