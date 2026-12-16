'use strict';
const path = require('node:path');
const { spawn } = require('node:child_process');
const { prepareCommand } = require('../ssh/connection');
const { createOutput, boundedAppend } = require('../ssh/output');
const { createConsoleMonitor, metadata } = require('./console-monitor');
function createConsole({ managed, one, many, exec, audit, err, DIR, webAuth, uuid, str, num, retention, transaction }) {
  const consoleRunning = new Map(),
    tasks = new Set();
  let stopping = false;
  function consoleTarget(identityId) {
    if (managed && !managed.canConnect(identityId)) return null;
    return one(
      'SELECT i.id,i.username,i.key_path,h.address,h.port FROM identities i JOIN hosts h ON h.id=i.host_id WHERE i.id=? AND i.enabled=1 AND h.enabled=1',
      identityId
    );
  }
  function reference(actor) {
    return actor?.source === 'session' ? actor.sessionHash : actor?.source === 'key' ? String(actor.key_id) : null;
  }
  function live(job) {
    if (retention.failed() || !job || job.result_revoked || !job.credential_ref || !consoleTarget(job.identity_id))
      return false;
    const owner = webAuth.user(job.owner_id);
    if (!owner || owner.role !== 'admin' || !owner.enabled || owner.must_change || webAuth.mfaRequired(owner.id))
      return false;
    const actor = { ...owner, source: job.credential_source };
    if (actor.source === 'session') actor.sessionHash = job.credential_ref;
    else if (actor.source === 'key') {
      actor.key_id = Number(job.credential_ref);
      const key = one('SELECT scopes FROM web_keys WHERE id=? AND user_id=?', actor.key_id, owner.id);
      if (!key) return false;
      actor.scopes = JSON.parse(key.scopes);
    } else return false;
    return (
      webAuth.stillActive(actor) && webAuth.scope(actor, 'ssh:connect') && webAuth.canIdentity(actor, job.identity_id)
    );
  }
  function revokeJob(id, initiator = 'system') {
    const job = one(metadata + ' WHERE id=?', id);
    if (!job || job.result_revoked) return;
    const child = consoleRunning.get(id);
    if (child)
      try {
        process.kill(-child.pid, 'SIGKILL');
      } catch {}
    exec(
      "UPDATE console_jobs SET result_revoked=1,stdout=NULL,stderr=NULL,credential_ref=NULL,status=CASE WHEN status IN ('queued','running','cancelling') THEN 'revoked' ELSE status END WHERE id=?",
      id
    );
    audit(initiator, 'console.revoke', id);
  }
  function owned(id, actor) {
    const job = one(metadata + ' WHERE id=?', id);
    if (
      !job ||
      job.owner_id !== actor?.id ||
      job.credential_source !== actor.source ||
      job.credential_ref !== reference(actor)
    )
      err('Console job not found', 404);
    if (!live(job)) {
      revokeJob(id);
      err('Console job unavailable', 403);
    }
    return job;
  }
  function consoleAPI(method, route, d, actor) {
    if (
      actor?.role !== 'admin' ||
      !reference(actor) ||
      !webAuth.stillActive(actor) ||
      !webAuth.scope(actor, 'ssh:connect')
    )
      err('Active administrator credential required', 403);
    const who = actor.source === 'key' ? 'key:' + actor.key_id + ':user:' + actor.id : 'user:' + actor.id;
    if (method === 'POST' && route === '/api/console/execute') {
      const identity = num(d.identity_id),
        command = str(d.command, 4096);
      retention.admit();
      if (!consoleTarget(identity) || !webAuth.canIdentity(actor, identity)) err('Host or SSH identity disabled', 403);
      if (one("SELECT COUNT(*) n FROM console_jobs WHERE status IN ('queued','running','cancelling')").n >= 4)
        err('Too many simultaneous console jobs', 429);
      const id = uuid();
      transaction(() => {
        exec(
          "INSERT INTO console_jobs(id,identity_id,command,status,created,owner_id,credential_source,credential_ref) VALUES (?,?,?,'queued',?,?,?,?)",
          id,
          identity,
          command,
          Date.now(),
          actor.id,
          actor.source,
          reference(actor)
        );
        audit(who, 'console.request', id);
      });
      void runConsoleCommand(id);
      return { job_id: id, status: 'queued' };
    }
    if (method === 'POST' && route === '/api/console/cancel') {
      const id = str(d.job_id, 80);
      owned(id, actor);
      return cancelConsole(id, who);
    }
    if (method === 'GET' && route.startsWith('/api/console/jobs/')) {
      const id = str(route.slice('/api/console/jobs/'.length), 80);
      owned(id, actor);
      const j = one('SELECT status,stdout,stderr,exit_code,created,completed FROM console_jobs WHERE id=?', id);
      if (
        !one(
          "SELECT 1 FROM audit WHERE actor=? AND action='console.read' AND target=? AND ts>? LIMIT 1",
          who,
          id,
          Date.now() - 60000
        )
      )
        audit(who, 'console.read', id);
      const { status, stdout, stderr, exit_code, created, completed } = j;
      return { id, status, stdout, stderr, exit_code, created, completed };
    }
    err('Not found', 404);
  }
  const sweep = createConsoleMonitor({ one, many, running: consoleRunning, live, revoke: revokeJob });
  const monitor = setInterval(() => {
    try {
      sweep();
    } catch {
      retention.fault();
      for (const child of consoleRunning.values())
        try {
          process.kill(-child.pid, 'SIGKILL');
        } catch {}
    }
  }, 1000);
  monitor.unref();
  function runConsoleCommand(id) {
    if (stopping) {
      exec("UPDATE console_jobs SET status='interrupted',completed=? WHERE id=? AND status='queued'", Date.now(), id);
      return Promise.resolve();
    }
    const task = executeConsole(id).catch(() => {
      retention.fault();
      const child = consoleRunning.get(id);
      if (child)
        try {
          process.kill(-child.pid, 'SIGKILL');
        } catch {}
    });
    tasks.add(task);
    task.then(
      () => tasks.delete(task),
      () => tasks.delete(task)
    );
    return task;
  }
  async function executeConsole(id) {
    const j = one('SELECT * FROM console_jobs WHERE id=?', id);
    if (!j || j.status !== 'queued') return;
    const t = consoleTarget(j.identity_id);
    if (!t || !live(j)) {
      revokeJob(id);
      return;
    }
    let prepared;
    try {
      prepared = prepareCommand(DIR, t, j.command);
    } catch {
      /* Missing or invalid credentials fail closed. */
    }
    if (!prepared) {
      exec(
        "UPDATE console_jobs SET status='failed',stderr=?,completed=? WHERE id=?",
        'Invalid SSH credentials or host key configuration',
        Date.now(),
        id
      );
      return;
    }
    try {
      exec("UPDATE console_jobs SET status='running' WHERE id=?", id);
    } catch (error) {
      prepared.cleanup();
      throw error;
    }
    let child;
    try {
      child = spawn('/usr/bin/ssh', prepared.args, {
        env: { PATH: '/usr/bin:/bin', HOME: path.resolve(DIR) },
        stdio: ['ignore', 'pipe', 'pipe'],
        detached: true
      });
    } catch {
      prepared.cleanup();
      exec(
        "UPDATE console_jobs SET status='failed',stderr='SSH process could not start',completed=? WHERE id=?",
        Date.now(),
        id
      );
      return;
    }
    child.once('close', prepared.cleanup);
    child.once('error', prepared.cleanup);
    consoleRunning.set(id, child);
    const stdout = createOutput(),
      stderr = createOutput();
    let reason = null;
    function output(stream, b) {
      try {
        if (!live(one(metadata + ' WHERE id=?', id))) {
          revokeJob(id);
          return;
        }
        const value = (stream === 'stdout' ? stdout : stderr).write(b);
        exec('UPDATE console_jobs SET ' + stream + '=? WHERE id=? AND result_revoked=0', value, id);
      } catch {
        retention.fault();
        try {
          process.kill(-child.pid, 'SIGKILL');
        } catch {}
      }
    }
    child.stdout.on('data', b => output('stdout', b));
    child.stderr.on('data', b => output('stderr', b));
    const timeout = setTimeout(() => {
      reason = 'timed_out';
      try {
        process.kill(-child.pid, 'SIGKILL');
      } catch {}
    }, 30000);
    const result = await new Promise(resolve => {
      child.once('error', e => resolve({ code: null, error: e.message }));
      child.once('close', (code, signal) => resolve({ code, signal }));
    });
    clearTimeout(timeout);
    consoleRunning.delete(id);
    const previous = one('SELECT status FROM console_jobs WHERE id=?', id)?.status;
    const status = stopping
      ? 'interrupted'
      : previous === 'cancelling'
        ? 'cancelled'
        : reason === 'timed_out'
          ? 'timed_out'
          : !consoleTarget(j.identity_id)
            ? 'revoked'
            : result.code === 0
              ? 'completed'
              : 'failed';
    if (!live(one(metadata + ' WHERE id=?', id))) {
      revokeJob(id);
      return;
    }
    audit(
      j.credential_source === 'key' ? 'key:' + j.credential_ref + ':user:' + j.owner_id : 'user:' + j.owner_id,
      'console.finish',
      id
    );
    exec(
      'UPDATE console_jobs SET status=?,stdout=?,stderr=?,exit_code=?,completed=? WHERE id=?',
      status,
      stdout.finish(),
      boundedAppend(stderr.finish(), result.error || ''),
      result.code,
      Date.now(),
      id
    );
  }
  function cancelConsole(id, actor) {
    const j = one(metadata + ' WHERE id=?', id);
    if (!j) err('Console job not found', 404);
    if (!['queued', 'running', 'cancelling'].includes(j.status)) return { job_id: id, status: j.status };
    if (j.status === 'queued')
      exec("UPDATE console_jobs SET status='cancelled',completed=? WHERE id=?", Date.now(), id);
    else {
      exec("UPDATE console_jobs SET status='cancelling' WHERE id=?", id);
      const child = consoleRunning.get(id);
      if (child)
        try {
          process.kill(-child.pid, 'SIGKILL');
        } catch {}
    }
    audit(actor, 'console.cancel', id);
    return { job_id: id, status: j.status === 'queued' ? 'cancelled' : 'cancelling' };
  }
  function revokeConsole(identityId = null, initiator = 'system') {
    for (const job of many('SELECT id,identity_id FROM console_jobs WHERE result_revoked=0'))
      if (identityId === null || job.identity_id === identityId) revokeJob(job.id, initiator);
  }
  function revokeLostConsoleAccess(userId, identityId, initiator = 'system') {
    const rows =
      identityId === null
        ? many('SELECT id,identity_id FROM console_jobs WHERE owner_id=? AND result_revoked=0', userId)
        : many(
            'SELECT id,identity_id FROM console_jobs WHERE owner_id=? AND identity_id=? AND result_revoked=0',
            userId,
            identityId
          );
    for (const job of rows)
      if (!webAuth.hasIdentityPermission(userId, job.identity_id, 'ssh:connect')) revokeJob(job.id, initiator);
  }
  async function shutdownConsole() {
    stopping = true;
    clearInterval(monitor);
    for (const child of consoleRunning.values())
      try {
        process.kill(-child.pid, 'SIGKILL');
      } catch {}
    await Promise.allSettled([...tasks]);
    exec(
      "UPDATE console_jobs SET status='interrupted',completed=? WHERE status IN ('queued','running','cancelling')",
      Date.now()
    );
  }
  return { consoleAPI, revokeConsole, revokeLostConsoleAccess, shutdownConsole };
}
module.exports = { createConsole };
