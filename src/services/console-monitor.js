'use strict';
// Monitor only authorization metadata; never materialize retained command output.
const metadata =
  'SELECT id,identity_id,status,owner_id,credential_source,credential_ref,result_revoked FROM console_jobs';
const eligible = 'result_revoked=0 AND credential_ref IS NOT NULL';
const active = "status IN ('queued','running','cancelling')";
const history = "status NOT IN ('queued','running','cancelling')";
const BATCH = 64;
function createConsoleMonitor({ one, many, running, live, revoke }) {
  let cursor = '';
  return function sweep() {
    // In-memory running processes are always checked first, independent of the history cursor.
    for (const id of running.keys()) {
      const job = one(metadata + ' WHERE id=?', id);
      if (!live(job)) revoke(id);
    }
    // Normally at most four active jobs. Bound orphan recovery separately.
    for (const job of many(metadata + ' WHERE ' + eligible + ' AND ' + active + ' ORDER BY id LIMIT ?', BATCH)) {
      if (!live(job) || (['running', 'cancelling'].includes(job.status) && !running.has(job.id))) revoke(job.id);
    }
    const rows = many(
      metadata + ' WHERE ' + eligible + ' AND ' + history + ' AND id>? ORDER BY id LIMIT ?',
      cursor,
      BATCH
    );
    for (const job of rows) if (!live(job)) revoke(job.id);
    cursor = rows.length === BATCH ? rows[rows.length - 1].id : '';
  };
}
module.exports = { createConsoleMonitor, metadata, BATCH };
