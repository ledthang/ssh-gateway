'use strict';

// Persistent effects of retiring an API key's agent. Runtime callers must also
// stop the agent's running work; offline recovery has none to stop.
function revokeAgentRecords(db, agentId) {
  const run = (sql, ...args) => db.prepare(sql).run(...args);
  run('UPDATE agents SET enabled=0 WHERE id=?', agentId);
  run('UPDATE leases SET revoked=1 WHERE agent_id=?', agentId);
  run('DELETE FROM command_grants WHERE agent_id=?', agentId);
  run("UPDATE grants SET enabled=0,mode='denied' WHERE agent_id=? AND mode='standing'", agentId);
  if (db.prepare("SELECT 1 FROM sqlite_master WHERE type='table' AND name='access_requests'").get())
    run("UPDATE access_requests SET status='revoked' WHERE agent_id=? AND status='pending'", agentId);
  run(
    "UPDATE jobs SET result_revoked=1,status=CASE WHEN status IN ('pending','queued') THEN 'denied' ELSE status END WHERE agent_id=?",
    agentId
  );
}

function revokeUserKeyRecords(db, userId) {
  db.prepare('UPDATE web_keys SET revoked=1 WHERE user_id=?').run(userId);
  const agents = db
    .prepare('SELECT agent_id FROM web_keys WHERE user_id=? AND agent_id IS NOT NULL')
    .all(userId)
    .map(key => key.agent_id);
  for (const agent of agents) revokeAgentRecords(db, agent);
  return agents;
}

module.exports = { revokeAgentRecords, revokeUserKeyRecords };
