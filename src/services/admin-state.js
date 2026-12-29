'use strict';

// Read model for the administration page.
function createAdminState({ one, many, executionPolicies, retention, managed }) {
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
  return function state() {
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
  };
}
module.exports = { createAdminState };
