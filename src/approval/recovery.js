'use strict';

// Called inside the existing account-recovery transaction, including offline CLI recovery.
function invalidateDiscordRecovery(db, userId) {
  const has = table => !!db.prepare("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?").get(table);
  if (has('discord_owner_links')) db.prepare('DELETE FROM discord_owner_links WHERE user_id=?').run(userId);
  if (has('discord_decisions')) {
    db.prepare(
      "UPDATE jobs SET status='pending',standing_approver=NULL,approval_user=NULL,approval_source=NULL WHERE status='queued' AND approval_source='human_discord' AND id IN (SELECT job_id FROM discord_decisions WHERE user_id=?)"
    ).run(userId);
    db.prepare('DELETE FROM discord_decisions WHERE user_id=?').run(userId);
  }
  if (has('discord_deliveries') && has('host_ownership')) {
    // Preserve delivery receipts for cleanup and no-resend; old buttons must
    // remain inert even after the recovered owner pairs the same Discord account.
    const outcome = db
      .prepare('PRAGMA table_info(discord_deliveries)')
      .all()
      .some(row => row.name === 'outcome');
    const update =
      'UPDATE discord_deliveries SET exact=0' + (outcome ? ",outcome='revoked'" : '') + ' WHERE exact=1 AND job_id IN ';
    db.prepare(
      update +
        '(SELECT j.id FROM jobs j JOIN identities i ON i.id=j.identity_id JOIN host_ownership o ON o.host_id=i.host_id WHERE o.owner_id=?)'
    ).run(userId);
    if (has('access_requests'))
      db.prepare(
        update +
          "(SELECT 'lease:'||r.id FROM access_requests r JOIN identities i ON i.id=r.identity_id JOIN host_ownership o ON o.host_id=i.host_id WHERE o.owner_id=?)"
      ).run(userId);
  }
}
module.exports = { invalidateDiscordRecovery };
