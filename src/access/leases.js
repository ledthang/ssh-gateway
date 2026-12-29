'use strict';
const { randomUUID } = require('node:crypto');
const { err, num } = require('../core/validation');

// Both administrative and owner-inbox grants use this same bounded writer.
// The caller must authenticate/authorize the human and hold a write transaction.
function createLease({ one, exec, audit, allowed }, actor, agent, identity, minutes) {
  const a = num(agent),
    i = num(identity),
    mins = num(minutes, 1, 240);
  if (!allowed(a, i)) err('Temporary grant required', 403);
  const now = Date.now();
  if (
    one('SELECT COUNT(*) n FROM leases WHERE agent_id=? AND identity_id=? AND revoked=0 AND expires>?', a, i, now).n >=
      16 ||
    one('SELECT COUNT(*) n FROM leases').n >= 50000
  )
    err('Lease metadata capacity reached', 429);
  const id = randomUUID(),
    expires = now + mins * 60000;
  exec('INSERT INTO leases(id,agent_id,identity_id,expires) VALUES(?,?,?,?)', id, a, i, expires);
  audit(actor, 'lease.create', id);
  return { id, expires };
}
module.exports = { createLease };
