'use strict';
const { actorName } = require('../core/principal');
const { findRoute, routeName } = require('./routes');

// Fixed operation names only. Never persist arbitrary request URLs, query strings,
// request bodies, commands, filenames, credentials or remote error text.
const uuid = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
function resourceId(value) {
  return Number.isSafeInteger(value) && value > 0
    ? value
    : typeof value === 'string' && uuid.test(value)
      ? value.toLowerCase()
      : null;
}
function createDenialAudit({ audit, retention, clock = Date.now, limit = 30 }) {
  let window = -1;
  const seen = new Set();
  return (actor, method, pathname, data, status) => {
    if (!actor || !['session', 'key'].includes(actor.source) || ![403, 404].includes(status)) return;
    const operation = routeName(pathname),
      field = findRoute(pathname)?.audit;
    if (!field) return;
    const id =
      operation === '/api/console/jobs/:id'
        ? resourceId(pathname.slice('/api/console/jobs/'.length))
        : field === true
          ? null
          : resourceId(data?.[field]);
    const principal = actorName(actor);
    const target = JSON.stringify({ method, operation, resource_id: id, status });
    const now = Math.floor(clock() / 60000);
    if (now !== window) {
      window = now;
      seen.clear();
    }
    const key = principal + ' ' + target;
    if (seen.size >= limit || seen.has(key)) return;
    // Spend the slot even on a failed write; failures must not trigger retry floods.
    seen.add(key);
    try {
      retention.admitWrite();
    } catch {
      return;
    }
    try {
      audit(principal, 'web.operation.denied', target);
    } catch {
      retention.fault();
    }
  };
}
module.exports = { createDenialAudit };
