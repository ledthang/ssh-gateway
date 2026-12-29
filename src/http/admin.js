'use strict';
const { systemPrincipal } = require('../core/principal');
const { createHostLifecycle } = require('../services/host-lifecycle');
const { createAdminState } = require('../services/admin-state');
const { createAccessPolicy } = require('../access/policy');
const { createApprovalDecisions } = require('../approval/decisions');

// Maps administrative API routes to their owning domain. Callers authenticate and
// gate each route; the principal is passed through, never re-derived from a string.
function createAdminAPI(deps) {
  const { transaction, err, str, cancelJob } = deps;
  const state = createAdminState(deps);
  const handlers = new Map([
    ...createHostLifecycle(deps),
    ...createAccessPolicy(deps),
    ...createApprovalDecisions(deps),
    ['/api/jobs/cancel', (d, principal) => cancelJob(str(d.job_id, 80), principal.name)]
  ]);
  const atomicRoutes = new Set([
    '/api/hosts',
    '/api/hosts/transfer',
    '/api/identities',
    '/api/grants',
    '/api/toggle',
    '/api/leases',
    '/api/leases/revoke'
  ]);
  return function adminAPI(method, route, d, principal = systemPrincipal('admin'), source = null) {
    if (typeof principal?.name !== 'string') throw new TypeError('Administrative principal required');
    if (method === 'GET' && route === '/api/state') return state();
    const handle = method === 'POST' && handlers.get(route);
    if (!handle) err('Not found', 404);
    const run = () => handle(d, principal, source);
    return atomicRoutes.has(route) ? transaction(run) : run();
  };
}
module.exports = { createAdminAPI };
