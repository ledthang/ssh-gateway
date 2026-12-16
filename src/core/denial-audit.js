'use strict';
const { actorName } = require('./principal');

// Fixed operation names only. Never persist arbitrary request URLs, query strings,
// request bodies, commands, filenames, credentials or remote error text.
const routes = new Map([
  ['/api/terminal/ticket', 'identity_id'],
  ['/api/sftp/list', 'identity_id'],
  ['/api/sftp/stat', 'identity_id'],
  ['/api/sftp/preview', 'identity_id'],
  ['/api/sftp/edit', 'identity_id'],
  ['/api/sftp/save', 'identity_id'],
  ['/api/sftp/download', 'identity_id'],
  ['/api/sftp/upload', 'identity_id'],
  ['/api/sftp/cancel', 'identity_id'],
  ['/api/sftp/chmod', 'identity_id'],
  ['/api/sftp/mkdir', 'identity_id'],
  ['/api/sftp/rename', 'identity_id'],
  ['/api/sftp/remove', 'identity_id'],
  ['/api/console/execute', 'identity_id'],
  ['/api/console/cancel', 'job_id'],
  ['/api/hosts/settings', 'host_id'],
  ['/api/hosts/recovery', 'host_id'],
  ['/api/hosts/recovery/console', 'host_id'],
  ['/api/hosts/share', 'identity_id'],
  ['/api/users/grant', 'identity_id'],
  ['/api/hosts/transfer', 'id'],
  ['/api/hosts/update', 'id'],
  ['/api/hosts/archive', 'id'],
  ['/api/identities/archive', 'id'],
  ['/api/toggle', 'id'],
  ['/api/managed-ssh/generate', 'host_id'],
  ['/api/managed-ssh/details', 'id'],
  ['/api/managed-ssh/scan', 'id'],
  ['/api/managed-ssh/pin', 'id'],
  ['/api/managed-ssh/test', 'id'],
  ['/api/managed-ssh/activate', 'id'],
  ['/api/managed-ssh/rotate', 'id'],
  ['/api/managed-ssh/revoke', 'id'],
  ['/api/managed-ssh/cancel-rotation', 'id'],
  ['/api/managed-ssh/regenerate', 'id'],
  ['/api/approvals', 'job_id'],
  ['/api/access-requests', 'request_id'],
  ['/api/keys/revoke', 'id'],
  ['/api/keys/create', 'user_id'],
  ['/api/users/update', 'id'],
  ['/api/users/reset', 'id'],
  ['/api/groups/member', 'user_id'],
  ['/api/jobs/cancel', 'job_id'],
  ['/api/leases/revoke', 'id'],
  ['/api/state', null],
  ['/api/workspace/state', null],
  ['/api/owner/inbox', null],
  ['/api/hosts', null],
  ['/api/users', null],
  ['/api/groups', null]
]);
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
    let operation = pathname,
      field = routes.get(pathname),
      id = null;
    if (pathname.startsWith('/api/console/jobs/')) {
      operation = '/api/console/jobs/:id';
      id = resourceId(pathname.slice('/api/console/jobs/'.length));
    } else if (field === undefined) return;
    else if (field) id = resourceId(data?.[field]);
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
