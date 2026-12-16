'use strict';
const statusRoutes = new Map([
  ['/api/state', 'web:read'],
  ['/api/workspace/state', 'web:read'],
  ['/api/auth/logout', null],
  ['/api/auth/me', null],
  ['/api/auth/session', null],
  ['/api/console/cancel', 'ssh:connect'],
  ['/api/jobs/cancel', 'agents:manage'],
  ['/api/keys/revoke', 'users:manage'],
  ['/api/leases/revoke', 'agents:manage'],
  ['/api/toggle', 'hosts:manage'],
  ['/api/users/update', 'users:manage'],
  ['/api/users/reset', 'users:manage'],
  ['/api/users/grant', 'users:manage'],
  ['/api/hosts/share', 'web:read'],
  ['/api/groups/member', 'users:manage'],
  ['/api/managed-ssh/revoke', 'hosts:manage']
]);
const ownerReads = new Set([
  '/api/workspace/state',
  '/api/state',
  '/api/hosts/settings',
  '/api/owner/inbox',
  '/api/access-requests'
]);
const ownerWrites = new Set([
  '/api/hosts/share',
  '/api/users/grant',
  '/api/managed-ssh/revoke',
  '/api/managed-ssh/cancel-rotation',
  '/api/managed-ssh/ack-retirement',
  '/api/managed-ssh/retry-retirement',
  '/api/toggle',
  '/api/approvals',
  '/api/access-requests',
  '/api/hosts/archive',
  '/api/identities/archive',
  '/api/settings/discord/link'
]);
function reservedControl(pathname, req, auth) {
  if (pathname === '/api/sftp/cancel' && req.method === 'POST') {
    const actor = auth.authenticate(req, false);
    return auth.liveHuman(actor) &&
      auth.sameOrigin(req) &&
      auth.csrf(actor, req) &&
      (auth.scope(actor, 'sftp:read') || auth.scope(actor, 'sftp:write'))
      ? 'cancel'
      : false;
  }
  if (pathname === '/api/serial/grants' && req.method === 'POST') {
    const actor = auth.authenticate(req, false);
    return actor?.role === 'admin' && auth.liveMfaHuman(actor) && auth.csrf(actor, req);
  }
  const scope = pathname.startsWith('/api/console/jobs/') ? 'ssh:connect' : statusRoutes.get(pathname);
  const ownerRoute =
    req.method === 'GET' ? ownerReads.has(pathname) : req.method === 'POST' && ownerWrites.has(pathname);
  if (scope === undefined && !ownerRoute) return false;
  const actor = auth.authenticate(req, false);
  if (!actor || !auth.stillActive(actor) || (req.method === 'POST' && !auth.csrf(actor, req))) return false;
  if (actor.role === 'admin' && scope !== undefined && (!scope || auth.scope(actor, scope))) return true;
  // Body/target checks happen in the normal handler, not in admission.
  // Owners can use the shared control tier, never the final admin-only slots.
  if (ownerRoute && auth.hasOwnedHost(actor)) return actor.role === 'admin' ? true : 'owner';
  return false;
}
function isGrowth(path, data) {
  if (
    [
      '/api/auth/logout',
      '/api/auth/password',
      '/api/auth/mfa/start',
      '/api/auth/mfa/confirm',
      '/api/keys/revoke',
      '/api/leases/revoke',
      '/api/jobs/cancel',
      '/api/console/cancel',
      '/api/sftp/cancel',
      '/api/sftp/transfer-status',
      '/api/managed-ssh/revoke',
      '/api/managed-ssh/cancel-rotation',
      '/api/managed-ssh/ack-retirement',
      '/api/managed-ssh/retry-retirement',
      '/api/hosts/archive',
      '/api/identities/archive'
    ].includes(path)
  )
    return false;
  if (
    ['/api/toggle', '/api/users/update', '/api/users/grant', '/api/hosts/share', '/api/groups/member'].includes(path) &&
    data.enabled === false
  )
    return false;
  if (path === '/api/grants' && (data.mode === 'denied' || data.enabled === false)) return false;
  if (path === '/api/approvals' && data.approve !== true) return false;
  if (path === '/api/access-requests' && data.decision === 'denied') return false;
  if (path === '/api/settings/discord/link' && data.action === 'unlink') return false;
  if (
    (path === '/api/settings/discord' && data.enabled === false) ||
    (path === '/api/settings/reviewer' && data.mode === 'disabled')
  )
    return false;
  if (path === '/api/command-policy/deny' && data.enabled === true) return false;
  return true;
}
function storageError(error) {
  return Number.isInteger(error?.errcode) && [8, 10, 11, 13, 14, 26].includes(error.errcode & 255);
}
module.exports = { reservedControl, isGrowth, storageError };
