'use strict';
// Every served /api route. Unlisted paths are rejected before authentication.
// scope:   scope enforced by the generic Web gate; null means the dedicated
//          handler authorizes the request and the gate denies any fall-through.
// control: admin scope admitted to the reserved control tier ('any' = no scope).
// owner:   methods admitted to the shared host-owner control tier.
// audit:   request field recorded with permission denials (true = no resource id).
const route = (scope, extra = {}) => ({ scope, ...extra });
const handler = extra => route(null, extra);
const routes = new Map([
  ['/api/auth/login', handler()],
  ['/api/auth/logout', handler({ control: 'any' })],
  ['/api/auth/me', handler({ control: 'any' })],
  ['/api/auth/session', handler({ control: 'any' })],
  ['/api/auth/password', handler()],
  ['/api/auth/mfa/start', handler()],
  ['/api/auth/mfa/confirm', handler()],

  ['/api/state', route('web:read', { control: 'web:read', owner: ['GET'], audit: true })],
  ['/api/workspace/state', handler({ control: 'web:read', owner: ['GET'], audit: true })],
  ['/api/owner/inbox', handler({ owner: ['GET'], audit: true })],
  ['/api/access-requests', handler({ owner: ['GET', 'POST'], audit: 'request_id' })],
  ['/api/approvals', handler({ owner: ['POST'], audit: 'job_id' })],
  ['/api/enrollment/grant', handler()],
  ['/api/enrollment/claim', handler()],

  ['/api/hosts', route('hosts:manage', { audit: true })],
  ['/api/toggle', route('hosts:manage', { control: 'hosts:manage', owner: ['POST'], audit: 'id' })],
  ['/api/hosts/settings', handler({ owner: ['GET'], audit: 'host_id' })],
  ['/api/hosts/share', handler({ control: 'web:read', owner: ['POST'], audit: 'identity_id' })],
  ['/api/hosts/transfer', handler({ audit: 'id' })],
  ['/api/hosts/update', handler({ audit: 'id' })],
  ['/api/hosts/archive', handler({ owner: ['POST'], audit: 'id' })],
  ['/api/hosts/group-rename', handler()],
  ['/api/hosts/organize', handler()],
  ['/api/hosts/recovery', handler({ audit: 'host_id' })],
  ['/api/hosts/recovery/console', handler({ audit: 'host_id' })],
  ['/api/identities', handler()],
  ['/api/identities/update', handler()],
  ['/api/identities/archive', handler({ owner: ['POST'], audit: 'id' })],

  ['/api/managed-ssh/generate', handler({ audit: 'host_id' })],
  ['/api/managed-ssh/details', handler({ audit: 'id' })],
  ['/api/managed-ssh/scan', handler({ audit: 'id' })],
  ['/api/managed-ssh/pin', handler({ audit: 'id' })],
  ['/api/managed-ssh/test', handler({ audit: 'id' })],
  ['/api/managed-ssh/activate', handler({ audit: 'id' })],
  ['/api/managed-ssh/rotate', handler({ audit: 'id' })],
  ['/api/managed-ssh/revoke', handler({ control: 'hosts:manage', owner: ['POST'], audit: 'id' })],
  ['/api/managed-ssh/cancel-rotation', handler({ owner: ['POST'], audit: 'id' })],
  ['/api/managed-ssh/regenerate', handler({ audit: 'id' })],
  ['/api/managed-ssh/ack-retirement', handler({ owner: ['POST'] })],
  ['/api/managed-ssh/retry-retirement', handler({ owner: ['POST'] })],

  ['/api/users', handler({ audit: true })],
  ['/api/users/update', handler({ control: 'users:manage', audit: 'id' })],
  ['/api/users/reset', handler({ control: 'users:manage', audit: 'id' })],
  ['/api/users/grant', handler({ control: 'users:manage', owner: ['POST'], audit: 'identity_id' })],
  ['/api/users/grants', handler()],
  ['/api/groups', handler({ audit: true })],
  ['/api/groups/member', handler({ control: 'users:manage', audit: 'user_id' })],
  ['/api/groups/members', handler()],
  ['/api/keys', handler()],
  ['/api/keys/create', handler({ audit: 'user_id' })],
  ['/api/keys/revoke', handler({ control: 'users:manage', audit: 'id' })],

  ['/api/leases', route('agents:manage')],
  ['/api/leases/revoke', route('agents:manage', { control: 'agents:manage', audit: 'id' })],
  ['/api/grants', route('agents:manage')],
  ['/api/command-policy/mode', route('agents:manage')],
  ['/api/command-policy/deny', route('agents:manage')],
  ['/api/jobs/cancel', route('agents:manage', { control: 'agents:manage', audit: 'job_id' })],

  ['/api/terminal/ticket', route('ssh:connect', { audit: 'identity_id' })],
  ['/api/console/execute', route('ssh:connect', { audit: 'identity_id' })],
  ['/api/console/cancel', route('ssh:connect', { control: 'ssh:connect', audit: 'job_id' })],
  ['/api/console/jobs/:id', route('ssh:connect', { control: 'ssh:connect', audit: true })],

  ['/api/sftp/list', route('sftp:read', { audit: 'identity_id' })],
  ['/api/sftp/stat', route('sftp:read', { audit: 'identity_id' })],
  ['/api/sftp/preview', route('sftp:read', { audit: 'identity_id' })],
  ['/api/sftp/download', route('sftp:read', { audit: 'identity_id' })],
  ['/api/sftp/edit', route('sftp:write', { audit: 'identity_id' })],
  ['/api/sftp/save', route('sftp:write', { audit: 'identity_id' })],
  ['/api/sftp/upload', route('sftp:write', { audit: 'identity_id' })],
  ['/api/sftp/chmod', route('sftp:write', { audit: 'identity_id' })],
  ['/api/sftp/mkdir', route('sftp:write', { audit: 'identity_id' })],
  ['/api/sftp/rename', route('sftp:write', { audit: 'identity_id' })],
  ['/api/sftp/remove', route('sftp:write', { audit: 'identity_id' })],
  ['/api/sftp/transfer-status', route('sftp:write')],
  ['/api/sftp/cancel', handler({ audit: 'identity_id' })],

  ['/api/serial/state', handler()],
  ['/api/serial/grants', handler()],
  ['/api/serial/ticket', handler()],

  ['/api/settings/transfers', handler()],
  ['/api/settings/discord', handler()],
  ['/api/settings/discord/test', handler()],
  ['/api/settings/discord/link', handler({ owner: ['POST'] })],
  ['/api/settings/reviewer', handler()],
  ['/api/settings/reviewer/test', handler()]
]);
const CONSOLE_JOB = '/api/console/jobs/';
function routeName(pathname) {
  return pathname.startsWith(CONSOLE_JOB) && pathname.length > CONSOLE_JOB.length ? CONSOLE_JOB + ':id' : pathname;
}
function findRoute(pathname) {
  return routes.get(routeName(pathname));
}
module.exports = { routes, routeName, findRoute };
