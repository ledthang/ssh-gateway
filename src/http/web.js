'use strict';
const http = require('node:http'),
  fs = require('node:fs');
const { readWithLimit, send: sendResponse, listenerOptions, gate, configureListener } = require('./response');
const { createDenialAudit } = require('../core/denial-audit');
const { LOGIN_UI, ADMIN_UI, APP_UI, publicAssets } = require('./assets');
const { actorName } = require('../core/principal');
const { reservedControl, isGrowth, storageError } = require('./control');
const { ownerInbox } = require('../approval/owner-inbox');
const { rawUpload, uploadMetadata, downloadForm } = require('./file-transfer');
function createWeb({
  limits,
  recovery,
  serialWeb,
  enrollment,
  one,
  many,
  webAuth,
  allowed,
  validJob,
  describeApproval,
  approvalReuseOptions,
  audit,
  managed,
  accessRequests,
  adminAPI,
  getWebFeatures,
  handleSettings,
  buildVersion,
  consoleAPI,
  retention
}) {
  // Workspace inventory must never be derived from the administrative state:
  // avoid loading unrelated execution history, audit data or credential metadata.
  function workspaceState(actor) {
    const human = webAuth.liveHuman(actor);
    const hosts = many(
      'SELECT h.id,h.name,h.address,h.port,h.enabled,h.suspended,h.folder,h.favorite,o.owner_id FROM hosts h LEFT JOIN host_ownership o ON o.host_id=h.id WHERE h.archived=0'
    );
    const owned = new Set(hosts.filter(h => human && h.owner_id === actor.id).map(h => h.id));
    const activeHosts = new Set(hosts.map(h => h.id));
    const identities = many('SELECT id,host_id,username,enabled FROM identities WHERE archived=0')
      .filter(i => activeHosts.has(i.host_id))
      .map(i => ({ ...i, can_manage: owned.has(i.host_id), capabilities: webAuth.identityCapabilities(actor, i.id) }))
      .filter(i => i.can_manage || i.capabilities.length);
    const visible = new Set(identities.map(i => i.host_id));
    const terminalHosts = new Set(
      identities.filter(i => i.enabled && i.capabilities.includes('ssh:connect')).map(i => i.host_id)
    );
    const inventory = hosts
      .filter(h => owned.has(h.id) || visible.has(h.id))
      .map(({ owner_id, ...h }) => {
        const can_manage = owned.has(h.id);
        // Reuse the detail route's visibility rules. Never include private console
        // URLs, notes or grant metadata in the workspace inventory.
        const recovery_available = !!(
          human &&
          !h.suspended &&
          (can_manage || (h.enabled && terminalHosts.has(h.id))) &&
          recovery.read(actor, h.id).configured
        );
        return { ...h, can_manage, recovery_available };
      });
    return {
      enrollment: enrollment.pending(actor),
      hosts: inventory,
      identities,
      agents: [],
      grants: [],
      leases: [],
      jobs: [],
      audit: [],
      managed_ssh: []
    };
  }
  const admit = gate(32, 4, 8, 2),
    recordDenial = createDenialAudit({ audit, retention });
  const server = configureListener(
    http.createServer({ ...listenerOptions, requestTimeout: 0 }, async (req, res) => {
      // Keep the original body deadline except for streaming uploads.
      const raw = req.url.split('?')[0] === '/api/sftp/upload' && rawUpload(req);
      if (raw) req.setTimeout(65000);
      else if (!req.complete) {
        const timer = setTimeout(() => req.destroy(), req.url.split('?')[0] === '/api/sftp/cancel' ? 5000 : 30000);
        const clear = () => clearTimeout(timer);
        req.once('end', clear);
        req.once('close', clear);
      }
      let auditActor = null,
        auditPath = '',
        auditData = null;
      const send = (response, status, body) => {
        if (auditActor) recordDenial(auditActor, req.method, auditPath, auditData, status);
        return sendResponse(response, status, body);
      };
      try {
        const url = new URL(req.url, 'http://localhost'),
          pathname = url.pathname;
        if (pathname === '/healthz') return send(res, 200, { ok: true });
        const control = reservedControl(pathname, req, webAuth);
        if (!admit(req, res, req.method === 'POST' && pathname === '/api/sftp/upload', control)) return;
        if (req.method === 'GET' && Object.hasOwn(publicAssets, pathname)) {
          res.writeHead(200, {
            'content-type': pathname.endsWith('.svg')
              ? 'image/svg+xml'
              : pathname.endsWith('.css')
                ? 'text/css'
                : pathname.endsWith('.txt')
                  ? 'text/plain; charset=utf-8'
                  : 'application/javascript',
            'x-content-type-options': 'nosniff',
            'cache-control':
              pathname.startsWith('/assets/') || pathname.startsWith('/vendor/') ? 'no-store' : 'public,max-age=3600'
          });
          return fs.createReadStream(publicAssets[pathname]).pipe(res);
        }
        if (req.method === 'GET' && ['/', '/admin', '/login'].includes(pathname)) {
          const browser = webAuth.authenticate(req),
            signedIn = browser?.source === 'session' && !browser.must_change && !webAuth.mfaRequired(browser.id);
          const next = url.searchParams.get('next') === '/admin' ? '/admin' : '/';
          if (pathname !== '/login' && !signedIn) {
            res.writeHead(303, {
              location: '/login?next=' + encodeURIComponent(pathname),
              'cache-control': 'no-store'
            });
            return res.end();
          }
          if (pathname === '/login' && signedIn && url.searchParams.get('mfa') !== 'setup') {
            res.writeHead(303, { location: next, 'cache-control': 'no-store' });
            return res.end();
          }
          if (pathname === '/admin' && browser.role !== 'admin') {
            res.writeHead(303, { location: '/', 'cache-control': 'no-store' });
            return res.end();
          }
          res.writeHead(200, {
            'content-type': 'text/html; charset=utf-8',
            'cache-control': 'no-store',
            'x-frame-options': 'DENY',
            'content-security-policy':
              "default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; connect-src 'self' ws: wss:; font-src 'self'; base-uri 'none'; frame-ancestors 'none'; frame-src 'self'; form-action 'self'"
          });
          return res.end(
            (pathname === '/login' ? LOGIN_UI : pathname === '/' ? APP_UI : ADMIN_UI).replaceAll(
              '__APP_VERSION__',
              buildVersion
            )
          );
        }
        if (!pathname.startsWith('/api/')) return send(res, 404, { error: 'Not found' });
        if (req.method !== 'GET' && req.method !== 'POST') return send(res, 405, { error: 'Method not allowed' });
        if (req.method === 'POST' && !webAuth.sameOrigin(req))
          return send(res, 403, { error: 'Cross-origin request rejected' });
        if (pathname === '/api/auth/login') {
          if (req.method !== 'POST') return send(res, 405, { error: 'POST required' });
          const data = await readWithLimit(req, 4096);
          const outcome = await webAuth.login(req, res, data, outcome =>
            audit('user:' + outcome.user.id, 'web.login', outcome.user.username)
          );
          return send(res, outcome.factor_required ? 202 : 200, outcome);
        }
        let actor = webAuth.authenticate(req);

        if (!actor) return send(res, 401, { error: 'Login required' });
        const native =
          pathname === '/api/sftp/download' &&
          req.method === 'POST' &&
          req.headers['content-type']?.split(';')[0] === 'application/x-www-form-urlencoded';
        const form = native ? await downloadForm(req) : null;
        if (req.method === 'POST' && pathname !== '/api/auth/login' && !webAuth.csrf(actor, req))
          return send(res, 403, { error: 'Invalid CSRF token' });
        const data = raw
          ? uploadMetadata(req, limits.bytes())
          : (form ??
            (req.method === 'POST'
              ? await readWithLimit(
                  req,
                  pathname === '/api/sftp/upload'
                    ? 12 * 1024 * 1024
                    : pathname === '/api/sftp/save'
                      ? 160 * 1024
                      : pathname.startsWith('/api/serial/') || pathname === '/api/sftp/cancel'
                        ? 2048
                        : 65536
                )
              : {}));
        if (req.method === 'POST') {
          const current = webAuth.authenticate(req);
          if (!current || !webAuth.stillActive(current)) return send(res, 401, { error: 'Session or API key expired' });
          if (!webAuth.csrf(current, req)) return send(res, 403, { error: 'Invalid CSRF token' });
          actor = current;
        }
        auditActor = actor;
        auditPath = pathname;
        auditData = req.method === 'GET' ? { host_id: Number(url.searchParams.get('host_id')) } : data;
        if (pathname === '/api/auth/logout') {
          if (req.method !== 'POST') return send(res, 405, { error: 'POST required' });
          getWebFeatures().revokeCredential(actor);
          const result = webAuth.logout(res, actor);
          audit(actorName(actor), 'web.logout', actor.id);
          return send(res, 200, result);
        }
        if (pathname === '/api/auth/me') return send(res, 200, webAuth.read(actor, pathname));
        if (pathname === '/api/auth/session' && req.method === 'GET') return send(res, 200, webAuth.rotateCsrf(actor));
        if (pathname === '/api/auth/password') {
          if (req.method !== 'POST') return send(res, 405, { error: 'POST required' });
          const result = await webAuth.apiHTTP(actor, pathname, data, () =>
            audit(actorName(actor), 'web.password.change', actor.id)
          );
          getWebFeatures().revokeUserSessions(actor.id, actorName(actor));
          return send(res, 200, result);
        }
        if (pathname === '/api/auth/mfa/start' || pathname === '/api/auth/mfa/confirm') {
          if (req.method !== 'POST') return send(res, 405, { error: 'POST required' });
          const result = await webAuth.apiHTTP(actor, pathname, data);
          if (pathname.endsWith('/confirm')) getWebFeatures().revokeUserSessions(actor.id, actorName(actor));
          return send(res, 200, result);
        }
        if (webAuth.mfaRequired(actor.id)) return send(res, 403, { error: 'Authenticator enrollment required' });
        if (pathname.startsWith('/api/serial/')) return send(res, 200, serialWeb.api(req, pathname, data, actor));
        if (req.method === 'POST' && isGrowth(pathname, data)) retention.admitWrite();
        if (pathname.startsWith('/api/settings/')) return await handleSettings(req, res, pathname, data, actor);
        if (
          pathname === '/api/workspace/state' ||
          (pathname === '/api/state' && (actor.role !== 'admin' || actor.source !== 'session'))
        ) {
          if (req.method !== 'GET') return send(res, 405, { error: 'GET required' });
          if (!webAuth.scope(actor, 'web:read') || !webAuth.stillActive(actor))
            return send(res, 403, { error: 'Permission denied' });
          return send(res, 200, workspaceState(actor));
        }
        if (pathname === '/api/enrollment/grant' || pathname === '/api/enrollment/claim') {
          if (req.method !== 'POST') return send(res, 405, { error: 'POST required' });
          if (pathname === '/api/enrollment/claim' || data.enabled !== false) retention.admitWrite();
          return send(
            res,
            200,
            pathname === '/api/enrollment/claim' ? enrollment.claim(actor, data) : enrollment.configure(actor, data)
          );
        }
        if (pathname === '/api/approvals') {
          if (req.method !== 'POST') return send(res, 405, { error: 'POST required' });
          if (!webAuth.liveHuman(actor)) return send(res, 403, { error: 'Human owner session required' });
          return send(res, 200, adminAPI('POST', pathname, data, 'user:' + actor.id));
        }
        if (pathname === '/api/access-requests') {
          if (!webAuth.liveHuman(actor)) return send(res, 403, { error: 'Live human session required' });
          if (req.method === 'POST') return send(res, 200, accessRequests.resolve(actor, data));
          if (req.method !== 'GET') return send(res, 405, { error: 'GET or POST required' });
          return send(
            res,
            200,
            ownerInbox({ many, webAuth, allowed, validJob, describeApproval, approvalReuseOptions }, actor, {
              legacy: true
            }).access_requests
          );
        }
        if (pathname === '/api/owner/inbox') {
          if (req.method !== 'GET') return send(res, 405, { error: 'GET required' });
          return send(
            res,
            200,
            ownerInbox({ many, webAuth, allowed, validJob, describeApproval, approvalReuseOptions }, actor, {
              cursor: url.searchParams.get('cursor')
            })
          );
        }
        if (pathname === '/api/hosts/transfer') {
          if (req.method !== 'POST') return send(res, 405, { error: 'POST required' });
          if (!webAuth.liveHuman(actor) || actor.role !== 'admin')
            return send(res, 403, { error: 'Human administrator session required' });
          return send(res, 200, adminAPI(req.method, pathname, data, actorName(actor)));
        }
        if (pathname === '/api/hosts/recovery/console') {
          if (req.method !== 'GET') return send(res, 405, { error: 'GET required' });
          const { links } = recovery.read(actor, Number(url.searchParams.get('host_id')));
          const target = links?.find(({ kind }) => kind === url.searchParams.get('kind'))?.url;
          const requestHost = new URL('https://' + (req.headers.host || 'localhost')).hostname.replace(/\.$/, '');
          if (!target || new URL(target).hostname.replace(/\.$/, '') === requestHost)
            return send(res, 404, { error: 'Recovery console unavailable' });
          res.writeHead(303, { location: target, 'referrer-policy': 'no-referrer', 'cache-control': 'no-store' });
          return res.end();
        }
        if (pathname === '/api/hosts/recovery') {
          if (req.method === 'POST') return send(res, 200, recovery.update(actor, data));
          return send(res, 200, recovery.read(actor, Number(url.searchParams.get('host_id'))));
        }
        if (pathname === '/api/hosts/settings') {
          if (req.method !== 'GET') return send(res, 405, { error: 'GET required' });
          const settings = webAuth.hostSettings(actor, Number(url.searchParams.get('host_id')));
          settings.recovery = recovery.manage(actor, settings.host.id);
          settings.enrollment = one(
            'SELECT username,fingerprint FROM enrollment_policy WHERE host_id=?',
            settings.host.id
          );
          settings.retirements = managed.retirementReceipts(actor, settings.host.id);
          return send(res, 200, settings);
        }
        if (pathname === '/api/hosts/share' || pathname === '/api/users/grant') {
          if (req.method !== 'POST') return send(res, 405, { error: 'POST required' });
          const result = await webAuth.apiHTTP(actor, pathname, data, () =>
            audit(
              actorName(actor),
              'host.share.change',
              JSON.stringify({
                identity_id: data.identity_id,
                subject_type: data.subject_type,
                subject_id: data.subject_id,
                enabled: data.enabled,
                capabilities: data.capabilities ?? null
              })
            )
          );
          return send(res, 200, result);
        }
        if (pathname.startsWith('/api/managed-ssh/')) {
          if (req.method !== 'POST') return send(res, 405, { error: 'POST required' });
          return send(res, 200, await managed.handle(pathname, data, actor));
        }
        if (
          req.method === 'POST' &&
          ['/api/hosts/update', '/api/hosts/archive', '/api/identities/archive'].includes(pathname)
        ) {
          const isIdentity = pathname.startsWith('/api/identities/');
          if (!(isIdentity ? webAuth.ownsIdentity(actor, data.id) : webAuth.ownsHost(actor, data.id)))
            return send(res, 403, { error: 'Host owner session required' });
          if (pathname === '/api/hosts/update') {
            const host = one('SELECT address FROM hosts WHERE id=?', data.id);
            if (data.address !== host.address)
              return send(res, 409, { error: 'Address changes require a new enrollment' });
          }
          return send(res, 200, adminAPI(req.method, pathname, data, actorName(actor)));
        }
        // Mounted credentials are operator-provisioned only; arbitrary file paths
        // are not accepted from a host owner (including an administrator).
        if (req.method === 'POST' && ['/api/identities', '/api/identities/update'].includes(pathname))
          return send(res, 403, { error: 'Use managed SSH enrollment' });
        if (req.method === 'POST' && pathname === '/api/toggle' && data.type === 'identity') {
          if (!webAuth.ownsIdentity(actor, data.id)) return send(res, 403, { error: 'Host owner session required' });
          return send(res, 200, adminAPI(req.method, pathname, data, actorName(actor)));
        }
        if (req.method === 'POST' && pathname === '/api/toggle' && data.type === 'host') {
          if (!webAuth.liveHuman(actor) || actor.role !== 'admin')
            return send(res, 403, { error: 'Human administrator session required' });
          return send(res, 200, adminAPI(req.method, pathname, data, actorName(actor)));
        }
        if (
          pathname.startsWith('/api/users') ||
          pathname.startsWith('/api/groups') ||
          pathname.startsWith('/api/keys')
        ) {
          const result =
            req.method === 'GET'
              ? webAuth.read(actor, pathname + url.search)
              : await webAuth.apiHTTP(actor, pathname, data, () =>
                  audit(
                    actorName(actor),
                    'web.identity.' + pathname.slice(5),
                    data.id ?? data.user_id ?? data.username ?? ''
                  )
                );
          if (req.method === 'GET' && req.url === '/api/users' && actor.role === 'admin' && webAuth.liveHuman(actor)) {
            const grants = new Map(
              many('SELECT id,recipient,address,port,username FROM enrollment_policy WHERE host_id IS NULL').map(g => [
                g.recipient,
                g
              ])
            );
            for (const u of result) u.enrollment = grants.get(u.id) ?? null;
          }
          // Disabling an account or changing its privileges disconnects live SSH sessions.
          if (req.method === 'POST' && pathname === '/api/keys/revoke')
            getWebFeatures().revokeCredential({ source: 'key', key_id: data.id }, actorName(actor));
          if (req.method === 'POST' && ['/api/users/update', '/api/users/reset'].includes(pathname))
            getWebFeatures().revokeUserSessions(data.id, actorName(actor));
          return send(res, 200, result);
        }
        if (req.method === 'POST' && pathname === '/api/hosts/group-rename') {
          if (!webAuth.liveHuman(actor)) return send(res, 403, { error: 'Host owner session required' });
          if (typeof data.from !== 'string' || typeof data.to !== 'string')
            return send(res, 400, { error: 'Invalid group name' });
          const hosts = many('SELECT id FROM hosts WHERE folder=? AND archived=0', data.from.trim());
          if (!hosts.length || hosts.some(h => !webAuth.ownsHost(actor, h.id)))
            return send(res, 403, { error: 'Every affected host must be owned by the caller' });
          return send(res, 200, adminAPI(req.method, pathname, data, actorName(actor)));
        }
        if (req.method === 'POST' && pathname === '/api/hosts/organize') {
          if (!webAuth.ownsHost(actor, data.id)) return send(res, 403, { error: 'Host owner session required' });
          return send(res, 200, await getWebFeatures().handle(req, res, pathname, data, actor));
        }
        const scope = pathname.startsWith('/api/sftp/')
          ? pathname === '/api/sftp/preview' ||
            pathname === '/api/sftp/list' ||
            pathname === '/api/sftp/stat' ||
            pathname === '/api/sftp/download'
            ? 'sftp:read'
            : 'sftp:write'
          : pathname.startsWith('/api/terminal/')
            ? 'ssh:connect'
            : pathname.startsWith('/api/console/')
              ? 'ssh:connect'
              : pathname === '/api/state'
                ? 'web:read'
                : pathname.startsWith('/api/agents') ||
                    pathname.startsWith('/api/leases') ||
                    pathname.startsWith('/api/grants') ||
                    pathname.startsWith('/api/approvals') ||
                    pathname.startsWith('/api/command-policy/') ||
                    pathname === '/api/jobs/cancel'
                  ? 'agents:manage'
                  : 'hosts:manage';
        const canCancel =
          pathname === '/api/sftp/cancel' &&
          actor.source === 'session' &&
          (webAuth.scope(actor, 'sftp:read') || webAuth.scope(actor, 'sftp:write'));
        if (!(pathname === '/api/sftp/cancel' ? canCancel : webAuth.scope(actor, scope)))
          return send(res, 403, { error: 'Permission denied' });
        if (
          req.method === 'POST' &&
          (['/api/command-policy/deny', '/api/command-policy/mode'].includes(pathname) ||
            (pathname === '/api/grants' && data.mode === 'standing'))
        ) {
          // Approvals must come from a current human browser session, never an API key.
          const approver = actor.source === 'session' ? webAuth.authenticate(req) : null;
          if (
            approver?.source !== 'session' ||
            approver.kind !== 'human' ||
            approver.role !== 'admin' ||
            !webAuth.scope(approver, 'agents:manage') ||
            !webAuth.csrf(approver, req)
          )
            return send(res, 403, { error: 'Human administrator session required' });
          return send(res, 200, adminAPI(req.method, pathname, data, 'user:' + approver.id));
        }
        if (pathname.startsWith('/api/console/')) return send(res, 200, consoleAPI(req.method, pathname, data, actor));
        if (req.method === 'POST' && pathname === '/api/hosts') {
          if (
            actor.source !== 'session' ||
            actor.kind !== 'human' ||
            actor.role !== 'admin' ||
            !webAuth.stillActive(actor)
          )
            return send(res, 403, { error: 'Human administrator session required' });
          if (one('SELECT 1 FROM enrollment_policy WHERE address=? AND port=?', data.address, Number(data.port || 22)))
            return send(res, 409, { error: 'Destination reserved' });
          return send(res, 200, adminAPI(req.method, pathname, data, 'user:' + actor.id));
        }
        const feature = await getWebFeatures().handle(req, res, pathname, data, actor, scope);
        if (res.headersSent) return;
        if (feature !== false) return send(res, 200, feature);
        if (actor.role !== 'admin') return send(res, 403, { error: 'Admin-only management API' });
        const result = adminAPI(req.method, pathname, data, actorName(actor));

        return send(res, 200, result);
      } catch (e) {
        if (storageError(e)) retention.fault();
        if (res.headersSent) return res.destroy();
        if (raw && !req.complete) res.setHeader('Connection', 'close');
        if (!res.headersSent) send(res, e.status || 500, { error: e.status ? e.message : 'Internal server error' });
        if (!e.status) console.error('Web request failed:', e.code || e.name || 'Error');
      }
    })
  );

  return server;
}
module.exports = { createWeb };
