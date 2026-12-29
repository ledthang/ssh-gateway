'use strict';
const test = require('node:test'),
  assert = require('node:assert/strict');
const { asUser } = require('./principal-fixture');
const fs = require('node:fs'),
  os = require('node:os'),
  path = require('node:path');
const crypto = require('node:crypto');
const { WebSocket } = require('ws');
const { validateRemotePath, parseKnownHostKeys } = require('../src/ssh/workspace');

test('reject unsafe SFTP paths and accept normal remote paths', () => {
  assert.equal(validateRemotePath('/tmp/safe.txt'), '/tmp/safe.txt');
  assert.throws(() => validateRemotePath(''), /Invalid remote path/);
  assert.throws(() => validateRemotePath('/tmp/a\0b'), /Invalid remote path/);
  assert.throws(() => validateRemotePath('/tmp/a\nb'), /Invalid remote path/);
});

const enabled = !!(process.env.TEST_SSH_KEY && process.env.TEST_KNOWN_HOSTS && process.env.TEST_SSH_PORT);
test('host explorer, SFTP operations, SSH PTY and WS ticket access', { skip: !enabled }, async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ssh-web-ci-'));
  process.env.DATA_DIR = dir;
  process.env.TEST_ADMIN_API_KEY = 'synthetic-web-admin-token-long-enough-for-ci';
  process.env.SSH_KNOWN_HOSTS = process.env.TEST_KNOWN_HOSTS;
  const { server, db, adminAPI } = require('../server');
  db.prepare('UPDATE web_users SET must_change=0 WHERE username=?').run('admin');
  const adminAccount = { id: 1, role: 'admin', kind: 'human', enabled: 1, must_change: 0, source: 'session' };
  process.env.TEST_ADMIN_API_KEY = server.auth.api(adminAccount, '/api/keys/create', {
    name: 'synthetic-ci-admin',
    scopes: ['web:read', 'ssh:connect', 'sftp:read', 'sftp:write', 'hosts:manage', 'users:manage', 'agents:manage'],
    expires_days: 1
  }).token;

  await new Promise(r => server.listen(0, '127.0.0.1', r));
  const base = 'http://127.0.0.1:' + server.address().port;
  const auth = { Authorization: 'Bearer ' + process.env.TEST_ADMIN_API_KEY, 'Content-Type': 'application/json' };
  const post = async (route, body, headers = auth) => {
    const response = await fetch(base + route, { method: 'POST', headers, body: JSON.stringify(body) });
    const content = await response.json();
    assert.equal(response.status, 200, JSON.stringify(content));
    return content;
  };
  let ws = null;
  try {
    const h = adminAPI(
      'POST',
      '/api/hosts',
      { name: 'ci-web-host', address: '127.0.0.1', port: Number(process.env.TEST_SSH_PORT) },
      asUser(1)
    ).id;
    const i = adminAPI('POST', '/api/identities', {
      host_id: h,
      username: 'testoperator',
      key_path: process.env.TEST_SSH_KEY
    }).id;
    adminAPI('POST', '/api/toggle', { type: 'host', id: h, enabled: true });
    adminAPI('POST', '/api/toggle', { type: 'identity', id: i, enabled: true });

    server.auth.api(adminAccount, '/api/users/grant', {
      identity_id: i,
      subject_type: 'user',
      subject_id: adminAccount.id,
      enabled: true
    });
    // Group-granted service user can access only its approved SSH identity.
    const adminActor = { id: 1, role: 'admin', kind: 'human', enabled: 1, must_change: 0, source: 'session' };
    const service = server.auth.api(adminActor, '/api/users', {
      username: 'ci-reader',
      kind: 'service',
      role: 'operator'
    });
    const key = server.auth.api(adminActor, '/api/keys/create', {
      user_id: service.user.id,
      name: 'sftp-operator',
      scopes: ['web:read', 'ssh:connect', 'sftp:read'],
      expires_days: 1
    });
    const deniedIdentity = adminAPI('POST', '/api/identities', {
      host_id: h,
      username: 'nobody',
      key_path: process.env.TEST_SSH_KEY
    }).id;
    adminAPI('POST', '/api/toggle', { type: 'identity', id: deniedIdentity, enabled: true });
    const group = server.auth.api(adminActor, '/api/groups', { name: 'ci-ssh-operators' });
    server.auth.api(adminActor, '/api/groups/member', { user_id: service.user.id, group_id: group.id, enabled: true });
    server.auth.api(adminActor, '/api/users/grant', {
      identity_id: i,
      subject_type: 'group',
      subject_id: group.id,
      enabled: true
    });
    const serviceHeaders = { Authorization: 'Bearer ' + key.token, 'Content-Type': 'application/json' };
    const deniedTicket = await fetch(base + '/api/terminal/ticket', {
      method: 'POST',
      headers: serviceHeaders,
      body: JSON.stringify({ identity_id: deniedIdentity })
    });
    assert.equal(deniedTicket.status, 403);
    const permittedTicket = await fetch(base + '/api/terminal/ticket', {
      method: 'POST',
      headers: serviceHeaders,
      body: JSON.stringify({ identity_id: i })
    });
    assert.equal(permittedTicket.status, 200);
    const deniedWrite = await fetch(base + '/api/sftp/mkdir', {
      method: 'POST',
      headers: serviceHeaders,
      body: JSON.stringify({ identity_id: i, path: '/home/testoperator/no-write-allowed' })
    });
    assert.equal(deniedWrite.status, 403);
    const permittedList = await fetch(base + '/api/sftp/list', {
      method: 'POST',
      headers: serviceHeaders,
      body: JSON.stringify({ identity_id: i, path: '/home/testoperator' })
    });
    assert.equal(permittedList.status, 200);
    const deniedList = await fetch(base + '/api/sftp/list', {
      method: 'POST',
      headers: serviceHeaders,
      body: JSON.stringify({ identity_id: deniedIdentity, path: '/home/testoperator' })
    });
    assert.equal(deniedList.status, 403);
    server.auth.api(adminActor, '/api/users/grant', {
      identity_id: i,
      subject_type: 'group',
      subject_id: group.id,
      enabled: false
    });
    const revokedTicket = await fetch(base + '/api/terminal/ticket', {
      method: 'POST',
      headers: serviceHeaders,
      body: JSON.stringify({ identity_id: i })
    });
    assert.equal(revokedTicket.status, 403);

    const keys = parseKnownHostKeys(process.env.TEST_KNOWN_HOSTS, '127.0.0.1', Number(process.env.TEST_SSH_PORT));
    assert.ok(keys.length, 'SSH host key must be pinned');

    const organizationDenied = await fetch(base + '/api/hosts/organize', {
      method: 'POST',
      headers: auth,
      body: JSON.stringify({ id: h, folder: 'Test fixtures', favorite: true })
    });
    assert.equal(organizationDenied.status, 403);
    const password = 'Synthetic_organization_fixture_password_1234';
    db.prepare('UPDATE web_users SET password=?,must_change=0 WHERE id=1').run(
      require('../src/auth/identity').hashPassword(password)
    );
    const login = await fetch(base + '/api/auth/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username: 'admin', password })
    });
    assert.equal(login.status, 200);
    const logged = await login.json();
    const workspace = await fetch(base + '/', { headers: { Cookie: login.headers.get('set-cookie').split(';')[0] } });
    const html = await workspace.text();
    assert.equal(workspace.status, 200);
    const vendorUrls = [
      ...html.matchAll(/(?:src|href)="(\/vendor\/(?:xterm\.css|xterm\.js|fit\.js)\?v=([a-f0-9]{64}))"/g)
    ];
    assert.equal(vendorUrls.length, 3);
    assert.equal(new Set(vendorUrls.map(m => m[2])).size, 1);
    for (const [url] of vendorUrls.map(m => [m[1]])) {
      for (const target of [url, url.split('?')[0]]) {
        const asset = await fetch(base + target);
        assert.equal(asset.status, 200);
        assert.equal(asset.headers.get('cache-control'), 'no-store');
        await asset.arrayBuffer();
      }
    }
    await post(
      '/api/hosts/organize',
      { id: h, folder: 'Test fixtures', favorite: true },
      {
        Cookie: login.headers.get('set-cookie').split(';')[0],
        'X-CSRF-Token': logged.csrf,
        'Content-Type': 'application/json'
      }
    );
    const state = await (await fetch(base + '/api/state', { headers: auth })).json();
    assert.equal(state.hosts.find(x => x.id === h).folder, 'Test fixtures');
    assert.equal(state.hosts.find(x => x.id === h).favorite, 1);

    const remote = '/home/testoperator/ci-web-' + crypto.randomUUID() + '.txt';
    const text = 'example transfer content';
    await post('/api/sftp/upload', { identity_id: i, path: remote, data: Buffer.from(text).toString('base64') });
    const files = await post('/api/sftp/list', { identity_id: i, path: '/home/testoperator' });
    assert.ok(files.entries.some(e => e.name === path.posix.basename(remote)));
    const stages = entries =>
      entries
        .filter(({ name }) => name.startsWith('.ssh-gateway-upload-'))
        .map(({ name }) => name)
        .sort();
    const duplicate = await fetch(base + '/api/sftp/upload', {
      method: 'POST',
      headers: auth,
      body: JSON.stringify({
        identity_id: i,
        path: remote,
        data: Buffer.from('different fixture content').toString('base64')
      })
    });
    assert.equal(duplicate.status, 409);
    assert.match((await duplicate.json()).error, /already exists/);
    assert.deepEqual(
      stages((await post('/api/sftp/list', { identity_id: i, path: '/home/testoperator' })).entries),
      stages(files.entries)
    );
    const download = await post('/api/sftp/download', { identity_id: i, path: remote });
    assert.equal(Buffer.from(download.data, 'base64').toString(), text);
    const renamed = remote.replace('.txt', '-renamed.txt');
    await post('/api/sftp/rename', { identity_id: i, path: remote, to: renamed });
    await post('/api/sftp/remove', { identity_id: i, path: renamed });
    const directory = '/home/testoperator/ci-web-dir-' + crypto.randomUUID();
    await post('/api/sftp/mkdir', { identity_id: i, path: directory });
    await post('/api/sftp/remove', { identity_id: i, path: directory, is_dir: true });

    const ticket = await post('/api/terminal/ticket', { identity_id: i, cols: 90, rows: 27 });
    assert.ok(ticket.ticket);
    const origin = base;
    ws = new WebSocket(base.replace('http', 'ws') + '/ws/terminal', ['ssh-gateway', 'sgt.' + ticket.ticket], {
      origin,
      headers: auth,
      handshakeTimeout: 7000
    });
    let output = '';
    const complete = await new Promise((resolve, reject) => {
      const timeout = setTimeout(() => reject(new Error('PTY output timeout: ' + output.slice(-400))), 12000);
      ws.on('error', e => {
        clearTimeout(timeout);
        reject(e);
      });
      ws.on('open', () => {});
      ws.on('message', buf => {
        const packet = JSON.parse(buf.toString());
        if (packet.type === 'error') {
          clearTimeout(timeout);
          reject(new Error(packet.message));
        }
        if (packet.type === 'ready') ws.send(JSON.stringify({ type: 'input', data: 'printf ssh-web-ci-marker\r' }));
        if (packet.type === 'data') {
          output += packet.data;
          if (output.includes('ssh-web-ci-marker')) {
            clearTimeout(timeout);
            resolve(output);
          }
        }
      });
    });
    assert.match(complete, /ssh-web-ci-marker/);
    const closed = new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(Error('PTY revocation timeout')), 3000);
      ws.once('close', () => {
        clearTimeout(timer);
        resolve();
      });
    });
    adminAPI('POST', '/api/toggle', { type: 'identity', id: i, enabled: false }, asUser(1));
    adminAPI('POST', '/api/toggle', { type: 'identity', id: i, enabled: true }, asUser(1));
    await closed;
    assert.equal(server.webFeatures.sessions.size, 0);
    assert.ok(db.prepare("SELECT 1 FROM audit WHERE action='terminal.revoke' AND actor='user:1'").get());
    assert.ok(db.prepare("SELECT 1 FROM audit WHERE action='sftp.upload' AND actor LIKE 'key:%:user:1'").get());
    const reuse = new WebSocket(base.replace('http', 'ws') + '/ws/terminal', ['ssh-gateway', 'sgt.' + ticket.ticket], {
      origin,
      headers: auth,
      handshakeTimeout: 5000
    });
    const refused = await new Promise(resolve => {
      reuse.on('error', () => resolve(true));
      reuse.on('unexpected-response', () => resolve(true));
      reuse.on('close', () => resolve(true));
      setTimeout(() => resolve(false), 3000);
    });
    assert.equal(refused, true, 'one-time terminal ticket cannot be reused');
    // Revocation must disconnect only the affected credential, including its unused tickets.
    const revocable = server.auth.api(adminAccount, '/api/keys/create', {
      name: 'fixture-revocable',
      scopes: ['ssh:connect'],
      expires_days: 1
    });
    const revocableHeaders = { Authorization: 'Bearer ' + revocable.token, 'Content-Type': 'application/json' };
    const sessionHeaders = {
      Cookie: login.headers.get('set-cookie').split(';')[0],
      'X-CSRF-Token': logged.csrf,
      'Content-Type': 'application/json'
    };
    const refusedTicket = async (ticket, headers) => {
      const socket = new WebSocket(base.replace('http', 'ws') + '/ws/terminal', ['ssh-gateway', 'sgt.' + ticket], {
        origin,
        headers,
        handshakeTimeout: 3000
      });
      await new Promise((resolve, reject) => {
        socket.once('error', resolve);
        socket.once('open', () => {
          socket.terminate();
          reject(Error('Mismatched terminal credential accepted'));
        });
      });
    };
    const secondLogin = await fetch(base + '/api/auth/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username: 'admin', password })
    });
    assert.equal(secondLogin.status, 200);
    const otherSession = { Cookie: secondLogin.headers.get('set-cookie').split(';')[0] };
    await refusedTicket((await post('/api/terminal/ticket', { identity_id: i }, sessionHeaders)).ticket, otherSession);
    await refusedTicket((await post('/api/terminal/ticket', { identity_id: i }, sessionHeaders)).ticket, {});
    await refusedTicket((await post('/api/terminal/ticket', { identity_id: i }, auth)).ticket, revocableHeaders);
    const revokedSessionTicket = await post(
      '/api/terminal/ticket',
      { identity_id: i },
      { ...otherSession, 'X-CSRF-Token': (await secondLogin.json()).csrf, 'Content-Type': 'application/json' }
    );
    await post(
      '/api/auth/logout',
      {},
      {
        ...otherSession,
        'X-CSRF-Token': (await fetch(base + '/api/auth/session', { headers: otherSession }).then(r => r.json())).csrf,
        'Content-Type': 'application/json'
      }
    );
    await refusedTicket(revokedSessionTicket.ticket, otherSession);
    const openTerminal = async headers => {
      const { ticket } = await post('/api/terminal/ticket', { identity_id: i }, headers);
      const socket = new WebSocket(base.replace('http', 'ws') + '/ws/terminal', ['ssh-gateway', 'sgt.' + ticket], {
        origin,
        headers,
        handshakeTimeout: 7000
      });
      try {
        await new Promise((resolve, reject) => {
          const timeout = setTimeout(() => reject(Error('Fixture terminal did not become ready')), 12000);
          socket.once('error', e => {
            clearTimeout(timeout);
            reject(e);
          });
          socket.on('message', buf => {
            const packet = JSON.parse(buf.toString());
            if (packet.type === 'ready') {
              clearTimeout(timeout);
              resolve();
            } else if (packet.type === 'error') {
              clearTimeout(timeout);
              reject(Error(packet.message));
            }
          });
        });
        return socket;
      } catch (e) {
        socket.terminate();
        throw e;
      }
    };
    const waitClosed = socket =>
      new Promise((resolve, reject) => {
        const timeout = setTimeout(() => reject(Error('Fixture terminal revocation timeout')), 3000);
        socket.once('close', () => {
          clearTimeout(timeout);
          resolve();
        });
      });
    const stale = await post('/api/terminal/ticket', { identity_id: i }, revocableHeaders);
    const victim = await openTerminal(revocableHeaders);
    const survivor = await openTerminal(sessionHeaders);
    try {
      const victimClosed = waitClosed(victim);
      await post('/api/keys/revoke', { id: revocable.id }, sessionHeaders);
      await victimClosed;
      assert.equal(survivor.readyState, WebSocket.OPEN);
      assert.equal(server.webFeatures.sessions.size, 1);
      const staleSocket = new WebSocket(
        base.replace('http', 'ws') + '/ws/terminal',
        ['ssh-gateway', 'sgt.' + stale.ticket],
        { origin, headers: revocableHeaders, handshakeTimeout: 3000 }
      );
      await new Promise((resolve, reject) => {
        staleSocket.once('error', resolve);
        staleSocket.once('open', () => {
          staleSocket.terminate();
          reject(Error('Revoked ticket was accepted'));
        });
      });
      // Natural session expiry must close an idle PTY without client input.
      const sessionClosed = waitClosed(survivor);
      db.prepare('UPDATE web_sessions SET expires=? WHERE user_id=?').run(Date.now() - 1, adminAccount.id);
      await sessionClosed;
      assert.equal(server.webFeatures.sessions.size, 0);
    } finally {
      victim.terminate();
      survivor.terminate();
    }
    const noAuth = await fetch(base + '/api/sftp/list', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ identity_id: i, path: '.' })
    });
    assert.equal(noAuth.status, 401);
    const disabledTicket = await post('/api/terminal/ticket', { identity_id: i, cols: 80, rows: 24 });
    adminAPI('POST', '/api/toggle', { type: 'identity', id: i, enabled: false });
    const response = await fetch(base + '/api/terminal/ticket', {
      method: 'POST',
      headers: auth,
      body: JSON.stringify({ identity_id: i })
    });
    assert.equal(response.status, 403);
    assert.ok(disabledTicket.ticket);
  } finally {
    ws?.close();
    await server.shutdown();
    await new Promise(resolve => server.close(resolve));
    db.close();
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
