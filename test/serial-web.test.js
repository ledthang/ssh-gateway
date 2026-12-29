'use strict';
const test = require('node:test'),
  assert = require('node:assert/strict');
const fs = require('node:fs'),
  os = require('node:os'),
  path = require('node:path'),
  http = require('node:http'),
  crypto = require('node:crypto');
const { once } = require('node:events');
const { WebSocket } = require('ws');
const { loadConfig } = require('../src/config');
const { createApplication } = require('../src/application');
const { createSerialWeb } = require('../src/http/serial');
const { openSerialLink } = require('../src/services/serial-link');
const { Duplex } = require('node:stream');

const port = { id: 'example-port', label: 'Example console', enrollment: '5ef4ff13-c341-4bb5-bfbb-1edfe0cb5172' };
const environment = {
  SERIAL_PORT_JSON: JSON.stringify(port),
  SERIAL_BROWSER_ENABLED: 'true',
  WEB_SECURE_COOKIE: 'true'
};
function setup(t, enabled = true) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sg-serial-web-'));
  const original = console.log;
  let app;
  try {
    console.log = () => {};
    app = createApplication(loadConfig({ DATA_DIR: dir, ...(enabled ? environment : {}) }));
  } finally {
    console.log = original;
  }
  t.after(async () => {
    await app.close();
    fs.rmSync(dir, { recursive: true, force: true });
  });
  const { server, db, hash } = app;
  db.exec(`UPDATE web_users SET must_change=0 WHERE id=1;
  INSERT INTO web_users(id,username,kind,role) VALUES(2,'operator','human','operator'),(3,'automation','service','operator');`);
  for (const id of [1, 2]) db.prepare("INSERT INTO web_mfa VALUES(?,x'00',-1)").run(id);
  function session(id, mfa = true) {
    const secret = crypto.randomBytes(32).toString('base64url');
    const csrf = hash('ssh-gateway/csrf/v2:' + secret),
      digest = hash(secret);
    db.prepare('INSERT INTO web_sessions VALUES(?,?,?,?)').run(digest, id, hash(csrf), Date.now() + 60000);
    if (mfa) db.prepare('INSERT INTO web_mfa_sessions VALUES(?)').run(digest);
    const headers = { cookie: 'sg_session=' + secret, 'x-csrf-token': csrf };
    return { headers, actor: server.auth.authenticate({ headers }) };
  }
  return { app, session };
}

test('browser serial routes are off by default and require explicit HTTPS setup', async t => {
  assert.throws(() => loadConfig({ ...environment, WEB_SECURE_COOKIE: 'false' }), /Browser serial requires/);
  assert.throws(() => loadConfig({ ...environment, SERIAL_PORT_JSON: '' }), /Browser serial requires/);
  const { app, session } = setup(t, false);
  const { headers } = session(1);
  await new Promise(resolve => app.server.listen(0, '127.0.0.1', resolve));
  const r = await fetch('http://127.0.0.1:' + app.server.address().port + '/api/serial/state', { headers });
  assert.equal(r.status, 404);
});

test('browser HTTP serial grants and tickets require live MFA, explicit authorization, Origin and CSRF', async t => {
  const { app, session } = setup(t);
  await new Promise(resolve => app.server.listen(0, '127.0.0.1', resolve));
  const host = '127.0.0.1:' + app.server.address().port,
    base = 'http://' + host,
    origin = 'https://' + host;
  const admin = session(1),
    operator = session(2),
    withoutProof = session(2, false);
  const { token } = app.server.auth.api(admin.actor, '/api/keys/create', {
    user_id: 3,
    name: 'fixture-reader',
    scopes: ['web:read']
  });
  async function req(actor, route, data, overrides = {}) {
    const r = await fetch(base + '/api/serial/' + route, {
      method: data ? 'POST' : 'GET',
      headers: {
        ...actor.headers,
        ...(data ? { 'content-type': 'application/json', origin } : {}),
        ...overrides
      },
      body: data ? JSON.stringify(data) : undefined
    });
    assert.equal(r.headers.get('cache-control'), 'no-store');
    return [r.status, await r.json()];
  }
  assert.deepEqual(await req(admin, 'state'), [200, { port: null }]);
  assert.equal((await req({ ...operator, headers: { authorization: 'Bearer ' + token } }, 'state'))[0], 403);
  assert.equal((await req(withoutProof, 'state'))[0], 403);
  const grant = { port_id: port.id, user_id: 2, enabled: true, expected_enrollment: port.enrollment };
  assert.equal((await req(operator, 'grants', grant))[0], 403);
  assert.equal((await req(admin, 'grants', grant, { 'x-csrf-token': 'invalid' }))[0], 403);
  assert.equal((await req(admin, 'grants', grant, { origin: base }))[0], 403);
  assert.equal((await req(admin, 'grants', grant, { origin: 'https://other.example.com' }))[0], 403);
  assert.equal((await req(admin, 'grants', { ...grant, device: '/example/device' }))[0], 400);
  assert.equal((await req(admin, 'grants', { ...grant, expected_enrollment: 'stale' }))[0], 409);
  assert.equal((await req(admin, 'grants', grant))[0], 200);
  const [stateStatus, state] = await req(operator, 'state');
  assert.equal(stateStatus, 200);
  assert.deepEqual(state.port, { id: port.id, label: port.label, selection: state.port.selection });
  assert.match(state.port.selection, /^[a-f0-9]{64}$/);
  const [, management] = await req(admin, 'grants');
  assert.deepEqual(management.grants, [{ user_id: 2, username: 'operator' }]);
  assert.equal((await req(operator, 'grants'))[0], 403);
  assert.equal((await req(operator, 'ticket', { port_id: 'another-port', selection: state.port.selection }))[0], 404);
  assert.equal((await req(operator, 'ticket', { port_id: port.id }))[0], 400);
  assert.equal((await req(operator, 'ticket', { port_id: port.id, selection: '0'.repeat(64) }))[0], 409);
  const [status, issued] = await req(operator, 'ticket', { port_id: port.id, selection: state.port.selection });
  assert.equal(status, 200);
  assert.match(issued.ticket, /^sgs_/);
  assert.equal(issued.expires_in, 15);
  assert.equal((await req(admin, 'grants', { ...grant, enabled: false }))[0], 200);
  assert.equal(app.serialAccess.consumeTicket(operator.actor, port.id, issued.ticket), null);
});

test('serial WebSocket uses one browser credential and raw binary only, closes on revocation', async t => {
  const { app, session } = setup(t),
    admin = session(1),
    operator = session(2),
    other = session(2);
  const grant = { port_id: port.id, user_id: 2, enabled: true, expected_enrollment: port.enrollment };
  app.serialAccess.setGrant(admin.actor, grant);
  const writes = [];
  let workerCount = 0;
  const web = createSerialWeb({
    serialEnabled: true,
    serialPort: port,
    serialAccess: app.serialAccess,
    webAuth: app.server.auth,
    audit: () => {},
    retention: { failed: () => false, fault: () => {} },
    openLink: options =>
      openSerialLink({
        ...options,
        connect: () => {
          workerCount++;
          let firstWrite = true;
          const socket = new Duplex({
            read() {},
            write(data, _encoding, callback) {
              writes.push(Buffer.from(data));
              callback();
              const response = firstWrite ? Buffer.from('READY 9600\n') : Buffer.from(data);
              firstWrite = false;
              socket.push(response);
            }
          });
          queueMicrotask(() => socket.emit('connect'));
          return socket;
        }
      })
  });
  const server = http.createServer();
  server.on('upgrade', (req, socket, head) => {
    try {
      web.upgrade(req, socket, head);
    } catch {
      socket.destroy();
    }
  });
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  t.after(async () => {
    web.shutdown();
    await new Promise(resolve => server.close(resolve));
  });
  const host = '127.0.0.1:' + server.address().port;
  const ticket = () =>
    app.serialAccess.issueTicket(operator.actor, port.id, app.serialAccess.visiblePort(operator.actor).selection)
      .ticket;
  const connect = (credential, token, origin = 'https://' + host, route = '/ws/serial') => {
    const socket = new WebSocket('ws://' + host + route, ['ssh-gateway-serial', token], {
      headers: { cookie: credential.headers.cookie, origin }
    });
    socket.on('error', () => {});
    t.after(() => socket.terminate());
    return socket;
  };
  async function rejects(socket) {
    await once(socket, 'close').catch(() => {});
    assert.notEqual(socket.protocol, 'ssh-gateway-serial');
  }

  const token = ticket();
  await rejects(connect(other, token));
  await rejects(connect(operator, token, 'http://' + host));
  await rejects(connect(operator, token, 'https://' + host, '/ws/serial?secret=example'));
  const ws = connect(operator, token);
  const [ready, binary] = await once(ws, 'message');
  assert.equal(ready.toString(), 'READY 9600');
  assert.equal(binary, false);
  assert.equal(ws.protocol, 'ssh-gateway-serial');
  await rejects(connect(operator, token));
  const competitor = connect(operator, ticket());
  const [busyCode, busyReason] = await once(competitor, 'close');
  assert.equal(busyCode, 1013);
  assert.equal(busyReason.toString(), 'busy');

  const data = Buffer.from([0, 255, 10, 3]),
    echo = once(ws, 'message');
  ws.send(data);
  const [received, isBinary] = await echo;
  assert.equal(isBinary, true);
  assert.deepEqual(received, data);
  assert.deepEqual(writes, [Buffer.from('OPEN example-port ' + port.enrollment + '\n'), data]);
  assert.equal(workerCount, 1);

  const revoked = once(ws, 'close');
  web.api(
    { method: 'POST', headers: { ...admin.headers, host, origin: 'https://' + host } },
    '/api/serial/grants',
    { ...grant, enabled: false },
    admin.actor
  );
  const [code, reason] = await revoked;
  assert.equal(code, 1008);
  assert.equal(reason.toString(), 'revoked');
  assert.equal(workerCount, 1);
  app.serialAccess.setGrant(admin.actor, grant);
  const strict = connect(operator, ticket());
  await once(strict, 'message');
  const invalid = once(strict, 'close');
  strict.send('text frames are not terminal input');
  assert.equal((await invalid)[1].toString(), 'protocol-error');
  const last = connect(operator, ticket());
  await once(last, 'message');
  const logout = once(last, 'close');
  app.server.auth.logout({ setHeader() {} }, operator.actor);
  assert.equal((await logout)[1].toString(), 'revoked');
  assert.equal(workerCount, 3);
  assert.deepEqual(writes.slice(2), [
    Buffer.from('OPEN example-port ' + port.enrollment + '\n'),
    Buffer.from('OPEN example-port ' + port.enrollment + '\n')
  ]);
});
