'use strict';
const test = require('node:test'),
  assert = require('node:assert/strict');
const fs = require('node:fs'),
  os = require('node:os'),
  path = require('node:path'),
  https = require('node:https');
const { execFileSync } = require('node:child_process'),
  { randomBytes } = require('node:crypto');
const { chromium } = require('playwright'),
  { WebSocketServer } = require('ws');
const { createApplication } = require('../src/application'),
  { loadConfig } = require('../src/config');

test('Workspace serial is manual, binary, scoped, and never reconnects by itself', { timeout: 30000 }, async t => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sg-serial-workspace-'));
  const port = { id: 'example-port', label: 'Example console', enrollment: '8ef9d14a-d25b-41d3-adec-698c25627791' };
  const original = console.log;
  const wss = new WebSocketServer({
    noServer: true,
    handleProtocols: offered => (offered.has('ssh-gateway-serial') ? 'ssh-gateway-serial' : false)
  });
  let app, server, browser;
  t.after(async () => {
    for (const client of wss.clients) client.terminate();
    wss.close();
    await browser?.close();
    if (server?.listening) await new Promise(resolve => server.close(resolve));
    await app?.close();
    fs.rmSync(dir, { recursive: true, force: true });
  });
  try {
    console.log = () => {};
    app = createApplication(
      loadConfig({
        DATA_DIR: dir,
        WEB_SECURE_COOKIE: 'true',
        SERIAL_BROWSER_ENABLED: 'true',
        SERIAL_PORT_JSON: JSON.stringify(port),
        RECOVERY_CONSOLES_JSON: JSON.stringify([
          { host_id: 1, address: 'build.example.com', port: 22, serial_enrollment: port.enrollment },
          {
            host_id: 2,
            address: 'test.example.com',
            port: 22,
            serial_enrollment: 'd2753586-a40a-4995-9cb9-b11297759c64'
          }
        ])
      })
    );
  } finally {
    console.log = original;
  }
  const cert = path.join(dir, 'fixture.crt'),
    key = path.join(dir, 'fixture.key');
  execFileSync(
    'openssl',
    [
      'req',
      '-x509',
      '-newkey',
      'rsa:2048',
      '-nodes',
      '-days',
      '1',
      '-subj',
      '/CN=localhost',
      '-keyout',
      key,
      '-out',
      cert
    ],
    { stdio: 'ignore' }
  );
  server = https.createServer(
    { cert: fs.readFileSync(cert), key: fs.readFileSync(key) },
    app.server.listeners('request')[0]
  );
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  const base = 'https://127.0.0.1:' + server.address().port;
  const { db, hash } = app;
  db.exec(`UPDATE web_users SET must_change=0 WHERE id=1;
  INSERT INTO web_users(id,username,kind,role) VALUES(2,'example-operator','human','operator');
  INSERT INTO web_mfa VALUES(1,x'00',-1),(2,x'00',-1);
  INSERT INTO hosts(id,name,address,port,enabled) VALUES(1,'Example build','build.example.com',22,1),(2,'Example test','test.example.com',22,1);
  INSERT INTO host_ownership VALUES(1,2,2),(2,2,2);`);
  const login = (id, mfa = true) => {
    const token = randomBytes(32).toString('base64url'),
      digest = hash(token);
    db.prepare('INSERT INTO web_sessions VALUES(?,?,?,?)').run(
      digest,
      id,
      hash('ssh-gateway/csrf/v2:' + token),
      Date.now() + 60000
    );
    if (mfa) db.prepare('INSERT INTO web_mfa_sessions VALUES(?)').run(digest);
    return token;
  };
  const operator = login(2),
    ungated = login(1, false),
    admin = login(1);
  const actor = token => app.server.auth.authenticate({ headers: { cookie: 'sg_session=' + token } });
  const setGrant = enabled => app.serialAccess.setGrant(actor(admin), { port_id: port.id, user_id: 2, enabled });
  // The HTTP routes issue real single-use tickets. The wire is a synthetic
  // console; the real gateway transport and worker have separate PTY coverage.
  const frames = [];
  let connections = 0,
    peer;
  server.on('upgrade', (req, socket, head) => {
    if (
      req.url !== '/ws/serial' ||
      req.headers.origin !== base ||
      !req.headers.cookie?.split('; ').includes('sg_session=' + operator)
    )
      return socket.destroy();
    const [protocol, ticket, ...rest] = (req.headers['sec-websocket-protocol'] || '').split(',').map(s => s.trim());
    if (
      protocol !== 'ssh-gateway-serial' ||
      rest.length ||
      !ticket ||
      !app.serialAccess.consumeTicket(actor(operator), port.id, ticket)
    )
      return socket.destroy();
    wss.handleUpgrade(req, socket, head, ws => {
      connections++;
      peer = ws;
      ws.on('message', (data, binary) => frames.push({ data, binary }));
    });
  });
  browser = await chromium.launch({ headless: true });
  const context = await browser.newContext({ ignoreHTTPSErrors: true, viewport: { width: 1440, height: 900 } });
  const signIn = async token => {
    await context.addCookies([{ name: 'sg_session', value: token, url: base, secure: true, httpOnly: true }]);
    const state = page.waitForResponse(r => r.url() === base + '/api/serial/state');
    await page.goto(base);
    await state;
  };
  const page = await context.newPage(),
    errors = [];
  page.setDefaultTimeout(5000);
  page.on('pageerror', error => errors.push(error.name));
  const launch = page.getByRole('button', { name: 'Serial console', exact: true });
  await signIn(ungated);
  assert.equal(await launch.isVisible(), false);
  await signIn(operator);
  assert.equal(await launch.isVisible(), false);
  setGrant(true);
  await signIn(operator);
  await launch.waitFor();
  await launch.focus();
  assert.ok(await launch.evaluate(el => el.matches(':focus-visible')));
  const card = page.getByRole('dialog', { name: 'Console & recovery', exact: true }),
    open = card.getByRole('button', { name: 'Open serial console', exact: true });
  const recovery = name => page.getByRole('button', { name: 'Console & recovery for ' + name, exact: true });
  assert.equal(await recovery('Example test').count(), 0);

  await recovery('Example build').press('Enter');
  await open.waitFor();
  fs.mkdirSync('browser-screenshots', { recursive: true });
  await open.focus();
  assert.ok(await open.evaluate(el => el.matches(':focus-visible')));
  await page.screenshot({ path: 'browser-screenshots/serial-recovery.png' });
  await page.setViewportSize({ width: 390, height: 844 });
  await page.screenshot({ path: 'browser-screenshots/serial-recovery-narrow.png' });
  const bounds = await card.boundingBox();
  assert.ok(bounds.x >= 0 && bounds.x + bounds.width <= 390);
  await page.setViewportSize({ width: 1440, height: 900 });
  let tickets = 0;
  page.on('request', request => {
    if (request.url() === base + '/api/serial/ticket') tickets++;
  });
  // A dialog left open does not pin an old grant.
  setGrant(false);
  setGrant(true);
  await open.click();
  await card.getByText('Serial access is no longer available here.').waitFor();
  assert.equal(await open.count(), 0);
  assert.equal(tickets, 0);
  await page.keyboard.press('Escape');
  await recovery('Example build').press('Enter');
  await open.waitFor();
  await open.press('Enter');
  await card.waitFor({ state: 'hidden' });
  assert.equal(tickets, 0);
  const action = page.locator('#serialAction'),
    info = page.locator('#activeSessionInfo'),
    terminal = page.getByRole('textbox', { name: 'Serial / Example console' });
  assert.match(await info.innerText(), /Serial \/ Example console.*Disconnected/);
  assert.equal(connections, 0);
  assert.equal(await page.locator('#toggleFiles').isVisible(), false);
  assert.equal(await page.locator('#hostMetrics').isVisible(), false);
  // Same display port, changed grant: the stale tab must not connect.
  setGrant(false);
  setGrant(true);
  await action.click();
  await terminal.waitFor({ state: 'detached' });
  assert.equal(connections, 0);
  await launch.waitFor();
  await launch.click();
  await action.waitFor();
  const opened = page.waitForEvent('websocket');
  await action.click();
  await opened;
  await until(() => connections === 1);
  await terminal.focus();
  await page.keyboard.type('ignored');
  assert.deepEqual(frames, []);
  assert.equal(await info.locator('.serial-line-profile').count(), 0);
  peer.send('READY 19200');
  await page.getByRole('button', { name: 'Send Ctrl+C', exact: true }).waitFor();
  await waitText(info, /19200 baud.*8N1.*No flow control/);
  const sample = Buffer.from('Example device ready: café\r\n');
  peer.send(sample.subarray(0, sample.indexOf(195) + 1), { binary: true });
  peer.send(sample.subarray(sample.indexOf(195) + 1), { binary: true });
  await page.waitForFunction(() =>
    document.querySelector('.terminal-instance .xterm-rows').innerText.includes('Example device ready: café')
  );
  const paste = async text =>
    terminal.evaluate((el, text) => {
      const data = new DataTransfer();
      data.setData('text/plain', text);
      el.dispatchEvent(new ClipboardEvent('paste', { clipboardData: data, bubbles: true, cancelable: true }));
    }, text);
  const dialog = page.getByRole('dialog', { name: 'Review terminal paste' });
  await paste('show version\nshow status');
  await dialog.waitFor();
  assert.match(await dialog.innerText(), /Serial \/ Example console/);
  await dialog.getByRole('button', { name: 'Cancel' }).click();
  assert.deepEqual(frames, []);
  await paste('café\n?');
  await dialog.getByRole('button', { name: 'Paste text' }).click();
  await expectFrames(frames, 1);
  assert.deepEqual(frames.shift(), { data: Buffer.from('café\r?'), binary: true });
  await paste('a'.repeat(4097));
  await waitText(page.locator('#toast'), /Serial paste limit/);
  assert.deepEqual(frames, []);
  await page.getByRole('button', { name: 'Send Ctrl+C', exact: true }).click();
  await expectFrames(frames, 1);
  assert.deepEqual(frames.shift(), { data: Buffer.of(3), binary: true });
  fs.mkdirSync('browser-screenshots', { recursive: true });
  await page.screenshot({ path: 'browser-screenshots/serial-workspace.png' });
  await page.locator('.account-menu summary').click();
  await page.getByRole('button', { name: 'My account', exact: true }).click();
  assert.equal(await terminal.isVisible(), false);
  await page
    .locator('.terminal-instance .xterm-helper-textarea')
    .evaluate(el =>
      el.dispatchEvent(new KeyboardEvent('keypress', { key: 'x', charCode: 120, bubbles: true, cancelable: true }))
    );
  await page.getByRole('button', { name: 'Workspace', exact: false }).click();
  assert.deepEqual(frames, []);
  assert.equal(connections, 1);
  await page.setViewportSize({ width: 390, height: 844 });
  await page.screenshot({ path: 'browser-screenshots/serial-workspace-narrow.png' });
  assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth + 2));
  assert.ok(await action.evaluate(button => button.getBoundingClientRect().bottom <= window.innerHeight));

  peer.close(1011, 'adapter-offline');
  await waitText(info, /Adapter offline/);
  assert.equal(await info.locator('.serial-line-profile').count(), 0);
  assert.equal(connections, 1);
  const retry = page.waitForEvent('websocket');
  await action.click();
  await retry;
  await until(() => connections === 2);
  peer.close(1013, 'busy');
  await waitText(info, /Port busy/);
  assert.equal(connections, 2);
  assert.deepEqual(frames, []);
  const granted = page.waitForEvent('websocket');
  await action.click();
  await granted;
  await until(() => connections === 3);
  peer.send('READY');
  await page.getByRole('button', { name: 'Send Ctrl+C', exact: true }).waitFor();
  await waitText(info, /Line settings unknown/);
  const released = new Promise(resolve => peer.once('close', resolve));
  await page.getByRole('button', { name: 'Disconnect serial', exact: true }).click();
  await released;
  await waitText(info, /Disconnected/);
  assert.equal(connections, 3);
  const last = page.waitForEvent('websocket');
  await action.click();
  await last;
  await until(() => connections === 4);
  peer.send('READY 115200');
  await page.getByRole('button', { name: 'Send Ctrl+C', exact: true }).waitFor();
  await waitText(info, /115200 baud/);
  setGrant(false);
  peer.close(1008, 'revoked');
  await launch.waitFor({ state: 'hidden' });
  assert.equal(await terminal.count(), 0);
  assert.equal(connections, 4);
  assert.deepEqual(errors, []);
});

async function waitText(locator, expression) {
  await locator.filter({ hasText: expression }).waitFor();
}
async function expectFrames(frames, count) {
  await until(() => frames.length >= count);
  assert.equal(frames.length, count);
}

async function until(condition) {
  for (let i = 0; i < 100 && !condition(); i++) await new Promise(resolve => setTimeout(resolve, 25));
  assert.ok(condition());
}
