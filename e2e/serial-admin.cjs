'use strict';
const test = require('node:test'),
  assert = require('node:assert/strict');
const fs = require('node:fs'),
  os = require('node:os'),
  path = require('node:path'),
  https = require('node:https');
const { execFileSync } = require('node:child_process'),
  { randomBytes } = require('node:crypto');
const { chromium } = require('playwright');
const { createApplication } = require('../src/application'),
  { loadConfig } = require('../src/config');

test(
  'Serial setup is contextual to the human account and changes require confirmation',
  { timeout: 25000 },
  async t => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sg-serial-admin-'));
    const enrollment = '8ef9d14a-d25b-41d3-adec-698c25627791';
    const original = console.log;
    let app, server, browser;
    t.after(async () => {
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
          SERIAL_PORT_JSON: JSON.stringify({ id: 'example-port', label: 'Example console', enrollment })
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
  INSERT INTO web_users(id,username,kind,role) VALUES(2,'example-operator','human','operator'),(3,'example-service','service','operator');
  INSERT INTO web_mfa VALUES(1,x'00',-1)`);
    const token = randomBytes(32).toString('base64url'),
      digest = hash(token);
    db.prepare('INSERT INTO web_sessions VALUES(?,?,?,?)').run(
      digest,
      1,
      hash('ssh-gateway/csrf/v2:' + token),
      Date.now() + 60000
    );
    db.prepare('INSERT INTO web_mfa_sessions VALUES(?)').run(digest);
    browser = await chromium.launch({ headless: true });
    const context = await browser.newContext({ ignoreHTTPSErrors: true, viewport: { width: 1440, height: 900 } });
    await context.addCookies([{ name: 'sg_session', value: token, url: base, secure: true, httpOnly: true }]);
    const page = await context.newPage(),
      errors = [];
    page.on('pageerror', error => errors.push(error.name));
    await page.goto(base + '/admin#users/2/overview');
    const grant = page.getByRole('button', { name: 'Grant serial access', exact: true });
    const revoke = page.getByRole('button', { name: 'Revoke serial access', exact: true });
    await grant.waitFor();
    const row = page.locator('.account-property').filter({ hasText: 'Serial console' });
    await row.getByText('Example console · Not granted', { exact: true }).waitFor();
    fs.mkdirSync('browser-screenshots', { recursive: true });
    await grant.focus();
    assert.equal(await grant.evaluate(button => button.matches(':focus-visible')), true);
    await page.screenshot({ path: 'browser-screenshots/serial-admin.png' });
    await page.keyboard.press('Enter');
    const dialog = page.getByRole('dialog', { name: 'Grant serial access?' });
    await dialog.waitFor();
    assert.match(await dialog.innerText(), /example-operator.*Example console/s);
    await dialog.getByRole('button', { name: 'Cancel', exact: true }).click();
    assert.equal(db.prepare('SELECT COUNT(*) n FROM serial_grants').get().n, 0);
    await grant.click();
    await dialog.getByRole('button', { name: 'Confirm', exact: true }).click();
    await revoke.waitFor();
    await row.getByText('Example console · Granted', { exact: true }).waitFor();
    assert.equal(db.prepare('SELECT user_id FROM serial_grants WHERE port_id=?').get('example-port').user_id, 2);

    await page.setViewportSize({ width: 390, height: 844 });
    await row.scrollIntoViewIfNeeded();
    await page.screenshot({ path: 'browser-screenshots/serial-admin-narrow.png' });
    assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth + 2));
    await revoke.click();
    const remove = page.getByRole('dialog', { name: 'Revoke serial access?' });
    await remove.getByRole('button', { name: 'Confirm', exact: true }).click();
    await grant.waitFor();
    assert.equal(db.prepare('SELECT COUNT(*) n FROM serial_grants').get().n, 0);

    await page.goto(base + '/admin#users/3/overview');
    await page.locator('#identityTables .account-properties').getByText('Service account', { exact: true }).waitFor();
    assert.equal(await row.count(), 0);
    assert.deepEqual(errors, []);
  }
);
