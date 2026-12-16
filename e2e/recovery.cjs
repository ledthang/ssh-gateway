'use strict';
const assert = require('node:assert/strict'),
  fs = require('node:fs'),
  os = require('node:os'),
  path = require('node:path');
const { chromium } = require('playwright');

(async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ssh-gateway-recovery-browser-'));
  process.env.DATA_DIR = dir;
  process.env.REQUIRE_ADMIN_MFA = 'false';
  process.env.RECOVERY_CONSOLES_JSON = JSON.stringify([
    { host_id: 1, address: 'build.example.com', port: 22, kvm: 'https://console.example.com/' }
  ]);
  let bootstrap = '';
  const log = console.log;
  console.log = (...args) => {
    const line = args.join(' ');
    if (line.startsWith('Password: ')) bootstrap = line.slice(10);
  };
  let app, browser;
  try {
    try {
      app = require('../server');
    } finally {
      console.log = log;
    }
    const { db, server } = app;
    db.exec(`INSERT INTO hosts(id,name,address,port,enabled) VALUES(1,'Example build','build.example.com',22,1),(2,'Example test','test.example.com',22,1);
 INSERT INTO host_ownership VALUES(1,1,1),(2,1,1);
 INSERT INTO identities(id,host_id,username,key_path,enabled) VALUES(10,1,'operator','/fixture/private',1);
 INSERT INTO web_permissions VALUES(10,'user',1,1);`);
    await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
    const base = 'http://127.0.0.1:' + server.address().port;
    browser = await chromium.launch({ headless: true });
    const page = await browser.newPage({ viewport: { width: 1440, height: 900 } }),
      errors = [];
    page.on('pageerror', error => errors.push(error.message));
    await page.route('**/api/terminal/ticket', route =>
      route.fulfill({ json: { ticket: 'synthetic-browser-ticket' } })
    );
    await page.routeWebSocket('**/ws/terminal', ws => {
      ws.send(JSON.stringify({ type: 'error', stage: 'tcp' }));
      ws.close();
    });
    await page.goto(base + '/login');
    await page.locator('#username').fill('admin');
    await page.locator('#loginPassword').fill(bootstrap);
    await page.locator('#loginForm button[type=submit]').click();
    await page.locator('#newPassword').fill('Browser_Test_New_Password_1234');
    await page.locator('#confirmPassword').fill('Browser_Test_New_Password_1234');
    await page.locator('#passwordForm button[type=submit]').click();

    await page.locator('#toggleExplorer').click();
    const search = page.locator('#findConnection');
    await search.fill('missing');
    assert.equal(await page.locator('#quickAccounts button').count(), 0);
    await search.fill('operator@build');
    await search.press('ArrowDown');
    assert.equal(await page.locator('#quickAccounts button:focus').count(), 1);
    await page.keyboard.press('ArrowUp');
    assert.equal(await page.evaluate(() => document.activeElement.id), 'findConnection');
    await search.clear();
    await page.locator('#toggleExplorer').click();
    await page.locator('#filterOptions').press('Enter');
    await page.locator('#favorites').check();
    assert.equal(await page.locator('#hostList .identity').count(), 0);
    await page.locator('#favorites').uncheck();
    await page.locator('#filterOptions').click();
    await page.getByRole('button', { name: 'Favorite Example build', exact: true }).click();
    await page.locator('#quickAccounts h3').filter({ hasText: 'Favorites' }).waitFor();
    assert.equal(await page.locator('#quickAccounts button').count(), 1);
    const panel = page.locator('#hostRecovery'),
      settings = page.locator('#recoverySettings');
    assert.equal(
      await page.getByRole('button', { name: 'Console & recovery for Example build', exact: true }).count(),
      0
    );
    assert.equal(
      await page.getByRole('button', { name: 'Console & recovery for Example test', exact: true }).count(),
      0
    );
    await page.getByRole('button', { name: 'Host Settings for Example build' }).click();
    await settings.locator('summary').waitFor();
    await settings.locator('summary').press('Enter');
    await page.locator('#recoveryKvm').check();
    assert.equal(await page.locator('#recoveryHypervisorRow').isVisible(), false);
    await page.locator('#recoveryNotes').fill('Use independent sign-in. <fixture>');
    await page.locator('#recoveryShared').check();
    fs.mkdirSync('browser-screenshots', { recursive: true });
    await page.screenshot({ path: 'browser-screenshots/recovery-settings.png' });
    await page.setViewportSize({ width: 390, height: 844 });
    await page.screenshot({ path: 'browser-screenshots/recovery-settings-narrow.png' });
    await page.setViewportSize({ width: 1440, height: 900 });
    await page.getByRole('button', { name: 'Save console & recovery settings' }).click();
    await page.getByText('Console & recovery settings saved.', { exact: true }).waitFor();
    await page.locator('#closeHostSettings').click();

    assert.equal(
      await page.getByRole('button', { name: 'Console & recovery for Example test', exact: true }).count(),
      0
    );
    await page.getByRole('button', { name: 'Console & recovery for Example build' }).press('Enter');
    const link = panel.getByRole('link', { name: 'Open remote KVM', exact: true });
    await link.waitFor();
    assert.equal(await link.getAttribute('href'), '/api/hosts/recovery/console?host_id=1&kind=kvm');
    assert.equal(await link.getAttribute('rel'), 'noopener noreferrer');
    assert.equal(await link.getAttribute('referrerpolicy'), 'no-referrer');
    assert.equal(await link.getAttribute('target'), '_blank');
    assert.equal(await page.locator('#hostRecoveryNotes').innerText(), 'Use independent sign-in. <fixture>');
    assert.equal(await panel.getByRole('link').count(), 1);
    await page.screenshot({ path: 'browser-screenshots/recovery.png' });
    await page.setViewportSize({ width: 390, height: 844 });
    await page.screenshot({ path: 'browser-screenshots/recovery-narrow.png' });
    const bounds = await panel.boundingBox();
    assert.ok(bounds.x >= 0 && bounds.x + bounds.width <= 391);
    await page.keyboard.press('Escape');
    assert.equal(
      await page
        .getByRole('button', { name: 'Console & recovery for Example build' })
        .evaluate(el => document.activeElement === el),
      true
    );
    await page.locator('#quickAccounts button').press('Enter');
    assert.ok(await page.locator('#terminalInfo').evaluate(el => el.getBoundingClientRect().bottom <= innerHeight));
    await page.locator('#sessionPicker').click();
    await page.locator('#sessionQuery').fill('build');
    assert.equal(await page.locator('#sessionResults button[data-choice^="tab:"]').count(), 1);
    assert.equal(await page.locator('#sessionResults button[data-choice^="new:"]').count(), 1);
    await page.locator('#sessionResults button[data-choice^="tab:"]').press('Enter');
    assert.equal(await page.locator('#tabs .tab').count(), 1);
    assert.equal(await page.locator('#sessionDialog').isVisible(), false);
    await page.getByRole('button', { name: 'Connection details' }).click();
    await page.getByRole('button', { name: 'Console & recovery', exact: true }).click();
    await link.waitFor();
    assert.equal(await page.locator('#connectionDiagnostics').isVisible(), false);
    assert.deepEqual(errors, []);
    console.log('Host recovery browser checks passed.');
  } finally {
    await browser?.close();
    await app?.close();
    fs.rmSync(dir, { recursive: true, force: true });
  }
})().catch(error => {
  console.error(error);
  process.exitCode = 1;
});
