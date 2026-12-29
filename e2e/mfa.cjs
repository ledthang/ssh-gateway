'use strict';
const assert = require('node:assert/strict'),
  fs = require('node:fs'),
  os = require('node:os'),
  path = require('node:path');
const { chromium } = require('playwright');
const { createApplication } = require('../src/application'),
  { loadConfig } = require('../src/config'),
  { hashPassword } = require('../src/auth/identity'),
  { hotp } = require('../src/auth/mfa');
(async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'gateway-mfa-e2e-'));
  process.env.REQUIRE_ADMIN_MFA = 'true';
  let app, browser;
  try {
    const log = console.log;
    console.log = () => {};
    try {
      app = createApplication(loadConfig({ DATA_DIR: dir }));
    } finally {
      console.log = log;
    }
    const password = 'Synthetic_Browser_MFA_fixture_1234';
    app.db.prepare("UPDATE web_users SET password=?,must_change=0 WHERE username='admin'").run(hashPassword(password));
    await new Promise(resolve => app.server.listen(0, '127.0.0.1', resolve));
    const base = 'http://127.0.0.1:' + app.server.address().port;
    browser = await chromium.launch({ headless: true });
    const page = await browser.newPage({ viewport: { width: 390, height: 844 } }),
      errors = [];
    page.on('pageerror', error => errors.push(error.name));
    await page.goto(base);
    await page.locator('#loginForm').waitFor();
    await page.screenshot({ path: 'browser-screenshots/mfa-login-mobile.png', fullPage: true });
    await page.locator('#username').fill('admin');
    await page.locator('#loginPassword').fill(password);
    await page.locator('#loginForm button[type=submit]').click();
    await page.locator('#mfaStart').waitFor();
    await page.screenshot({ path: 'browser-screenshots/mfa-enrollment-mobile.png', fullPage: true });
    assert.equal((await page.request.get(base + '/api/state')).status(), 403);
    await page.locator('#mfaPassword').fill(password);
    await page.locator('#mfaStart button').click();
    await page.locator('#mfaConfirm').waitFor();
    await page.route(
      '**/api/auth/mfa/confirm',
      route => route.fulfill({ status: 409, json: { error: 'Enrollment expired' } }),
      { times: 1 }
    );
    await page.locator('#mfaOtp').fill('000000');
    await page.locator('#mfaConfirm button[type=submit]').click();
    await page.locator('#mfaPassword').waitFor();
    assert.equal(await page.locator('#mfaSecret').inputValue(), '');
    assert.equal(await page.locator('#setupQr').evaluate(el => el.width), 0);
    assert.equal((await page.request.get(base + '/api/state')).status(), 403);
    await page.locator('#mfaPassword').fill(password);
    await page.locator('#mfaStart button').click();
    await page.locator('#mfaConfirm').waitFor();
    assert.equal(await page.locator('#setupQr').isVisible(), true);
    assert.equal(await page.locator('#mfaSecret').isVisible(), false);
    await page.locator('#manualSetup summary').click();
    const encoded = await page.locator('#mfaSecret').inputValue();
    let value = 0,
      bits = 0,
      bytes = [];
    for (const char of encoded) {
      value = (value << 5) | 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'.indexOf(char);
      bits += 5;
      if (bits >= 8) {
        bytes.push((value >>> (bits - 8)) & 255);
        bits -= 8;
      }
    }
    const key = Buffer.from(bytes),
      otp = hotp(key, Math.floor(Date.now() / 30000));
    key.fill(0);
    await page.locator('#mfaOtp').fill(otp);
    await page.locator('#mfaConfirm button[type=submit]').click();
    await page.locator('#mfaRecovery').waitFor();
    const recovery = await page.locator('#mfaCodes li').allTextContents();
    assert.equal(recovery.length, 8);
    assert.equal(await page.locator('#setupQr').evaluate(el => el.width), 0);
    const downloaded = page.waitForEvent('download');
    await page.locator('#saveCodes').click();
    assert.equal(fs.readFileSync(await (await downloaded).path(), 'utf8'), recovery.join('\n') + '\n');
    await page.locator('#mfaRecovery a').click();
    await page.locator('#loginForm').waitFor();
    await page.locator('#username').fill('admin');
    await page.locator('#loginPassword').fill(password);
    await page.locator('#loginForm button[type=submit]').click();
    await page.locator('#factorDialog').waitFor();
    assert.equal((await page.request.get(base + '/api/state')).status(), 401);
    await page.keyboard.press('Escape');
    await page.waitForFunction(() => document.querySelector('#loginPassword').value === '');
    await page.locator('#loginPassword').fill(password);
    await page.locator('#loginForm button[type=submit]').click();
    await page.locator('#factorDialog').waitFor();
    await page.route('**/api/auth/login', route => route.fulfill({ json: { user: { id: 1 }, csrf: 'fixture' } }), {
      times: 1
    });
    await page.locator('#loginOtp').fill('000000');
    await page.locator('#factorForm button[type=submit]').click();
    await page.locator('#restartLogin').waitFor();
    assert.ok(await page.locator('#retrySession').isHidden());
    await page.locator('#restartLogin').click();
    await page.locator('#loginPassword').fill(password);
    await page.locator('#loginForm button[type=submit]').click();
    await page.locator('#switchFactor').click();
    let submissions = 0;
    page.on('request', req => {
      if (new URL(req.url()).pathname === '/api/auth/login') submissions++;
    });
    await page.route(
      '**/api/auth/session',
      route => route.fulfill({ status: 503, json: { error: 'Temporary outage' } }),
      { times: 1 }
    );
    await page.locator('#loginOtp').fill(recovery[0]);
    await page.locator('#factorForm button[type=submit]').click();
    await page.locator('#retrySession').waitFor();
    assert.ok(await page.locator('#factorDialog').isHidden());
    assert.equal(await page.locator('#loginOtp').inputValue(), '');
    await page.screenshot({ path: 'browser-screenshots/mfa-session-retry.png' });
    await page.locator('#retrySession').click();
    await page.locator('#terminalArea').waitFor();
    await page.waitForFunction(() => document.documentElement.classList.contains('gateway-authenticated'));
    assert.equal((await page.request.get(base + '/api/state')).status(), 200);
    assert.equal(submissions, 1);
    assert.equal(errors.length, 0);
    console.log('MFA browser enrollment and recovery login passed.');
  } finally {
    if (browser) await browser.close();
    if (app) await app.close();
    fs.rmSync(dir, { recursive: true, force: true });
  }
})().catch(() => {
  console.error('MFA browser regression failed; credential details withheld.');
  process.exitCode = 1;
});
