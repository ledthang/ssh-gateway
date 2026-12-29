'use strict';
const assert = require('node:assert/strict'),
  fs = require('node:fs'),
  os = require('node:os'),
  path = require('node:path');
const { chromium } = require('playwright');

(async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ssh-gateway-diagnostics-'));
  process.env.DATA_DIR = dir;
  process.env.REQUIRE_ADMIN_MFA = 'false';
  let bootstrap = '';
  const log = console.log;
  console.log = (...args) => {
    const line = args.join(' ');
    if (line.startsWith('Password: ')) bootstrap = line.slice(10);
  };
  let server, browser;
  try {
    try {
      ({ server } = require('../server'));
    } finally {
      console.log = log;
    }
    await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
    const base = 'http://127.0.0.1:' + server.address().port;
    browser = await chromium.launch({ headless: true });
    const context = await browser.newContext({
      viewport: { width: 1440, height: 900 },
      permissions: ['clipboard-read', 'clipboard-write']
    });
    const page = await context.newPage(),
      errors = [];
    page.on('pageerror', error => errors.push(error.message));
    const hosts = [
      { id: 1, name: 'Example build', address: 'build.example.com', port: 2222, enabled: true },
      { id: 2, name: 'Example backup', address: 'backup.example.com', port: 22, enabled: true }
    ];
    const identities = [
      { id: 10, host_id: 1, username: 'operator', enabled: true, capabilities: ['ssh:connect'] },
      { id: 20, host_id: 2, username: 'backup', enabled: true, capabilities: ['ssh:connect'] }
    ];
    let allowed = identities,
      stage = 'tcp',
      rejectTicket = false,
      sockets = 0;
    await page.route('**/api/workspace/state', route => route.fulfill({ json: { hosts, identities: allowed } }));
    await page.route('**/api/terminal/ticket', route =>
      rejectTicket
        ? route.fulfill({ status: 503, json: { error: 'Raw fixture: /not-publishable-fixture-path' } })
        : route.fulfill({ json: { ticket: 'synthetic-browser-ticket' } })
    );
    await page.routeWebSocket('**/ws/terminal', ws => {
      sockets++;
      if (stage === 'close_after_open') {
        ws.onMessage(() => ws.close());
        return;
      }
      if (stage !== null)
        ws.send(JSON.stringify({ type: 'error', stage, message: 'Raw fixture: /not-publishable-fixture-path' }));
      ws.close();
    });

    await page.goto(base + '/login');
    await page.locator('#username').fill('admin');
    await page.locator('#loginPassword').fill(bootstrap);
    await page.locator('#loginForm button[type=submit]').click();
    await page.locator('#newPassword').fill('Browser_Test_New_Password_1234');
    await page.locator('#confirmPassword').fill('Browser_Test_New_Password_1234');
    await page.locator('#passwordForm button[type=submit]').click();
    const host1 = page.locator('[data-identity="10"] .identity'),
      host2 = page.locator('[data-identity="20"] .identity');
    const trigger = page.locator('#connectionDetails'),
      dialog = page.locator('#connectionDiagnostics');
    const failure = page.locator('#connectionFailure'),
      ssh = page.locator('#nativeSshCommand');
    async function openDetails(account, prefix) {
      const sessionCount = await page.locator('#tabs .tab').count();
      const identity = await account.evaluate(el => Number(el.closest('[data-identity]').dataset.identity));
      const known = await page.evaluate(async id => {
        const { state } = await import('/assets/workspace/state.mjs');
        return [...state.tabs.values()].some(
          tab => tab.identity === id && ['Failed', 'Disconnected'].includes(tab.status)
        );
      }, identity);
      if (known) {
        await page.locator('#hostList .account-sessions[data-identity="' + identity + '"] .explorer-session').click();
        assert.equal(await page.locator('#tabs .tab').count(), sessionCount);
        const ticket = page.waitForResponse(response => response.url().endsWith('/api/terminal/ticket'));
        await page.locator('#reconnect').click();
        await ticket;
      } else await account.click();
      await trigger.waitFor({ state: 'visible' });
      await trigger.press('Enter');
      await dialog.waitFor();
      assert.ok(
        (await failure.inputValue()).startsWith(prefix),
        'Expected ' + prefix + '; got ' + (await failure.inputValue())
      );
      assert.doesNotMatch(await failure.inputValue(), /not-publishable/);
      assert.doesNotMatch(await page.locator('#terminalArea').innerText(), /not-publishable/);
    }
    await host1.waitFor();
    assert.equal(await trigger.isVisible(), false);
    await openDetails(host1, 'TCP connection:');
    assert.equal(await ssh.inputValue(), 'ssh -p 2222 -- operator@build.example.com');
    await page.locator('#copyConnectionFailure').click();
    assert.match(await page.evaluate(() => navigator.clipboard.readText()), /^TCP connection:/);
    await page.locator('#copyNativeSsh').click();
    assert.equal(
      await page.evaluate(() => navigator.clipboard.readText()),
      'ssh -p 2222 -- operator@build.example.com'
    );
    fs.mkdirSync('browser-screenshots', { recursive: true });
    await page.screenshot({ path: 'browser-screenshots/connection-diagnostics.png' });
    await page.setViewportSize({ width: 390, height: 844 });
    await page.screenshot({ path: 'browser-screenshots/connection-diagnostics-narrow.png' });
    const bounds = await dialog.boundingBox();
    assert.ok(bounds.x >= 0 && bounds.x + bounds.width <= 391);
    await page.keyboard.press('Escape');
    await dialog.waitFor({ state: 'hidden' });
    assert.equal(await trigger.evaluate(el => document.activeElement === el), true);

    stage = 'host_trust';
    await openDetails(host2, 'Host trust:');
    assert.equal(await ssh.isVisible(), false);
    assert.equal(await ssh.inputValue(), '');
    assert.match(await failure.inputValue(), /verify the pinned host key/);
    await page.keyboard.press('Escape');
    await page.getByRole('button', { name: /Example build \/ operator Failed/ }).click();
    await trigger.click();
    assert.equal(await ssh.inputValue(), 'ssh -p 2222 -- operator@build.example.com');
    await page.keyboard.press('Escape');
    allowed = identities.slice(1);
    await page.locator('#reload').click();
    await host1.waitFor({ state: 'detached' });
    assert.equal(await page.getByRole('button', { name: /Example build \/ operator Failed/ }).count(), 0);

    for (const [observed, label] of [
      ['dns', 'Name resolution'],
      ['authentication', 'Authentication'],
      ['terminal_startup', 'Terminal startup'],
      ['terminal_io', 'Terminal channel'],
      ['unsupported', 'Unknown'],
      ['close_after_open', 'Unknown'],
      [null, 'Browser to gateway']
    ]) {
      stage = observed;
      await openDetails(host2, label + ':');
      assert.equal(await ssh.inputValue(), 'ssh -p 22 -- backup@backup.example.com');
      await page.keyboard.press('Escape');
    }
    const before = sockets;
    rejectTicket = true;
    await openDetails(host2, 'Gateway:');
    assert.equal(sockets, before);
    assert.deepEqual(errors, []);
    console.log('Terminal diagnostics browser checks passed.');
  } finally {
    await browser?.close();
    if (server) await new Promise(resolve => server.close(resolve));
    fs.rmSync(dir, { recursive: true, force: true });
  }
})().catch(error => {
  console.error(error);
  process.exitCode = 1;
});
