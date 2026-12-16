'use strict';
const assert = require('node:assert/strict'),
  fs = require('node:fs'),
  os = require('node:os'),
  path = require('node:path');
const { chromium } = require('playwright');

(async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ssh-gateway-paste-browser-'));
  process.env.DATA_DIR = dir;
  process.env.REQUIRE_ADMIN_MFA = 'false';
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
    await new Promise(resolve => app.server.listen(0, '127.0.0.1', resolve));
    const base = 'http://127.0.0.1:' + app.server.address().port;
    browser = await chromium.launch({ headless: true });
    const page = await browser.newPage({ viewport: { width: 1440, height: 900 } }),
      errors = [];
    page.on('pageerror', error => errors.push(error.message));
    const hosts = [
      { id: 1, name: 'Example host', address: 'example.com', port: 22, enabled: true },
      { id: 2, name: 'Second example', address: 'example.net', port: 22, enabled: true }
    ];
    const identities = [
      { id: 10, host_id: 1, username: 'operator', enabled: true, capabilities: ['ssh:connect'] },
      { id: 20, host_id: 2, username: 'operator', enabled: true, capabilities: ['ssh:connect'] }
    ];
    const input = [];
    let socket;
    const secondInput = [];
    await page.route('**/api/workspace/state', route => route.fulfill({ json: { hosts, identities } }));
    await page.route('**/api/terminal/ticket', route => route.fulfill({ json: { ticket: 'synthetic-ticket' } }));
    await page.routeWebSocket('**/ws/terminal', ws => {
      const receiving = socket ? secondInput : input;
      if (!socket) socket = ws;
      ws.onMessage(message => {
        const parsed = JSON.parse(message);
        if (parsed.type === 'input') receiving.push(parsed.data);
      });
      ws.send(JSON.stringify({ type: 'ready', session_id: 'fixture-shell' }));
    });
    await page.goto(base + '/login');
    await page.locator('#username').fill('admin');
    await page.locator('#loginPassword').fill(bootstrap);
    await page.locator('#loginForm button[type=submit]').click();
    await page.locator('#newPassword').fill('Browser_Test_New_Password_1234');
    await page.locator('#confirmPassword').fill('Browser_Test_New_Password_1234');
    await page.locator('#passwordForm button[type=submit]').click();

    const keys = page.getByRole('group', { name: 'Terminal keys' });
    assert.equal(await keys.isVisible(), false);
    await page.locator('[data-identity="10"] .identity').click();
    await page.locator('#tabs').getByText('Connected', { exact: true }).waitFor();
    const dialog = page.locator('#terminalPaste'),
      text = page.locator('#terminalPasteText');
    async function paste(value) {
      await page.locator('.terminal-instance.active .xterm-helper-textarea').evaluate((textarea, value) => {
        const clipboard = new DataTransfer();
        clipboard.setData('text/plain', value);
        textarea.dispatchEvent(
          new ClipboardEvent('paste', { clipboardData: clipboard, bubbles: true, cancelable: true })
        );
      }, value);
    }
    async function expectInput(want) {
      for (let i = 0; i < 100 && input.join('') !== want; i++) await new Promise(resolve => setTimeout(resolve, 20));
      assert.equal(input.join(''), want);
    }

    await page.context().grantPermissions(['clipboard-read', 'clipboard-write']);
    const esc = keys.getByRole('button', { name: 'Send Esc', exact: true });
    await esc.focus();
    await page.keyboard.press('Enter');
    await page.keyboard.press('Tab');
    assert.equal(await page.evaluate(() => document.activeElement.getAttribute('aria-label')), 'Send Tab');
    await page.keyboard.press('Space');
    await keys.getByRole('button', { name: 'Send Ctrl+C', exact: true }).click();
    await expectInput('\x1b\t\x03');
    input.length = 0;
    await page.evaluate(async () => {
      const { state } = await import('/assets/workspace/state.mjs');
      const terminal = state.tabs.get(state.current).terminal;
      await new Promise(resolve => terminal.write('copy example', resolve));
      terminal.select(0, terminal.buffer.active.baseY + terminal.buffer.active.cursorY, 12);
    });
    await keys.getByRole('button', { name: 'Copy terminal selection', exact: true }).click();
    await page.getByText('Terminal selection copied.', { exact: true }).waitFor();
    assert.equal(await page.evaluate(() => navigator.clipboard.readText()), 'copy example');
    assert.deepEqual(input, []);
    fs.mkdirSync('browser-screenshots', { recursive: true });
    await page.screenshot({ path: 'browser-screenshots/terminal-keys.png' });
    await page.setViewportSize({ width: 390, height: 844 });
    await keys.scrollIntoViewIfNeeded();
    await page.screenshot({ path: 'browser-screenshots/terminal-keys-narrow.png' });
    assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth + 2));
    assert.ok((await esc.boundingBox()).height >= 44);
    const oldEsc = await esc.elementHandle();
    await page.locator('[data-identity="20"] .identity').click();
    await page.locator('#tabs .active').getByText('Connected', { exact: true }).waitFor();
    await oldEsc.evaluate(element => element.click());
    await esc.click();
    for (let i = 0; i < 50 && !secondInput.length; i++) await new Promise(resolve => setTimeout(resolve, 20));
    assert.deepEqual(input, []);
    assert.deepEqual(secondInput, ['\x1b']);
    await page
      .locator('#tabs')
      .getByRole('button', { name: /Example host.*Connected/i })
      .click();
    await page.setViewportSize({ width: 1440, height: 900 });

    await paste('single line');
    await expectInput('single line');
    assert.equal(await dialog.isVisible(), false);
    input.length = 0;
    const short = 'first line\nsecond line';
    await paste(short);
    await dialog.waitFor();
    assert.equal(await text.inputValue(), short);
    assert.match(await page.locator('#terminalPasteTarget').innerText(), /Example host \/ operator/);
    assert.equal(await page.evaluate(() => document.activeElement.textContent), 'Cancel');
    assert.deepEqual(input, []);
    fs.mkdirSync('browser-screenshots', { recursive: true });
    await page.screenshot({ path: 'browser-screenshots/terminal-paste.png' });
    await page.setViewportSize({ width: 390, height: 844 });
    await page.screenshot({ path: 'browser-screenshots/terminal-paste-narrow.png' });
    assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth + 2));
    await page.keyboard.press('Enter');
    await dialog.waitFor({ state: 'hidden' });
    await page.waitForFunction(() => !document.getElementById('terminalPasteText').value);
    assert.deepEqual(input, []);

    await paste(short);
    await dialog.getByRole('button', { name: 'Paste text', exact: true }).click();
    await expectInput('first line\rsecond line');
    input.length = 0;

    socket.send(JSON.stringify({ type: 'data', data: '\x1b[?2004h' }));
    await page.waitForFunction(async () => {
      const { state } = await import('/assets/workspace/state.mjs');
      return state.tabs.get(state.current)?.terminal.modes.bracketedPasteMode;
    });
    const large = 'a'.repeat(4095) + '🙂'.repeat(1400) + '\r\nlast line';
    await paste(large);
    await dialog.waitFor();
    assert.deepEqual(input, []);
    await dialog.getByRole('button', { name: 'Paste text', exact: true }).click();
    await expectInput('\x1b[200~' + large.replace('\r\n', '\r') + '\x1b[201~');
    assert.ok(input.length > 1 && input.every(chunk => Buffer.byteLength(chunk) <= 4096));
    input.length = 0;

    await paste('over limit ' + '🙂'.repeat(20000));
    await page.getByText('Paste limit: 64 KiB of text.', { exact: true }).waitFor();
    assert.equal(await dialog.isVisible(), false);
    await paste('rejected \u001b');
    await page.getByText(/plain text without terminal control characters/).waitFor();
    assert.deepEqual(input, []);
    await paste(short);
    await dialog.waitFor();
    socket.close();
    await dialog.waitFor({ state: 'hidden' });
    assert.equal(await text.inputValue(), '');
    assert.equal(await keys.isVisible(), false);
    assert.deepEqual(input, []);
    assert.deepEqual(errors, []);
    console.log('Terminal paste browser checks passed.');
  } finally {
    await browser?.close();
    await app?.close();
    fs.rmSync(dir, { recursive: true, force: true });
  }
})().catch(error => {
  console.error(error);
  process.exitCode = 1;
});
