'use strict';
const assert = require('node:assert/strict'),
  fs = require('node:fs'),
  os = require('node:os'),
  path = require('node:path');
const { chromium } = require('playwright');

(async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ssh-gateway-reconnect-browser-'));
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
    const context = await browser.newContext({ viewport: { width: 1440, height: 900 } });
    const page = await context.newPage(),
      errors = [];
    page.on('pageerror', error => errors.push(error.message));
    const hosts = [
      {
        id: 1,
        name: 'Example host',
        can_manage: true,
        favorite: false,
        address: 'example.com',
        port: 22,
        enabled: true
      }
    ];
    let identities = [
      { id: 10, host_id: 1, username: 'operator', enabled: true, capabilities: ['ssh:connect', 'sftp:read'] }
    ];
    const tickets = [],
      sessions = [],
      input = [],
      sftpRequests = [],
      resizes = [];
    let upcoming, confirmInput, confirmCursor;
    await page.route('**/api/workspace/state', route => route.fulfill({ json: { hosts, identities } }));
    await page.route('**/api/hosts/organize', route => {
      hosts[0].favorite = route.request().postDataJSON().favorite;
      return route.fulfill({ json: { ok: true } });
    });
    await page.route('**/api/terminal/ticket', route => {
      const request = route.request().postDataJSON();
      tickets.push(request);
      return route.fulfill({ json: { ticket: 'synthetic-ticket-' + tickets.length } });
    });
    await page.route('**/api/sftp/list', route => {
      sftpRequests.push(route.request().postDataJSON());
      return route.fulfill({ json: { path: '.', entries: [{ name: 'example.txt', is_dir: false, size: 12 }] } });
    });
    await page.routeWebSocket('**/ws/terminal', ws => {
      const index = sessions.push(ws);
      ws.onMessage(message => {
        const parsed = JSON.parse(message);
        if (parsed.type === 'resize') resizes.push(parsed);
        if (parsed.type === 'input') {
          input.push([index, parsed.data]);
          if (
            input
              .map(([, data]) => data)
              .join('')
              .endsWith('new-input')
          )
            confirmInput?.();
          if (/^\x1b\[\d+;\d+R$/.test(parsed.data)) confirmCursor?.();
        }
      });
      if (index === 1) ws.send(JSON.stringify({ type: 'ready', session_id: 'fixture-shell-1' }));
      else upcoming?.();
    });
    async function hasOutput(value) {
      await page.waitForFunction(async pattern => {
        const { state } = await import('/assets/workspace/state.mjs');
        const buffer = state.tabs.get(state.current)?.terminal.buffer.active;
        if (!buffer) return false;
        for (let i = 0; i < buffer.length; i++)
          if (buffer.getLine(i)?.translateToString(true).includes(pattern)) return true;
        return false;
      }, value);
    }
    await page.goto(base + '/login');
    await page.locator('#username').fill('admin');
    await page.locator('#loginPassword').fill(bootstrap);
    await page.locator('#loginForm button[type=submit]').click();
    await page.locator('#newPassword').fill('Browser_Test_New_Password_1234');
    await page.locator('#confirmPassword').fill('Browser_Test_New_Password_1234');
    await page.locator('#passwordForm button[type=submit]').click();
    await page.locator('#terminalArea').waitFor();
    await require('./terminal-layout.cjs')(context, base);
    const favorite = page.getByRole('button', { name: 'Favorite Example host', exact: true });
    await favorite.press('Enter');
    await page.getByText('Host organization saved.', { exact: true }).waitFor();
    assert.equal(await favorite.getAttribute('aria-pressed'), 'true');
    assert.equal(await favorite.evaluate(button => button === document.activeElement), true);
    await page.locator('#filterOptions').click();
    await page.locator('#favorites').check();
    await favorite.press('Enter');
    await page.getByText('No matching SSH accounts.', { exact: true }).waitFor();
    assert.equal(await page.locator('#filterOptions').evaluate(button => button === document.activeElement), true);
    await page.locator('#favorites').uncheck();
    await page.locator('#filterOptions').click();
    const host = page.locator('[data-identity="10"] .identity'),
      reconnect = page.locator('#reconnect');
    const tabs = page.locator('#tabs .tab'),
      files = page.getByRole('button', { name: 'Files', exact: true });
    await host.click();
    await page.locator('#tabs').getByText('Connected', { exact: true }).waitFor();
    sessions[0].send(JSON.stringify({ type: 'data', data: 'previous shell output\r\n' }));
    await hasOutput('previous shell output');
    // An inactive terminal must respond to the protocol without accepting a
    // browser paste directed at the now-hidden terminal DOM.
    await page.locator('.account-menu summary').click();
    await page.locator('#accountButton').click();
    await page.locator('[data-pane=account]').waitFor();
    await page.locator('.terminal-instance.active .xterm-helper-textarea').evaluate(textarea => {
      const text = new DataTransfer();
      text.setData('text/plain', 'do not send from a hidden terminal');
      textarea.dispatchEvent(new ClipboardEvent('paste', { clipboardData: text, bubbles: true, cancelable: true }));
    });
    const cursorReply = new Promise(resolve => {
      confirmCursor = resolve;
    });
    sessions[0].send(JSON.stringify({ type: 'data', data: '\x1b[6n' }));
    const guard = setTimeout(() => confirmCursor(false), 5000);
    try {
      await cursorReply;
    } finally {
      clearTimeout(guard);
    }
    assert.equal(input.length, 1);
    assert.match(input[0][1], /^\x1b\[\d+;\d+R$/);
    input.length = 0;
    await page.locator('#backWorkspace').click();
    await files.click();
    await page.locator('#files table').waitFor();
    assert.equal(sftpRequests[0].session_id, 'fixture-shell-1');
    // Force the transient minimum grid independently of browser layout timing.
    await page.evaluate(async () => {
      const { state } = await import('/assets/workspace/state.mjs'),
        tab = state.tabs.get(state.current);
      tab.terminal.resize(2, 2);
    });
    for (let n = 0; n < 50 && !resizes.some(r => r.cols === 10 && r.rows === 5); n++)
      await new Promise(resolve => setTimeout(resolve, 20));
    assert.ok(
      resizes.some(r => r.cols === 10 && r.rows === 5),
      'tiny grid is bounded to valid PTY dimensions'
    );
    assert.ok(resizes.every(r => r.cols >= 10 && r.cols <= 500 && r.rows >= 5 && r.rows <= 250));
    await page.setViewportSize({ width: 390, height: 844 });
    await page.locator('.app.explorer-hidden').waitFor();
    assert.equal(await page.locator('#fileOpen').isVisible(), true);
    assert.equal(await page.locator('#fileOpen').isDisabled(), true);
    await page.getByRole('button', { name: 'example.txt', exact: true }).click();
    assert.equal(await page.locator('#fileOpen').getAttribute('aria-label'), 'Download');
    assert.equal(await page.locator('#fileOpen').isEnabled(), true);
    assert.equal(await page.locator('#fileDelete').isVisible(), true);
    assert.equal(await page.locator('#fileDelete').isDisabled(), true);
    await page.locator('#toggleExplorer').click();
    assert.equal(await page.locator('.app>aside').isVisible(), true);
    await page.locator('#toggleExplorer').click();
    await page.setViewportSize({ width: 1440, height: 900 });
    assert.equal(await page.locator('.app>aside').isVisible(), false);
    await page.locator('#toggleExplorer').click();
    await page.setViewportSize({ width: 390, height: 844 });
    await page.locator('.app.explorer-hidden').waitFor();
    // Delay an inert fixture frame before disconnecting. The next ticket must
    // not be requested while the old xterm write callback is outstanding.
    await page.evaluate(async () => {
      const { state } = await import('/assets/workspace/state.mjs'),
        tab = state.tabs.get(state.current);
      const write = tab.terminal.write.bind(tab.terminal);
      const pending = [];
      tab.terminal.write = (data, done) => {
        if (pending.length || data === 'delayed fixture output\r\n') {
          pending.push([data, done]);
          window.releaseFixtureWrite = () => {
            tab.terminal.write = write;
            for (const args of pending) write(...args);
          };
        } else write(data, done);
      };
    });
    sessions[0].send(JSON.stringify({ type: 'data', data: 'delayed fixture output\r\n' }));
    await page.waitForFunction(() => typeof window.releaseFixtureWrite === 'function');
    sessions[0].close();
    await reconnect.waitFor();
    assert.equal(await files.isDisabled(), true);
    assert.equal(await page.locator('[data-pane=files]').isVisible(), false);
    await page.locator('.app>aside').waitFor();
    await page.setViewportSize({ width: 1440, height: 900 });
    const initialTab = await page.evaluate(async () => {
      const { state } = await import('/assets/workspace/state.mjs');
      return state.current;
    });
    await page.locator('#hostList .account-sessions[data-identity="10"] .explorer-session').click();
    assert.equal(tickets.length, 1);
    assert.equal(await page.locator('#tabs .tab').count(), 1);
    fs.mkdirSync('browser-screenshots', { recursive: true });
    await page.screenshot({ path: 'browser-screenshots/reconnect-disconnected.png' });
    const newSocket = new Promise(resolve => {
      upcoming = resolve;
    });
    await reconnect.press('Enter');
    await page.locator('#tabs').getByText('Connecting', { exact: true }).waitFor();
    assert.equal(tickets.length, 1, 'reconnect must wait for the previous parser');
    await page.evaluate(() => {
      window.releaseFixtureWrite();
      delete window.releaseFixtureWrite;
    });
    await newSocket;
    await page.keyboard.type('not sent before ready');
    assert.deepEqual(input, []);
    await hasOutput('Reconnecting with a new SSH shell.');
    sessions[1].send(JSON.stringify({ type: 'ready', session_id: 'fixture-shell-2' }));
    await page.locator('#tabs').getByText('Connected', { exact: true }).waitFor();
    await hasOutput('Connected to a new SSH shell.');
    await hasOutput('previous shell output');
    await hasOutput('delayed fixture output');
    const lines = await page.evaluate(async () => {
      const { state } = await import('/assets/workspace/state.mjs'),
        buffer = state.tabs.get(state.current).terminal.buffer.active;
      return Array.from(
        { length: buffer.length },
        (_, index) => buffer.getLine(index)?.translateToString(true) || ''
      ).join('\n');
    });
    assert.ok(lines.indexOf('previous shell output') < lines.indexOf('Reconnecting with a new SSH shell.'));
    assert.ok(lines.indexOf('Reconnecting with a new SSH shell.') < lines.indexOf('Connected to a new SSH shell.'));
    assert.equal(await tabs.count(), 1);
    assert.equal(
      await page.evaluate(async () => {
        const { state } = await import('/assets/workspace/state.mjs');
        return state.current;
      }),
      initialTab
    );
    assert.deepEqual(
      tickets.map(({ identity_id }) => identity_id),
      [10, 10]
    );
    assert.equal(await page.locator('[data-pane=files]').isVisible(), false);
    await page.locator('.terminal-instance.active .xterm-helper-textarea').focus();
    const received = new Promise(resolve => {
      confirmInput = resolve;
    });
    await page.keyboard.type('new-input');
    await received;
    assert.equal(input.map(([, data]) => data).join(''), 'new-input');
    assert.ok(input.every(([index]) => index === 2));
    await files.click();
    await page.locator('#files table').waitFor();
    assert.equal(sftpRequests[1].session_id, 'fixture-shell-2');
    await files.click();
    await page.setViewportSize({ width: 390, height: 844 });
    await page.locator('.terminal-instance.active').scrollIntoViewIfNeeded();
    await hasOutput('previous shell output');
    await page.evaluate(() => new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve))));
    await page.screenshot({ path: 'browser-screenshots/reconnect-narrow.png' });
    assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth + 2));

    sessions[1].close();
    await reconnect.waitFor();
    // The socket opens, but the gateway never reports a ready shell.
    await page.clock.install();
    const stalled = new Promise(resolve => {
      upcoming = resolve;
    });
    await reconnect.click();
    await stalled;
    // Retain the exact callback as a Playwright handle, not a side effect of polling.
    const lateReady = await page.waitForFunction(async () => {
      const { state } = await import('/assets/workspace/state.mjs');
      const tab = state.tabs.get(state.current);
      return tab?.ws.readyState === WebSocket.OPEN && typeof tab.ws.onmessage === 'function'
        ? tab.ws.onmessage
        : false;
    });
    assert.equal(await lateReady.evaluate(callback => typeof callback), 'function');
    await page.keyboard.type('discard-before-ready');
    await page.clock.fastForward(31000);
    await reconnect.waitFor();
    await hasOutput('not ready within 30 seconds');
    await page.screenshot({ path: 'browser-screenshots/ready-timeout.png' });
    const retry = new Promise(resolve => {
      upcoming = resolve;
    });
    await reconnect.click();
    await retry;
    await lateReady.evaluate(callback => {
      callback({ data: JSON.stringify({ type: 'ready', session_id: 'stale-shell' }) });
    });
    await lateReady.dispose();
    assert.equal(
      await page.evaluate(async () => {
        const { state } = await import('/assets/workspace/state.mjs');
        const tab = state.tabs.get(state.current);
        return tab.status === 'Connecting' && tab.sessionId === null;
      }),
      true,
      'a stale ready callback cannot attach a shell to the new attempt'
    );
    assert.ok(await files.isDisabled());
    sessions[3].send(JSON.stringify({ type: 'ready', session_id: 'fixture-shell-4' }));
    await page.locator('#tabs').getByText('Connected', { exact: true }).waitFor();
    await page.clock.fastForward(31000);
    assert.ok(await files.isEnabled());
    assert.equal(input.map(([, data]) => data).join(''), 'new-input');
    // An oversized inert frame closes this session rather than extending the queue.
    sessions[3].send(JSON.stringify({ type: 'data', data: 'x'.repeat(1024 * 1024 + 1) }));
    await page.locator('#tabs').getByText('Failed', { exact: true }).waitFor();
    await reconnect.waitFor();
    assert.ok(await files.isDisabled());
    identities = [];
    await reconnect.click();
    await page.locator('#emptyTerminal').waitFor();
    assert.equal(tickets.length, 4);
    assert.equal(await tabs.count(), 0);
    assert.deepEqual(errors, []);
    console.log('Fresh reconnect browser checks passed.');
  } finally {
    await browser?.close();
    await app?.close();
    fs.rmSync(dir, { recursive: true, force: true });
  }
})().catch(error => {
  console.error(error);
  process.exitCode = 1;
});
