'use strict';
const assert = require('node:assert/strict');

module.exports = async function checkLayout(context, base) {
  const page = await context.newPage(),
    errors = [],
    sockets = [],
    inputs = [],
    files = [],
    resizes = [];
  page.on('pageerror', error => errors.push(error.message));
  try {
    const hosts = [{ id: 1, name: 'Example host', address: 'example.com', port: 22, enabled: true }];
    let identities = ['operator', 'reader', 'builder'].map((username, index) => ({
      id: 10 + index,
      host_id: 1,
      username,
      enabled: true,
      capabilities: ['ssh:connect', 'sftp:read']
    }));
    await page.route('**/api/workspace/state', route => route.fulfill({ json: { hosts, identities } }));
    await page.route('**/api/terminal/ticket', route => route.fulfill({ json: { ticket: 'example-ticket' } }));
    await page.route('**/api/sftp/list', route => {
      files.push(route.request().postDataJSON());
      return route.fulfill({ json: { path: '.', entries: [] } });
    });
    await page.routeWebSocket('**/ws/terminal', ws => {
      const n = sockets.push(ws);
      ws.onMessage(message => {
        const frame = JSON.parse(message);
        if (frame.type === 'input') inputs.push([n, frame.data]);
        if (frame.type === 'resize') resizes.push([n, frame.cols, frame.rows]);
      });
      ws.send(JSON.stringify({ type: 'ready', session_id: 'example-' + n }));
      ws.send(JSON.stringify({ type: 'data', data: '\r\nSession ' + n + '\r\n$ ' }));
    });
    await page.goto(base + '/');
    const tabs = page.locator('#tabs .tab'),
      active = page.locator('.terminal-instance.active');
    const count = async n => page.locator('#terminalArea[data-panes="' + n + '"]').waitFor();
    const open = async id => {
      const index = await tabs.count();
      await page.locator('[data-identity="' + id + '"] .identity').click();
      await tabs.nth(index).getByText('Connected', { exact: true }).waitFor();
    };
    const view = name => page.getByRole('button', { name: name + ' view', exact: true }).click();
    const current = () =>
      page.evaluate(async () => {
        const { state } = await import('/assets/workspace/state.mjs');
        return state.tabs.get(state.current)?.sessionId;
      });
    await open(10);
    await open(10);
    await view('Dual');
    await count(2);
    assert.equal(await current(), 'example-2');
    const first = page.locator('.terminal-instance').first();
    await first.locator('.pane-heading button').first().press('Enter');
    await page.keyboard.type('a');
    await page.locator('#toggleFiles').click();
    await page.locator('#files table').waitFor();
    assert.equal(files.at(-1).session_id, 'example-1');
    await page.locator('.terminal-instance').nth(1).locator('.xterm-screen').click();
    assert.equal(await current(), 'example-2');
    assert.ok(await page.locator('[data-pane=files]').isHidden());
    await page.keyboard.type('b');
    for (const target of [first, active]) {
      await target.locator('textarea').evaluate(el => {
        const data = new DataTransfer();
        data.setData('text/plain', 'paste');
        el.dispatchEvent(new ClipboardEvent('paste', { clipboardData: data, bubbles: true, cancelable: true }));
      });
    }
    await page.locator('#toggleFiles').click();
    await page.locator('#files table').waitFor();
    assert.equal(files.at(-1).session_id, 'example-2');
    await page.locator('#toggleFiles').click();
    assert.deepEqual(inputs, [
      [1, 'a'],
      [2, 'b'],
      [2, 'paste']
    ]);
    await page.waitForFunction(async () => {
      const { state } = await import('/assets/workspace/state.mjs');
      return [...state.tabs.values()].every(t => !t.terminal.hasSelection());
    });
    await page.screenshot({ path: 'browser-screenshots/dual.png' });
    const find = page.locator('#terminalFindInput'),
      findStatus = page.locator('#terminalFindStatus');
    const waitStatus = text =>
      findStatus
        .getByText(text, { exact: true })
        .count()
        .then(async n => {
          if (!n)
            await page.waitForFunction(
              text => document.getElementById('terminalFindStatus').textContent === text,
              text
            );
        });
    const waitSelection = expected =>
      page.waitForFunction(async value => {
        const { state } = await import('/assets/workspace/state.mjs');
        // A layout resize can clear the selection before the scheduled find refresh.
        // Require the same tab and match across consecutive paints before asserting.
        const tab = state.tabs.get(state.current);
        if (!tab || tab.terminal.getSelection() !== value) return false;
        for (let i = 0; i < 3; i++) {
          await new Promise(resolve => requestAnimationFrame(resolve));
          if (state.tabs.get(state.current) !== tab || tab.terminal.getSelection() !== value) return false;
        }
        return true;
      }, expected);
    const selection = () =>
      page.evaluate(async () => {
        const { state } = await import('/assets/workspace/state.mjs');
        return state.tabs.get(state.current).terminal.getSelection();
      });
    sockets[1].send(
      JSON.stringify({ type: 'data', data: '\r\n' + 'older line\r\n'.repeat(45) + 'alpha 界🙂\r\nalpha\r\n' })
    );
    await page.waitForFunction(async () => {
      const { state } = await import('/assets/workspace/state.mjs'),
        buffer = state.tabs.get(state.current).terminal.buffer.active;
      return Array.from({ length: buffer.length }, (_, i) => buffer.getLine(i)?.translateToString()).some(line =>
        line.includes('alpha')
      );
    });
    await active.locator('.xterm-helper-textarea').focus();
    await page.keyboard.press('Control+Shift+F');
    await find.waitFor();
    assert.ok(await find.evaluate(el => el === document.activeElement));
    await find.fill('alpha');
    await waitStatus('1 / 2');
    await waitSelection('alpha');
    assert.equal(await selection(), 'alpha');
    await find.press('Enter');
    await waitStatus('2 / 2');
    await find.press('Shift+Enter');
    await waitStatus('1 / 2');
    await find.fill('界🙂');
    await waitStatus('1 / 1');
    await waitSelection('界🙂');
    assert.equal(await selection(), '界🙂');
    await find.fill('missing');
    await waitStatus('No matches');
    assert.equal(await selection(), '');
    await find.fill('older line');
    await waitStatus('1 / 45');
    await page.screenshot({ path: 'browser-screenshots/terminal-find.png' });
    await first.locator('.pane-heading button').first().press('Enter');
    assert.ok(await find.isHidden());
    await page.locator('#terminalFind').click();
    assert.equal(await find.inputValue(), '');
    await find.fill('alpha');
    await waitStatus('No matches');
    await find.press('Escape');
    assert.ok(await first.locator('.xterm-helper-textarea').evaluate(el => el === document.activeElement));
    await page.locator('.terminal-instance').nth(1).locator('.pane-heading button').first().press('Enter');
    assert.deepEqual(inputs, [
      [1, 'a'],
      [2, 'b'],
      [2, 'paste']
    ]);
    await open(11);
    await open(12);
    await view('Quad');
    await count(4);
    assert.equal(await current(), 'example-4');
    await page.waitForFunction(() => {
      const panes = [...document.querySelectorAll('.terminal-instance .xterm-screen')];
      return (
        panes.length === 4 &&
        panes.every(el => {
          const rect = el.getBoundingClientRect(),
            pane = el.closest('.terminal-instance').getBoundingClientRect();
          return (
            rect.width > 100 && rect.height > 100 && rect.right <= pane.right + 1 && rect.bottom <= pane.bottom + 1
          );
        })
      );
    });
    await page.screenshot({ path: 'browser-screenshots/quad.png' });
    await view('Triple');
    await count(3);
    assert.equal(await tabs.count(), 4);
    const pane = i => page.locator('.terminal-instance').nth(i);
    const heading = i => pane(i).locator('.pane-heading button').first();
    const vertical = page.getByRole('separator', { name: 'Resize terminal columns' });
    const horizontal = page.getByRole('separator', { name: 'Resize terminal rows' });
    async function dragBar(bar, x, y) {
      const rect = await bar.boundingBox(),
        left = rect.x + rect.width / 2,
        top = rect.y + rect.height / 2;
      await page.mouse.move(left, top);
      await page.mouse.down();
      await page.mouse.move(left + x, top + y, { steps: 8 });
      await page.mouse.up();
    }
    const original = await first.boundingBox();
    await dragBar(vertical, 90, 0);
    await dragBar(horizontal, 0, -55);
    const resized = await first.boundingBox();
    assert.ok(resized.width > original.width + 60 && resized.height < original.height - 35);
    assert.ok((await pane(3).boundingBox()).width > resized.width);
    await page.screenshot({ path: 'browser-screenshots/triple.png' });
    await vertical.dblclick();
    await horizontal.press('Enter');
    assert.equal(await vertical.getAttribute('aria-valuenow'), '50');
    assert.equal(await horizontal.getAttribute('aria-valuenow'), '50');
    await vertical.press('ArrowRight');
    assert.equal(await vertical.getAttribute('aria-valuenow'), '55');
    await vertical.press('Enter');
    await tabs.nth(2).locator('.tab-label').dragTo(pane(1).locator('.xterm-screen'));
    assert.equal(await current(), 'example-3');
    assert.ok(await pane(1).isHidden());
    assert.ok(await pane(2).isVisible());
    const source = await heading(0).boundingBox(),
      destination = await pane(2).boundingBox();
    await page.mouse.move(source.x + 20, source.y + 10);
    await page.mouse.down();
    await page.mouse.move(destination.x + 80, destination.y + 70, { steps: 12 });
    await page.mouse.move(destination.x + 82, destination.y + 72);
    await page.locator('.terminal-instance.pane-drop').waitFor();
    await page.mouse.up();
    assert.equal(await current(), 'example-1');
    assert.ok((await first.boundingBox()).x > (await pane(2).boundingBox()).x);
    assert.equal(await page.locator('.pane-drop').count(), 0);
    await view('Quad');
    await count(4);
    assert.equal(sockets.length, 4);
    await page.keyboard.press('Alt+Shift+Digit1');
    assert.equal(await current(), 'example-1');
    await first.locator('.pane-heading button').first().press('Enter');
    await page.locator('.terminal-instance').nth(1).getByLabel('Swap with focused pane').click();
    await page.keyboard.press('Alt+Shift+Digit1');
    assert.equal(await current(), 'example-2');
    await page.setViewportSize({ width: 390, height: 820 });
    await count(1);
    assert.ok(await page.locator('#terminalLayout').isHidden());
    assert.equal(await current(), 'example-2');
    await page.screenshot({ path: 'browser-screenshots/panes-narrow.png' });
    await page.locator('#terminalFind').click();
    await find.fill('alpha');
    await waitStatus('1 / 2');
    await page.screenshot({ path: 'browser-screenshots/terminal-find-narrow.png' });
    await find.press('Escape');
    assert.ok(await active.locator('.xterm-helper-textarea').evaluate(el => el === document.activeElement));
    await page.setViewportSize({ width: 1440, height: 900 });
    await count(4);
    for (let i = 1; i <= 4; i++) assert.ok(resizes.some(([n]) => n === i));
    assert.equal(sockets.length, 4);
    sockets[1].close();
    await page.locator('#reconnect').waitFor();
    await page.locator('#terminalFind').click();
    await find.fill('alpha');
    await waitStatus('1 / 2');
    await find.press('Escape');
    assert.equal(sockets.length, 4);
    await page.locator('#reconnect').click();
    await tabs.nth(1).getByText('Connected', { exact: true }).waitFor();
    assert.equal(await current(), 'example-5');
    assert.equal(sockets.length, 5);
    identities = identities.filter(i => i.id !== 11);
    await page.evaluate(async () => {
      await (await import('/assets/workspace/explorer.mjs')).load();
    });
    await count(3);
    assert.equal(await current(), 'example-5');
    await tabs.last().locator('.close-tab').click();
    await count(2);
    await view('Single');
    await count(1);
    assert.equal(await tabs.count(), 2);
    await tabs.first().locator('.tab-label').click();
    assert.equal(await current(), 'example-1');
    assert.equal(sockets.length, 5);
    assert.deepEqual(errors, []);
  } finally {
    await page.close();
  }
};
