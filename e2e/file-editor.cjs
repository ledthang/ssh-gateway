'use strict';
const assert = require('node:assert/strict');

module.exports = async function checkEditor(page) {
  const edit = page.locator('#fileEdit'),
    source = page.locator('#textPreviewSource'),
    save = page.locator('#textSave');
  const status = page.locator('#textPreviewStatus');
  const close = async () => {
    await page.keyboard.press('Escape');
    await page.locator('#textPreview').waitFor({ state: 'hidden' });
    assert.equal(await source.inputValue(), '');
  };
  // Exercise the actual OpenSSH transport, including a re-read after save.
  await edit.press('Enter');
  await status.filter({ hasText: 'Concurrent changes after the final check' }).waitFor();
  await save.waitFor();
  assert.ok(await save.isDisabled());
  const original = await source.inputValue();
  await source.fill(original + '\nEdited through OpenSSH');
  await save.click();
  await status.filter({ hasText: 'Saved.' }).waitFor();
  await close();
  await edit.press('Enter');
  await save.waitFor();
  assert.equal(await source.inputValue(), original + '\nEdited through OpenSSH');
  await close();

  // Unsupported transports still expose a read-only editor.
  await page.route(
    '**/api/sftp/edit',
    route =>
      route.fulfill({
        json: {
          host: 'example-host',
          account: 'operator',
          path: '/example.txt',
          text: 'read only'
        }
      }),
    { times: 1 }
  );
  await edit.press('Enter');
  await status.filter({ hasText: 'Read-only' }).waitFor();
  assert.equal(await source.getAttribute('readonly'), '');
  assert.ok(await save.isHidden());
  await close();

  // Model the UI of a capable adapter without adding a server-side test bypass.
  let outcome = 200,
    calls = 0;
  await page.route('**/api/sftp/edit', route =>
    route.fulfill({
      json: {
        host: 'example-host',
        account: 'operator',
        path: '/example.txt',
        text: 'first line',
        token: 'fixture'
      }
    })
  );
  await page.route('**/api/sftp/save', async route => {
    calls++;
    const data = route.request().postDataJSON();
    assert.equal(data.text, 'edited line');
    assert.equal(data.token, 'fixture');
    await route.fulfill({ status: outcome, json: outcome === 200 ? { ok: true } : { error: 'Fixture rejection' } });
  });
  const open = async () => {
    await edit.press('Enter');
    await save.waitFor();
    assert.equal(await page.locator('#textPreviewName').textContent(), 'operator@example-host · /example.txt');
    assert.ok(await save.isDisabled());
    await source.fill('edited line');
  };
  await open();
  await page.keyboard.press('Escape');
  await page.locator('#dialogCancel').click();
  assert.equal(await source.inputValue(), 'edited line');
  await save.click();
  await status.filter({ hasText: 'Saved.' }).waitFor();
  await close();
  for (const [code, message] of [
    [409, 'File changed'],
    [502, 'Save outcome unknown']
  ]) {
    outcome = code;
    await open();
    await save.click();
    await status.filter({ hasText: message }).waitFor();
    assert.ok(await save.isHidden());
    await page.keyboard.press('Escape');
    await page.locator('#dialogOK').click();
    await page.locator('#textPreview').waitFor({ state: 'hidden' });
  }
  await open();
  // Hiding the browser tab must not discard a changed draft.
  await page.evaluate(() => {
    Object.defineProperty(document, 'hidden', { configurable: true, get: () => true });
    try {
      document.dispatchEvent(new Event('visibilitychange'));
    } finally {
      delete document.hidden;
    }
  });
  assert.ok(await page.locator('#textPreview').isVisible());
  assert.equal(await source.inputValue(), 'edited line');
  // Switching terminal tabs asks before discarding a changed draft.
  const switchAway = () =>
    page.evaluate(async () => (await import('/assets/workspace/files.mjs')).confirmDiscardDraft());
  let decision = switchAway();
  await page.locator('#dialogCancel').click();
  assert.equal(await decision, false);
  assert.equal(await source.inputValue(), 'edited line');
  decision = switchAway();
  await page.locator('#dialogOK').click();
  assert.equal(await decision, true);
  await page.locator('#textPreview').waitFor({ state: 'hidden' });
  await open();
  await page.evaluate(async () => {
    const { state } = await import('/assets/workspace/state.mjs');
    const { updateFileControls } = await import('/assets/workspace/files.mjs');
    const original = state.current;
    try {
      state.current = null;
      updateFileControls();
    } finally {
      state.current = original;
      updateFileControls();
    }
  });
  assert.ok(await page.locator('#textPreview').isHidden());
  assert.equal(await source.inputValue(), '');
  assert.equal(calls, 3);
  await page.unroute('**/api/sftp/edit');
  await page.unroute('**/api/sftp/save');
};
