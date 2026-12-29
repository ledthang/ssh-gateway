'use strict';
const assert = require('node:assert/strict');
module.exports = async function checkPermissions(page) {
  const dialog = page.getByRole('dialog'),
    octal = dialog.getByLabel('Octal');
  const save = () => dialog.getByRole('button', { name: 'Save', exact: true }).click();
  const row = name => page.locator('#files tr[data-file="' + name + '"]');
  const rights = (name, mode) => row(name).locator('.file-mode').filter({ hasText: mode }).waitFor();
  const remove = async name => {
    await row(name).locator('input').check();
    await page.locator('#fileDelete').click();
    await page.locator('#dialogOK').click();
    await row(name).waitFor({ state: 'detached' });
    await page.locator('#files table').waitFor();
  };
  const name = 'example-mode.txt';
  await page.locator('#newFile').click();
  await dialog.getByRole('textbox', { name: 'Name', exact: true }).fill(name);
  assert.equal(await octal.inputValue(), '0600');
  await dialog.getByRole('checkbox', { name: 'Group read' }).check();
  assert.equal(await octal.inputValue(), '0640');
  await save();
  await rights(name, 'rw-r-----');
  await row(name).locator('.file-mode').press('Enter');
  await octal.fill('888');
  assert.equal(await octal.evaluate(input => input.checkValidity()), false);
  await octal.fill('0644');
  assert.ok(await dialog.getByRole('checkbox', { name: 'Others read' }).isChecked());
  await save();
  await rights(name, 'rw-r--r--');
  await remove(name);
  await page.locator('#uploadMode').click();
  await octal.fill('0640');
  const picker = page.waitForEvent('filechooser');
  await dialog.getByRole('button', { name: 'Choose file' }).click();
  await (await picker).setFiles({ name, mimeType: 'text/plain', buffer: Buffer.from('example') });
  await rights(name, 'rw-r-----');
  await remove(name);
};
