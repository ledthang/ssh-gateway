'use strict';
const assert = require('node:assert/strict');
module.exports = async function checkTransfers(page, chooseUpload) {
  const upload = '**/api/sftp/upload',
    status = '**/api/sftp/transfer-status';
  const result = page.locator('#uploadResult'),
    activity = page.locator('#fileActivity');
  await page.route(upload, route => route.fulfill({ status: 413, contentType: 'text/html', body: 'Too large' }), {
    times: 1
  });
  await chooseUpload('proxy.bin', 1024);
  await result.filter({ hasText: 'HTTP 413' }).waitFor();

  let release;
  const hold = new Promise(resolve => {
    release = resolve;
  });
  await page.route(
    upload,
    async route => {
      await hold;
      await route.abort().catch(() => {});
    },
    { times: 1 }
  );
  await page.route(status, route => route.fulfill({ status: 404, json: {} }));
  await chooseUpload('stop.bin', 1024);
  await activity.filter({ hasText: 'Waiting for gateway registration' }).waitFor();
  await activity.filter({ hasText: 'Gateway status unavailable' }).waitFor();
  await page.locator('#fileCancel').press('Enter');
  await result.filter({ hasText: 'Remote outcome unknown' }).waitFor();
  release();
  await page.unroute(status);

  let samples = 0,
    finish;
  const pending = new Promise(resolve => {
    finish = resolve;
  });
  await page.route(
    upload,
    async route => {
      await pending;
      await route.fulfill({ status: 409, json: { error: 'Destination exists' } });
    },
    { times: 1 }
  );
  await page.route(status, route => {
    if (++samples === 1) return route.fulfill({ status: 404, json: {} });
    return route.fulfill({ json: { phase: 'writing', bytes: samples === 2 ? 256 : 512, total: 1024 } });
  });
  await chooseUpload('progress.bin', 1024);
  await activity.filter({ hasText: /50%.*512 B.*1.0 KiB.*B\/s.*ETA/ }).waitFor();
  assert.ok(await page.locator('#fileCancel').isEnabled());
  finish();
  await result.filter({ hasText: 'Destination exists' }).waitFor();
  await page.unroute(status);

  // An outcome that arrives after the pane closed is still reported with its destination.
  let settle;
  const late = new Promise(resolve => {
    settle = resolve;
  });
  await page.route(
    upload,
    async route => {
      await late;
      await route.fulfill({ status: 409, json: { error: 'Destination exists' } });
    },
    { times: 1 }
  );
  const sent = page.waitForRequest(upload);
  await chooseUpload('background.bin', 1024);
  await sent;
  await page.locator('#toggleFiles').click();
  settle();
  await page
    .locator('#toast')
    .filter({ hasText: /@.+: Upload failed: Destination exists/ })
    .waitFor();
  await page.locator('#toggleFiles').click();
  await page.locator('#files table').waitFor();
};
