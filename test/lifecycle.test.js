'use strict';
const test = require('node:test'),
  assert = require('node:assert/strict');
const fs = require('node:fs'),
  os = require('node:os'),
  path = require('node:path');
const { once } = require('node:events');
const { DatabaseSync } = require('node:sqlite');
const { loadConfig } = require('../src/config');
const { createApplication } = require('../src/application');
test('application closes both listeners and marks queued work interrupted without replay', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'gateway-lifecycle-'));
  let app;
  try {
    app = createApplication(loadConfig({ DATA_DIR: dir }));
    app.server.listen(0, '127.0.0.1');
    app.mcpServer.listen(0, '127.0.0.1');
    await Promise.all([once(app.server, 'listening'), once(app.mcpServer, 'listening')]);
    const now = Date.now();
    app.db
      .prepare("INSERT INTO jobs(id,command,status,created,expires) VALUES(?,?,'queued',?,?)")
      .run('fixture-job', 'uptime', now, now + 60000);
    app.db
      .prepare("INSERT INTO console_jobs(id,command,status,created) VALUES(?,?,'queued',?)")
      .run('fixture-console', 'uptime', now);
    await Promise.all([app.close(), app.close()]);
    assert.equal(app.server.listening, false);
    assert.equal(app.mcpServer.listening, false);
    const db = new DatabaseSync(path.join(dir, 'gateway.sqlite'));
    try {
      assert.equal(db.prepare("SELECT status FROM jobs WHERE id='fixture-job'").get().status, 'interrupted');
      assert.equal(
        db.prepare("SELECT status FROM console_jobs WHERE id='fixture-console'").get().status,
        'interrupted'
      );
    } finally {
      db.close();
    }
  } finally {
    if (app) await app.close();
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
