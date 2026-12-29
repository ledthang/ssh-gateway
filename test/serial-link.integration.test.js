'use strict';
const test = require('node:test'),
  assert = require('node:assert/strict');
const fs = require('node:fs'),
  os = require('node:os'),
  path = require('node:path');
const { spawn } = require('node:child_process');
const { createInterface } = require('node:readline');
const { once } = require('node:events');
const { setTimeout: delay } = require('node:timers/promises');
const { openSerialLink } = require('../src/services/serial-link');

test(
  'Node link talks to the Python worker over a private Unix socket with a PTY',
  {
    skip: process.env.SERIAL_LINK_INTEGRATION !== '1',
    timeout: 6000
  },
  async t => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sg-link-'));
    const endpoint = path.join(dir, 'console.sock');
    const worker = spawn('python3', ['-B', '-m', 'serial.link_fixture', endpoint], {
      cwd: path.join(__dirname, '..'),
      stdio: ['ignore', 'pipe', 'inherit']
    });
    const exited = once(worker, 'close');
    t.after(async () => {
      worker.kill();
      await exited.catch(() => {});
      fs.rmSync(dir, { recursive: true, force: true });
    });
    const lines = createInterface({ input: worker.stdout });
    const line = await Promise.race([once(lines, 'line').then(([value]) => value), exited.then(() => null)]);
    assert.equal(line, 'READY');
    lines.close();
    const start = options => {
      const link = openSerialLink({
        socketPath: endpoint,
        portId: 'example-port',
        enrollment: 'd2753586-a40a-4995-9cb9-b11297759c64',
        authorized: () => true,
        onOutput: () => {},
        ...options
      });
      t.after(() => link.close());
      return link;
    };
    await assert.rejects(start({ enrollment: '8ef9d14a-d25b-41d3-adec-698c25627791' }).ready, {
      code: 'protocol-error'
    });
    const payload = Buffer.from([0, 255, 10, 3, 65, 66, 67]);
    const echoed = Promise.withResolvers(),
      ended = Promise.withResolvers(),
      parts = [];
    let permission = true;
    const first = start({
      authorized: () => permission,
      onOutput: chunk => {
        parts.push(chunk);
        if (parts.reduce((n, part) => n + part.length, 0) >= payload.length) echoed.resolve(Buffer.concat(parts));
      },
      onClose: ended.resolve
    });
    assert.equal(await first.ready, 115200);
    first.resumeOutput();
    await assert.rejects(start().ready, { code: 'busy' });
    assert.equal(first.write(payload), true);
    assert.deepEqual(await echoed.promise, payload);
    permission = false;
    assert.equal(await ended.promise, 'revoked');
    assert.equal(first.write(payload), false);
    // The peer can observe socket teardown a little after the Node close.
    // Retry only in this fixture to prove eventual release; the link itself never retries.
    for (let attempt = 0; attempt < 6; attempt++) {
      const next = start();
      try {
        await next.ready;
        next.close();
        return;
      } catch (error) {
        if (error.code !== 'busy' || attempt === 5) throw error;
      }
      await delay(25);
    }
  }
);
