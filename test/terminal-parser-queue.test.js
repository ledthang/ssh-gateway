'use strict';
const test = require('node:test'),
  assert = require('node:assert/strict');
async function fixture(options) {
  const { createParserQueue } = await import('../public/assets/workspace/terminal-parser-queue.mjs');
  const pending = [];
  const queue = createParserQueue(
    {
      write(data, done) {
        pending.push({ data, done });
      }
    },
    options
  );
  return { queue, pending };
}
test('UTF-8 bytes and outstanding frames are bounded independently per tab', async () => {
  const a = await fixture({ byteLimit: 8, frameLimit: 3 }),
    b = await fixture({ byteLimit: 8, frameLimit: 3 });
  assert.equal(a.queue.write('éé'), true);
  assert.equal(a.queue.write('abcd'), true);
  assert.equal(a.queue.bytes, 8);
  assert.equal(a.queue.write('x'), false);
  assert.equal(b.queue.write('normal'), true);
  b.pending.shift().done();
  assert.equal(b.queue.bytes, 0);
  a.pending.shift().done();
  assert.equal(a.queue.bytes, 4);
  assert.equal(a.queue.write('x'), true);
  assert.equal(a.queue.write('y'), true);
  assert.equal(a.queue.write('z'), false);
  assert.equal(a.queue.frames, 3);
  for (const entry of a.pending) entry.done();
  assert.equal(a.queue.bytes, 0);
  assert.equal(a.queue.frames, 0);
  assert.equal(a.queue.write('123456789'), false);
  assert.equal(a.queue.write(null), false);
});
test('drain waits for delayed parser callbacks and is cancellable without releasing bytes', async () => {
  const { queue, pending } = await fixture({ byteLimit: 64 });
  queue.write('old output');
  queue.write('local notice');
  let drained = false;
  const barrier = queue.drain().then(ok => {
    drained = ok;
  });
  const controller = new AbortController(),
    cancelled = queue.drain(controller.signal);
  controller.abort();
  assert.equal(await cancelled, false);
  assert.equal(queue.frames, 2);
  pending[0].done();
  await Promise.resolve();
  assert.equal(drained, false);
  pending[1].done();
  await barrier;
  assert.equal(drained, true);
  queue.write('next output');
  const closing = queue.drain();
  queue.dispose();
  assert.equal(await closing, false);
  pending[2].done();
  assert.equal(queue.frames, 0);
  assert.equal(queue.write('after close'), false);
});

test('a rejected renderer write releases capacity without running its success callback', async () => {
  const { createParserQueue } = await import('../public/assets/workspace/terminal-parser-queue.mjs');
  const queue = createParserQueue({
    write() {
      throw Error('fixture renderer failure');
    }
  });
  assert.equal(
    queue.write('fixture', () => assert.fail('Rejected write must not succeed')),
    false
  );
  assert.equal(queue.bytes, 0);
  assert.equal(queue.frames, 0);
  assert.equal(await queue.drain(), true);
});
