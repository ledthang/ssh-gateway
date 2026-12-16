'use strict';
const test = require('node:test'),
  assert = require('node:assert/strict');
const { uploadNewFile } = require('../src/ssh/upload');
const { downloadFile } = require('../src/ssh/transfer');
const { STREAM_WINDOW } = require('../src/ssh/request-window');
const turn = () => new Promise(resolve => setImmediate(resolve));
const guard = () => {},
  block = 32768,
  remotePath = '/fixture.bin';
const options = { guard, remotePath, meter: { start: guard, bytes: guard }, windowSize: 4 };

test('out-of-order writes count acknowledgements and drain before publication or cleanup', async () => {
  for (const fail of [false, true]) {
    const pending = [],
      ops = [];
    let acknowledged = 0;
    const result = uploadNewFile({
      ...options,
      source: [Buffer.alloc(block * 5)],
      expected: block * 5,
      onBytes: n => {
        acknowledged += n;
      },
      call: async (_, op, h, b, start, len, pos) => {
        ops.push(op);
        if (op === 'open') return 'handle';
        if (op === 'write') {
          assert.equal(pos, pending.length * block);
          return new Promise((resolve, reject) => pending.push({ resolve, reject }));
        }
      }
    });
    await turn();
    assert.equal(pending.length, 4);
    pending[3].resolve();
    pending[2].resolve();
    if (fail) pending[1].reject(Error('disk full'));
    else pending[1].resolve();
    await turn();
    assert.equal(acknowledged, block * (fail ? 2 : 3));
    assert.equal(ops.at(-1), 'write');
    pending[0].resolve();
    if (fail) {
      await assert.rejects(result, { status: 502 });
      assert.equal(pending.length, 4);
      assert.ok(!ops.includes('ext_openssh_hardlink'));
    } else {
      await turn();
      assert.ok(!ops.includes('ext_openssh_hardlink'));
      pending[4].resolve();
      assert.equal((await result).size, block * 5);
      assert.equal(ops.at(-2), 'ext_openssh_hardlink');
    }
    assert.equal(ops.at(-1), 'unlink');
  }
});

test('ordered short reads, speculative EOF and slow sink stay within one window', async () => {
  const input = Buffer.alloc(block * 7 + 101),
    output = [];
  for (let i = 0; i < input.length; i++) input[i] = i % 251;
  let calls = 0;
  const size = await downloadFile({
    ...options,
    limit: block * 10,
    call: async (_, op, h, b, start, len, pos) => {
      if (op === 'stat') return { size: block * 10 };
      if (op !== 'read') return;
      calls++;
      if (pos === 0) await turn();
      if (pos >= input.length) throw Object.assign(Error('EOF'), { code: 1 });
      return input.copy(b, start, pos, pos + Math.min(len, 13007));
    },
    write: async chunk => {
      await turn();
      if (!output.length) assert.equal(calls, 4);
      output.push(chunk);
    }
  });
  assert.equal(size, input.length);
  assert.deepEqual(Buffer.concat(output), input);
});

test('eight concurrent generated downloads retain bounded lookahead and enforce growth limit', async () => {
  const limit = 16 * 2 ** 20;
  await Promise.all(
    Array.from({ length: 8 }, async () => {
      let sent = 0;
      await assert.rejects(
        downloadFile({
          ...options,
          windowSize: STREAM_WINDOW,
          limit,
          call: async (_, op, h, b, start, len, pos) => {
            if (op === 'stat') return { size: limit };
            if (op === 'read') {
              assert.ok(pos + len - sent <= STREAM_WINDOW * block);
              return len;
            }
          },
          write: async chunk => {
            await turn();
            sent += chunk.length;
          }
        }),
        { status: 413 }
      );
      assert.equal(sent, limit);
    })
  );
});
