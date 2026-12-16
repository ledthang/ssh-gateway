'use strict';
const { migrate } = require('../src/core/schema');
const test = require('node:test'),
  assert = require('node:assert/strict');
const { DatabaseSync } = require('node:sqlite');
const { installLimits, uploadMetadata } = require('../src/http/file-transfer');
const { transferLimit, downloadFile, downloadBufferedFile } = require('../src/ssh/transfer');
const { uploadNewFile } = require('../src/ssh/upload');
const { createSettingsHandler } = require('../src/http/settings');
const turn = () => new Promise(resolve => setImmediate(resolve));
const guard = () => {},
  remotePath = '/example.bin',
  meter = { start: guard, bytes: guard };

test('transfer limits persist, require admin and reject invalid sizes before consumption', async () => {
  const db = new DatabaseSync(':memory:'),
    events = [];
  migrate(db);
  const deps = { db, transaction: fn => fn(), audit: (...args) => events.push(args) };
  const limits = installLimits(deps);
  assert.equal(limits.bytes(), 10 * 2 ** 30);
  for (const gib of [0, -1, 1.5, 1025, '10', undefined, null])
    assert.throws(() => limits.update(gib, { id: 1 }), { status: 400 });
  const handle = createSettingsHandler({ limits, webAuth: { liveHuman: () => true, scope: () => true } });
  let status;
  const save = role =>
    handle(
      { method: 'POST' },
      {
        writeHead: s => {
          status = s;
        },
        end: guard
      },
      '/api/settings/transfers',
      { gib: 1024 },
      { role, id: 1 }
    );
  await save('user');
  assert.equal(status, 403);
  assert.equal(events.length, 0);
  await save('admin');
  assert.equal(status, 200);
  assert.equal(events.length, 1);
  assert.equal(installLimits(deps).bytes(), 2 ** 40);
  assert.throws(() => uploadMetadata({ headers: { 'content-length': String(2 ** 40 + 1) } }, limits.bytes()), {
    status: 413
  });
  db.close();
});

test('9 MiB exact content, one outstanding block in each direction', async () => {
  const limit = 9 * 2 ** 20;
  let written = 0,
    read = 0,
    published = false;
  async function* source() {
    for (let i = 0; i < limit / 65536; i++) {
      assert.equal(written, i * 65536);
      yield Buffer.alloc(65536, i);
    }
  }
  await uploadNewFile({
    remotePath,
    guard,
    source: source(),
    limit,
    expected: limit,
    call: async (_, op, handle, buf, start, len, pos) => {
      if (op === 'open') return 'handle';
      if (op === 'write') {
        assert.equal(pos, written);
        assert.ok(len <= 32768);
        await turn();
        assert.ok(buf.subarray(start, start + len).equals(Buffer.alloc(len, Math.floor(pos / 65536))));
        written += len;
      }
      if (op === 'ext_openssh_hardlink') published = true;
    }
  });
  assert.ok(published);
  assert.equal(written, limit);
  const size = await downloadFile({
    remotePath,
    guard,
    limit,
    meter,
    call: async (_, op, handle, buf, start, len, pos) => {
      if (op === 'stat') return {};
      if (op === 'read') {
        assert.equal(pos, read);
        assert.ok(len <= 65536);
        if (pos === limit) return 0;
        buf.fill(pos / 65536);
        return len;
      }
    },
    write: async chunk => {
      await turn();
      assert.ok(chunk.equals(Buffer.alloc(chunk.length, read / 65536)));
      read += chunk.length;
    }
  });
  assert.equal(size, limit);
});

test('buffered JSON download preserves variable short reads and cancels safely', async () => {
  const expected = Buffer.from(Array.from({ length: 2048 }, (_, i) => i % 256));
  const limit = 65536,
    controller = new AbortController();
  const call = async (_, op, handle, buf, start, len, pos) => {
    if (op === 'stat') return { size: expected.length };
    if (op === 'open') return 'handle';
    if (op === 'read') {
      const count = Math.min(len, expected.length - pos, (pos % 11) + 1);
      expected.copy(buf, start, pos, pos + count);
      return count;
    }
  };
  const options = { remotePath, guard, limit, meter, call, signal: controller.signal };
  const result = await downloadBufferedFile(options);
  assert.equal(result.bytes, expected.length);
  assert.deepEqual(Buffer.from(result.data, 'base64'), expected);
  const aborted = downloadBufferedFile({
    ...options,
    call: async (...args) => {
      if (args[1] === 'read') controller.abort();
      return call(...args);
    }
  });
  await assert.rejects(aborted, { name: 'AbortError' });
});

test('overflow and short uploads never publish, growing downloads never forward overflow', async () => {
  const ops = [];
  const call = async (_, op) => {
    ops.push(op);
    if (op === 'stat') return { size: 1 };
    if (op === 'read') return 1;
    return 'handle';
  };
  for (const [length, expected, status] of [
    [4, undefined, 413],
    [1, 3, 400],
    [2, 1, 400]
  ]) {
    await assert.rejects(
      uploadNewFile({ remotePath, guard, limit: 3, source: [Buffer.alloc(length)], expected, call }),
      { status }
    );
    assert.equal(ops.at(-1), 'unlink');
    assert.ok(!ops.includes('ext_openssh_hardlink'));
  }
  let sent = 0;
  await assert.rejects(
    downloadFile({
      remotePath,
      guard,
      limit: 3,
      meter,
      call,
      write: chunk => {
        sent += chunk.length;
      }
    }),
    { status: 413 }
  );
  assert.equal(sent, 3);
  assert.equal(transferLimit(1), 2 ** 30);
});
