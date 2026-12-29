'use strict';
const test = require('node:test'),
  assert = require('node:assert/strict');
const { Readable } = require('node:stream'),
  { EventEmitter } = require('node:events');
const { readWithLimit, gate } = require('../src/http/response');
function request(parts, headers = {}) {
  const r = Readable.from(parts.map(x => Buffer.from(x)));
  r.headers = headers;
  return r;
}
test('bounded parser rejects oversized and non-object JSON', async () => {
  assert.deepEqual(await readWithLimit(request(['{"a":', '1}']), 16), { a: 1 });
  await assert.rejects(readWithLimit(request(['{}'], { 'content-length': '32' }), 16), { status: 413 });
  await assert.rejects(readWithLimit(request(['abc', 'def']), 5), { status: 413 });
  await assert.rejects(readWithLimit(request(['null']), 16), { status: 400 });
});
test('upload admission is bounded and released exactly once', () => {
  const admit = gate(2, 1),
    r = () =>
      Object.assign(new EventEmitter(), {
        setHeader() {},
        writeHead(status) {
          this.status = status;
        },
        end() {}
      });
  const a = r(),
    b = r(),
    c = r();
  assert.equal(admit({}, a, true), true);
  assert.equal(admit({}, b, true), false);
  assert.equal(b.status, 429);
  a.emit('finish');
  a.emit('close');
  assert.equal(admit({}, c, true), true);
  c.emit('finish');
});
