'use strict';
const test = require('node:test'),
  assert = require('node:assert/strict');
const { createOutput, OUTPUT_LIMIT } = require('../src/ssh/output');
const { StringDecoder } = require('node:string_decoder');
test('independent output decoders preserve split UTF-8 and emoji', () => {
  const out = createOutput(),
    err = createOutput();
  const a = Buffer.from('fixture: é Việt 😀'),
    b = Buffer.from('警告 🚀');
  for (let n = 0; n < Math.max(a.length, b.length); n++) {
    if (n < a.length) out.write(a.subarray(n, n + 1));
    if (n < b.length) err.write(b.subarray(n, n + 1));
  }
  assert.equal(out.finish(), 'fixture: é Việt 😀');
  assert.equal(err.finish(), '警告 🚀');
});
test('bounded output retains the prefix without splitting surrogate pairs', () => {
  const out = createOutput();
  out.write(Buffer.alloc(OUTPUT_LIMIT - 1, 97));
  out.write(Buffer.from('😀x'));
  assert.equal(out.finish(), 'a'.repeat(OUTPUT_LIMIT - 1));
  const ascii = createOutput();
  ascii.write(Buffer.alloc(OUTPUT_LIMIT + 100, 97));
  assert.equal(ascii.finish().length, OUTPUT_LIMIT);
});
test('only a completed stream flushes an incomplete final character', () => {
  const out = createOutput(),
    bytes = Buffer.from('😀');
  assert.equal(out.write(bytes.subarray(0, 2)), '');
  assert.equal(out.value(), '');
  assert.equal(out.finish(), '\uFFFD');
  const decoder = new StringDecoder('utf8');
  assert.equal(decoder.write(bytes.subarray(0, 1)), '');
  assert.equal(decoder.write(bytes.subarray(1)), '😀');
});
