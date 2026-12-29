'use strict';
const test = require('node:test'),
  assert = require('node:assert/strict');

test('terminal paste requires review for line breaks or long UTF-8 text', async () => {
  const { inspectPaste, MAX_PASTE_BYTES, INPUT_CHUNK_BYTES } =
    await import('../public/assets/workspace/terminal-paste.mjs');
  assert.deepEqual(inspectPaste('hello'), { bytes: 5, lines: 1, confirm: false });
  assert.equal(inspectPaste('first\r\nsecond\n').lines, 3);
  assert.equal(inspectPaste('first\rsecond').confirm, true);
  assert.equal(inspectPaste('first\u2028second').confirm, true);
  assert.equal(inspectPaste('é'.repeat(INPUT_CHUNK_BYTES / 2)).confirm, false);
  assert.equal(inspectPaste('é'.repeat(INPUT_CHUNK_BYTES / 2 + 1)).confirm, true);
  assert.equal(inspectPaste('🙂'.repeat(MAX_PASTE_BYTES / 4)).bytes, MAX_PASTE_BYTES);
  assert.match(inspectPaste('🙂'.repeat(MAX_PASTE_BYTES / 4 + 1)).error, /limit/);
  assert.deepEqual(inspectPaste(''), { empty: true });
  for (const text of ['message\x00', 'message\x1b[0m', 'message\x7f', 'message\x85']) {
    assert.match(inspectPaste(text).error, /control characters/);
  }
});

test('input chunks preserve Unicode and fit both the byte limit and the JSON frame cap', async () => {
  const { inputChunks, INPUT_CHUNK_BYTES } = await import('../public/assets/workspace/terminal-paste.mjs');
  const source = 'a'.repeat(INPUT_CHUNK_BYTES - 1) + '🙂你é'.repeat(3500) + '\x00'.repeat(8000);
  const chunks = [...inputChunks(source)];
  assert.equal(chunks.join(''), source);
  for (const chunk of chunks) {
    assert.ok(Buffer.byteLength(chunk) <= INPUT_CHUNK_BYTES);
    assert.ok(Buffer.byteLength(JSON.stringify({ type: 'input', data: chunk })) < 32768);
    assert.doesNotMatch(chunk, /^[\uDC00-\uDFFF]|[\uD800-\uDBFF]$/);
  }
  assert.deepEqual([...inputChunks('')], []);
});
