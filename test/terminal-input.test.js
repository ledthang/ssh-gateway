'use strict';
const test = require('node:test'),
  assert = require('node:assert/strict');
const { Writable } = require('node:stream');
const { createTerminalInput } = require('../src/ssh/terminal-input');
const turn = () => new Promise(resolve => setImmediate(resolve));
test('slow terminal input is backpressured and bounded in UTF-8 bytes without affecting other sessions', async () => {
  const completions = [],
    received = [],
    events = [];
  const slow = new Writable({
    highWaterMark: 4,
    write(chunk, _encoding, done) {
      received.push(chunk.toString());
      completions.push(done);
    }
  });
  const input = createTerminalInput(slow, {
    limit: 8,
    pause: () => events.push('pause'),
    resume: () => events.push('resume'),
    overflow: () => events.push('overflow')
  });
  const otherReceived = [];
  const other = new Writable({
    write(chunk, _encoding, done) {
      otherReceived.push(chunk.toString());
      done();
    }
  });
  const otherInput = createTerminalInput(other, {
    pause() {},
    resume() {},
    overflow() {
      assert.fail('Unrelated input closed');
    }
  });
  try {
    assert.equal(input.write('éé'), true);
    assert.equal(slow.writableLength, 4);
    assert.deepEqual(events, ['pause']);
    assert.equal(input.write('abcd'), true);
    assert.equal(slow.writableLength, 8);
    assert.equal(input.write('x'), false);
    assert.equal(slow.writableLength, 8);
    assert.deepEqual(events, ['pause', 'resume', 'overflow']);
    assert.equal(input.write('ignored'), false);
    assert.equal(otherInput.write('normal'), true);
    assert.deepEqual(otherReceived, ['normal']);
    completions.shift()();
    await turn();
    completions.shift()();
    await turn();
    assert.deepEqual(received, ['éé', 'abcd']);
  } finally {
    input.stop();
    otherInput.stop();
    slow.destroy();
    other.destroy();
  }
});
test('drain resumes only the associated terminal and allows new input', async () => {
  const completions = [],
    events = [];
  const stream = new Writable({
    highWaterMark: 1,
    write(_chunk, _encoding, done) {
      completions.push(done);
    }
  });
  const input = createTerminalInput(stream, {
    limit: 8,
    pause: () => events.push('pause'),
    resume: () => events.push('resume'),
    overflow() {
      assert.fail('Unexpected overflow');
    }
  });
  try {
    assert.equal(input.write('a'), true);
    assert.deepEqual(events, ['pause']);
    completions.shift()();
    await turn();
    assert.deepEqual(events, ['pause', 'resume']);
    assert.equal(input.write('b'), true);
    completions.shift()();
    await turn();
    assert.deepEqual(events, ['pause', 'resume', 'pause', 'resume']);
  } finally {
    input.stop();
    stream.destroy();
  }
});
