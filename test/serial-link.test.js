'use strict';

const test = require('node:test'),
  assert = require('node:assert/strict');
const { Duplex } = require('node:stream');
const { setTimeout: delay } = require('node:timers/promises');
const { openSerialLink, MAX_QUEUE } = require('../src/services/serial-link');

const enrollment = 'd2753586-a40a-4995-9cb9-b11297759c64';
const OPEN = Buffer.from('OPEN example-port ' + enrollment + '\n');
class WorkerFixture extends Duplex {
  constructor() {
    super();
    this.writes = [];
    this.pending = null;
    this.stall = false;
  }
  _read() {}
  _write(chunk, _encoding, done) {
    this.writes.push(Buffer.from(chunk));
    if (this.stall) this.pending = done;
    else done();
  }
  feed(bytes) {
    this.push(typeof bytes === 'string' ? Buffer.from(bytes) : bytes);
  }
}

function fixture(t, options = {}) {
  const socket = new WorkerFixture(),
    data = [],
    ends = [];
  let allowed = true,
    connections = 0;
  const link = openSerialLink({
    socketPath: '/tmp/example-serial.sock',
    portId: 'example-port',
    enrollment,
    authorized: () => allowed,
    onOutput: bytes => {
      data.push(Buffer.from(bytes));
      return options.output?.();
    },
    onClose: reason => ends.push(reason),
    connect: config => {
      connections++;
      assert.equal(config.path, '/tmp/example-serial.sock');
      assert.equal(config.highWaterMark, MAX_QUEUE);
      queueMicrotask(() => socket.emit('connect'));
      return socket;
    },
    ...options.overrides
  });
  t.after(() => link.close());
  return {
    link,
    data,
    ends,
    socket,
    deny() {
      allowed = false;
    },
    connections: () => connections
  };
}
const turn = () => new Promise(resolve => setImmediate(resolve));

test('serial link requires a canonical enrollment before dialing', () => {
  for (const value of [undefined, '', enrollment + '\n', enrollment.toUpperCase()]) {
    assert.throws(
      () =>
        openSerialLink({
          socketPath: '/tmp/example-serial.sock',
          portId: 'example-port',
          enrollment: value,
          authorized: () => true,
          onOutput: () => {},
          connect() {
            assert.fail('invalid deployment must not dial');
          }
        }),
      TypeError
    );
  }
});

test('serial link parses fragmented READY and preserves coalesced binary output', async t => {
  const { link, socket, data, ends } = fixture(t);
  assert.equal(link.write(Buffer.from('too early')), false);
  const binary = Buffer.from([0, 255, 10, 3]);
  socket.feed('RE');
  await turn();
  socket.feed(Buffer.concat([Buffer.from('ADY 57600\n'), binary]));
  assert.equal(await link.ready, 57600);
  assert.deepEqual(socket.writes, [OPEN]);
  assert.deepEqual(data, [], 'No output before the caller opts in');
  assert.equal(link.resumeOutput(), true);
  await turn();
  assert.deepEqual(Buffer.concat(data), binary);
  assert.equal(link.write(binary), true);
  assert.deepEqual(socket.writes, [OPEN, binary]);
  link.close();
  link.close();
  assert.deepEqual(ends, ['closed']);
});

test('only allowed worker statuses are exposed, no worker text leaves the handshake', async t => {
  for (const [status, code] of [
    ['BUSY\n', 'busy'],
    ['OFFLINE\n', 'adapter-offline'],
    ['INVALID\n', 'protocol-error'],
    ['NOT THE PROTOCOL\n', 'protocol-error'],
    ['X'.repeat(13), 'protocol-error'],
    ['READY 12345\n', 'protocol-error'],
    ['READY 9600\r\n', 'protocol-error']
  ]) {
    const { link, socket, data } = fixture(t);
    const expected = assert.rejects(link.ready, { code });
    socket.feed(status);
    await expected;
    assert.equal(socket.destroyed, true);
    assert.deepEqual(data, []);
  }
});

test('timeout and denial do not reconnect or dispatch terminal input', async t => {
  const timed = fixture(t, { overrides: { handshakeMs: 30 } });
  await Promise.all([assert.rejects(timed.link.ready, { code: 'timeout' }), delay(40)]);
  assert.equal(timed.connections(), 1);
  assert.equal(timed.link.write(Buffer.from('ignored')), false);
  assert.deepEqual(timed.socket.writes, [OPEN]);

  const denied = fixture(t, { overrides: { authorized: () => false } });
  await assert.rejects(denied.link.ready, { code: 'revoked' });
  assert.equal(denied.connections(), 0);
});

test('authorization is checked before READY, on every transfer, and while idle', async t => {
  const opening = fixture(t);
  const rejected = assert.rejects(opening.link.ready, { code: 'revoked' });
  await turn();
  opening.deny();
  opening.socket.feed('READY\n');
  await rejected;
  assert.deepEqual(opening.data, []);

  for (const direction of ['input', 'output', 'idle']) {
    const { link, socket, data, ends, deny } = fixture(t);
    socket.feed('READY\n');
    assert.equal(await link.ready, null);
    link.resumeOutput();
    deny();
    if (direction === 'input') assert.equal(link.write(Buffer.from('blocked')), false);
    else if (direction === 'output') {
      socket.feed('blocked');
      await turn();
    } else for (let i = 0; i < 30 && !ends.length; i++) await delay(20);
    assert.deepEqual(ends, ['revoked']);
    assert.deepEqual(data, []);
    assert.deepEqual(socket.writes, [OPEN]);
  }
});

test('end of the worker stream ends the link without retry', async t => {
  const { link, socket, ends, connections } = fixture(t);
  socket.feed('READY\n');
  await link.ready;
  link.resumeOutput();
  socket.push(null);
  await turn();
  assert.deepEqual(ends, ['disconnected']);
  assert.equal(link.write(Buffer.from('discard')), false);
  assert.equal(connections(), 1);
});

test('writes are bounded; the browser consumer can pause and resume output', async t => {
  const f = fixture(t, { output: () => false });
  f.socket.feed('READY\n');
  await f.link.ready;
  f.socket.stall = true;
  assert.equal(f.link.write(Buffer.alloc(MAX_QUEUE + 1)), false);
  assert.equal(f.link.write(Buffer.alloc(MAX_QUEUE)), true);
  assert.equal(f.link.write(Buffer.from('overflow')), false);
  f.socket.pending();
  assert.equal(f.link.resumeOutput(), true);
  f.socket.feed('first');
  f.socket.feed('second');
  await turn();
  assert.equal(Buffer.concat(f.data).toString(), 'first');
  f.link.resumeOutput();
  await turn();
  assert.equal(Buffer.concat(f.data).toString(), 'firstsecond');
});
