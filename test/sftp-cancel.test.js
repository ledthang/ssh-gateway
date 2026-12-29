'use strict';
const test = require('node:test'),
  assert = require('node:assert/strict');
const createSftp = require('./sftp-fixture').withHumanAccess(require('../src/ssh/sftp').createSftp);
const { isGrowth } = require('../src/http/control');
const turn = () => new Promise(resolve => setImmediate(resolve));
const id = 'a'.repeat(32),
  otherId = 'b'.repeat(32),
  path = '/fixture/transfer.txt';

function fixtures(options = {}) {
  const actor = { source: 'session', id: 1, sessionHash: 'fixture-browser' },
    sessions = new Map(),
    pending = new Map(),
    events = [];
  const permissions = new Set(['sftp:read', 'sftp:write']);
  for (const [name, identity] of [
    ['a', 7],
    ['b', 8]
  ]) {
    const channel = {
      stat(_path, done) {
        done(null, { size: 7 });
      },
      open(_path, _flags, ...args) {
        args.at(-1)(null, Buffer.from('fixture'));
      },
      read(_handle, _buffer, _off, _len, _pos, done) {
        pending.set(name + '-read', done);
      },
      write(_handle, _buffer, _off, _len, _pos, done) {
        pending.set(name + '-write', done);
      },
      close(_handle, done) {
        done();
      },
      ext_openssh_hardlink(_stage, _dest, done) {
        pending.set(name + '-publish', done);
      },
      unlink(_path, done) {
        done();
      },
      end() {
        events.push('channel-' + name);
      }
    };
    sessions.set(name, {
      actor,
      identity,
      ws: { readyState: 1 },
      channel: {},
      conn: {
        sftp(done) {
          done(null, channel);
        },
        end() {
          assert.fail('Cancellation must not stop the PTY transport');
        }
      }
    });
  }
  const handler = createSftp({
    ...options,
    DIR: '/fixture',
    knownHosts: '/fixture',
    getTarget: () => ({ host_id: 1 }),
    exec: () => {},
    sessions,
    authorized: () => true,
    webAuth: { stillActive: () => true, scope: (_actor, p) => permissions.has(p), canIdentity: () => true },
    required: value => value,
    safeAudit: (_actor, action) => events.push(action)
  });
  const transfer = (action, session = 'a', transferId = id) =>
    handler(
      '/api/sftp/' + action,
      {
        session_id: session,
        identity_id: sessions.get(session).identity,
        transfer_id: transferId,
        path,
        data: Buffer.from('fixture').toString('base64')
      },
      actor
    );
  const control = (action, data = {}, principal = actor) =>
    handler('/api/sftp/' + action, { session_id: 'a', identity_id: 7, transfer_id: id, ...data }, principal);
  const cancel = (data, principal) => control('cancel', data, principal);
  const status = (data, principal) => control('transfer-status', data, principal);
  return { transfer, cancel, status, actor, pending, events, sessions, permissions, handler };
}

test('only the initiating live browser session can cancel its exact SFTP transfer', async () => {
  const f = fixtures(),
    first = f.transfer('download'),
    second = f.transfer('download', 'b', otherId);
  const cancelled = assert.rejects(first, { status: 409, message: 'File transfer cancelled' });
  await turn();
  await assert.rejects(f.cancel({}, { ...f.actor, sessionHash: 'other-browser' }), { status: 404 });
  await assert.rejects(f.cancel({}, { source: 'key', id: 1 }), { status: 403 });
  await assert.rejects(f.cancel({ identity_id: 8 }), { status: 404 });
  await assert.rejects(f.cancel({ session_id: 'b' }), { status: 404 });
  await assert.rejects(f.cancel({ transfer_id: otherId }), { status: 404 });
  await assert.rejects(f.cancel({ transfer_id: 'not-a-transfer-id' }), { status: 400 });
  assert.equal(f.events.length, 0);
  assert.deepEqual(await f.cancel(), { ok: true });
  await cancelled;
  assert.equal(f.sessions.get('a').fileBusy, false);
  assert.equal(f.sessions.get('b').fileBusy, true);
  assert.ok(f.events.includes('channel-a'));
  assert.ok(!f.events.includes('channel-b'));
  assert.equal(f.events.filter(v => v === 'sftp.transfer.cancel').length, 1);
  await assert.rejects(f.cancel(), { status: 404 });
  f.pending.get('a-read')(null, 0);
  f.pending.get('b-read')(null, 0);
  assert.equal((await second).bytes, 0);
  assert.equal(isGrowth('/api/sftp/cancel', {}), false);
});

test('cancel before upload publication refuses late writes; publication cannot be cancelled once started', async () => {
  const f = fixtures(),
    staged = f.transfer('upload');
  const cancelled = assert.rejects(staged, { status: 409, message: 'File transfer cancelled' });
  await turn();
  assert.deepEqual(await f.cancel(), { ok: true });
  await cancelled;
  f.pending.get('a-write')();
  await turn();
  assert.ok(!f.pending.has('a-publish'));
  const later = f.transfer('upload', 'a', otherId);
  await turn();
  f.pending.get('a-write')();
  await turn();
  assert.ok(f.pending.has('a-publish'));
  await assert.rejects(f.cancel({ transfer_id: otherId }), {
    status: 409,
    message: 'Upload is already being published; check the destination'
  });
  f.pending.get('a-publish')();
  assert.deepEqual(await later, { ok: true, bytes: 7 });
});

test('a transfer cannot be cancelled with stale permissions, or cancelled when no file transfer is active', async () => {
  const f = fixtures();
  await assert.rejects(f.cancel(), { status: 404 });
  const transfer = f.transfer('download');
  const denied = assert.rejects(transfer, { status: 403 });
  await turn();
  f.permissions.delete('sftp:read');
  await assert.rejects(f.cancel(), { status: 404 });
  f.handler.revoke(slot => slot.identity === 7);
  await denied;
  f.pending.get('a-read')(null, 0);
});

test('transfer progress exposes only actual acknowledged bytes in the bound session', async () => {
  const f = fixtures(),
    download = f.transfer('download');
  await turn();
  assert.deepEqual(await f.status(), { phase: 'reading', bytes: 0, total: null });
  await assert.rejects(f.status({}, { ...f.actor, sessionHash: 'other-browser' }), { status: 404 });
  await assert.rejects(f.status({ identity_id: 8 }), { status: 404 });
  await assert.rejects(f.status({ transfer_id: otherId }), { status: 404 });
  f.pending.get('a-read')(null, 3);
  await turn();
  assert.deepEqual(await f.status(), { phase: 'reading', bytes: 3, total: null });
  f.pending.get('a-read')(null, 0);
  assert.equal((await download).bytes, 3);
  await assert.rejects(f.status(), { status: 404 });
  const upload = f.transfer('upload', 'a', otherId);
  await turn();
  assert.deepEqual(await f.status({ transfer_id: otherId }), { phase: 'writing', bytes: 0, total: 7 });
  f.pending.get('a-write')();
  await turn();
  assert.deepEqual(await f.status({ transfer_id: otherId }), { phase: 'publishing', bytes: 7, total: 7 });
  assert.equal(isGrowth('/api/sftp/transfer-status', {}), false);
  f.pending.get('a-publish')();
  await upload;
});

test('byte progress renews the transfer idle deadline, a stalled read expires', async () => {
  const f = fixtures({ transferIdleMs: 500 });
  const transfer = f.transfer('download');
  await turn();
  for (let n = 0; n < 6; n++) {
    await new Promise(resolve => setTimeout(resolve, 100));
    f.pending.get('a-read')(null, 1);
    await turn();
    assert.equal((await f.status()).bytes, n + 1);
  }
  await assert.rejects(transfer, { status: 504 });
  assert.equal(f.sessions.get('a').fileBusy, false);
});

test('stream aborts with a full write window never publish on late acknowledgements', async () => {
  const { Readable } = require('node:stream'),
    { EventEmitter } = require('node:events');
  const { STREAM_WINDOW } = require('../src/ssh/request-window');
  for (const reason of ['cancel', 'disconnect', 'revoke', 'timeout']) {
    const f = fixtures({ transferIdleMs: reason === 'timeout' ? 100 : 5000 });
    const callbacks = [],
      res = new EventEmitter(),
      size = 32768 * STREAM_WINDOW;
    const conn = f.sessions.get('a').conn;
    conn.sftp((_, channel) => {
      channel.write = (h, b, start, len, pos, done) => callbacks.push(done);
    });
    const transfer = f.handler(
      '/api/sftp/upload',
      { session_id: 'a', identity_id: 7, transfer_id: id, path, size },
      f.actor,
      { req: Readable.from([Buffer.alloc(size)]), res }
    );
    const rejected = assert.rejects(transfer, { status: reason === 'timeout' ? 504 : reason === 'revoke' ? 403 : 409 });
    await turn();
    assert.equal(callbacks.length, STREAM_WINDOW);
    if (reason === 'cancel') await f.cancel();
    if (reason === 'disconnect') res.emit('close');
    if (reason === 'revoke') f.permissions.clear();
    await rejected;
    for (const done of callbacks.reverse()) done();
    await turn();
    assert.equal(f.pending.has('a-publish'), false);
    assert.ok(f.events.includes('channel-a'));
    assert.equal(f.sessions.get('a').fileBusy, false);
  }
});
