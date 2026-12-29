'use strict';
const assert = require('node:assert/strict'),
  test = require('node:test');
const createSftp = require('./sftp-fixture').withHumanAccess(require('../src/ssh/sftp').createSftp);
const { MAX_PREVIEW_BYTES } = require('../src/ssh/preview');

function fixture({
  bytes = Buffer.from('Example <em>plain text</em>\n行'),
  reported = bytes.length,
  file = true,
  openedFile = true
} = {}) {
  const actor = { id: 1, source: 'session', sessionHash: 'fixture' };
  const calls = [],
    audit = [];
  const attrs = { size: reported, isFile: () => file };
  const channel = {
    stat(_path, done) {
      calls.push('stat');
      done(null, attrs);
    },
    open(_path, flags, done) {
      assert.equal(flags, 'r');
      calls.push('open');
      done(null, Buffer.from('fixture'));
    },
    fstat(_handle, done) {
      calls.push('fstat');
      done(null, { size: reported, isFile: () => openedFile });
    },
    read(_handle, buffer, offset, length, position, done) {
      calls.push('read');
      const n = Math.max(0, Math.min(bytes.length - position, length));
      if (n) bytes.copy(buffer, offset, position, position + n);
      done(null, n, buffer);
    },
    close(_handle, done) {
      calls.push('close');
      done();
    },
    end() {
      calls.push('end');
    }
  };
  const session = {
    actor,
    identity: 1,
    ws: { readyState: 1 },
    channel: {},
    conn: {
      sftp(done) {
        done(null, channel);
      },
      end() {
        assert.fail('Preview must not close a healthy PTY');
      }
    }
  };
  const handler = createSftp({
    DIR: '/fixture',
    knownHosts: '/fixture',
    getTarget: () => ({ host_id: 1 }),
    exec: () => {},
    sessions: new Map([['terminal', session]]),
    authorized: () => true,
    webAuth: {
      stillActive: () => true,
      scope: (_a, permission) => permission === 'sftp:read',
      canIdentity: () => true
    },
    required: id => id,
    safeAudit: (...args) => audit.push(args)
  });
  const preview = (principal = actor, data = {}) =>
    handler(
      '/api/sftp/preview',
      { identity_id: 1, session_id: 'terminal', path: '/fixture/text.txt', ...data },
      principal
    );
  return { preview, actor, calls, audit, bytes };
}

test('SFTP preview returns regular UTF-8 text and logs no file content or path', async () => {
  const f = fixture();
  assert.deepEqual(await f.preview(), { text: f.bytes.toString('utf8') });
  assert.deepEqual(f.calls, ['stat', 'open', 'fstat', 'read', 'read', 'close', 'end']);
  assert.deepEqual(f.audit, [['user:1', 'sftp.preview', 1]]);
  const exact = fixture({ bytes: Buffer.alloc(MAX_PREVIEW_BYTES, 97) });
  assert.equal((await exact.preview()).text.length, MAX_PREVIEW_BYTES);
  assert.deepEqual(await fixture({ bytes: Buffer.alloc(0) }).preview(), { text: '' });
});

test('SFTP preview fail-closes on binary, unsupported encoding or a nonregular file', async () => {
  for (const opts of [
    { bytes: Buffer.from([0, 4]) },
    { bytes: Buffer.from([0xc3, 0x28]) },
    { file: false },
    { openedFile: false }
  ]) {
    const f = fixture(opts);
    await assert.rejects(f.preview(), { status: 415 });
    assert.equal(f.audit.length, 0);
    if (opts.file === false) assert.ok(!f.calls.includes('open'));
    if (opts.openedFile === false) assert.ok(!f.calls.includes('read'));
  }
});

test('SFTP preview bounds both announced size and actual bytes read', async () => {
  const bytes = Buffer.alloc(MAX_PREVIEW_BYTES + 1, 97);
  const declared = fixture({ bytes });
  await assert.rejects(declared.preview(), { status: 413 });
  assert.ok(!declared.calls.includes('open'));
  const growing = fixture({ bytes, reported: 3 });
  await assert.rejects(growing.preview(), { status: 413 });
  assert.ok(growing.calls.includes('close'));
  assert.equal(growing.audit.length, 0);
});

test('SFTP preview is bound to the exact browser session and SSH identity, never an API key', async () => {
  const f = fixture();
  await assert.rejects(f.preview({ id: 1, source: 'key', key_id: 8 }), { status: 403 });
  await assert.rejects(f.preview({ ...f.actor, sessionHash: 'different' }), { status: 403 });
  await assert.rejects(f.preview(f.actor, { identity_id: 2 }), { status: 403 });
  await assert.rejects(f.preview(f.actor, { session_id: 'different' }), { status: 403 });
  assert.deepEqual(f.calls, []);
});
