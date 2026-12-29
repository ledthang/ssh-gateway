'use strict';
const test = require('node:test'),
  assert = require('node:assert/strict');
const createSftp = require('./sftp-fixture').withHumanAccess(require('../src/ssh/sftp').createSftp);
const { uploadNewFile } = require('../src/ssh/upload');

function fixture({ existing, arrives, errorAt, cleanupError = false } = {}) {
  const remote = '/fixture/link/../uploads/new.txt',
    files = new Map(),
    actions = [],
    audits = [];
  const actor = { id: 1, source: 'session', sessionHash: 'fixture-browser-session' };
  let channelClosed = 0,
    transportClosed = 0,
    lateWrite,
    active = true;
  if (existing !== undefined) files.set(remote, Buffer.from(existing));
  const failure = (message, code) => Object.assign(Error(message), { code });
  const connection = {
    open(stage, flags, attrs, done) {
      actions.push(['open', stage]);
      assert.equal(flags, 'wx');
      assert.equal(attrs.mode, 0o600);
      if (errorAt === 'open') return done(failure('Fixture open failure', 4));
      files.set(stage, Buffer.alloc(0));
      done(null, stage);
    },
    write(stage, buffer, start, length, offset, done) {
      actions.push(['write', stage]);
      assert.ok(length <= 32768);
      assert.equal(offset, files.get(stage).length);
      files.set(stage, Buffer.concat([files.get(stage), buffer.subarray(start, start + length)]));
      if (errorAt === 'write') return done(failure('Fixture write failure', 4));
      if (errorAt === 'hang') {
        lateWrite = done;
        return;
      }
      done();
    },
    close(stage, done) {
      actions.push(['close', stage]);
      done();
    },
    ext_openssh_hardlink(stage, target, done) {
      actions.push(['publish', stage, target]);
      if (errorAt === 'unsupported') throw Error('Server does not support this extended request');
      if (arrives !== undefined) files.set(target, Buffer.from(arrives));
      if (files.has(target)) return done(failure('Fixture name exists', 4));
      if (errorAt === 'reject') return done(failure('Fixture permission denied', 3));
      files.set(target, Buffer.from(files.get(stage)));
      if (errorAt === 'lost-reply') return done(failure('Fixture connection lost', 7));
      if (errorAt === 'publish-hang') {
        lateWrite = done;
        return;
      }
      done();
    },
    lstat(target, done) {
      actions.push(['lstat', target]);
      if (files.has(target)) return done(null, {});
      done(failure('Fixture not found', 2));
    },
    unlink(stage, done) {
      actions.push(['unlink', stage]);
      if (cleanupError) return done(failure('Fixture cleanup failure', 4));
      files.delete(stage);
      done();
    },
    end() {
      channelClosed++;
    }
  };
  const session = {
    actor,
    identity: 1,
    ws: { readyState: 1 },
    channel: {},
    conn: {
      sftp(done) {
        done(null, connection);
      },
      end() {
        transportClosed++;
      }
    }
  };
  const handle = createSftp({
    DIR: '/fixture',
    knownHosts: '/fixture',
    getTarget: () => ({ host_id: 1 }),
    exec: () => {},
    sessions: new Map([['browser', session]]),
    authorized: () => active,
    webAuth: { stillActive: () => active, scope: () => true, canIdentity: () => true },
    required: id => id,
    safeAudit: (...args) => audits.push(args),
    transferIdleMs: ['hang', 'publish-hang'].includes(errorAt) ? 25 : 30000
  });
  const upload = (bytes = Buffer.from('new fixture file'), principal = actor) =>
    handle(
      '/api/sftp/upload',
      { path: remote, identity_id: 1, session_id: 'browser', data: bytes.toString('base64') },
      principal
    );
  return {
    remote,
    files,
    actions,
    audits,
    upload,
    actor,
    session,
    handle,
    counts: () => ({ channelClosed, transportClosed }),
    late: () => lateWrite?.(),
    revoke: () => {
      active = false;
      handle.revoke(slot => slot.session === session);
    }
  };
}

test('SFTP stages privately, writes bounded chunks, publishes once and removes the staging name', async () => {
  const f = fixture(),
    bytes = Buffer.alloc(70000, 97);
  assert.deepEqual(await f.upload(bytes), { ok: true, bytes: 70000 });
  assert.deepEqual(f.files.get(f.remote), bytes);
  assert.equal(f.files.size, 1);
  assert.deepEqual(
    f.actions.map(([op]) => op),
    ['open', 'write', 'write', 'write', 'close', 'publish', 'unlink']
  );
  assert.match(f.actions[0][1], /^\/fixture\/link\/\.\.\/uploads\/\.ssh-gateway-upload-[-a-f0-9]+\.part$/);
  assert.notEqual(f.actions[0][1], f.remote);
  assert.ok(f.counts().channelClosed > 0);
  assert.equal(f.counts().transportClosed, 0);
});

test('an existing SFTP destination, including a name created during staging, is not replaced', async () => {
  for (const opts of [{ existing: 'prior' }, { arrives: 'prior' }]) {
    const f = fixture(opts);
    await assert.rejects(f.upload(), { status: 409, message: 'Destination already exists; choose another filename' });
    assert.equal(f.files.get(f.remote).toString(), 'prior');
    assert.equal(f.files.size, 1);
    assert.equal(f.audits.length, 0);
  }
});

test('failed, unsupported, or unowned uploads never fall back to a direct write', async () => {
  for (const [errorAt, status] of [
    ['open', 502],
    ['write', 502],
    ['unsupported', 501]
  ]) {
    const f = fixture({ errorAt });
    await assert.rejects(f.upload(), { status });
    assert.equal(f.files.size, 0);
    assert.equal(f.files.has(f.remote), false);
    if (errorAt === 'open') assert.ok(!f.actions.some(([op]) => op === 'unlink'));
  }
  const f = fixture();
  await assert.rejects(f.upload(undefined, { ...f.actor, sessionHash: 'unrelated-browser-session' }), { status: 403 });
  await assert.rejects(f.upload(Buffer.alloc(8 * 1024 * 1024 + 1)), { status: 413 });
  assert.deepEqual(f.actions, []);
});

test('acknowledged publication remains successful when staging removal fails', async () => {
  const f = fixture({ cleanupError: true });
  const result = await f.upload();
  assert.deepEqual(result, { ok: true, bytes: 16, cleanup_pending: true });
  assert.equal(f.files.get(f.remote).toString(), 'new fixture file');
  assert.equal(f.audits.at(-1)[1], 'sftp.upload.cleanup_pending');
});

test('timeout or revocation never publishes a late SFTP write or closes a healthy PTY', async () => {
  for (const status of [403, 504]) {
    const f = fixture({ errorAt: 'hang' });
    const pending = assert.rejects(f.upload(), { status });
    if (status === 403) {
      await new Promise(resolve => setImmediate(resolve));
      f.revoke();
    }
    await pending;
    f.late();
    await new Promise(resolve => setImmediate(resolve));
    assert.equal(f.files.has(f.remote), false);
    assert.equal(
      f.actions.some(([op]) => op === 'publish'),
      false
    );
    assert.equal(f.counts().transportClosed, 0);
    assert.equal(f.session.fileBusy, false);
  }
});

test('lost publication reply is uncertain; explicit rejection remains a failure', async () => {
  const rejected = fixture({ errorAt: 'reject' });
  await assert.rejects(rejected.upload(), { status: 502, message: 'Could not publish the upload without overwriting' });
  assert.equal(rejected.files.has(rejected.remote), false);
  for (const errorAt of ['lost-reply', 'publish-hang']) {
    const f = fixture({ errorAt });
    await assert.rejects(f.upload(), {
      status: errorAt === 'publish-hang' ? 504 : 502,
      message: /^Upload outcome unknown/
    });
    assert.equal(f.files.get(f.remote).toString(), 'new fixture file');
    assert.equal(f.actions.filter(([op]) => op === 'publish').length, 1);
    assert.equal(f.counts().transportClosed, 0);
    if (errorAt === 'publish-hang') f.late();
  }
});

test('empty and reserved staging filenames are refused without opening a remote file', async () => {
  for (const remotePath of ['/fixture/', '/fixture/.', '/fixture/..', '/fixture/.ssh-gateway-upload-example.part']) {
    await assert.rejects(
      uploadNewFile({
        remotePath,
        call: () => assert.fail('must not dispatch'),
        guard() {},
        sftp: {},
        bytes: Buffer.alloc(0)
      }),
      { status: 400 }
    );
  }
});
